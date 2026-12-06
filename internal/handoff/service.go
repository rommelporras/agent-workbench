package handoff

import (
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/agent-workbench/agent-workbench/internal/gitops"
	"github.com/agent-workbench/agent-workbench/internal/project"
)

const (
	checkpointsDirName = "checkpoints"
	handoffsDirName    = "handoffs"
)

// Service orchestrates Checkpoint capture, checkpoint-owned advisory notes,
// and private normal/recovery Handoff generation under scope locks.
type Service struct {
	store  *project.Store
	limits gitops.Limits
	now    func() time.Time
}

// NewService constructs a handoff Service backed by store.
func NewService(store *project.Store) (*Service, error) {
	if store == nil {
		return nil, fmt.Errorf("%w: store is required", ErrInvalidInput)
	}
	return &Service{
		store:  store,
		limits: gitops.DefaultLimits(),
		now:    func() time.Time { return time.Now().UTC() },
	}, nil
}

// WithLimits returns a shallow copy using custom Git inspection limits (for tests).
func (s *Service) WithLimits(limits gitops.Limits) *Service {
	cp := *s
	cp.limits = limits
	return &cp
}

// CreateCheckpoint captures bounded machine-verified Git state and optional advisory notes
// for a registered project under <scope>/checkpoints/<project-id>/<task-id>/<chk-id>.json.
func (s *Service) CreateCheckpoint(ctx context.Context, input CreateCheckpointInput, allowedScopes ...project.Scope) (Checkpoint, error) {
	if !project.IsValidProjectID(input.ProjectID) {
		return Checkpoint{}, fmt.Errorf("%w: invalid project_id %q", ErrInvalidInput, input.ProjectID)
	}
	taskRef := strings.TrimSpace(input.TaskRef)
	if taskRef == "" {
		return Checkpoint{}, fmt.Errorf("%w: task_ref is required", ErrInvalidInput)
	}

	var notesPtr *CheckpointNotes
	if input.AdvisoryNotes != nil {
		notesCopy := *input.AdvisoryNotes
		if err := notesCopy.Validate(); err != nil {
			return Checkpoint{}, err
		}
		now := s.now()
		notesPtr = &CheckpointNotes{
			AdvisoryNotes:          notesCopy,
			NotesRevision:          1,
			AdvisoryNotesUpdatedAt: now,
		}
	}

	proj, err := s.store.GetProject(input.ProjectID, allowedScopes...)
	if err != nil {
		return Checkpoint{}, mapProjectErr(err)
	}

	taskMap, err := s.store.ResolveTaskID(proj.Scope, proj.ID, taskRef)
	if err != nil {
		return Checkpoint{}, mapProjectErr(err)
	}

	inspRes, inspErr := gitops.InspectWithOptions(ctx, proj.RepoPath, s.limits, gitops.InspectOptions{
		ExpectedRepoPath:     proj.RepoPath,
		ExpectedGitCommonDir: proj.GitCommonDir,
	})
	if inspErr != nil && !isNonFatalCaptureErr(inspErr) {
		return Checkpoint{}, fmt.Errorf("%w: %v", ErrInvalidInput, inspErr)
	}

	chkID, err := project.NewOpaqueID("chk_")
	if err != nil {
		return Checkpoint{}, err
	}
	warnings := nonNilStrings(inspRes.Warnings)
	capRepoPath, capCommonDir := inspRes.RepoPath, inspRes.GitCommonDir
	if capRepoPath == "" {
		capRepoPath = proj.RepoPath
	}
	if capCommonDir == "" {
		capCommonDir = proj.GitCommonDir
	}
	chk := Checkpoint{
		SchemaVersion:         SchemaVersion,
		ID:                    chkID,
		ProjectID:             proj.ID,
		Scope:                 proj.Scope,
		TaskID:                taskMap.TaskID,
		TaskRef:               taskMap.ExternalRef,
		RepoPath:              capRepoPath,
		GitCommonDir:          capCommonDir,
		RegistrationRevision:  proj.RegistrationRevision,
		CaptureStartedAt:      inspRes.CaptureStartedAt,
		CaptureFinishedAt:     inspRes.CaptureFinishedAt,
		CaptureComplete:       inspRes.CaptureComplete,
		ChangedDuringCapture:  inspRes.ChangedDuringCapture,
		GitState:              inspRes.GitState,
		ChangedFiles:          inspRes.ChangedFiles,
		ChangedFilesTotal:     inspRes.ChangedFilesTotal,
		ChangedFilesTruncated: inspRes.ChangedFilesTruncated,
		DiffStat:              inspRes.DiffStat,
		FingerprintVersion:    inspRes.FingerprintVersion,
		WorktreeFingerprint:   inspRes.WorktreeFingerprint,
		CaptureWarnings:       warnings,
		ObservedTests:         []ObservedTest{},
		Notes:                 notesPtr,
	}

	if err := s.store.WithScopeWriteLock(proj.Scope, func(scopeDir *os.File) error {
		cur, err := s.store.GetProjectInScopeLocked(scopeDir, proj.Scope, proj.ID)
		if err != nil {
			return mapProjectErr(err)
		}
		if cur.RegistrationRevision != proj.RegistrationRevision || cur.RepoPath != proj.RepoPath || cur.GitCommonDir != proj.GitCommonDir {
			return fmt.Errorf("%w: project %s registration changed during capture (revision %d -> %d)", ErrConflict, proj.ID, proj.RegistrationRevision, cur.RegistrationRevision)
		}
		taskDir, closeAll, err := project.EnsureTaskDirAt(scopeDir, checkpointsDirName, proj.ID, taskMap.TaskID)
		if err != nil {
			return err
		}
		defer closeAll()
		return project.WriteJSONAtomicAt(taskDir, chkID+".json", chk)
	}); err != nil {
		return Checkpoint{}, err
	}
	return chk, nil
}

// UpdateCheckpointNotes atomically updates advisory notes on an existing Checkpoint
// using optimistic concurrency (ExpectedNotesRevision).
func (s *Service) UpdateCheckpointNotes(input UpdateNotesInput, allowedScopes ...project.Scope) (Checkpoint, error) {
	if !IsValidCheckpointID(input.CheckpointID) {
		return Checkpoint{}, fmt.Errorf("%w: invalid checkpoint_id %q", ErrInvalidInput, input.CheckpointID)
	}
	if input.ExpectedNotesRevision < 0 {
		return Checkpoint{}, fmt.Errorf("%w: expected_notes_revision must be >= 0", ErrInvalidInput)
	}
	notesCopy := input.AdvisoryNotes
	if err := notesCopy.Validate(); err != nil {
		return Checkpoint{}, err
	}

	existing, err := s.GetCheckpoint(input.CheckpointID, allowedScopes...)
	if err != nil {
		return Checkpoint{}, err
	}

	var updated Checkpoint
	err = s.store.WithScopeWriteLock(existing.Scope, func(scopeDir *os.File) error {
		if _, err := s.store.GetProjectInScopeLocked(scopeDir, existing.Scope, existing.ProjectID); err != nil {
			return mapProjectErr(err)
		}
		taskDir, closeAll, err := project.EnsureTaskDirAt(scopeDir, checkpointsDirName, existing.ProjectID, existing.TaskID)
		if err != nil {
			return err
		}
		defer closeAll()

		cur, err := project.ReadJSONFileAt(taskDir, existing.ID+".json", Checkpoint{}, func(c Checkpoint) error {
			return validateCheckpointRecord(c, existing.Scope, existing.ProjectID, existing.TaskID, existing.ID)
		})
		if err != nil {
			return mapProjectErr(err)
		}
		if cur.ID == "" {
			return fmt.Errorf("%w: checkpoint %s", ErrNotFound, existing.ID)
		}

		curRev := 0
		if cur.Notes != nil {
			curRev = cur.Notes.NotesRevision
		}
		if curRev != input.ExpectedNotesRevision {
			return fmt.Errorf("%w: expected notes_revision %d, actual %d", ErrConflict, input.ExpectedNotesRevision, curRev)
		}

		now := s.now()
		cur.Notes = &CheckpointNotes{
			AdvisoryNotes:          notesCopy,
			NotesRevision:          curRev + 1,
			AdvisoryNotesUpdatedAt: now,
		}
		if err := project.WriteJSONAtomicAt(taskDir, existing.ID+".json", cur); err != nil {
			return err
		}
		updated = cur
		return nil
	})
	if err != nil {
		return Checkpoint{}, err
	}
	return updated, nil
}

// AttachObservedTest atomically attaches a Workbench-observed validator result to an existing
// Checkpoint under the scope lock, enforcing project, scope, registration, and fingerprint parity.
func (s *Service) AttachObservedTest(input AttachObservedTestInput, allowedScopes ...project.Scope) (Checkpoint, error) {
	if !IsValidCheckpointID(input.CheckpointID) {
		return Checkpoint{}, fmt.Errorf("%w: invalid checkpoint_id %q", ErrInvalidInput, input.CheckpointID)
	}
	if !project.ValidScope(input.ExpectedScope) {
		return Checkpoint{}, fmt.Errorf("%w: expected_scope is required", ErrInvalidInput)
	}
	if !project.IsValidProjectID(input.ExpectedProjectID) {
		return Checkpoint{}, fmt.Errorf("%w: valid expected_project_id is required", ErrInvalidInput)
	}
	if input.ExpectedRegistrationRevision < 1 {
		return Checkpoint{}, fmt.Errorf("%w: expected_registration_revision must be >= 1", ErrInvalidInput)
	}
	if strings.TrimSpace(input.ExpectedWorktreeFingerprint) == "" {
		return Checkpoint{}, fmt.Errorf("%w: expected_worktree_fingerprint is required", ErrInvalidInput)
	}
	if strings.TrimSpace(input.Test.CommandRef) == "" {
		return Checkpoint{}, fmt.Errorf("%w: observed test command_ref is required", ErrInvalidInput)
	}
	switch input.Test.Status {
	case "observed", "passed", "failed", "stale", "untrusted", "unknown":
	default:
		return Checkpoint{}, fmt.Errorf("%w: invalid observed test status %q", ErrInvalidInput, input.Test.Status)
	}

	existing, err := s.GetCheckpoint(input.CheckpointID, allowedScopes...)
	if err != nil {
		return Checkpoint{}, err
	}

	var updated Checkpoint
	err = s.store.WithScopeWriteLock(existing.Scope, func(scopeDir *os.File) error {
		if _, err := s.store.GetProjectInScopeLocked(scopeDir, existing.Scope, existing.ProjectID); err != nil {
			return mapProjectErr(err)
		}
		cur, err := s.AttachObservedTestInScopeLocked(scopeDir, existing.Scope, existing.ProjectID, existing.TaskID, input)
		if err != nil {
			return err
		}
		updated = cur
		return nil
	})
	if err != nil {
		return Checkpoint{}, err
	}
	return updated, nil
}

// AttachObservedTestInScopeLocked appends a normalized ObservedTest to an existing checkpoint
// under the caller's already-held exclusive scope lock, preserving concurrent notes.
func (s *Service) AttachObservedTestInScopeLocked(
	scopeDir *os.File,
	scope project.Scope,
	projectID string,
	taskID string,
	input AttachObservedTestInput,
) (Checkpoint, error) {
	if !IsValidCheckpointID(input.CheckpointID) {
		return Checkpoint{}, fmt.Errorf("%w: invalid checkpoint_id %q", ErrInvalidInput, input.CheckpointID)
	}
	if !project.IsValidProjectID(input.ExpectedProjectID) || !project.ValidScope(input.ExpectedScope) {
		return Checkpoint{}, fmt.Errorf("%w: expected project_id and scope are required", ErrInvalidInput)
	}
	if strings.TrimSpace(input.Test.CommandRef) == "" {
		return Checkpoint{}, fmt.Errorf("%w: observed test command_ref is required", ErrInvalidInput)
	}
	switch input.Test.Status {
	case "observed", "passed", "failed", "stale", "untrusted", "unknown":
	default:
		return Checkpoint{}, fmt.Errorf("%w: invalid observed test status %q", ErrInvalidInput, input.Test.Status)
	}
	if scope != input.ExpectedScope || projectID != input.ExpectedProjectID {
		return Checkpoint{}, fmt.Errorf("%w: checkpoint scope/project does not match expected target", ErrCrossScopeConflict)
	}
	if !project.IsValidTaskID(taskID) {
		return Checkpoint{}, fmt.Errorf("%w: invalid task_id %q", ErrInvalidInput, taskID)
	}

	taskDir, closeAll, err := project.EnsureTaskDirAt(scopeDir, checkpointsDirName, projectID, taskID)
	if err != nil {
		return Checkpoint{}, mapProjectErr(err)
	}
	defer closeAll()

	cur, err := project.ReadJSONFileAt(taskDir, input.CheckpointID+".json", Checkpoint{}, func(c Checkpoint) error {
		return validateCheckpointRecord(c, scope, projectID, taskID, input.CheckpointID)
	})
	if err != nil {
		return Checkpoint{}, mapProjectErr(err)
	}
	if cur.ID == "" {
		return Checkpoint{}, fmt.Errorf("%w: checkpoint %s", ErrNotFound, input.CheckpointID)
	}
	if cur.Scope != input.ExpectedScope {
		return Checkpoint{}, fmt.Errorf("%w: checkpoint scope %s does not match %s", ErrCrossScopeConflict, cur.Scope, input.ExpectedScope)
	}
	if cur.ProjectID != input.ExpectedProjectID {
		return Checkpoint{}, fmt.Errorf("%w: checkpoint project_id %s does not match %s", ErrCrossScopeConflict, cur.ProjectID, input.ExpectedProjectID)
	}
	if cur.RegistrationRevision < 1 || cur.RegistrationRevision != input.ExpectedRegistrationRevision {
		return Checkpoint{}, fmt.Errorf("%w: checkpoint registration_revision %d does not match %d", ErrConflict, cur.RegistrationRevision, input.ExpectedRegistrationRevision)
	}
	if cur.WorktreeFingerprint == "" || cur.WorktreeFingerprint != input.ExpectedWorktreeFingerprint {
		return Checkpoint{}, fmt.Errorf("%w: checkpoint worktree_fingerprint mismatch", ErrConflict)
	}

	normalized := EvaluateObservedTestFreshness(
		[]ObservedTest{input.Test},
		cur.CaptureComplete,
		cur.ChangedDuringCapture,
		cur.WorktreeFingerprint,
		cur.GitState.UntrackedCount,
	)
	cur.ObservedTests = append(append([]ObservedTest(nil), cur.ObservedTests...), normalized...)
	if err := project.WriteJSONAtomicAt(taskDir, input.CheckpointID+".json", cur); err != nil {
		return Checkpoint{}, err
	}
	return cur, nil
}

// GetCheckpoint retrieves a checkpoint by ID across allowed scopes without mutating disk.
func (s *Service) GetCheckpoint(id string, allowedScopes ...project.Scope) (Checkpoint, error) {
	if !IsValidCheckpointID(id) {
		return Checkpoint{}, fmt.Errorf("%w: invalid checkpoint_id %q", ErrInvalidInput, id)
	}
	selected, err := project.NormalizeScopeList(allowedScopes)
	if err != nil {
		return Checkpoint{}, mapProjectErr(err)
	}
	for _, sc := range selected {
		var found Checkpoint
		var ok bool
		err := s.store.WithScopeReadLock(sc, func(scopeDir *os.File, exists bool) error {
			if !exists || scopeDir == nil {
				return nil
			}
			liveProjs, err := s.store.ListProjectsInScopeLocked(scopeDir, sc)
			if err != nil {
				return err
			}
			liveByID := make(map[string]struct{}, len(liveProjs))
			for _, p := range liveProjs {
				liveByID[p.ID] = struct{}{}
			}
			chks, err := readAllCheckpointsInScope(scopeDir, sc, "", liveByID)
			if err != nil {
				return err
			}
			for _, c := range chks {
				if c.ID == id {
					found = c
					ok = true
					return nil
				}
			}
			return nil
		})
		if err != nil {
			return Checkpoint{}, mapProjectErr(err)
		}
		if ok {
			return found, nil
		}
	}
	return Checkpoint{}, fmt.Errorf("%w: checkpoint %s", ErrNotFound, id)
}

// ListCheckpoints returns checkpoints for an optional projectID across allowed scopes (side-effect-free).
func (s *Service) ListCheckpoints(projectID string, allowedScopes ...project.Scope) ([]Checkpoint, error) {
	if projectID != "" && !project.IsValidProjectID(projectID) {
		return nil, fmt.Errorf("%w: invalid project_id %q", ErrInvalidInput, projectID)
	}
	selected, err := project.NormalizeScopeList(allowedScopes)
	if err != nil {
		return nil, mapProjectErr(err)
	}
	var out []Checkpoint
	for _, sc := range selected {
		err := s.store.WithScopeReadLock(sc, func(scopeDir *os.File, exists bool) error {
			if !exists || scopeDir == nil {
				return nil
			}
			liveProjs, err := s.store.ListProjectsInScopeLocked(scopeDir, sc)
			if err != nil {
				return err
			}
			liveByID := make(map[string]struct{}, len(liveProjs))
			for _, p := range liveProjs {
				liveByID[p.ID] = struct{}{}
			}
			if projectID != "" {
				if _, ok := liveByID[projectID]; !ok {
					return nil
				}
			}
			chks, err := readAllCheckpointsInScope(scopeDir, sc, projectID, liveByID)
			if err != nil {
				return err
			}
			out = append(out, chks...)
			return nil
		})
		if err != nil {
			return nil, mapProjectErr(err)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].CaptureStartedAt.Equal(out[j].CaptureStartedAt) {
			return out[i].ID < out[j].ID
		}
		return out[i].CaptureStartedAt.Before(out[j].CaptureStartedAt)
	})
	return out, nil
}

// GenerateHandoffPreview creates a private normal handoff from a checkpoint (latest for project+task if omitted).
func (s *Service) GenerateHandoffPreview(ctx context.Context, input HandoffPreviewInput, allowedScopes ...project.Scope) (Handoff, error) {
	proj, taskMap, byteLimit, mode, err := s.validateHandoffPolicy(
		input.ProjectID, input.TaskRef, input.SourceAgent, input.TargetAgent, input.Mode, input.Classification, allowedScopes...,
	)
	if err != nil {
		return Handoff{}, err
	}

	var srcChk, notesChk Checkpoint
	if input.SourceCheckpointID != "" {
		chk, err := s.GetCheckpoint(input.SourceCheckpointID, proj.Scope)
		if err != nil {
			return Handoff{}, err
		}
		if chk.ProjectID != proj.ID || chk.TaskID != taskMap.TaskID {
			return Handoff{}, fmt.Errorf("%w: source_checkpoint_id %s does not belong to (%s, %s)", ErrInvalidInput, chk.ID, proj.ID, taskMap.TaskID)
		}
		srcChk = chk
		notesChk = chk
	} else {
		chks, err := s.ListCheckpoints(proj.ID, proj.Scope)
		if err != nil {
			return Handoff{}, err
		}
		for i := len(chks) - 1; i >= 0; i-- {
			if chks[i].TaskID != taskMap.TaskID {
				continue
			}
			if srcChk.ID == "" {
				srcChk = chks[i] // latest capture supplies machine evidence
				notesChk = chks[i]
				if srcChk.Notes != nil {
					break
				}
				continue
			}
			if chks[i].Notes != nil {
				notesChk = chks[i] // carry older advisory notes forward, identified separately
				break
			}
		}
		if srcChk.ID == "" {
			return Handoff{}, fmt.Errorf("%w: no checkpoint exists for project %s task %s (use recover or create checkpoint first)", ErrNotFound, proj.ID, taskMap.TaskID)
		}
	}

	return s.persistHandoff(proj, taskMap, HandoffKindNormal, srcChk, notesChk, "", input.Classification, input.SourceAgent, input.TargetAgent, mode, byteLimit)
}

// RecoverHandoff reconstructs a recovery handoff using a fresh live checkpoint,
// even when no prior normal handoff or checkpoint exists (marking missing reasoning "unknown").
func (s *Service) RecoverHandoff(ctx context.Context, input RecoverHandoffInput, allowedScopes ...project.Scope) (Handoff, error) {
	proj, taskMap, byteLimit, mode, err := s.validateHandoffPolicy(
		input.ProjectID, input.TaskRef, input.SourceAgent, input.TargetAgent, input.Mode, input.Classification, allowedScopes...,
	)
	if err != nil {
		return Handoff{}, err
	}

	// Look for latest prior checkpoint (preferring one with notes) before capturing the new live checkpoint.
	existingChks, err := s.ListCheckpoints(proj.ID, proj.Scope)
	if err != nil {
		return Handoff{}, err
	}
	var priorChk Checkpoint
	for i := len(existingChks) - 1; i >= 0; i-- {
		if existingChks[i].TaskID == taskMap.TaskID {
			if priorChk.ID == "" {
				priorChk = existingChks[i]
			}
			if existingChks[i].Notes != nil {
				priorChk = existingChks[i]
				break
			}
		}
	}

	liveChk, err := s.CreateCheckpoint(ctx, CreateCheckpointInput{
		ProjectID: proj.ID,
		TaskRef:   taskMap.ExternalRef,
	}, proj.Scope)
	if err != nil {
		return Handoff{}, err
	}

	return s.persistHandoff(proj, taskMap, HandoffKindRecovery, liveChk, priorChk, liveChk.ID, input.Classification, input.SourceAgent, input.TargetAgent, mode, byteLimit)
}

// ListHandoffs returns private handoffs for an optional projectID across allowed scopes (side-effect-free).
func (s *Service) ListHandoffs(projectID string, allowedScopes ...project.Scope) ([]Handoff, error) {
	if projectID != "" && !project.IsValidProjectID(projectID) {
		return nil, fmt.Errorf("%w: invalid project_id %q", ErrInvalidInput, projectID)
	}
	selected, err := project.NormalizeScopeList(allowedScopes)
	if err != nil {
		return nil, mapProjectErr(err)
	}
	var out []Handoff
	for _, sc := range selected {
		err := s.store.WithScopeReadLock(sc, func(scopeDir *os.File, exists bool) error {
			if !exists || scopeDir == nil {
				return nil
			}
			liveProjs, err := s.store.ListProjectsInScopeLocked(scopeDir, sc)
			if err != nil {
				return err
			}
			liveByID := make(map[string]struct{}, len(liveProjs))
			for _, p := range liveProjs {
				liveByID[p.ID] = struct{}{}
			}
			if projectID != "" {
				if _, ok := liveByID[projectID]; !ok {
					return nil
				}
			}
			hofs, err := readAllHandoffsInScope(scopeDir, sc, projectID, liveByID)
			if err != nil {
				return err
			}
			out = append(out, hofs...)
			return nil
		})
		if err != nil {
			return nil, mapProjectErr(err)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].ID < out[j].ID
		}
		return out[i].CreatedAt.Before(out[j].CreatedAt)
	})
	return out, nil
}

// ListCheckpointsInScopeLocked reads checkpoints in scopeDir for callers already holding the scope lock.
// When allowedProjectIDs is non-nil, only project directories present in that set are opened.
func (s *Service) ListCheckpointsInScopeLocked(scopeDir *os.File, scope project.Scope, projectID string, allowedProjectIDs map[string]struct{}) ([]Checkpoint, error) {
	if projectID != "" && !project.IsValidProjectID(projectID) {
		return nil, fmt.Errorf("%w: invalid project_id %q", ErrInvalidInput, projectID)
	}
	chks, err := readAllCheckpointsInScope(scopeDir, scope, projectID, allowedProjectIDs)
	if err != nil {
		return nil, mapProjectErr(err)
	}
	return chks, nil
}

// ListHandoffsInScopeLocked reads handoffs in scopeDir for callers already holding the scope lock.
// When allowedProjectIDs is non-nil, only project directories present in that set are opened.
func (s *Service) ListHandoffsInScopeLocked(scopeDir *os.File, scope project.Scope, projectID string, allowedProjectIDs map[string]struct{}) ([]Handoff, error) {
	if projectID != "" && !project.IsValidProjectID(projectID) {
		return nil, fmt.Errorf("%w: invalid project_id %q", ErrInvalidInput, projectID)
	}
	hofs, err := readAllHandoffsInScope(scopeDir, scope, projectID, allowedProjectIDs)
	if err != nil {
		return nil, mapProjectErr(err)
	}
	return hofs, nil
}

func (s *Service) validateHandoffPolicy(projectID, taskRef, sourceAgent, targetAgent, rawMode, requestedClass string, allowedScopes ...project.Scope) (
	proj project.Project, taskMap project.TaskMapping, byteLimit int, mode string, err error,
) {
	if !project.IsValidProjectID(projectID) {
		err = fmt.Errorf("%w: invalid project_id %q", ErrInvalidInput, projectID)
		return
	}
	trimmedRef := strings.TrimSpace(taskRef)
	if trimmedRef == "" {
		err = fmt.Errorf("%w: task_ref is required", ErrInvalidInput)
		return
	}
	if !project.ValidAgent(sourceAgent) {
		err = fmt.Errorf("%w: invalid source_agent %q", ErrInvalidInput, sourceAgent)
		return
	}
	if !project.ValidAgent(targetAgent) {
		err = fmt.Errorf("%w: invalid target_agent %q", ErrInvalidInput, targetAgent)
		return
	}
	mode = strings.TrimSpace(rawMode)
	if mode == "" {
		mode = ModeStandard
	}
	byteLimit, err = ModeByteLimit(mode)
	if err != nil {
		return
	}

	proj, err = s.store.GetProject(projectID, allowedScopes...)
	if err != nil {
		err = mapProjectErr(err)
		return
	}
	if !slices.Contains(proj.AllowedAgents, sourceAgent) {
		err = fmt.Errorf("%w: source_agent %q is not allowed on project %s", ErrPolicyDenied, sourceAgent, proj.ID)
		return
	}
	if !slices.Contains(proj.AllowedAgents, targetAgent) {
		err = fmt.Errorf("%w: target_agent %q is not allowed on project %s", ErrPolicyDenied, targetAgent, proj.ID)
		return
	}
	taskMap, err = s.store.ResolveTaskID(proj.Scope, proj.ID, trimmedRef)
	if err != nil {
		err = mapProjectErr(err)
		return
	}
	floor := proj.DefaultClassification
	if project.ClassificationRank(taskMap.Classification) > 0 {
		defNorm, vErr := project.ValidateClassification(proj.Scope, proj.DefaultClassification)
		if vErr != nil {
			err = fmt.Errorf("%w: %v", ErrPolicyDenied, vErr)
			return
		}
		floor = defNorm
		if project.ClassificationRank(taskMap.Classification) > project.ClassificationRank(defNorm) {
			floor = taskMap.Classification
		}
	}
	_, err = EffectiveClassification(proj.Scope, floor, requestedClass)
	return
}

func (s *Service) persistHandoff(
	proj project.Project,
	taskMap project.TaskMapping,
	kind string,
	mvChk Checkpoint,
	notesChk Checkpoint,
	liveChkID string,
	requestedClass string,
	sourceAgent string,
	targetAgent string,
	mode string,
	byteLimit int,
) (Handoff, error) {

	warnings := nonNilStrings(mvChk.CaptureWarnings)
	advisory := UnknownAdvisoryNotes()
	notesRev := 0
	var notesUpdatedAt *time.Time
	notesSourceID := ""
	if notesChk.ID != "" && notesChk.Notes != nil {
		advisory = notesChk.Notes.AdvisoryNotes
		notesRev = notesChk.Notes.NotesRevision
		ts := notesChk.Notes.AdvisoryNotesUpdatedAt
		notesUpdatedAt = &ts
		notesSourceID = notesChk.ID
		if kind == HandoffKindNormal && notesChk.ID != mvChk.ID {
			warnings = append(warnings, "advisory notes carried forward from earlier checkpoint "+notesChk.ID+"; latest checkpoint "+mvChk.ID+" has no notes")
		}
	} else if kind == HandoffKindRecovery {
		warnings = append(warnings, "no prior checkpoint reasoning; advisory fields marked unknown")
	}

	if mvChk.RepoPath == "" {
		warnings = append(warnings, "repository identity unknown: this checkpoint predates captured registration identity")
		mvChk.CaptureComplete = false
	}
	observed := EvaluateObservedTestFreshness(
		mvChk.ObservedTests,
		mvChk.CaptureComplete,
		mvChk.ChangedDuringCapture,
		mvChk.WorktreeFingerprint,
		mvChk.GitState.UntrackedCount,
	)

	sourceChkID := mvChk.ID
	if kind == HandoffKindRecovery {
		sourceChkID = notesChk.ID
	}
	hofID, err := project.NewOpaqueID("hof_")
	if err != nil {
		return Handoff{}, err
	}
	hof := Handoff{
		SchemaVersion:       SchemaVersion,
		ID:                  hofID,
		HandoffKind:         kind,
		CreatedAt:           s.now(),
		ProjectID:           proj.ID,
		TaskID:              taskMap.TaskID,
		TaskRef:             taskMap.ExternalRef,
		SourceCheckpointID:  sourceChkID,
		SourceNotesRevision: notesRev,
		NotesCheckpointID:   notesSourceID,
		LiveCheckpointID:    liveChkID,
		Scope:               proj.Scope,
		PolicyRevision:      proj.PolicyRevision,
		SourceAgent:         sourceAgent,
		TargetAgent:         targetAgent,
		Mode:                mode,
		MachineVerified: MachineVerifiedState{
			RepoPath:              mvChk.RepoPath,
			GitCommonDir:          mvChk.GitCommonDir,
			RegistrationRevision:  mvChk.RegistrationRevision,
			GitState:              mvChk.GitState,
			ChangedFiles:          mvChk.ChangedFiles,
			ChangedFilesTotal:     mvChk.ChangedFilesTotal,
			ChangedFilesTruncated: mvChk.ChangedFilesTruncated,
			DiffStat:              mvChk.DiffStat,
			FingerprintVersion:    mvChk.FingerprintVersion,
			WorktreeFingerprint:   mvChk.WorktreeFingerprint,
			CaptureComplete:       mvChk.CaptureComplete,
			ChangedDuringCapture:  mvChk.ChangedDuringCapture,
			ObservedTests:         observed,
		},
		AdvisoryAgentNotes:     advisory,
		AdvisoryNotesUpdatedAt: notesUpdatedAt,
		CaptureWarnings:        warnings,
		VerificationContract:   MinVerificationContract,
	}

	if err := s.store.WithScopeWriteLock(proj.Scope, func(scopeDir *os.File) error {
		liveProj, err := s.store.GetProjectInScopeLocked(scopeDir, proj.Scope, proj.ID)
		if err != nil {
			return mapProjectErr(err)
		}
		taskDir, closeAll, err := project.EnsureTaskDirAt(scopeDir, handoffsDirName, liveProj.ID, taskMap.TaskID)
		if err != nil {
			return mapProjectErr(err)
		}
		defer closeAll()
		lockedTask, err := s.store.GetTaskInScopeLocked(scopeDir, liveProj.ID, taskMap.TaskID)
		if err != nil {
			return mapProjectErr(err)
		}
		floor, err := s.ReconcileTaskClassificationFloorLocked(scopeDir, liveProj, lockedTask)
		if err != nil {
			return err
		}
		// Reject explicit downgrades against the reconciled floor before raising or publishing.
		hof.Classification, err = EffectiveClassification(proj.Scope, floor, requestedClass)
		if err != nil {
			return err
		}
		if project.ClassificationRank(hof.Classification) > project.ClassificationRank(floor) {
			if _, err := s.store.RaiseTaskClassificationLocked(scopeDir, proj.Scope, proj.ID, lockedTask.TaskID, hof.Classification); err != nil {
				return mapProjectErr(err)
			}
		}
		hof.MarkdownPreview, hof.EstimatedTokens, hof.OmittedSections = RenderMarkdownPreview(hof, byteLimit)
		return project.WriteJSONAtomicAt(taskDir, hofID+".json", hof)
	}); err != nil {
		return Handoff{}, err
	}
	return hof, nil
}

// ComputeTaskClassificationFloorLocked computes the authoritative monotonic classification floor
// without mutating tasks.json, rejecting malformed or empty historical classifications.
func (s *Service) ComputeTaskClassificationFloorLocked(
	scopeDir *os.File,
	proj project.Project,
	taskMap project.TaskMapping,
	extraClassifications ...string,
) (string, error) {
	defNorm, err := project.ValidateClassification(proj.Scope, proj.DefaultClassification)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrPolicyDenied, err)
	}
	floor := defNorm
	if taskMap.ClassificationHistoryChecked && strings.TrimSpace(taskMap.Classification) == "" {
		return "", fmt.Errorf("%w: task %s marked classification_history_checked with empty classification", ErrUnsupportedSchema, taskMap.TaskID)
	}
	if taskMap.Classification != "" {
		tc, err := project.ValidateClassification(proj.Scope, taskMap.Classification)
		if err != nil {
			return "", fmt.Errorf("%w: %v", ErrPolicyDenied, err)
		}
		if project.ClassificationRank(tc) > project.ClassificationRank(floor) {
			floor = tc
		}
	}
	for _, extra := range extraClassifications {
		trimmed := strings.TrimSpace(extra)
		if trimmed == "" {
			continue
		}
		if project.ClassificationRank(trimmed) == 0 {
			return "", fmt.Errorf("%w: invalid handoff classification %q", ErrUnsupportedSchema, extra)
		}
		ec, err := project.ValidateClassification(proj.Scope, trimmed)
		if err != nil {
			return "", fmt.Errorf("%w: %v", ErrPolicyDenied, err)
		}
		if project.ClassificationRank(ec) > project.ClassificationRank(floor) {
			floor = ec
		}
	}
	if !taskMap.ClassificationHistoryChecked {
		hDir, exists, err := project.OpenTaskDirAtReadOnly(scopeDir, handoffsDirName, proj.ID, taskMap.TaskID)
		if err != nil {
			return "", mapProjectErr(err)
		}
		if exists {
			histFloor, histErr := historicalTaskFloor(hDir, proj, taskMap.TaskID)
			_ = hDir.Close()
			if histErr != nil {
				return "", mapProjectErr(histErr)
			}
			if project.ClassificationRank(histFloor) > project.ClassificationRank(floor) {
				floor = histFloor
			}
		}
	}
	return floor, nil
}

// ReconcileTaskClassificationFloorLocked computes and persists the authoritative monotonic
// classification floor under the caller's already-held exclusive scope lock, rejecting
// malformed or empty historical classifications before marking history checked.
func (s *Service) ReconcileTaskClassificationFloorLocked(
	scopeDir *os.File,
	proj project.Project,
	taskMap project.TaskMapping,
	extraClassifications ...string,
) (string, error) {
	floor, err := s.ComputeTaskClassificationFloorLocked(scopeDir, proj, taskMap, extraClassifications...)
	if err != nil {
		return "", err
	}
	if !taskMap.ClassificationHistoryChecked || project.ClassificationRank(floor) > project.ClassificationRank(taskMap.Classification) {
		updated, err := s.store.RaiseTaskClassificationLocked(scopeDir, proj.Scope, proj.ID, taskMap.TaskID, floor)
		if err != nil {
			return "", mapProjectErr(err)
		}
		return updated.Classification, nil
	}
	return floor, nil
}

// ReadHandoffInScopeLocked reads and validates a persisted Handoff under an already-held scope lock.
func (s *Service) ReadHandoffInScopeLocked(scopeDir *os.File, scope project.Scope, projectID, taskID, handoffID string) (Handoff, error) {
	if !project.ValidScope(scope) || !project.IsValidProjectID(projectID) || !project.IsValidTaskID(taskID) || !IsValidHandoffID(handoffID) {
		return Handoff{}, fmt.Errorf("%w: invalid handoff lookup identifier", ErrInvalidInput)
	}
	tDir, exists, err := project.OpenTaskDirAtReadOnly(scopeDir, handoffsDirName, projectID, taskID)
	if err != nil {
		return Handoff{}, mapProjectErr(err)
	}
	if !exists {
		return Handoff{}, fmt.Errorf("%w: handoff %s", ErrNotFound, handoffID)
	}
	defer tDir.Close()
	h, err := project.ReadJSONFileAt(tDir, handoffID+".json", Handoff{}, func(v Handoff) error {
		return validateHandoffRecord(v, scope, projectID, taskID, handoffID)
	})
	if err != nil {
		return Handoff{}, mapProjectErr(err)
	}
	if h.ID == "" {
		return Handoff{}, fmt.Errorf("%w: handoff %s", ErrNotFound, handoffID)
	}
	return h, nil
}

// CurrentCheckpointNotesRevisionsLocked reads the current notes_revision values for a handoff's
// notes and machine-evidence checkpoints under an already-held scope lock.
func (s *Service) CurrentCheckpointNotesRevisionsLocked(scopeDir *os.File, hof Handoff) (notesRev int, evidenceRev int, err error) {
	notesRev, evidenceRev, _, err = s.CurrentCheckpointFreshnessLocked(scopeDir, hof)
	return notesRev, evidenceRev, err
}

// CurrentCheckpointFreshnessLocked reads the current notes_revision values and live
// machine-evidence observed-tests digest for a handoff under an already-held scope lock.
func (s *Service) CurrentCheckpointFreshnessLocked(scopeDir *os.File, hof Handoff) (notesRev int, evidenceRev int, evidenceObservedDigest string, err error) {
	notesChkID := hof.NotesCheckpointID
	if notesChkID == "" {
		notesChkID = hof.SourceCheckpointID
	}
	if notesChkID == "" {
		notesChkID = hof.LiveCheckpointID
	}
	evidenceChkID := hof.LiveCheckpointID
	if evidenceChkID == "" {
		evidenceChkID = hof.SourceCheckpointID
	}
	if notesChkID == "" && evidenceChkID == "" {
		return 0, 0, "", nil
	}

	tDir, exists, err := project.OpenTaskDirAtReadOnly(scopeDir, checkpointsDirName, hof.ProjectID, hof.TaskID)
	if err != nil {
		return 0, 0, "", mapProjectErr(err)
	}
	if !exists {
		missing := notesChkID
		if missing == "" {
			missing = evidenceChkID
		}
		return 0, 0, "", fmt.Errorf("%w: referenced checkpoint %s not found", ErrNotFound, missing)
	}
	defer tDir.Close()

	readChk := func(chkID string) (Checkpoint, error) {
		chk, err := project.ReadJSONFileAt(tDir, chkID+".json", Checkpoint{}, func(c Checkpoint) error {
			return validateCheckpointRecord(c, hof.Scope, hof.ProjectID, hof.TaskID, chkID)
		})
		if err != nil {
			return Checkpoint{}, mapProjectErr(err)
		}
		if chk.ID == "" {
			return Checkpoint{}, fmt.Errorf("%w: referenced checkpoint %s not found", ErrNotFound, chkID)
		}
		return chk, nil
	}

	var notesChk, evidenceChk Checkpoint
	if notesChkID != "" {
		notesChk, err = readChk(notesChkID)
		if err != nil {
			return 0, 0, "", err
		}
		if notesChk.Notes != nil {
			notesRev = notesChk.Notes.NotesRevision
		}
	}
	if evidenceChkID != "" {
		if evidenceChkID == notesChkID {
			evidenceChk = notesChk
			evidenceRev = notesRev
		} else {
			evidenceChk, err = readChk(evidenceChkID)
			if err != nil {
				return 0, 0, "", err
			}
			if evidenceChk.Notes != nil {
				evidenceRev = evidenceChk.Notes.NotesRevision
			}
		}
		capComplete := evidenceChk.CaptureComplete && evidenceChk.RepoPath != ""
		normalized := EvaluateObservedTestFreshness(
			evidenceChk.ObservedTests,
			capComplete,
			evidenceChk.ChangedDuringCapture,
			evidenceChk.WorktreeFingerprint,
			evidenceChk.GitState.UntrackedCount,
		)
		evidenceObservedDigest, err = ObservedTestsDigest(normalized)
		if err != nil {
			return 0, 0, "", err
		}
	}
	return notesRev, evidenceRev, evidenceObservedDigest, nil
}

// historicalTaskFloor reads only previously published records in this task's
// validated directory, while the caller holds its scope lock.
func historicalTaskFloor(dir *os.File, proj project.Project, taskID string) (string, error) {
	names, err := listValidRecordFiles(dir, IsValidHandoffID)
	if err != nil {
		return "", err
	}
	floor := proj.DefaultClassification
	for _, name := range names {
		h, err := project.ReadJSONFileAt(dir, name, Handoff{}, func(h Handoff) error {
			return validateHandoffRecord(h, proj.Scope, proj.ID, taskID, strings.TrimSuffix(name, ".json"))
		})
		if err != nil {
			return "", err
		}
		if project.ClassificationRank(h.Classification) == 0 {
			return "", fmt.Errorf("%w: missing or invalid historical handoff classification", ErrUnsupportedSchema)
		}
		if _, err := project.ValidateClassification(proj.Scope, h.Classification); err != nil {
			return "", fmt.Errorf("%w: historical handoff %s classification: %v", ErrUnsupportedSchema, h.ID, err)
		}
		if project.ClassificationRank(h.Classification) > project.ClassificationRank(floor) {
			floor = h.Classification
		}
	}
	return floor, nil
}

func readAllCheckpointsInScope(scopeDir *os.File, scope project.Scope, filterProjectID string, allowedProjectIDs map[string]struct{}) ([]Checkpoint, error) {
	topDir, exists, err := project.OpenDirAtReadOnly(int(scopeDir.Fd()), checkpointsDirName)
	if err != nil || !exists {
		return nil, err
	}
	defer topDir.Close()

	projNames, err := listValidSubdirs(topDir, project.IsValidProjectID, filterProjectID)
	if err != nil {
		return nil, err
	}
	var out []Checkpoint
	for _, pName := range projNames {
		if allowedProjectIDs != nil {
			if _, ok := allowedProjectIDs[pName]; !ok {
				continue
			}
		}
		pDir, pExists, err := project.OpenDirAtReadOnly(int(topDir.Fd()), pName)
		if err != nil || !pExists {
			if err != nil {
				return nil, err
			}
			continue
		}
		taskNames, err := listValidSubdirs(pDir, project.IsValidTaskID, "")
		if err != nil {
			_ = pDir.Close()
			return nil, err
		}
		for _, tName := range taskNames {
			tDir, tExists, err := project.OpenDirAtReadOnly(int(pDir.Fd()), tName)
			if err != nil || !tExists {
				if err != nil {
					_ = pDir.Close()
					return nil, err
				}
				continue
			}
			files, err := listValidRecordFiles(tDir, IsValidCheckpointID)
			if err != nil {
				_ = tDir.Close()
				_ = pDir.Close()
				return nil, err
			}
			for _, fn := range files {
				stem := strings.TrimSuffix(fn, ".json")
				chk, err := project.ReadJSONFileAt(tDir, fn, Checkpoint{}, func(c Checkpoint) error {
					return validateCheckpointRecord(c, scope, pName, tName, stem)
				})
				if err != nil {
					_ = tDir.Close()
					_ = pDir.Close()
					return nil, err
				}
				if chk.ID == "" {
					_ = tDir.Close()
					_ = pDir.Close()
					return nil, fmt.Errorf("%w: missing checkpoint record id in %s", ErrUnsupportedSchema, fn)
				}
				out = append(out, chk)
			}
			_ = tDir.Close()
		}
		_ = pDir.Close()
	}
	return out, nil
}

func readAllHandoffsInScope(scopeDir *os.File, scope project.Scope, filterProjectID string, allowedProjectIDs map[string]struct{}) ([]Handoff, error) {
	topDir, exists, err := project.OpenDirAtReadOnly(int(scopeDir.Fd()), handoffsDirName)
	if err != nil || !exists {
		return nil, err
	}
	defer topDir.Close()

	projNames, err := listValidSubdirs(topDir, project.IsValidProjectID, filterProjectID)
	if err != nil {
		return nil, err
	}
	var out []Handoff
	for _, pName := range projNames {
		if allowedProjectIDs != nil {
			if _, ok := allowedProjectIDs[pName]; !ok {
				continue
			}
		}
		pDir, pExists, err := project.OpenDirAtReadOnly(int(topDir.Fd()), pName)
		if err != nil || !pExists {
			if err != nil {
				return nil, err
			}
			continue
		}
		taskNames, err := listValidSubdirs(pDir, project.IsValidTaskID, "")
		if err != nil {
			_ = pDir.Close()
			return nil, err
		}
		for _, tName := range taskNames {
			tDir, tExists, err := project.OpenDirAtReadOnly(int(pDir.Fd()), tName)
			if err != nil || !tExists {
				if err != nil {
					_ = pDir.Close()
					return nil, err
				}
				continue
			}
			files, err := listValidRecordFiles(tDir, IsValidHandoffID)
			if err != nil {
				_ = tDir.Close()
				_ = pDir.Close()
				return nil, err
			}
			for _, fn := range files {
				stem := strings.TrimSuffix(fn, ".json")
				hof, err := project.ReadJSONFileAt(tDir, fn, Handoff{}, func(h Handoff) error {
					return validateHandoffRecord(h, scope, pName, tName, stem)
				})
				if err != nil {
					_ = tDir.Close()
					_ = pDir.Close()
					return nil, err
				}
				if hof.ID == "" {
					_ = tDir.Close()
					_ = pDir.Close()
					return nil, fmt.Errorf("%w: missing handoff record id in %s", ErrUnsupportedSchema, fn)
				}
				out = append(out, hof)
			}
			_ = tDir.Close()
		}
		_ = pDir.Close()
	}
	return out, nil
}

func listValidSubdirs(dir *os.File, validFn func(string) bool, exactFilter string) ([]string, error) {
	names, err := dir.Readdirnames(-1)
	if err != nil {
		return nil, fmt.Errorf("read directory entries: %w", err)
	}
	var out []string
	for _, n := range names {
		if !validFn(n) {
			continue
		}
		if exactFilter != "" && n != exactFilter {
			continue
		}
		out = append(out, n)
	}
	sort.Strings(out)
	return out, nil
}

func listValidRecordFiles(dir *os.File, validIDFn func(string) bool) ([]string, error) {
	names, err := dir.Readdirnames(-1)
	if err != nil {
		return nil, fmt.Errorf("read directory entries: %w", err)
	}
	var out []string
	for _, n := range names {
		if !strings.HasSuffix(n, ".json") {
			continue
		}
		stem := strings.TrimSuffix(n, ".json")
		if validIDFn(stem) {
			out = append(out, n)
		}
	}
	sort.Strings(out)
	return out, nil
}

func validateCheckpointRecord(c Checkpoint, scope project.Scope, expectedProjectID, expectedTaskID, expectedID string) error {
	if c.SchemaVersion != SchemaVersion {
		return fmt.Errorf("%w: checkpoint schema_version=%d", ErrUnsupportedSchema, c.SchemaVersion)
	}
	if c.Scope != scope {
		return fmt.Errorf("%w: checkpoint %s scope=%q in %s store", ErrCrossScopeConflict, c.ID, c.Scope, scope)
	}
	if c.ID == "" || c.ID != expectedID || c.ProjectID != expectedProjectID || c.TaskID != expectedTaskID {
		return fmt.Errorf("%w: checkpoint record (%s, %s, %s) does not match path (%s, %s, %s)",
			ErrCrossScopeConflict, c.ID, c.ProjectID, c.TaskID, expectedID, expectedProjectID, expectedTaskID)
	}
	// Earlier schema-v1 checkpoints omitted all three identity fields.
	if c.RepoPath == "" && c.GitCommonDir == "" && c.RegistrationRevision == 0 {
		return nil
	}
	if c.RepoPath == "" || c.GitCommonDir == "" || c.RegistrationRevision < 1 {
		return fmt.Errorf("%w: checkpoint %s missing captured repository identity", ErrUnsupportedSchema, c.ID)
	}
	return nil
}

func validateHandoffRecord(h Handoff, scope project.Scope, expectedProjectID, expectedTaskID, expectedID string) error {
	if h.SchemaVersion != SchemaVersion {
		return fmt.Errorf("%w: handoff schema_version=%d", ErrUnsupportedSchema, h.SchemaVersion)
	}
	if h.Scope != scope {
		return fmt.Errorf("%w: handoff %s scope=%q in %s store", ErrCrossScopeConflict, h.ID, h.Scope, scope)
	}
	if h.ID == "" || h.ID != expectedID || h.ProjectID != expectedProjectID || h.TaskID != expectedTaskID {
		return fmt.Errorf("%w: handoff record (%s, %s, %s) does not match path (%s, %s, %s)",
			ErrCrossScopeConflict, h.ID, h.ProjectID, h.TaskID, expectedID, expectedProjectID, expectedTaskID)
	}
	return nil
}

func isNonFatalCaptureErr(err error) bool {
	return errors.Is(err, gitops.ErrLimitExceeded) ||
		errors.Is(err, gitops.ErrIncompleteCapture) ||
		errors.Is(err, gitops.ErrChangedDuringCapture)
}

func mapProjectErr(err error) error {
	switch {
	case errors.Is(err, project.ErrNotFound):
		return fmt.Errorf("%w: %v", ErrNotFound, err)
	case errors.Is(err, project.ErrInvalidInput):
		return fmt.Errorf("%w: %v", ErrInvalidInput, err)
	case errors.Is(err, project.ErrConflict):
		return fmt.Errorf("%w: %v", ErrConflict, err)
	case errors.Is(err, project.ErrCrossScopeConflict):
		return fmt.Errorf("%w: %v", ErrCrossScopeConflict, err)
	case errors.Is(err, project.ErrUnsupportedSchema):
		return fmt.Errorf("%w: %v", ErrUnsupportedSchema, err)
	default:
		return err
	}
}
