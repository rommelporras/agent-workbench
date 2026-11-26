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

	chkID, err := newOpaqueID("chk_")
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
		taskDir, closeAll, err := ensureTaskStorageDir(scopeDir, checkpointsDirName, proj.ID, taskMap.TaskID)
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
		taskDir, closeAll, err := ensureTaskStorageDir(scopeDir, checkpointsDirName, existing.ProjectID, existing.TaskID)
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

// GetCheckpoint retrieves a checkpoint by ID across allowed scopes without mutating disk.
func (s *Service) GetCheckpoint(id string, allowedScopes ...project.Scope) (Checkpoint, error) {
	if !IsValidCheckpointID(id) {
		return Checkpoint{}, fmt.Errorf("%w: invalid checkpoint_id %q", ErrInvalidInput, id)
	}
	selected, err := normalizeScopeList(allowedScopes)
	if err != nil {
		return Checkpoint{}, err
	}
	for _, sc := range selected {
		var found Checkpoint
		var ok bool
		err := s.store.WithScopeReadLock(sc, func(scopeDir *os.File, exists bool) error {
			if !exists || scopeDir == nil {
				return nil
			}
			chks, err := readAllCheckpointsInScope(scopeDir, sc, "")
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
	selected, err := normalizeScopeList(allowedScopes)
	if err != nil {
		return nil, err
	}
	var out []Checkpoint
	for _, sc := range selected {
		err := s.store.WithScopeReadLock(sc, func(scopeDir *os.File, exists bool) error {
			if !exists || scopeDir == nil {
				return nil
			}
			chks, err := readAllCheckpointsInScope(scopeDir, sc, projectID)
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
	selected, err := normalizeScopeList(allowedScopes)
	if err != nil {
		return nil, err
	}
	var out []Handoff
	for _, sc := range selected {
		err := s.store.WithScopeReadLock(sc, func(scopeDir *os.File, exists bool) error {
			if !exists || scopeDir == nil {
				return nil
			}
			hofs, err := readAllHandoffsInScope(scopeDir, sc, projectID)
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
	hofID, err := newOpaqueID("hof_")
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
		taskDir, closeAll, err := ensureTaskStorageDir(scopeDir, handoffsDirName, proj.ID, taskMap.TaskID)
		if err != nil {
			return err
		}
		defer closeAll()
		floor := proj.DefaultClassification
		if !taskMap.ClassificationHistoryChecked {
			floor, err = historicalTaskFloor(taskDir, proj, taskMap.TaskID)
			if err != nil {
				return mapProjectErr(err)
			}
		}
		// Merge the requested raise before publication. A concurrent raise wins;
		// explicit downgrades are rejected and an omitted request inherits the floor.
		proposed := floor
		if project.ClassificationRank(strings.TrimSpace(requestedClass)) > project.ClassificationRank(floor) {
			proposed = strings.TrimSpace(requestedClass)
		}
		current, err := s.store.RaiseTaskClassificationLocked(scopeDir, proj.Scope, proj.ID, taskMap.TaskID, proposed)
		if err != nil {
			return mapProjectErr(err)
		}
		hof.Classification, err = EffectiveClassification(proj.Scope, current.Classification, requestedClass)
		if err != nil {
			return err
		}
		hof.MarkdownPreview, hof.EstimatedTokens, hof.OmittedSections = RenderMarkdownPreview(hof, byteLimit)
		return project.WriteJSONAtomicAt(taskDir, hofID+".json", hof)
	}); err != nil {
		return Handoff{}, err
	}
	return hof, nil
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
			return "", err
		}
		if project.ClassificationRank(h.Classification) > project.ClassificationRank(floor) {
			floor = h.Classification
		}
	}
	return floor, nil
}

func ensureTaskStorageDir(scopeDir *os.File, topName, projectID, taskID string) (*os.File, func(), error) {
	topDir, err := project.EnsurePrivateDirAt(int(scopeDir.Fd()), topName)
	if err != nil {
		return nil, nil, err
	}
	projDir, err := project.EnsurePrivateDirAt(int(topDir.Fd()), projectID)
	if err != nil {
		_ = topDir.Close()
		return nil, nil, err
	}
	taskDir, err := project.EnsurePrivateDirAt(int(projDir.Fd()), taskID)
	if err != nil {
		_ = projDir.Close()
		_ = topDir.Close()
		return nil, nil, err
	}
	return taskDir, func() {
		_ = taskDir.Close()
		_ = projDir.Close()
		_ = topDir.Close()
	}, nil
}

func readAllCheckpointsInScope(scopeDir *os.File, scope project.Scope, filterProjectID string) ([]Checkpoint, error) {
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

func readAllHandoffsInScope(scopeDir *os.File, scope project.Scope, filterProjectID string) ([]Handoff, error) {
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

func normalizeScopeList(scopes []project.Scope) ([]project.Scope, error) {
	if len(scopes) == 0 {
		return project.AllScopes(), nil
	}
	var hasP, hasW bool
	for _, sc := range scopes {
		if !project.ValidScope(sc) {
			return nil, fmt.Errorf("%w: invalid scope %q", ErrInvalidInput, sc)
		}
		if sc == project.ScopePersonal {
			hasP = true
		} else {
			hasW = true
		}
	}
	var out []project.Scope
	if hasP {
		out = append(out, project.ScopePersonal)
	}
	if hasW {
		out = append(out, project.ScopeWork)
	}
	return out, nil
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
