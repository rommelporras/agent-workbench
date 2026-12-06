package board

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/agent-workbench/agent-workbench/internal/gitops"
	"github.com/agent-workbench/agent-workbench/internal/handoff"
	"github.com/agent-workbench/agent-workbench/internal/project"
)

// Service builds read-only multi-repo task board snapshots across permitted scopes.
type Service struct {
	store      *project.Store
	handoffs   *handoff.Service
	now        func() time.Time
	gitInspect gitBoardInspector
}

// NewService constructs a read-only Task Board service.
func NewService(store *project.Store, handoffs *handoff.Service) (*Service, error) {
	if store == nil {
		return nil, fmt.Errorf("%w: store is required", project.ErrInvalidInput)
	}
	if handoffs == nil {
		return nil, fmt.Errorf("%w: handoff service is required", project.ErrInvalidInput)
	}
	return &Service{
		store:      store,
		handoffs:   handoffs,
		now:        func() time.Time { return time.Now().UTC() },
		gitInspect: gitops.InspectBoardGit,
	}, nil
}

type scopeData struct {
	scope       project.Scope
	projects    []project.Project
	tasks       []project.TaskMapping
	checkpoints []handoff.Checkpoint
	handoffs    []handoff.Handoff
}

// Build aggregates registered projects, tracked tasks, checkpoints, handoffs, and
// allowlisted repository Markdown checklists across allowedScopes.
func (s *Service) Build(ctx context.Context, opts QueryOptions, allowedScopes ...project.Scope) (Board, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if opts.Drift || opts.Git {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, gitops.DefaultLimits().MaxElapsed)
		defer cancel()
	}
	projectFilter := strings.TrimSpace(opts.ProjectID)
	if projectFilter != "" && !project.IsValidProjectID(projectFilter) {
		return Board{}, fmt.Errorf("%w: invalid project_id %q", project.ErrInvalidInput, opts.ProjectID)
	}
	selected, err := project.NormalizeScopeList(allowedScopes)
	if err != nil {
		return Board{}, err
	}

	out := Board{
		GeneratedAt: s.now().UTC(),
		Scopes:      selected,
		Projects:    []ProjectBoard{},
	}
	for _, sc := range selected {
		var sd scopeData
		err := s.store.WithScopeReadLock(sc, func(scopeDir *os.File, exists bool) error {
			if !exists || scopeDir == nil {
				return nil
			}
			projs, err := s.store.ListProjectsInScopeLocked(scopeDir, sc)
			if err != nil {
				return err
			}
			sd = scopeData{scope: sc}
			if projectFilter != "" {
				var matched []project.Project
				for _, p := range projs {
					if p.ID == projectFilter {
						matched = append(matched, p)
						break
					}
				}
				if len(matched) == 0 {
					return nil
				}
				sd.projects = matched
			} else {
				sd.projects = projs
			}

			liveByID := make(map[string]struct{}, len(sd.projects))
			for _, p := range sd.projects {
				liveByID[p.ID] = struct{}{}
			}
			tasks, err := s.store.ListTasksInScopeLocked(scopeDir, projectFilter)
			if err != nil {
				return err
			}
			liveTasks := make([]project.TaskMapping, 0, len(tasks))
			for _, tk := range tasks {
				if _, ok := liveByID[tk.ProjectID]; ok {
					liveTasks = append(liveTasks, tk)
				}
			}
			chks, err := s.handoffs.ListCheckpointsInScopeLocked(scopeDir, sc, projectFilter, liveByID)
			if err != nil {
				return err
			}
			hofs, err := s.handoffs.ListHandoffsInScopeLocked(scopeDir, sc, projectFilter, liveByID)
			if err != nil {
				return err
			}
			sd.tasks = liveTasks
			sd.checkpoints = chks
			sd.handoffs = hofs
			return validateScopeClassifications(sd)
		})
		if err != nil {
			return Board{}, mapBoardErr(err)
		}
		if len(sd.projects) == 0 {
			continue
		}

		// Perform repo filesystem and optional offline Git reads outside the scope lock
		// so slow repos or drift/summary scans cannot starve concurrent scope writers.
		built := buildScopeProjects(ctx, sd, opts, s.gitInspect)

		// Re-verify project registrations under a brief read lock to fail closed on concurrent rebind/removal.
		currentByID := make(map[string]project.Project, len(sd.projects))
		err = s.store.WithScopeReadLock(sc, func(scopeDir *os.File, exists bool) error {
			if !exists || scopeDir == nil {
				return nil
			}
			projs, err := s.store.ListProjectsInScopeLocked(scopeDir, sc)
			if err != nil {
				return err
			}
			for _, p := range projs {
				currentByID[p.ID] = p
			}
			return nil
		})
		if err != nil {
			return Board{}, mapBoardErr(err)
		}
		for i, p := range sd.projects {
			pb := built[i]
			cur, ok := currentByID[p.ID]
			if !ok {
				continue
			}
			if cur.RegistrationRevision != p.RegistrationRevision || cur.RepoPath != p.RepoPath || cur.GitCommonDir != p.GitCommonDir {
				pb.RepoAccessible = false
				pb.RepoWarning = "project_rebound"
				pb.ChecklistDocs = []ChecklistDoc{}
				pb.SpecDocs = nil
				pb.SpecDocsIncomplete = false
				if opts.Drift {
					pb.DriftStatus = "incomplete"
				}
				if opts.Git {
					pb.GitSummary = &GitSummary{Status: "incomplete"}
				}
			}
			out.appendProjectBoard(pb)
		}
	}

	if projectFilter != "" && len(out.Projects) == 0 {
		return Board{}, fmt.Errorf("%w: project %s", project.ErrNotFound, projectFilter)
	}

	sort.Slice(out.Projects, func(i, j int) bool {
		if out.Projects[i].Scope != out.Projects[j].Scope {
			return out.Projects[i].Scope == project.ScopePersonal
		}
		ni := strings.ToLower(out.Projects[i].Name)
		nj := strings.ToLower(out.Projects[j].Name)
		if ni != nj {
			return ni < nj
		}
		return out.Projects[i].ProjectID < out.Projects[j].ProjectID
	})

	return out, nil
}

func validateScopeClassifications(sd scopeData) error {
	for _, t := range sd.tasks {
		if t.Classification != "" && !validBoardClassification(sd.scope, t.Classification) {
			return fmt.Errorf("%w: invalid task classification", project.ErrUnsupportedSchema)
		}
	}
	for _, h := range sd.handoffs {
		if !validBoardClassification(sd.scope, h.Classification) {
			return fmt.Errorf("%w: invalid historical handoff classification", project.ErrUnsupportedSchema)
		}
	}
	for _, p := range sd.projects {
		if !validBoardClassification(p.Scope, p.DefaultClassification) {
			return fmt.Errorf("%w: invalid default classification", project.ErrUnsupportedSchema)
		}
	}
	return nil
}

func buildScopeProjects(ctx context.Context, sd scopeData, opts QueryOptions, gitFn gitBoardInspector) []ProjectBoard {
	tasksByProject := make(map[string][]project.TaskMapping)
	for _, t := range sd.tasks {
		tasksByProject[t.ProjectID] = append(tasksByProject[t.ProjectID], t)
	}
	chksByKey := make(map[string][]handoff.Checkpoint)
	for _, c := range sd.checkpoints {
		key := c.ProjectID + "/" + c.TaskID
		chksByKey[key] = append(chksByKey[key], c)
	}
	hofsByKey := make(map[string][]handoff.Handoff)
	for _, h := range sd.handoffs {
		key := h.ProjectID + "/" + h.TaskID
		hofsByKey[key] = append(hofsByKey[key], h)
	}
	built := make([]ProjectBoard, 0, len(sd.projects))
	for _, p := range sd.projects {
		built = append(built, buildProjectBoard(ctx, opts, gitFn, p, tasksByProject[p.ID], chksByKey, hofsByKey))
	}
	return built
}

func (out *Board) appendProjectBoard(pb ProjectBoard) {
	out.Projects = append(out.Projects, pb)
	out.Summary.ProjectCount++
	out.Summary.TrackedTaskCount += len(pb.TrackedTasks)
	for _, tt := range pb.TrackedTasks {
		out.Summary.CheckpointCount += tt.CheckpointCount
		out.Summary.HandoffCount += tt.HandoffCount
	}
	for _, doc := range pb.ChecklistDocs {
		out.Summary.ChecklistOpen += doc.OpenCount
		out.Summary.ChecklistDone += doc.DoneCount
		out.Summary.ChecklistTotal += doc.TotalCount
	}
}

func buildProjectBoard(
	ctx context.Context, opts QueryOptions, gitFn gitBoardInspector,
	proj project.Project,
	tasks []project.TaskMapping,
	chksByKey map[string][]handoff.Checkpoint,
	hofsByKey map[string][]handoff.Handoff,
) ProjectBoard {
	allowed := make([]string, len(proj.AllowedAgents))
	copy(allowed, proj.AllowedAgents)

	insp := inspectProjectRepo(ctx, proj, opts, gitFn)

	tracked := make([]TrackedTask, 0, len(tasks))
	for _, t := range tasks {
		key := proj.ID + "/" + t.TaskID
		chks := chksByKey[key]
		hofs := hofsByKey[key]

		class := effectiveBoardClassification(proj.DefaultClassification, t.Classification, hofs)

		tt := TrackedTask{
			TaskID:          t.TaskID,
			ExternalRef:     t.ExternalRef,
			Classification:  class,
			CreatedAt:       t.CreatedAt,
			CheckpointCount: len(chks),
			HandoffCount:    len(hofs),
		}
		if latest := pickLatestCheckpoint(chks); latest != nil {
			tt.LatestCheckpoint = summarizeCheckpoint(*latest)
		}
		if latest := pickLatestHandoff(hofs); latest != nil {
			tt.LatestHandoff = &HandoffSummary{
				ID:             latest.ID,
				HandoffKind:    latest.HandoffKind,
				Classification: latest.Classification,
				TargetAgent:    latest.TargetAgent,
				CreatedAt:      latest.CreatedAt,
			}
		}
		tracked = append(tracked, tt)
	}

	sort.Slice(tracked, func(i, j int) bool {
		ti := taskActivityTime(tracked[i])
		tj := taskActivityTime(tracked[j])
		if !ti.Equal(tj) {
			return ti.After(tj)
		}
		return tracked[i].TaskID < tracked[j].TaskID
	})

	return ProjectBoard{
		ProjectID:             proj.ID,
		Name:                  proj.Name,
		Scope:                 proj.Scope,
		DefaultClassification: proj.DefaultClassification,
		AllowedAgents:         allowed,
		RegistrationRevision:  proj.RegistrationRevision,
		DriftStatus:           insp.driftStatus,
		RepoAccessible:        insp.accessible,
		RepoWarning:           insp.warning,
		TrackedTasks:          tracked,
		ChecklistDocs:         insp.docs,
		SpecDocs:              insp.specDocs,
		SpecDocsIncomplete:    insp.specDocsIncomplete,
		GitSummary:            insp.gitSummary,
	}
}

func validBoardClassification(scope project.Scope, class string) bool {
	normalized, err := project.ValidateClassification(scope, class)
	return err == nil && normalized == class
}

func effectiveBoardClassification(projectDefault, taskFloor string, hofs []handoff.Handoff) string {
	best := projectDefault
	bestRank := project.ClassificationRank(best)
	if r := project.ClassificationRank(taskFloor); r > bestRank {
		best = taskFloor
		bestRank = r
	}
	for _, h := range hofs {
		if r := project.ClassificationRank(h.Classification); r > bestRank {
			best = h.Classification
			bestRank = r
		}
	}
	return best
}

func pickLatestCheckpoint(chks []handoff.Checkpoint) *handoff.Checkpoint {
	if len(chks) == 0 {
		return nil
	}
	best := chks[0]
	for _, c := range chks[1:] {
		if c.CaptureStartedAt.After(best.CaptureStartedAt) ||
			(c.CaptureStartedAt.Equal(best.CaptureStartedAt) && c.ID > best.ID) {
			best = c
		}
	}
	return &best
}

func pickLatestHandoff(hofs []handoff.Handoff) *handoff.Handoff {
	if len(hofs) == 0 {
		return nil
	}
	best := hofs[0]
	for _, h := range hofs[1:] {
		if h.CreatedAt.After(best.CreatedAt) ||
			(h.CreatedAt.Equal(best.CreatedAt) && h.ID > best.ID) {
			best = h
		}
	}
	return &best
}

func summarizeCheckpoint(chk handoff.Checkpoint) *CheckpointSummary {
	notesRev := 0
	objective := ""
	if chk.Notes != nil {
		notesRev = chk.Notes.NotesRevision
		if obj := normalizeInlineText(chk.Notes.AdvisoryNotes.Objective, MaxItemTextBytes); obj != "" && obj != "unknown" {
			objective = obj
		}
	}
	dirty := chk.GitState.StagedCount > 0 ||
		chk.GitState.UnstagedCount > 0 ||
		chk.GitState.UnmergedCount > 0 ||
		chk.GitState.UntrackedCount > 0
	return &CheckpointSummary{
		ID:                   chk.ID,
		Branch:               chk.GitState.Branch,
		HeadSHA:              chk.GitState.Head,
		Dirty:                dirty,
		CaptureComplete:      chk.CaptureComplete,
		ChangedDuringCapture: chk.ChangedDuringCapture,
		CapturedAt:           chk.CaptureFinishedAt,
		NotesRevision:        notesRev,
		Objective:            objective,
		ObservedTestStatus:   summarizeObservedTestStatus(chk),
	}
}

func summarizeObservedTestStatus(chk handoff.Checkpoint) string {
	if len(chk.ObservedTests) == 0 {
		return "not_run"
	}
	evaluated := handoff.EvaluateObservedTestFreshness(
		chk.ObservedTests,
		chk.CaptureComplete && chk.RepoPath != "",
		chk.ChangedDuringCapture,
		chk.WorktreeFingerprint,
		chk.GitState.UntrackedCount,
	)
	priority := map[string]int{
		"failed":    6,
		"untrusted": 5,
		"unknown":   4,
		"stale":     3,
		"passed":    2,
		"observed":  1,
	}
	best := "observed"
	bestP := 0
	for _, ot := range evaluated {
		if p := priority[ot.Status]; p > bestP {
			best = ot.Status
			bestP = p
		}
	}
	return best
}

func taskActivityTime(t TrackedTask) time.Time {
	best := t.CreatedAt
	if t.LatestCheckpoint != nil && t.LatestCheckpoint.CapturedAt.After(best) {
		best = t.LatestCheckpoint.CapturedAt
	}
	if t.LatestHandoff != nil && t.LatestHandoff.CreatedAt.After(best) {
		best = t.LatestHandoff.CreatedAt
	}
	return best
}

func mapBoardErr(err error) error {
	if err == nil {
		return nil
	}
	switch {
	case errors.Is(err, handoff.ErrInvalidInput):
		return fmt.Errorf("%w: %v", project.ErrInvalidInput, err)
	case errors.Is(err, handoff.ErrNotFound):
		return fmt.Errorf("%w: %v", project.ErrNotFound, err)
	case errors.Is(err, handoff.ErrUnsupportedSchema):
		return fmt.Errorf("%w: %v", project.ErrUnsupportedSchema, err)
	case errors.Is(err, handoff.ErrCrossScopeConflict):
		return fmt.Errorf("%w: %v", project.ErrCrossScopeConflict, err)
	default:
		return err
	}
}
