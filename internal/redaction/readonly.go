package redaction

import (
	"fmt"
	"os"
	"strings"

	"github.com/agent-workbench/agent-workbench/internal/handoff"
	"github.com/agent-workbench/agent-workbench/internal/project"
)

// SanitizedPayload holds a read-only, scan-verified handoff export payload.
type SanitizedPayload struct {
	HandoffID               string        `json:"handoff_id"`
	ProjectID               string        `json:"project_id"`
	TaskID                  string        `json:"task_id"`
	Scope                   project.Scope `json:"scope"`
	TargetAgent             string        `json:"target_agent"`
	EffectiveClassification string        `json:"effective_classification"`
	PayloadSHA256           string        `json:"payload_sha256"`
	ScannerRevision         int           `json:"scanner_revision"`
	Markdown                string        `json:"markdown"`
}

// ReadSanitizedHandoff evaluates policy, freshness, and full-artifact DLP scanning for a stored
// handoff without writing any report or registry state to disk.
func (s *Service) ReadSanitizedHandoff(handoffID, targetAgent string, allowedScopes ...project.Scope) (SanitizedPayload, error) {
	if !handoff.IsValidHandoffID(handoffID) {
		return SanitizedPayload{}, fmt.Errorf("%w: invalid handoff_id %q", ErrInvalidInput, handoffID)
	}
	target := strings.TrimSpace(targetAgent)
	if !project.ValidAgent(target) {
		return SanitizedPayload{}, fmt.Errorf("%w: invalid target_agent %q", ErrInvalidInput, targetAgent)
	}
	hof, err := s.findHandoff(handoffID, allowedScopes...)
	if err != nil {
		return SanitizedPayload{}, err
	}

	var out SanitizedPayload
	err = s.store.WithScopeReadLock(hof.Scope, func(scopeDir *os.File, exists bool) error {
		if !exists || scopeDir == nil {
			return fmt.Errorf("%w: handoff %s", ErrNotFound, hof.ID)
		}
		curHof, err := s.handoffs.ReadHandoffInScopeLocked(scopeDir, hof.Scope, hof.ProjectID, hof.TaskID, hof.ID)
		if err != nil {
			return mapHandoffErr(err)
		}
		proj, err := s.store.GetProjectInScopeLocked(scopeDir, curHof.Scope, curHof.ProjectID)
		if err != nil {
			return mapProjectErr(err)
		}
		taskMap, err := s.store.GetTaskInScopeLocked(scopeDir, curHof.ProjectID, curHof.TaskID)
		if err != nil {
			return mapProjectErr(err)
		}
		if project.ClassificationRank(curHof.Classification) == 0 {
			return fmt.Errorf("%w: handoff %s has unsupported classification %q", ErrUnsupportedSchema, curHof.ID, curHof.Classification)
		}
		if taskMap.Classification != "" && project.ClassificationRank(taskMap.Classification) == 0 {
			return fmt.Errorf("%w: task %s has unsupported classification %q", ErrUnsupportedSchema, taskMap.TaskID, taskMap.Classification)
		}
		if taskMap.ClassificationHistoryChecked && taskMap.Classification == "" {
			return fmt.Errorf("%w: task %s has checked empty classification floor", ErrUnsupportedSchema, taskMap.TaskID)
		}

		effectiveClass, err := handoff.EffectiveClassification(curHof.Scope, proj.DefaultClassification, curHof.Classification)
		if err != nil {
			return mapHandoffErr(err)
		}
		if taskMap.Classification != "" && project.ClassificationRank(taskMap.Classification) > project.ClassificationRank(effectiveClass) {
			effectiveClass = taskMap.Classification
		}
		if !taskMap.ClassificationHistoryChecked {
			histHofs, err := s.handoffs.ListHandoffsInScopeLocked(scopeDir, curHof.Scope, curHof.ProjectID)
			if err != nil {
				return mapHandoffErr(err)
			}
			for _, hh := range histHofs {
				if hh.TaskID != curHof.TaskID {
					continue
				}
				rank := project.ClassificationRank(hh.Classification)
				if rank == 0 {
					return fmt.Errorf("%w: historical handoff %s has unsupported classification %q", ErrUnsupportedSchema, hh.ID, hh.Classification)
				}
				if rank > project.ClassificationRank(effectiveClass) {
					effectiveClass = hh.Classification
				}
			}
		}

		notesRev, evidenceRev, liveObservedDigest, err := s.handoffs.CurrentCheckpointFreshnessLocked(scopeDir, curHof)
		if err != nil {
			return mapHandoffErr(err)
		}
		if err := validateHandoffNotesFreshness(curHof, notesRev, evidenceRev, liveObservedDigest, ErrConflict); err != nil {
			return err
		}

		if blockReasons := evaluateExportPolicy(proj, effectiveClass, target, ChannelFile); len(blockReasons) > 0 {
			return fmt.Errorf("%w: %s", ErrPolicyDenied, strings.Join(blockReasons, "; "))
		}

		exportHof, payload, payloadSHA := BuildExportPayload(curHof, effectiveClass, target)
		if findings := ScanArtifact(exportHof, payload); len(findings) > 0 {
			return fmt.Errorf("%w: %d secret/policy finding(s) detected", ErrScanFailed, len(findings))
		}

		out = SanitizedPayload{
			HandoffID:               curHof.ID,
			ProjectID:               curHof.ProjectID,
			TaskID:                  curHof.TaskID,
			Scope:                   curHof.Scope,
			TargetAgent:             target,
			EffectiveClassification: effectiveClass,
			PayloadSHA256:           payloadSHA,
			ScannerRevision:         s.scannerRevision,
			Markdown:                payload,
		}
		return nil
	})
	if err != nil {
		return SanitizedPayload{}, err
	}
	return out, nil
}
