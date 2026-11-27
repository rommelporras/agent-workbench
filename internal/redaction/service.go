package redaction

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/agent-workbench/agent-workbench/internal/handoff"
	"github.com/agent-workbench/agent-workbench/internal/project"
)

const (
	redactionsDirName = "redactions"
	exportsDirName    = "exports"
)

// Service orchestrates full-artifact redaction scanning, approval binding,
// and serialized export-time recheck + delivery under scope locks.
type Service struct {
	store           *project.Store
	handoffs        *handoff.Service
	scannerRevision int
	approvalTTL     time.Duration
	now             func() time.Time
	clipboardFn     func(string) error
}

// NewService constructs a redaction Service backed by store and handoffs.
func NewService(store *project.Store, handoffs *handoff.Service) (*Service, error) {
	if store == nil || handoffs == nil {
		return nil, fmt.Errorf("%w: store and handoffs are required", ErrInvalidInput)
	}
	return &Service{
		store:           store,
		handoffs:        handoffs,
		scannerRevision: DefaultScannerRevision,
		approvalTTL:     DefaultApprovalTTL,
		now:             func() time.Time { return time.Now().UTC() },
	}, nil
}

// WithScannerRevision returns a shallow copy using a custom scanner revision (for tests).
func (s *Service) WithScannerRevision(rev int) *Service {
	cp := *s
	cp.scannerRevision = rev
	return &cp
}

// WithApprovalTTL returns a shallow copy using a custom approval TTL (for tests).
func (s *Service) WithApprovalTTL(ttl time.Duration) *Service {
	cp := *s
	cp.approvalTTL = ttl
	return &cp
}

// WithNow returns a shallow copy using a custom clock (for tests).
func (s *Service) WithNow(now func() time.Time) *Service {
	cp := *s
	cp.now = now
	return &cp
}

// WithClipboard returns a shallow copy using a custom clipboard delivery callback.
func (s *Service) WithClipboard(fn func(string) error) *Service {
	cp := *s
	cp.clipboardFn = fn
	return &cp
}

// PreviewRedaction scans a stored Handoff, evaluates policy precedence, and persists a RedactionReport.
func (s *Service) PreviewRedaction(input PreviewInput, allowedScopes ...project.Scope) (RedactionReport, error) {
	if !handoff.IsValidHandoffID(input.HandoffID) {
		return RedactionReport{}, fmt.Errorf("%w: invalid handoff_id %q", ErrInvalidInput, input.HandoffID)
	}
	channel, err := ValidateChannel(input.DeliveryChannel)
	if err != nil {
		return RedactionReport{}, err
	}

	hof, err := s.findHandoff(input.HandoffID, allowedScopes...)
	if err != nil {
		return RedactionReport{}, err
	}
	targetAgent := strings.TrimSpace(input.TargetAgent)
	if targetAgent == "" {
		targetAgent = hof.TargetAgent
	}
	if !project.ValidAgent(targetAgent) {
		return RedactionReport{}, fmt.Errorf("%w: invalid target_agent %q", ErrInvalidInput, targetAgent)
	}

	var report RedactionReport
	err = s.store.WithScopeWriteLock(hof.Scope, func(scopeDir *os.File) error {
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
		effectiveClass, err := s.handoffs.ReconcileTaskClassificationFloorLocked(scopeDir, proj, taskMap, curHof.Classification)
		if err != nil {
			return mapHandoffErr(err)
		}
		notesRev, evidenceRev, liveObservedDigest, err := s.handoffs.CurrentCheckpointFreshnessLocked(scopeDir, curHof)
		if err != nil {
			return mapHandoffErr(err)
		}
		if err := validateHandoffNotesFreshness(curHof, notesRev, evidenceRev, liveObservedDigest, ErrConflict); err != nil {
			return err
		}

		exportHof, payload, payloadSHA := BuildExportPayload(curHof, effectiveClass, targetAgent)
		findings := ScanArtifact(exportHof, payload)
		scanOutcome := OutcomePassed
		if len(findings) > 0 {
			scanOutcome = OutcomeFailed
		}
		blockReasons := evaluateExportPolicy(proj, effectiveClass, targetAgent, channel)

		redID, err := project.NewOpaqueID("red_")
		if err != nil {
			return err
		}
		report = RedactionReport{
			SchemaVersion:               SchemaVersion,
			ID:                          redID,
			HandoffID:                   curHof.ID,
			ProjectID:                   curHof.ProjectID,
			TaskID:                      curHof.TaskID,
			Scope:                       curHof.Scope,
			DeliveryChannel:             channel,
			ExportPayloadSHA256:         payloadSHA,
			ScannerRevision:             s.scannerRevision,
			PolicyRevision:              proj.PolicyRevision,
			NotesRevision:               notesRev,
			EvidenceNotesRevision:       evidenceRev,
			EvidenceObservedTestsDigest: liveObservedDigest,
			TargetAgent:                 targetAgent,
			EffectiveClassification:     effectiveClass,
			ScanOutcome:                 scanOutcome,
			Findings:                    findings,
			BlockedByPolicy:             len(blockReasons) > 0,
			BlockReasons:                blockReasons,
			ApprovedByUser:              false,
			CreatedAt:                   s.now(),
		}

		taskDir, closeAll, err := project.EnsureTaskDirAt(scopeDir, redactionsDirName, curHof.ProjectID, curHof.TaskID)
		if err != nil {
			return err
		}
		defer closeAll()
		return project.WriteJSONAtomicAt(taskDir, redID+".json", report)
	})
	if err != nil {
		return RedactionReport{}, err
	}
	return report, nil
}

// ApproveRedaction marks a clean, policy-permitted RedactionReport as approved with a bounded TTL
// after re-verifying all live classification, checkpoint, payload, and policy bindings under the scope lock.
func (s *Service) ApproveRedaction(input ApproveInput, allowedScopes ...project.Scope) (RedactionReport, error) {
	if !IsValidReportID(input.ReportID) {
		return RedactionReport{}, fmt.Errorf("%w: invalid report_id %q", ErrInvalidInput, input.ReportID)
	}
	existing, err := s.GetReport(input.ReportID, allowedScopes...)
	if err != nil {
		return RedactionReport{}, err
	}

	var updated RedactionReport
	err = s.store.WithScopeWriteLock(existing.Scope, func(scopeDir *os.File) error {
		taskDir, closeAll, err := project.EnsureTaskDirAt(scopeDir, redactionsDirName, existing.ProjectID, existing.TaskID)
		if err != nil {
			return mapProjectErr(err)
		}
		defer closeAll()
		cur, err := project.ReadJSONFileAt(taskDir, existing.ID+".json", RedactionReport{}, func(r RedactionReport) error {
			return validateReportRecord(r, existing.Scope, existing.ProjectID, existing.TaskID, existing.ID)
		})
		if err != nil {
			return mapProjectErr(err)
		}
		if cur.ID == "" {
			return fmt.Errorf("%w: redaction report %s", ErrNotFound, existing.ID)
		}
		curHof, err := s.handoffs.ReadHandoffInScopeLocked(scopeDir, cur.Scope, cur.ProjectID, cur.TaskID, cur.HandoffID)
		if err != nil {
			return mapHandoffErr(err)
		}
		if _, _, _, err := s.verifyReportLiveStateLocked(scopeDir, cur, curHof, cur.TargetAgent, cur.DeliveryChannel); err != nil {
			return err
		}

		now := s.now()
		exp := now.Add(s.approvalTTL)
		cur.ApprovedByUser = true
		cur.ApprovedAt = &now
		cur.ApprovalExpiresAt = &exp
		if err := project.WriteJSONAtomicAt(taskDir, existing.ID+".json", cur); err != nil {
			return err
		}
		updated = cur
		return nil
	})
	if err != nil {
		return RedactionReport{}, err
	}
	return updated, nil
}

// ExportHandoff performs serialized export-time recheck and delivery under the scope write lock.
// Intended for CLI-by-default execution (`agw handoff export`).
func (s *Service) ExportHandoff(input ExportInput) (ExportResult, error) {
	if !handoff.IsValidHandoffID(input.HandoffID) {
		return ExportResult{}, fmt.Errorf("%w: invalid handoff_id %q", ErrInvalidInput, input.HandoffID)
	}
	if !IsValidReportID(input.ReportID) {
		return ExportResult{}, fmt.Errorf("%w: invalid report_id %q", ErrInvalidInput, input.ReportID)
	}
	reqChannel, err := ValidateChannel(input.DeliveryChannel)
	if err != nil {
		return ExportResult{}, err
	}
	trimmedAgent := strings.TrimSpace(input.TargetAgent)
	if input.TargetAgent != "" && !project.ValidAgent(trimmedAgent) {
		return ExportResult{}, fmt.Errorf("%w: invalid target_agent %q", ErrInvalidInput, input.TargetAgent)
	}

	hofMeta, err := s.findHandoff(input.HandoffID)
	if err != nil {
		return ExportResult{}, err
	}

	var result ExportResult
	err = s.store.WithScopeWriteLock(hofMeta.Scope, func(scopeDir *os.File) error {
		curHof, err := s.handoffs.ReadHandoffInScopeLocked(scopeDir, hofMeta.Scope, hofMeta.ProjectID, hofMeta.TaskID, hofMeta.ID)
		if err != nil {
			return mapHandoffErr(err)
		}
		redDir, closeRed, err := project.EnsureTaskDirAt(scopeDir, redactionsDirName, curHof.ProjectID, curHof.TaskID)
		if err != nil {
			return err
		}
		defer closeRed()
		report, err := project.ReadJSONFileAt(redDir, input.ReportID+".json", RedactionReport{}, func(r RedactionReport) error {
			return validateReportRecord(r, curHof.Scope, curHof.ProjectID, curHof.TaskID, input.ReportID)
		})
		if err != nil {
			return mapProjectErr(err)
		}
		if report.ID == "" {
			return fmt.Errorf("%w: redaction report %s", ErrNotFound, input.ReportID)
		}
		if report.HandoffID != curHof.ID {
			return fmt.Errorf("%w: report %s belongs to handoff %s, not %s", ErrApprovalInvalid, report.ID, report.HandoffID, curHof.ID)
		}

		reqAgent := report.TargetAgent
		if trimmedAgent != "" {
			reqAgent = trimmedAgent
		}
		if input.DeliveryChannel == "" {
			reqChannel = report.DeliveryChannel
		}
		if reqChannel == ChannelClipboard && s.clipboardFn == nil {
			return fmt.Errorf("%w: clipboard delivery not configured", ErrInvalidInput)
		}

		effectiveClass, payload, payloadSHA, err := s.verifyReportLiveStateLocked(scopeDir, report, curHof, reqAgent, reqChannel)
		if err != nil {
			return err
		}

		now := s.now()
		if input.Approve && !report.ApprovedByUser {
			exp := now.Add(s.approvalTTL)
			report.ApprovedByUser = true
			report.ApprovedAt = &now
			report.ApprovalExpiresAt = &exp
			if err := project.WriteJSONAtomicAt(redDir, report.ID+".json", report); err != nil {
				return err
			}
		}

		if !report.ApprovedByUser || report.ApprovalExpiresAt == nil {
			return fmt.Errorf("%w: report %s is not approved", ErrApprovalInvalid, report.ID)
		}
		if !now.Before(*report.ApprovalExpiresAt) {
			return fmt.Errorf("%w: report %s approval expired at %s", ErrApprovalInvalid, report.ID, report.ApprovalExpiresAt.Format(time.RFC3339))
		}

		expID, err := project.NewOpaqueID("exp_")
		if err != nil {
			return err
		}
		result = ExportResult{
			ExportID:                expID,
			ReportID:                report.ID,
			HandoffID:               curHof.ID,
			Scope:                   curHof.Scope,
			DeliveryChannel:         reqChannel,
			ExportPayloadSHA256:     payloadSHA,
			EffectiveClassification: effectiveClass,
			TargetAgent:             reqAgent,
			DeliveredAt:             now,
		}

		switch reqChannel {
		case ChannelFile:
			expDir, closeExp, err := project.EnsureTaskDirAt(scopeDir, exportsDirName, curHof.ProjectID, curHof.TaskID)
			if err != nil {
				return err
			}
			defer closeExp()
			fileName := expID + ".md"
			if err := project.WriteBytesAtomicAt(expDir, fileName, []byte(payload)); err != nil {
				return err
			}
			result.ExportPath = filepath.Join(s.store.StateDir(), string(curHof.Scope), exportsDirName, curHof.ProjectID, curHof.TaskID, fileName)
		case ChannelClipboard:
			if s.clipboardFn == nil {
				return fmt.Errorf("%w: clipboard delivery not configured", ErrInvalidInput)
			}
			if err := s.clipboardFn(payload); err != nil {
				return fmt.Errorf("clipboard delivery: %w", err)
			}
		default:
			return fmt.Errorf("%w: unsupported delivery_channel %q", ErrInvalidInput, reqChannel)
		}
		return nil
	})
	if err != nil {
		return ExportResult{}, err
	}
	return result, nil
}

// GetReport retrieves a persisted RedactionReport by ID across allowed scopes (side-effect-free).
func (s *Service) GetReport(id string, allowedScopes ...project.Scope) (RedactionReport, error) {
	if !IsValidReportID(id) {
		return RedactionReport{}, fmt.Errorf("%w: invalid report_id %q", ErrInvalidInput, id)
	}
	selected, err := project.NormalizeScopeList(allowedScopes)
	if err != nil {
		return RedactionReport{}, mapProjectErr(err)
	}
	for _, sc := range selected {
		var found RedactionReport
		var ok bool
		err := s.store.WithScopeReadLock(sc, func(scopeDir *os.File, exists bool) error {
			if !exists || scopeDir == nil {
				return nil
			}
			topDir, topExists, err := project.OpenDirAtReadOnly(int(scopeDir.Fd()), redactionsDirName)
			if err != nil || !topExists {
				return err
			}
			defer topDir.Close()
			projNames, err := listValidSubdirs(topDir, project.IsValidProjectID)
			if err != nil {
				return err
			}
			for _, pName := range projNames {
				pDir, pExists, err := project.OpenDirAtReadOnly(int(topDir.Fd()), pName)
				if err != nil || !pExists {
					if err != nil {
						return err
					}
					continue
				}
				taskNames, err := listValidSubdirs(pDir, project.IsValidTaskID)
				if err != nil {
					_ = pDir.Close()
					return err
				}
				for _, tName := range taskNames {
					tDir, tExists, err := project.OpenDirAtReadOnly(int(pDir.Fd()), tName)
					if err != nil || !tExists {
						if err != nil {
							_ = pDir.Close()
							return err
						}
						continue
					}
					r, err := project.ReadJSONFileAt(tDir, id+".json", RedactionReport{}, func(rep RedactionReport) error {
						return validateReportRecord(rep, sc, pName, tName, id)
					})
					_ = tDir.Close()
					if err != nil {
						_ = pDir.Close()
						return err
					}
					if r.ID != "" {
						found = r
						ok = true
						_ = pDir.Close()
						return nil
					}
				}
				_ = pDir.Close()
			}
			return nil
		})
		if err != nil {
			return RedactionReport{}, mapProjectErr(err)
		}
		if ok {
			return found, nil
		}
	}
	return RedactionReport{}, fmt.Errorf("%w: redaction report %s", ErrNotFound, id)
}

func (s *Service) findHandoff(handoffID string, allowedScopes ...project.Scope) (handoff.Handoff, error) {
	all, err := s.handoffs.ListHandoffs("", allowedScopes...)
	if err != nil {
		return handoff.Handoff{}, err
	}
	for _, h := range all {
		if h.ID == handoffID {
			return h, nil
		}
	}
	return handoff.Handoff{}, fmt.Errorf("%w: handoff %s", ErrNotFound, handoffID)
}

func evaluateExportPolicy(proj project.Project, effectiveClass, targetAgent, channel string) []string {
	reasons := []string{}
	if !slices.Contains(proj.AllowedAgents, targetAgent) {
		reasons = append(reasons, fmt.Sprintf("target_agent %q is not in project allowed_agents", targetAgent))
	}
	if effectiveClass == "sensitive" {
		if channel == ChannelClipboard {
			reasons = append(reasons, "clipboard export is prohibited by default for sensitive tasks")
		}
		if proj.Scope == project.ScopeWork && !isSensitiveWorkAgent(targetAgent) {
			reasons = append(reasons, fmt.Sprintf("sensitive work task cannot export to personal/consumer agent %q", targetAgent))
		}
	}
	return reasons
}

func isSensitiveWorkAgent(agent string) bool {
	return agent == "kiro-cli" || agent == "kiro-ide"
}

func (s *Service) verifyReportLiveStateLocked(
	scopeDir *os.File,
	report RedactionReport,
	curHof handoff.Handoff,
	reqAgent, reqChannel string,
) (effectiveClass, payload, payloadSHA string, err error) {
	proj, err := s.store.GetProjectInScopeLocked(scopeDir, curHof.Scope, curHof.ProjectID)
	if err != nil {
		return "", "", "", mapProjectErr(err)
	}
	taskMap, err := s.store.GetTaskInScopeLocked(scopeDir, curHof.ProjectID, curHof.TaskID)
	if err != nil {
		return "", "", "", mapProjectErr(err)
	}
	if project.ClassificationRank(curHof.Classification) == 0 {
		return "", "", "", fmt.Errorf("%w: handoff %s has unsupported classification %q", ErrUnsupportedSchema, curHof.ID, curHof.Classification)
	}
	effectiveClass, err = s.handoffs.ReconcileTaskClassificationFloorLocked(scopeDir, proj, taskMap, curHof.Classification)
	if err != nil {
		return "", "", "", mapHandoffErr(err)
	}
	notesRev, evidenceRev, liveObservedDigest, err := s.handoffs.CurrentCheckpointFreshnessLocked(scopeDir, curHof)
	if err != nil {
		return "", "", "", mapHandoffErr(err)
	}
	if err := validateHandoffNotesFreshness(curHof, notesRev, evidenceRev, liveObservedDigest, ErrApprovalInvalid); err != nil {
		return "", "", "", err
	}

	exportHof, payload, payloadSHA := BuildExportPayload(curHof, effectiveClass, reqAgent)
	findings := ScanArtifact(exportHof, payload)
	if len(findings) > 0 {
		return "", "", "", fmt.Errorf("%w: live scan detected %d finding(s)", ErrScanFailed, len(findings))
	}
	blockReasons := evaluateExportPolicy(proj, effectiveClass, reqAgent, reqChannel)
	if len(blockReasons) > 0 {
		return "", "", "", fmt.Errorf("%w: %s", ErrPolicyDenied, strings.Join(blockReasons, "; "))
	}

	if report.ScanOutcome != OutcomePassed || len(report.Findings) > 0 {
		return "", "", "", fmt.Errorf("%w: report %s failed redaction scan", ErrScanFailed, report.ID)
	}
	if report.BlockedByPolicy {
		return "", "", "", fmt.Errorf("%w: %s", ErrPolicyDenied, strings.Join(report.BlockReasons, "; "))
	}
	if report.ExportPayloadSHA256 != payloadSHA {
		return "", "", "", fmt.Errorf("%w: export payload digest mismatch", ErrApprovalInvalid)
	}
	if report.DeliveryChannel != reqChannel {
		return "", "", "", fmt.Errorf("%w: delivery_channel changed (%s != %s)", ErrApprovalInvalid, report.DeliveryChannel, reqChannel)
	}
	if report.Scope != curHof.Scope || report.TargetAgent != reqAgent || report.EffectiveClassification != effectiveClass {
		return "", "", "", fmt.Errorf("%w: scope, target_agent, or effective_classification changed since report creation", ErrApprovalInvalid)
	}
	if report.NotesRevision != notesRev || report.EvidenceNotesRevision != evidenceRev ||
		report.EvidenceObservedTestsDigest != liveObservedDigest ||
		report.PolicyRevision != proj.PolicyRevision || report.ScannerRevision != s.scannerRevision {
		return "", "", "", fmt.Errorf("%w: notes_revision, observed_tests, policy_revision, or scanner_revision changed since report creation", ErrApprovalInvalid)
	}
	return effectiveClass, payload, payloadSHA, nil
}

func validateHandoffNotesFreshness(curHof handoff.Handoff, notesRev, evidenceRev int, liveObservedDigest string, staleErr error) error {
	if curHof.SourceNotesRevision != notesRev {
		return fmt.Errorf("%w: handoff %s notes_revision %d is stale (checkpoint is at %d); regenerate handoff preview",
			staleErr, curHof.ID, curHof.SourceNotesRevision, notesRev)
	}
	notesChkID := curHof.NotesCheckpointID
	if notesChkID == "" {
		notesChkID = curHof.SourceCheckpointID
	}
	if notesChkID == "" {
		notesChkID = curHof.LiveCheckpointID
	}
	evidenceChkID := curHof.LiveCheckpointID
	if evidenceChkID == "" {
		evidenceChkID = curHof.SourceCheckpointID
	}
	if evidenceChkID != "" && evidenceChkID != notesChkID && evidenceRev != 0 {
		return fmt.Errorf("%w: evidence checkpoint %s received newer notes (notes_revision=%d); regenerate handoff preview",
			staleErr, evidenceChkID, evidenceRev)
	}
	digest, err := handoff.ObservedTestsDigest(curHof.MachineVerified.ObservedTests)
	if err != nil {
		return mapHandoffErr(err)
	}
	if evidenceChkID != "" && digest != liveObservedDigest {
		return fmt.Errorf("%w: evidence checkpoint %s observed tests changed since handoff %s creation; regenerate handoff preview",
			staleErr, evidenceChkID, curHof.ID)
	}
	return nil
}

func validateReportRecord(r RedactionReport, scope project.Scope, expectedProjectID, expectedTaskID, expectedID string) error {
	if r.SchemaVersion != SchemaVersion {
		return fmt.Errorf("%w: redaction report schema_version=%d", ErrUnsupportedSchema, r.SchemaVersion)
	}
	if r.Scope != scope {
		return fmt.Errorf("%w: redaction report %s scope=%q in %s store", ErrCrossScopeConflict, r.ID, r.Scope, scope)
	}
	if r.ID == "" || r.ID != expectedID || r.ProjectID != expectedProjectID || r.TaskID != expectedTaskID {
		return fmt.Errorf("%w: redaction report (%s, %s, %s) does not match path (%s, %s, %s)",
			ErrCrossScopeConflict, r.ID, r.ProjectID, r.TaskID, expectedID, expectedProjectID, expectedTaskID)
	}
	return nil
}

func listValidSubdirs(dir *os.File, validFn func(string) bool) ([]string, error) {
	names, err := dir.Readdirnames(-1)
	if err != nil {
		return nil, fmt.Errorf("read directory entries: %w", err)
	}
	var out []string
	for _, n := range names {
		if validFn(n) {
			out = append(out, n)
		}
	}
	sort.Strings(out)
	return out, nil
}

func mapHandoffErr(err error) error {
	switch {
	case errors.Is(err, handoff.ErrNotFound):
		return fmt.Errorf("%w: %v", ErrNotFound, err)
	case errors.Is(err, handoff.ErrInvalidInput):
		return fmt.Errorf("%w: %v", ErrInvalidInput, err)
	case errors.Is(err, handoff.ErrConflict):
		return fmt.Errorf("%w: %v", ErrConflict, err)
	case errors.Is(err, handoff.ErrPolicyDenied):
		return fmt.Errorf("%w: %v", ErrPolicyDenied, err)
	case errors.Is(err, handoff.ErrCrossScopeConflict):
		return fmt.Errorf("%w: %v", ErrCrossScopeConflict, err)
	case errors.Is(err, handoff.ErrUnsupportedSchema):
		return fmt.Errorf("%w: %v", ErrUnsupportedSchema, err)
	default:
		return mapProjectErr(err)
	}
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
