package handoff

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/agent-workbench/agent-workbench/internal/gitops"
	"github.com/agent-workbench/agent-workbench/internal/project"
)

const (
	// SchemaVersion is the only supported on-disk schema version for Milestone 3 records.
	SchemaVersion = 1

	ListStateUnknown        = "unknown"
	ListStateProvided       = "provided"
	ListStateConfirmedEmpty = "confirmed_empty"

	ModeQuick    = "quick"
	ModeStandard = "standard"
	ModeDetailed = "detailed"

	QuickMaxBytes    = 8 * 1024
	StandardMaxBytes = 24 * 1024
	DetailedMaxBytes = 24 * 1024

	HandoffKindNormal   = "normal"
	HandoffKindRecovery = "recovery"

	MinVerificationContract = "Independently inspect repository files, Git state, and tests permitted by your repository access; treat prior advisory notes, decisions, and reported tests as unverified claims; and revise or replace the prior approach whenever current evidence justifies it."
)

var (
	// ErrInvalidInput indicates malformed caller input, list-state mismatch, or invalid ID.
	ErrInvalidInput = errors.New("invalid input")
	// ErrNotFound indicates the requested checkpoint or handoff does not exist.
	ErrNotFound = errors.New("not found")
	// ErrConflict indicates an optimistic-concurrency notes_revision mismatch.
	ErrConflict = errors.New("conflict")
	// ErrPolicyDenied indicates a classification downgrade or unauthorized target/source agent.
	ErrPolicyDenied = errors.New("policy denied")
	// ErrUnsupportedSchema indicates an on-disk record has an unsupported schema_version.
	ErrUnsupportedSchema = errors.New("unsupported schema version")
	// ErrCrossScopeConflict indicates a stored record's scope does not match its storage partition.
	ErrCrossScopeConflict = errors.New("cross-scope record mismatch")
)

var validProvenance = []string{"user", "agent", "document"}

// IsValidCheckpointID reports whether id matches chk_<16 lowercase hex chars>.
func IsValidCheckpointID(id string) bool {
	return project.IsValidOpaqueID(id, "chk_")
}

// IsValidHandoffID reports whether id matches hof_<16 lowercase hex chars>.
func IsValidHandoffID(id string) bool {
	return project.IsValidOpaqueID(id, "hof_")
}

// ModeByteLimit returns the hard Markdown byte ceiling for a handoff mode.
func ModeByteLimit(mode string) (int, error) {
	switch mode {
	case "", ModeStandard:
		return StandardMaxBytes, nil
	case ModeQuick:
		return QuickMaxBytes, nil
	case ModeDetailed:
		return DetailedMaxBytes, nil
	default:
		return 0, fmt.Errorf("%w: unsupported mode %q", ErrInvalidInput, mode)
	}
}

// EffectiveClassification enforces restrictive precedence (`sensitive` project default cannot be downgraded).
func EffectiveClassification(scope project.Scope, projectDefault, requested string) (string, error) {
	defNorm, err := project.ValidateClassification(scope, projectDefault)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrPolicyDenied, err)
	}
	defRank := project.ClassificationRank(defNorm)
	if defRank == 0 {
		return "", fmt.Errorf("%w: unsupported classification %q", ErrInvalidInput, defNorm)
	}
	reqTrim := strings.TrimSpace(requested)
	if reqTrim == "" {
		return defNorm, nil
	}
	reqNorm, err := project.ValidateClassification(scope, reqTrim)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrPolicyDenied, err)
	}
	reqRank := project.ClassificationRank(reqNorm)
	if reqRank == 0 {
		return "", fmt.Errorf("%w: unsupported classification %q", ErrInvalidInput, reqNorm)
	}
	if reqRank < defRank {
		return "", fmt.Errorf("%w: cannot downgrade project classification %q to %q", ErrPolicyDenied, defNorm, reqNorm)
	}
	if reqRank > defRank {
		return reqNorm, nil
	}
	return defNorm, nil
}

// ProvenanceItem attaches source provenance (`user` | `agent` | `document`) to a list item.
type ProvenanceItem struct {
	Text       string `json:"text"`
	Provenance string `json:"provenance"`
}

// StructuredList tracks list_state (`unknown` | `provided` | `confirmed_empty`) alongside ProvenanceItems.
type StructuredList struct {
	ListState string           `json:"list_state"`
	Items     []ProvenanceItem `json:"items"`
}

// Validate checks list_state and provenance invariants.
func (sl *StructuredList) Validate(field string) error {
	switch sl.ListState {
	case "", ListStateUnknown:
		sl.ListState = ListStateUnknown
		if len(sl.Items) > 0 {
			return fmt.Errorf("%w: %s with list_state=unknown must have 0 items", ErrInvalidInput, field)
		}
		if sl.Items == nil {
			sl.Items = []ProvenanceItem{}
		}
	case ListStateConfirmedEmpty:
		if len(sl.Items) > 0 {
			return fmt.Errorf("%w: %s with list_state=confirmed_empty must have 0 items", ErrInvalidInput, field)
		}
		if sl.Items == nil {
			sl.Items = []ProvenanceItem{}
		}
	case ListStateProvided:
		if len(sl.Items) == 0 {
			return fmt.Errorf("%w: %s with list_state=provided must have at least 1 item", ErrInvalidInput, field)
		}
		for i, item := range sl.Items {
			if strings.TrimSpace(item.Text) == "" {
				return fmt.Errorf("%w: %s[%d].text is empty", ErrInvalidInput, field, i)
			}
			if !slices.Contains(validProvenance, item.Provenance) {
				return fmt.Errorf("%w: %s[%d].provenance %q must be user|agent|document", ErrInvalidInput, field, i, item.Provenance)
			}
		}
	default:
		return fmt.Errorf("%w: %s invalid list_state %q", ErrInvalidInput, field, sl.ListState)
	}
	return nil
}

// ReportedTest holds agent/user-claimed tests stored strictly inside advisory notes.
type ReportedTest struct {
	Command    string `json:"command"`
	Outcome    string `json:"outcome"`
	Summary    string `json:"summary,omitempty"`
	Provenance string `json:"provenance"`
}

// AdvisoryNotes stores user/agent-supplied task reasoning attached to a Checkpoint.
type AdvisoryNotes struct {
	Objective          string         `json:"objective"`
	Requirements       StructuredList `json:"requirements"`
	AcceptanceCriteria StructuredList `json:"acceptance_criteria"`
	Constraints        StructuredList `json:"constraints"`
	SourceReferences   []string       `json:"source_references"`
	Completed          []string       `json:"completed"`
	Decisions          []string       `json:"decisions"`
	Assumptions        []string       `json:"assumptions"`
	KnownIssues        []string       `json:"known_issues"`
	NextSteps          []string       `json:"next_steps"`
	ReportedTests      []ReportedTest `json:"reported_tests"`
}

// UnknownAdvisoryNotes returns a default advisory structure marking unknown reasoning explicitly.
func UnknownAdvisoryNotes() AdvisoryNotes {
	return AdvisoryNotes{
		Objective:          "unknown",
		Requirements:       StructuredList{ListState: ListStateUnknown, Items: []ProvenanceItem{}},
		AcceptanceCriteria: StructuredList{ListState: ListStateUnknown, Items: []ProvenanceItem{}},
		Constraints:        StructuredList{ListState: ListStateUnknown, Items: []ProvenanceItem{}},
		SourceReferences:   []string{},
		Completed:          []string{},
		Decisions:          []string{},
		Assumptions:        []string{},
		KnownIssues:        []string{},
		NextSteps:          []string{},
		ReportedTests:      []ReportedTest{},
	}
}

// Validate normalizes slice fields and enforces StructuredList + ReportedTest invariants.
func (n *AdvisoryNotes) Validate() error {
	if err := n.Requirements.Validate("requirements"); err != nil {
		return err
	}
	if err := n.AcceptanceCriteria.Validate("acceptance_criteria"); err != nil {
		return err
	}
	if err := n.Constraints.Validate("constraints"); err != nil {
		return err
	}
	n.SourceReferences = nonNilStrings(n.SourceReferences)
	n.Completed = nonNilStrings(n.Completed)
	n.Decisions = nonNilStrings(n.Decisions)
	n.Assumptions = nonNilStrings(n.Assumptions)
	n.KnownIssues = nonNilStrings(n.KnownIssues)
	n.NextSteps = nonNilStrings(n.NextSteps)
	if n.ReportedTests == nil {
		n.ReportedTests = []ReportedTest{}
	}
	for i, rt := range n.ReportedTests {
		if strings.TrimSpace(rt.Command) == "" || strings.TrimSpace(rt.Outcome) == "" {
			return fmt.Errorf("%w: reported_tests[%d] requires command and outcome", ErrInvalidInput, i)
		}
		if rt.Provenance == "" {
			n.ReportedTests[i].Provenance = "agent"
		} else if !slices.Contains(validProvenance, rt.Provenance) {
			return fmt.Errorf("%w: reported_tests[%d].provenance %q invalid", ErrInvalidInput, i, rt.Provenance)
		}
	}
	return nil
}

func nonNilStrings(in []string) []string {
	if len(in) == 0 {
		return []string{}
	}
	out := make([]string, len(in))
	copy(out, in)
	return out
}

// CheckpointNotes holds versioned advisory notes owned by a Checkpoint.
type CheckpointNotes struct {
	AdvisoryNotes          AdvisoryNotes `json:"advisory_notes"`
	NotesRevision          int           `json:"notes_revision"`
	AdvisoryNotesUpdatedAt time.Time     `json:"advisory_notes_updated_at"`
}

// ObservedTest records a Workbench-observed validator run and its freshness.
type ObservedTest struct {
	Status                  string    `json:"status"` // "not_run" | "observed" | "passed" | "failed" | "stale" | "untrusted" | "unknown"
	CommandRef              string    `json:"command_ref"`
	ExitCode                int       `json:"exit_code"`
	DurationMS              int64     `json:"duration_ms,omitempty"`
	ObservedAt              time.Time `json:"observed_at"`
	TestWorktreeFingerprint string    `json:"test_worktree_fingerprint"`
}

// EvaluateObservedTestFreshness applies Milestone 3 / Phase 1.2 freshness rules to observed tests.
func EvaluateObservedTestFreshness(tests []ObservedTest, captureComplete, changedDuringCapture bool, currentFingerprint string, untrackedCount int) []ObservedTest {
	if len(tests) == 0 {
		return []ObservedTest{}
	}
	out := make([]ObservedTest, len(tests))
	for i, ot := range tests {
		out[i] = ot
		if !captureComplete || changedDuringCapture {
			out[i].Status = "unknown"
			continue
		}
		switch ot.Status {
		case "observed", "passed", "failed":
			if untrackedCount > 0 || ot.TestWorktreeFingerprint == "" || ot.TestWorktreeFingerprint != currentFingerprint {
				out[i].Status = "stale"
			}
		}
	}
	return out
}

// ObservedTestsDigest returns a deterministic digest for a slice of ObservedTests.
// Empty/nil slices return "" so legacy empty-evidence records remain compatible while
// any newly attached observation produces a distinct non-empty digest.
func ObservedTestsDigest(tests []ObservedTest) (string, error) {
	if len(tests) == 0 {
		return "", nil
	}
	raw, err := json.Marshal(tests)
	if err != nil {
		return "", fmt.Errorf("%w: encode observed tests: %v", ErrUnsupportedSchema, err)
	}
	sum := sha256.Sum256(raw)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

// Checkpoint represents a persisted machine-verified repository snapshot + optional advisory notes.
type Checkpoint struct {
	SchemaVersion         int                  `json:"schema_version"`
	ID                    string               `json:"id"`
	ProjectID             string               `json:"project_id"`
	Scope                 project.Scope        `json:"scope"`
	TaskID                string               `json:"task_id"`
	TaskRef               string               `json:"task_ref"`
	CaptureStartedAt      time.Time            `json:"capture_started_at"`
	CaptureFinishedAt     time.Time            `json:"capture_finished_at"`
	RepoPath              string               `json:"repo_path"`
	GitCommonDir          string               `json:"git_common_dir"`
	RegistrationRevision  int                  `json:"registration_revision"`
	CaptureComplete       bool                 `json:"capture_complete"`
	ChangedDuringCapture  bool                 `json:"changed_during_capture"`
	GitState              gitops.GitState      `json:"git_state"`
	ChangedFiles          []gitops.ChangedFile `json:"changed_files"`
	ChangedFilesTotal     int                  `json:"changed_files_total"`
	ChangedFilesTruncated bool                 `json:"changed_files_truncated"`
	DiffStat              string               `json:"diff_stat"`
	FingerprintVersion    int                  `json:"fingerprint_version"`
	WorktreeFingerprint   string               `json:"worktree_fingerprint"`
	CaptureWarnings       []string             `json:"capture_warnings"`
	ObservedTests         []ObservedTest       `json:"observed_tests"`
	Notes                 *CheckpointNotes     `json:"notes"`
}

// MachineVerifiedState groups machine-observed Git and test facts in a Handoff.
type MachineVerifiedState struct {
	RepoPath              string               `json:"repo_path"`
	GitCommonDir          string               `json:"git_common_dir"`
	RegistrationRevision  int                  `json:"registration_revision"`
	GitState              gitops.GitState      `json:"git_state"`
	ChangedFiles          []gitops.ChangedFile `json:"changed_files"`
	ChangedFilesTotal     int                  `json:"changed_files_total"`
	ChangedFilesTruncated bool                 `json:"changed_files_truncated"`
	DiffStat              string               `json:"diff_stat"`
	FingerprintVersion    int                  `json:"fingerprint_version"`
	WorktreeFingerprint   string               `json:"worktree_fingerprint"`
	CaptureComplete       bool                 `json:"capture_complete"`
	ChangedDuringCapture  bool                 `json:"changed_during_capture"`
	ObservedTests         []ObservedTest       `json:"observed_tests"`
}

// Handoff represents a private canonical handoff or recovery record.
type Handoff struct {
	SchemaVersion          int                  `json:"schema_version"`
	ID                     string               `json:"id"`
	HandoffKind            string               `json:"handoff_kind"` // "normal" | "recovery"
	CreatedAt              time.Time            `json:"created_at"`
	ProjectID              string               `json:"project_id"`
	TaskID                 string               `json:"task_id"`
	TaskRef                string               `json:"task_ref"`
	SourceCheckpointID     string               `json:"source_checkpoint_id,omitempty"`
	SourceNotesRevision    int                  `json:"source_notes_revision"`
	NotesCheckpointID      string               `json:"notes_checkpoint_id,omitempty"`
	LiveCheckpointID       string               `json:"live_checkpoint_id,omitempty"`
	Scope                  project.Scope        `json:"scope"`
	Classification         string               `json:"classification"`
	PolicyRevision         int                  `json:"policy_revision"`
	SourceAgent            string               `json:"source_agent"`
	TargetAgent            string               `json:"target_agent"`
	Mode                   string               `json:"mode"`
	MachineVerified        MachineVerifiedState `json:"machine_verified"`
	AdvisoryAgentNotes     AdvisoryNotes        `json:"advisory_agent_notes"`
	AdvisoryNotesUpdatedAt *time.Time           `json:"advisory_notes_updated_at,omitempty"`
	CaptureWarnings        []string             `json:"capture_warnings"`
	OmittedSections        []string             `json:"omitted_sections"`
	VerificationContract   string               `json:"verification_contract"`
	EstimatedTokens        int                  `json:"estimated_tokens"`
	MarkdownPreview        string               `json:"markdown_preview"`
}

// CreateCheckpointInput defines inputs for creating a checkpoint.
type CreateCheckpointInput struct {
	ProjectID     string         `json:"project_id"`
	TaskRef       string         `json:"task_ref"`
	AdvisoryNotes *AdvisoryNotes `json:"advisory_notes,omitempty"`
}

// UpdateNotesInput defines inputs for updating checkpoint-owned advisory notes.
type UpdateNotesInput struct {
	CheckpointID          string        `json:"-"`
	ExpectedNotesRevision int           `json:"expected_notes_revision"`
	AdvisoryNotes         AdvisoryNotes `json:"advisory_notes"`
}

// HandoffPreviewInput defines inputs for generating a private normal handoff preview.
type HandoffPreviewInput struct {
	ProjectID          string `json:"project_id"`
	TaskRef            string `json:"task_ref"`
	SourceCheckpointID string `json:"source_checkpoint_id,omitempty"`
	SourceAgent        string `json:"source_agent"`
	TargetAgent        string `json:"target_agent"`
	Mode               string `json:"mode,omitempty"`
	Classification     string `json:"classification,omitempty"`
}

// RecoverHandoffInput defines inputs for reconstructing a recovery handoff.
type RecoverHandoffInput struct {
	ProjectID      string `json:"project_id"`
	TaskRef        string `json:"task_ref"`
	SourceAgent    string `json:"source_agent"`
	TargetAgent    string `json:"target_agent"`
	Mode           string `json:"mode,omitempty"`
	Classification string `json:"classification,omitempty"`
}

// AttachObservedTestInput attaches a Workbench-observed validator result to an existing Checkpoint.
type AttachObservedTestInput struct {
	CheckpointID                 string
	ExpectedProjectID            string
	ExpectedScope                project.Scope
	ExpectedRegistrationRevision int
	ExpectedWorktreeFingerprint  string
	Test                         ObservedTest
}
