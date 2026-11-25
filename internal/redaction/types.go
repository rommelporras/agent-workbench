package redaction

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/agent-workbench/agent-workbench/internal/project"
)

const (
	// SchemaVersion is the Milestone 4 RedactionReport JSON schema version.
	SchemaVersion = 1
	// DefaultScannerRevision is the initial deterministic scanner ruleset revision.
	DefaultScannerRevision = 1
	// DefaultApprovalTTL bounds how long an export approval remains valid.
	DefaultApprovalTTL = 15 * time.Minute

	ChannelFile      = "file"
	ChannelClipboard = "clipboard"

	OutcomePassed = "passed"
	OutcomeFailed = "failed"
)

var (
	ErrInvalidInput       = errors.New("invalid input")
	ErrNotFound           = errors.New("not found")
	ErrPolicyDenied       = errors.New("policy denied")
	ErrScanFailed         = errors.New("redaction scan failed")
	ErrApprovalInvalid    = errors.New("export approval invalid or stale")
	ErrConflict           = errors.New("conflict")
	ErrCrossScopeConflict = errors.New("cross-scope conflict")
	ErrUnsupportedSchema  = errors.New("unsupported schema version")
)

// IsValidReportID reports whether id matches red_<16 lowercase hex chars>.
func IsValidReportID(id string) bool {
	return isHexPrefixedID(id, "red_")
}

// IsValidExportID reports whether id matches exp_<16 lowercase hex chars>.
func IsValidExportID(id string) bool {
	return isHexPrefixedID(id, "exp_")
}

func isHexPrefixedID(id, prefix string) bool {
	if !strings.HasPrefix(id, prefix) || len(id) != len(prefix)+16 {
		return false
	}
	for _, c := range id[len(prefix):] {
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

// ValidateChannel normalizes and validates delivery_channel ("file" | "clipboard").
func ValidateChannel(ch string) (string, error) {
	c := strings.TrimSpace(ch)
	if c == "" {
		return ChannelFile, nil
	}
	switch c {
	case ChannelFile, ChannelClipboard:
		return c, nil
	default:
		return "", fmt.Errorf("%w: unsupported delivery_channel %q", ErrInvalidInput, ch)
	}
}

// RedactionFinding describes one matched secret or sensitive artifact pattern.
type RedactionFinding struct {
	RuleID          string `json:"rule_id"`
	Severity        string `json:"severity"`
	Location        string `json:"location"`
	RedactedPreview string `json:"redacted_preview"`
}

// RedactionReport records a payload-bound scan and policy evaluation for a Handoff.
type RedactionReport struct {
	SchemaVersion           int                `json:"schema_version"`
	ID                      string             `json:"id"`
	HandoffID               string             `json:"handoff_id"`
	ProjectID               string             `json:"project_id"`
	TaskID                  string             `json:"task_id"`
	Scope                   project.Scope      `json:"scope"`
	DeliveryChannel         string             `json:"delivery_channel"`
	ExportPayloadSHA256     string             `json:"export_payload_sha256"`
	ScannerRevision         int                `json:"scanner_revision"`
	PolicyRevision          int                `json:"policy_revision"`
	NotesRevision           int                `json:"notes_revision"`
	EvidenceNotesRevision   int                `json:"evidence_notes_revision"`
	TargetAgent             string             `json:"target_agent"`
	EffectiveClassification string             `json:"effective_classification"`
	ScanOutcome             string             `json:"scan_outcome"`
	Findings                []RedactionFinding `json:"findings"`
	BlockedByPolicy         bool               `json:"blocked_by_policy"`
	BlockReasons            []string           `json:"block_reasons"`
	ApprovedByUser          bool               `json:"approved_by_user"`
	ApprovedAt              *time.Time         `json:"approved_at,omitempty"`
	ApprovalExpiresAt       *time.Time         `json:"approval_expires_at,omitempty"`
	CreatedAt               time.Time          `json:"created_at"`
}

// ExportResult describes a verified, delivered sanitized handoff export.
type ExportResult struct {
	ExportID                string        `json:"export_id"`
	ReportID                string        `json:"report_id"`
	HandoffID               string        `json:"handoff_id"`
	Scope                   project.Scope `json:"scope"`
	DeliveryChannel         string        `json:"delivery_channel"`
	ExportPath              string        `json:"export_path,omitempty"`
	ExportPayloadSHA256     string        `json:"export_payload_sha256"`
	EffectiveClassification string        `json:"effective_classification"`
	TargetAgent             string        `json:"target_agent"`
	DeliveredAt             time.Time     `json:"delivered_at"`
}

// PreviewInput defines parameters for generating and persisting a RedactionReport.
type PreviewInput struct {
	HandoffID       string `json:"handoff_id"`
	TargetAgent     string `json:"target_agent,omitempty"`
	DeliveryChannel string `json:"delivery_channel,omitempty"`
}

// ApproveInput defines parameters for approving a RedactionReport.
type ApproveInput struct {
	ReportID string `json:"report_id"`
}

// ExportInput defines parameters for CLI-by-default export execution.
type ExportInput struct {
	HandoffID       string `json:"handoff_id"`
	ReportID        string `json:"report_id"`
	DeliveryChannel string `json:"delivery_channel,omitempty"`
	TargetAgent     string `json:"target_agent,omitempty"`
	Approve         bool   `json:"approve,omitempty"`
}
