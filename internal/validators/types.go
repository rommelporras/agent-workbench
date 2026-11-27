package validators

import (
	"errors"
	"time"

	"github.com/agent-workbench/agent-workbench/internal/handoff"
	"github.com/agent-workbench/agent-workbench/internal/project"
)

const (
	// SchemaVersion is the on-disk schema version for registry/validators.json.
	SchemaVersion = 1

	// ModeTrustedRepoCLI executes a pre-registered binary as the invoking user after
	// explicit confirmation, scrubbed environment construction, and out-of-lock checks.
	ModeTrustedRepoCLI = "trusted_repo_cli"
	// ModeOSConfinedReadOnly reserves strict OS-enforced read-only isolation, which is
	// fail-closed unsupported until kernel/sandbox enforcement is specified and available.
	ModeOSConfinedReadOnly = "os_confined_readonly"

	DefaultTimeoutSeconds = 60
	MaxTimeoutSeconds     = 120
	MaxOutputBytes        = 64 * 1024
	MaxSummaryBytes       = 240
	MaxArgvCount          = 32
	MaxArgvBytes          = 4096
	MaxLabelBytes         = 64
	MaxExecutableBytes    = 256 << 20
)

var (
	// ErrInvalidInput indicates malformed caller arguments or invalid validator definitions.
	ErrInvalidInput = errors.New("invalid input")
	// ErrNotFound indicates the requested validator or target was not found.
	ErrNotFound = errors.New("not found")
	// ErrConflict indicates stale revisions, concurrent execution on a project, or worktree/record drift.
	ErrConflict = errors.New("conflict")
	// ErrPolicyDenied indicates a shell/repo/unsafe executable, disabled validator, secret match, or scope denial.
	ErrPolicyDenied = errors.New("policy denied")
	// ErrBinaryDrift indicates the pinned executable path, permissions, owner, or SHA-256 changed since registration.
	ErrBinaryDrift = errors.New("validator binary drift")
	// ErrUnsupportedMode indicates a requested execution mode (such as os_confined_readonly) is unavailable.
	ErrUnsupportedMode = errors.New("unsupported validator execution mode")
	// ErrConfirmationRequired indicates RunValidator was invoked without explicit execution confirmation.
	ErrConfirmationRequired = errors.New("explicit execution confirmation required")
	// ErrCrossScopeConflict indicates a stored validator record mismatches its scope partition.
	ErrCrossScopeConflict = errors.New("cross-scope record mismatch")
	// ErrUnsupportedSchema indicates an unreadable or unsupported validators.json schema version.
	ErrUnsupportedSchema = errors.New("unsupported schema version")
)

// IsValidValidatorID reports whether id matches val_<16 lowercase hex chars>.
func IsValidValidatorID(id string) bool {
	return project.IsValidOpaqueID(id, "val_")
}

// Validator represents an allowlisted CLI validator registration under <scope>/registry/validators.json.
type Validator struct {
	SchemaVersion               int           `json:"schema_version"`
	ID                          string        `json:"id"`
	ProjectID                   string        `json:"project_id"`
	Scope                       project.Scope `json:"scope"`
	Label                       string        `json:"label"`
	Mode                        string        `json:"mode"`
	ExecutableResolvedPath      string        `json:"executable_resolved_path"`
	ExecutableSHA256            string        `json:"executable_sha256"`
	FixedArgv                   []string      `json:"fixed_argv"`
	CommandRef                  string        `json:"command_ref"`
	WorktreeRelSubdir           string        `json:"worktree_rel_subdir,omitempty"`
	TimeoutSeconds              int           `json:"timeout_seconds"`
	ProjectRegistrationRevision int           `json:"project_registration_revision"`
	DefinitionRevision          int           `json:"definition_revision"`
	Disabled                    bool          `json:"disabled,omitempty"`
	CreatedAt                   time.Time     `json:"created_at"`
	UpdatedAt                   time.Time     `json:"updated_at"`
}

// ValidatorStore is the per-scope on-disk envelope for registry/validators.json.
type ValidatorStore struct {
	SchemaVersion int         `json:"schema_version"`
	Validators    []Validator `json:"validators"`
}

// AddValidatorInput defines inputs for CLI registration of an allowlisted validator.
type AddValidatorInput struct {
	ProjectID         string   `json:"project_id"`
	Label             string   `json:"label"`
	Mode              string   `json:"mode,omitempty"`
	ExecutablePath    string   `json:"executable_path"`
	FixedArgv         []string `json:"fixed_argv,omitempty"`
	WorktreeRelSubdir string   `json:"worktree_rel_subdir,omitempty"`
	TimeoutSeconds    int      `json:"timeout_seconds,omitempty"`
}

// RunValidatorInput defines inputs for executing a registered validator via the CLI.
type RunValidatorInput struct {
	ProjectID                  string `json:"project_id"`
	ValidatorID                string `json:"validator_id"`
	CheckpointID               string `json:"checkpoint_id,omitempty"`
	ConfirmExec                bool   `json:"confirm_exec"`
	ExpectedProjectRevision    int    `json:"expected_project_revision"`
	ExpectedDefinitionRevision int    `json:"expected_definition_revision"`
}

// RunResult summarizes a bounded validator run and optional checkpoint attachment.
type RunResult struct {
	Validator                Validator            `json:"validator"`
	ObservedTest             handoff.ObservedTest `json:"observed_test"`
	CheckpointID             string               `json:"checkpoint_id,omitempty"`
	AttachedToCheckpoint     bool                 `json:"attached_to_checkpoint"`
	PreWorktreeFingerprint   string               `json:"pre_worktree_fingerprint"`
	PostWorktreeFingerprint  string               `json:"post_worktree_fingerprint"`
	WorktreeChangedDuringRun bool                 `json:"worktree_changed_during_run"`
	TimedOut                 bool                 `json:"timed_out"`
	OutputTruncated          bool                 `json:"output_truncated"`
	Summary                  string               `json:"summary,omitempty"`
}
