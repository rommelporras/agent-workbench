package configstudio

import (
	"errors"
	"os"
	"strings"
	"time"

	"github.com/agent-workbench/agent-workbench/internal/project"
)

const (
	// RestoreSchemaVersion is the Milestone 7 RestorePreview JSON schema version.
	RestoreSchemaVersion = 1
	// DefaultRestorePreviewTTL bounds how long a RestorePreview remains valid.
	DefaultRestorePreviewTTL = 15 * time.Minute

	SourceStoreNativeRepoGit     = "native_repo_git"
	SourceStorePrivateConfigsGit = "private_configs_git"
)

var (
	ErrPreviewExpired              = errors.New("restore preview expired")
	ErrPreviewConsumed             = errors.New("restore preview already consumed")
	ErrPostWriteVerificationFailed = errors.New("post-write verification failed after atomic rename")
	ErrRestoreIneligible           = errors.New("target file is ineligible for restore")
	ErrPolicyDenied                = errors.New("restore denied by policy")
	ErrConflict                    = errors.New("restore conflict")
	ErrUnsupportedSchema           = errors.New("unsupported restore preview schema version")
)

// SnapshotRecord summarizes a snapshot returned by SnapshotStore.
type SnapshotRecord struct {
	ID                 string
	ImmutableCommitSHA string
	CreatedAt          time.Time
}

// SnapshotStore decouples RestoreService from internal/snapshots without circular imports.
type SnapshotStore interface {
	GetSnapshot(rootID, snapshotID string, allowedScopes ...project.Scope) (SnapshotRecord, error)
	ReadSnapshotBlob(rootID, snapshotID, relPath string, allowedScopes ...project.Scope) ([]byte, error)
	ReadSnapshotBlobAtCommit(rootID, snapshotID, expectedCommitSHA, relPath string, allowedScopes ...project.Scope) ([]byte, error)
	BackupSingleFileBuffer(cfgRoot project.ConfigRoot, relPath string, mode os.FileMode, buf []byte, reason string) (SnapshotRecord, error)
}

// RestorePreview binds an approved single-file restore source and expected target preimage.
type RestorePreview struct {
	SchemaVersion         int             `json:"schema_version"`
	PreviewID             string          `json:"preview_id"`
	Scope                 project.Scope   `json:"scope"`
	RootID                string          `json:"root_id"`
	RegistrationRevision  int             `json:"registration_revision"`
	FileID                string          `json:"file_id"`
	Tool                  string          `json:"tool"`
	Surface               project.Surface `json:"surface"`
	LogicalPath           string          `json:"logical_path"`
	TargetResolvedPath    string          `json:"target_resolved_path"`
	Ownership             Ownership       `json:"ownership"`
	SourceStore           string          `json:"source_store"`
	SourceRepoOrRootID    string          `json:"source_repo_or_root_id"`
	SourceManifestEntry   string          `json:"source_manifest_entry"`
	SnapshotCommitSHA     string          `json:"snapshot_commit_sha"`
	ExpectedCurrentSHA256 string          `json:"expected_current_sha256"`
	ReplacementSHA256     string          `json:"replacement_sha256"`
	HasDiff               bool            `json:"has_diff"`
	Diff                  string          `json:"diff"`
	CreatedAt             time.Time       `json:"created_at"`
	ExpiresAt             time.Time       `json:"expires_at"`
	ConsumedAt            *time.Time      `json:"consumed_at,omitempty"`
}

// CreateRestorePreviewInput configures generating a single-file RestorePreview.
type CreateRestorePreviewInput struct {
	RootID      string `json:"root_id"`
	FileID      string `json:"file_id"`
	SourceStore string `json:"source_store"`
	SnapshotID  string `json:"snapshot_id,omitempty"`
	CommitSHA   string `json:"commit_sha,omitempty"`
}

// ExecuteRestoreInput executes a single-file restore from a persisted RestorePreview.
type ExecuteRestoreInput struct {
	PreviewID                 string `json:"preview_id"`
	ConfirmTargetAgentStopped bool   `json:"confirm_target_agent_stopped"`
}

// RestoreResult reports the exact outcome of ExecuteRestore, including whether rename occurred.
type RestoreResult struct {
	PreviewID          string    `json:"preview_id"`
	RootID             string    `json:"root_id"`
	FileID             string    `json:"file_id"`
	TargetResolvedPath string    `json:"target_resolved_path"`
	BackupSnapshotID   string    `json:"backup_snapshot_id"`
	BackupCommitSHA    string    `json:"backup_commit_sha"`
	ReplacementSHA256  string    `json:"replacement_sha256"`
	AppliedSHA256      string    `json:"applied_sha256"`
	Renamed            bool      `json:"renamed"`
	PostWriteVerified  bool      `json:"post_write_verified"`
	OutcomeDetail      string    `json:"outcome_detail"`
	ExecutedAt         time.Time `json:"executed_at"`
}

// IsValidRestorePreviewID reports whether id matches rst_<16 lowercase hex chars>.
func IsValidRestorePreviewID(id string) bool {
	if !strings.HasPrefix(id, "rst_") || len(id) != len("rst_")+16 {
		return false
	}
	for _, r := range id[len("rst_"):] {
		if !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'f')) {
			return false
		}
	}
	return true
}
