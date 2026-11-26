package snapshots

import (
	"errors"
	"strings"
	"time"

	"github.com/agent-workbench/agent-workbench/internal/project"
)

const (
	// SchemaVersion is the Milestone 6 ConfigSnapshot JSON schema version.
	SchemaVersion = 1
	// MaxReasonBytes caps the optional snapshot reason string.
	MaxReasonBytes = 512
)

var (
	ErrInvalidInput      = errors.New("invalid input")
	ErrNotFound          = errors.New("not found")
	ErrConflict          = errors.New("conflict")
	ErrPolicyDenied      = errors.New("policy denied")
	ErrUnsupportedSchema = errors.New("unsupported schema version")
	ErrNoEligibleFiles   = errors.New("no eligible files for snapshot")
	ErrRootDrift         = errors.New("config root topology drifted")
	ErrUnsupportedFS     = errors.New("unsupported filesystem for snapshots")
)

// SnapshotFileEntry records one immutable file stored in a ConfigSnapshot.
type SnapshotFileEntry struct {
	RelativePath string `json:"relative_path"`
	SHA256       string `json:"sha256"`
	Mode         string `json:"mode"`
	SizeBytes    int64  `json:"size_bytes"`
}

// ConfigSnapshot is the persisted manifest for one allowlisted configs.git snapshot.
type ConfigSnapshot struct {
	SchemaVersion         int                 `json:"schema_version"`
	ID                    string              `json:"id"`
	Scope                 project.Scope       `json:"scope"`
	RootID                string              `json:"root_id"`
	RegistrationRevision  int                 `json:"registration_revision"`
	ImmutableCommitSHA    string              `json:"immutable_commit_sha"`
	CapturePolicyRevision string              `json:"capture_policy_revision"`
	CreatedAt             time.Time           `json:"created_at"`
	Reason                string              `json:"reason,omitempty"`
	ManifestComplete      bool                `json:"manifest_complete"`
	CaptureWarnings       []string            `json:"capture_warnings"`
	FileManifest          []SnapshotFileEntry `json:"file_manifest"`
}

// CreateSnapshotInput configures creating a new allowlisted snapshot for a ConfigRoot.
type CreateSnapshotInput struct {
	RootID string `json:"root_id"`
	Reason string `json:"reason"`
}

// IsValidSnapshotID reports whether id matches snap_<16 lowercase hex chars>.
func IsValidSnapshotID(id string) bool {
	if !strings.HasPrefix(id, "snap_") || len(id) != len("snap_")+16 {
		return false
	}
	for _, r := range id[len("snap_"):] {
		if !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'f')) {
			return false
		}
	}
	return true
}
