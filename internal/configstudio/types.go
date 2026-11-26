package configstudio

import (
	"errors"
	"os"

	"github.com/agent-workbench/agent-workbench/internal/project"
)

const (
	// MaxBrowseFileBytes caps read-only file/diff inspection (256 KiB).
	MaxBrowseFileBytes = 256 << 10
	// MaxWalkEntries caps the number of file entries returned by InspectRoot.
	MaxWalkEntries = 2000
	// MaxSnapshotFileBytes caps a single file included in a ConfigSnapshot (512 KiB).
	MaxSnapshotFileBytes = 512 << 10
	// MaxSnapshotTotalBytes caps total raw bytes across all files in one ConfigSnapshot (16 MiB).
	MaxSnapshotTotalBytes = 16 << 20
)

var (
	ErrInvalidInput    = errors.New("invalid input")
	ErrNotFound        = errors.New("not found")
	ErrPathEscape      = errors.New("path escape or disallowed symlink")
	ErrExcluded        = errors.New("excluded by config policy")
	ErrUnsupportedFile = errors.New("unsupported file type")
	ErrRootDrift       = errors.New("config root topology drifted")
	ErrUnsupportedFS   = errors.New("unsupported filesystem")
	ErrLimitExceeded   = errors.New("size or entry limit exceeded")
)

// Six-dimension ownership values per docs/architecture.md §4.2.
const (
	FSKindRegular     = "regular_file"
	FSKindDirectory   = "directory"
	FSKindSymlink     = "symlink"
	FSKindMissing     = "missing"
	FSKindUnsupported = "unsupported"

	ResolutionValid        = "valid"
	ResolutionDangling     = "dangling"
	ResolutionCycle        = "cycle"
	ResolutionOutsideRoot  = "outside_root"
	ResolutionInaccessible = "inaccessible"

	GitTracked    = "tracked"
	GitUntracked  = "untracked"
	GitIgnored    = "ignored"
	GitOutsideGit = "outside_git"
	GitUnknown    = "unknown"

	ConfigNative        = "native"
	ConfigManagedSource = "managed_source"
	ConfigGenerated     = "generated"
	ConfigUnknown       = "unknown"

	DriftExpected   = "expected"
	DriftDetached   = "detached"
	DriftRetargeted = "retargeted"
	DriftUnexpected = "unexpected"
	DriftUnknown    = "unknown"

	PolicyReadOnly           = "read_only"
	PolicyEligibleForRestore = "eligible_for_restore"
	PolicyBlocked            = "blocked"

	BadgeSymlinkToTracked      = "symlink-to-tracked"
	BadgeSymlinkToMaterialized = "symlink-to-materialized"
	BadgeNativeStandalone      = "native-standalone"
	BadgeMissingOptional       = "missing-optional"
	BadgeDrifted               = "drifted"
	BadgeBlocked               = "blocked"
)

// Ownership captures the 6-dimension per-file/root ownership model.
type Ownership struct {
	FSKind           string `json:"fs_kind"`
	ResolutionStatus string `json:"resolution_status"`
	GitProvenance    string `json:"git_provenance"`
	ConfigProvenance string `json:"config_provenance"`
	DriftStatus      string `json:"drift_status"`
	WritePolicy      string `json:"write_policy"`
	UIBadge          string `json:"ui_badge"`
}

// FileEntry describes one browsable or blocked entry inside a ConfigRoot.
type FileEntry struct {
	FileID          string    `json:"file_id"`
	SizeBytes       int64     `json:"size_bytes"`
	Mode            string    `json:"mode"`
	Nlink           uint64    `json:"nlink"`
	FSType          string    `json:"fs_type"`
	BrowseAllowed   bool      `json:"browse_allowed"`
	SnapshotAllowed bool      `json:"snapshot_allowed"`
	ExcludeReason   string    `json:"exclude_reason,omitempty"`
	Ownership       Ownership `json:"ownership"`
}

// RootInspection holds the dynamic read-only topology and file listing for a ConfigRoot.
type RootInspection struct {
	Root           project.ConfigRoot `json:"root"`
	FSType         string             `json:"fs_type"`
	RootOwnership  Ownership          `json:"root_ownership"`
	GitRepoRoot    string             `json:"git_repo_root,omitempty"`
	Files          []FileEntry        `json:"files"`
	FilesTotal     int                `json:"files_total"`
	FilesTruncated bool               `json:"files_truncated"`
	Warnings       []string           `json:"warnings"`
}

// FileContent holds bounded read-only file content and ownership metadata.
type FileContent struct {
	RootID    string    `json:"root_id"`
	FileID    string    `json:"file_id"`
	SizeBytes int64     `json:"size_bytes"`
	FSType    string    `json:"fs_type"`
	Ownership Ownership `json:"ownership"`
	Content   string    `json:"content"`
}

// FileDiff holds bounded read-only diff output for a tracked file inside a ConfigRoot.
type FileDiff struct {
	RootID    string    `json:"root_id"`
	FileID    string    `json:"file_id"`
	FSType    string    `json:"fs_type"`
	Ownership Ownership `json:"ownership"`
	HasDiff   bool      `json:"has_diff"`
	Diff      string    `json:"diff"`
	Note      string    `json:"note,omitempty"`
}

// SnapshotCandidate holds a bounded, descriptor-verified regular file buffer ready for snapshot scanning.
type SnapshotCandidate struct {
	RelativePath string
	Mode         os.FileMode
	SizeBytes    int64
	SHA256       string
	Bytes        []byte
}

// SnapshotCollection holds all snapshot-eligible file buffers collected under root confinement.
type SnapshotCollection struct {
	Root             project.ConfigRoot
	FSType           string
	ManifestComplete bool
	Warnings         []string
	Candidates       []SnapshotCandidate
}
