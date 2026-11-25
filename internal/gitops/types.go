package gitops

import (
	"encoding/hex"
	"errors"
	"time"
	"unicode/utf8"
)

const (
	// FingerprintVersion is the deterministic worktree_fingerprint version for Phase 1.
	FingerprintVersion = 1
)

var (
	// ErrInvalidRepo indicates the path does not exist or is not a Git repository root.
	ErrInvalidRepo = errors.New("invalid git repository")
	// ErrLimitExceeded indicates a bounded capture limit (time, procs, bytes, or files) was exceeded.
	ErrLimitExceeded = errors.New("git inspection limit exceeded")
	// ErrIncompleteCapture indicates missing objects (e.g. partial clone) or unreadable entries.
	ErrIncompleteCapture = errors.New("incomplete git capture")
	// ErrChangedDuringCapture indicates HEAD, index, status, or hashed files changed during capture.
	ErrChangedDuringCapture = errors.New("repository changed during capture")
	// ErrIdentityDrift indicates the repository root or git_common_dir does not match expected registration.
	ErrIdentityDrift = errors.New("repository identity drifted")
)

// InspectOptions constrains inspection against expected registered repository identity.
type InspectOptions struct {
	ExpectedRepoPath     string
	ExpectedGitCommonDir string
}

// Limits bounds read-only Git inspection resources.
type Limits struct {
	MaxElapsed            time.Duration
	MaxChildProcs         int
	MaxCommandOutputBytes int
	MaxFileReadBytes      int64
	MaxTotalReadBytes     int64
	MaxTrackedFiles       int
}

// DefaultLimits returns conservative Phase 1 Milestone 2 inspection bounds.
func DefaultLimits() Limits {
	return Limits{
		MaxElapsed:            5 * time.Second,
		MaxChildProcs:         16,
		MaxCommandOutputBytes: 2 << 20,  // 2 MiB
		MaxFileReadBytes:      4 << 20,  // 4 MiB
		MaxTotalReadBytes:     32 << 20, // 32 MiB
		MaxTrackedFiles:       10000,
	}
}

// GitState holds machine-verified repository state for a checkpoint.
type GitState struct {
	Branch         string `json:"branch"`
	Head           string `json:"head"`
	HeadState      string `json:"head_state"` // "branch" | "detached" | "unborn"
	Upstream       string `json:"upstream,omitempty"`
	HasUpstream    bool   `json:"has_upstream"`
	Ahead          int    `json:"ahead"`
	Behind         int    `json:"behind"`
	StagedCount    int    `json:"staged_count"`
	UnstagedCount  int    `json:"unstaged_count"`
	UnmergedCount  int    `json:"unmerged_count"`
	UntrackedCount int    `json:"untracked_count"`
}

// ChangedFile records a bounded, UTF-8-safe repository file status entry.
type ChangedFile struct {
	Path           string `json:"path"`
	PathHex        string `json:"path_hex,omitempty"`
	IndexStatus    string `json:"index_status"`
	WorktreeStatus string `json:"worktree_status"`
}

// InspectionResult holds the bounded inspection output and worktree_fingerprint.
type InspectionResult struct {
	RepoPath             string        `json:"repo_path"`
	GitCommonDir         string        `json:"git_common_dir"`
	CaptureStartedAt     time.Time     `json:"capture_started_at"`
	CaptureFinishedAt    time.Time     `json:"capture_finished_at"`
	CaptureComplete      bool          `json:"capture_complete"`
	ChangedDuringCapture bool          `json:"changed_during_capture"`
	FingerprintVersion   int           `json:"fingerprint_version"`
	WorktreeFingerprint  string        `json:"worktree_fingerprint"`
	GitState             GitState      `json:"git_state"`
	ChangedFiles         []ChangedFile `json:"changed_files"`
	// ChangedFilesTotal is the full count of status entries; ChangedFiles is capped.
	ChangedFilesTotal     int      `json:"changed_files_total"`
	ChangedFilesTruncated bool     `json:"changed_files_truncated"`
	DiffStat              string   `json:"diff_stat"`
	Warnings              []string `json:"warnings"`
	ChildProcsUsed        int      `json:"child_procs_used"`
	BytesRead             int64    `json:"bytes_read"`
}

// IndexEntry represents one entry from `git ls-files --stage -z`.
type IndexEntry struct {
	Mode  string
	OID   string
	Stage string
	Path  []byte
}

// WorkingTreeEntry represents one working-tree delta record in the v1 fingerprint.
type WorkingTreeEntry struct {
	Kind      string // "F" (regular), "L" (symlink), "D" (deleted), "T" (dir/gitlink/typechange)
	Mode      string // octal mode for "F"
	DigestHex string // sha256 hex of contents ("F") or link target ("L")
	Path      []byte
}

// SafeJSONPath encodes arbitrary raw path bytes safely for JSON output.
// Valid UTF-8 paths return (string(raw), ""); non-UTF-8 paths return (lossyUTF8, hex(raw)).
func SafeJSONPath(raw []byte) (display string, rawHex string) {
	if utf8.Valid(raw) {
		return string(raw), ""
	}
	origHex := hex.EncodeToString(raw)
	// Replace invalid byte sequences with U+FFFD for display while preserving exact bytes in hex.
	runes := make([]rune, 0, len(raw))
	for len(raw) > 0 {
		r, size := utf8.DecodeRune(raw)
		runes = append(runes, r)
		raw = raw[size:]
	}
	return string(runes), origHex
}
