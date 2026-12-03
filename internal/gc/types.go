package gc

import (
	"time"

	"github.com/agent-workbench/agent-workbench/internal/project"
)

const (
	// DefaultMaxAgeDays is the default retention window for restore previews.
	DefaultMaxAgeDays = 30
	// MaxMaxAgeDays caps the configurable retention window.
	MaxMaxAgeDays = 3650
)

// Options configures a CLI-only garbage collection run for one scope.
type Options struct {
	Scope          project.Scope
	Apply          bool
	MaxAgeDays     int
	PruneSnapshots bool
}

// Candidate describes one eligible cleanup or prune target.
type Candidate struct {
	Target    string `json:"target"`
	RelPath   string `json:"rel_path"`
	Action    string `json:"action"`
	Reason    string `json:"reason"`
	SizeBytes int64  `json:"size_bytes,omitempty"`
}

// Report summarizes a dry-run or applied GC pass.
type Report struct {
	GeneratedAt     time.Time     `json:"generated_at"`
	Scope           project.Scope `json:"scope"`
	DryRun          bool          `json:"dry_run"`
	MaxAgeDays      int           `json:"max_age_days"`
	PruneSnapshots  bool          `json:"prune_snapshots"`
	Candidates      []Candidate   `json:"candidates"`
	DeletedCount    int           `json:"deleted_count"`
	ReclaimedBytes  int64         `json:"reclaimed_bytes"`
	SnapshotsPruned bool          `json:"snapshots_pruned"`
	ProtectedDirs   []string      `json:"protected_dirs"`
}
