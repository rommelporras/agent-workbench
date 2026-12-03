package analytics

import (
	"slices"
	"time"

	"github.com/agent-workbench/agent-workbench/internal/project"
)

const (
	// SchemaVersion is the on-disk schema version for registry/usage-roots.json.
	SchemaVersion = 1

	DefaultDays = 30
	MaxDays     = 365

	MaxWalkDepth      = 4
	MaxFilesPerRoot   = 200
	MaxEntriesPerRoot = 4000
	MaxFileBytes      = 4 << 20   // 4 MiB
	MaxRootBytes      = 16 << 20  // 16 MiB
	MaxLineBytes      = 256 << 10 // 256 KiB
)

var allowedTools = []string{
	"claude-code",
	"codex-cli",
	"kiro-cli",
	"agy-cli",
	"generic-jsonl",
}

// ValidTool reports whether tool is in the supported analytics tool allowlist.
func ValidTool(tool string) bool {
	return slices.Contains(allowedTools, tool)
}

// AllowedTools returns a copy of supported analytics tool identifiers.
func AllowedTools() []string {
	out := make([]string, len(allowedTools))
	copy(out, allowedTools)
	return out
}

// IsValidRootID reports whether id matches use_<16 lowercase hex chars>.
func IsValidRootID(id string) bool {
	return project.IsValidOpaqueID(id, "use_")
}

// UsageRoot represents an explicitly registered local tool-log directory.
type UsageRoot struct {
	SchemaVersion        int           `json:"schema_version"`
	ID                   string        `json:"id"`
	Scope                project.Scope `json:"scope"`
	Tool                 string        `json:"tool"`
	Label                string        `json:"label,omitempty"`
	ResolvedPath         string        `json:"resolved_path"`
	RegistrationRevision int           `json:"registration_revision"`
	Disabled             bool          `json:"disabled,omitempty"`
	CreatedAt            time.Time     `json:"created_at"`
	UpdatedAt            time.Time     `json:"updated_at"`
}

// UsageRootStore is the per-scope envelope for registry/usage-roots.json.
type UsageRootStore struct {
	SchemaVersion int         `json:"schema_version"`
	Roots         []UsageRoot `json:"roots"`
}

// AddRootInput defines parameters for registering an allowlisted usage-log directory.
type AddRootInput struct {
	Scope project.Scope
	Tool  string
	Path  string
	Label string
}

// QueryOptions configures an offline usage aggregation query.
type QueryOptions struct {
	Days int
}

// UsageSummary holds aggregate token and request counters across permitted scopes.
type UsageSummary struct {
	RootCount        int   `json:"root_count"`
	ActiveRootCount  int   `json:"active_root_count"`
	FilesScanned     int   `json:"files_scanned"`
	FilesSkipped     int   `json:"files_skipped"`
	MalformedLines   int   `json:"malformed_lines"`
	Truncated        bool  `json:"truncated"`
	Sessions         int   `json:"sessions"`
	Requests         int   `json:"requests"`
	InputTokens      int64 `json:"input_tokens"`
	OutputTokens     int64 `json:"output_tokens"`
	CacheReadTokens  int64 `json:"cache_read_tokens"`
	CacheWriteTokens int64 `json:"cache_write_tokens"`
}

// ToolUsage aggregates usage counters for one tool across the requested window.
type ToolUsage struct {
	Tool             string   `json:"tool"`
	Models           []string `json:"models"`
	Sessions         int      `json:"sessions"`
	Requests         int      `json:"requests"`
	InputTokens      int64    `json:"input_tokens"`
	OutputTokens     int64    `json:"output_tokens"`
	CacheReadTokens  int64    `json:"cache_read_tokens"`
	CacheWriteTokens int64    `json:"cache_write_tokens"`
}

// DayUsage aggregates usage counters for one UTC calendar day (YYYY-MM-DD).
type DayUsage struct {
	Date             string `json:"date"`
	Requests         int    `json:"requests"`
	InputTokens      int64  `json:"input_tokens"`
	OutputTokens     int64  `json:"output_tokens"`
	CacheReadTokens  int64  `json:"cache_read_tokens"`
	CacheWriteTokens int64  `json:"cache_write_tokens"`
}

// RootSummary reports per-root scan health and aggregate counters without raw host paths.
type RootSummary struct {
	RootID           string        `json:"root_id"`
	Scope            project.Scope `json:"scope"`
	Tool             string        `json:"tool"`
	Label            string        `json:"label,omitempty"`
	Disabled         bool          `json:"disabled"`
	Accessible       bool          `json:"accessible"`
	Warning          string        `json:"warning,omitempty"`
	FilesScanned     int           `json:"files_scanned"`
	FilesSkipped     int           `json:"files_skipped"`
	MalformedLines   int           `json:"malformed_lines"`
	Truncated        bool          `json:"truncated"`
	Requests         int           `json:"requests"`
	InputTokens      int64         `json:"input_tokens"`
	OutputTokens     int64         `json:"output_tokens"`
	CacheReadTokens  int64         `json:"cache_read_tokens"`
	CacheWriteTokens int64         `json:"cache_write_tokens"`
}

// Report is the aggregated offline usage and quota summary.
type Report struct {
	GeneratedAt time.Time       `json:"generated_at"`
	Scopes      []project.Scope `json:"scopes"`
	Days        int             `json:"days"`
	Summary     UsageSummary    `json:"summary"`
	ByTool      []ToolUsage     `json:"by_tool"`
	ByDay       []DayUsage      `json:"by_day"`
	Roots       []RootSummary   `json:"roots"`
}
