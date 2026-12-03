package search

import (
	"time"

	"github.com/agent-workbench/agent-workbench/internal/project"
)

const (
	// SchemaVersion is the on-disk schema version for <scope>/cache/search-index.json.
	SchemaVersion = 4

	// MaxCacheBytes caps the disposable per-scope search index file size (16 MiB).
	MaxCacheBytes = 16 << 20

	// MaxQueryBytes caps the trimmed UTF-8 query length.
	MaxQueryBytes = 256

	// DefaultLimit is used when QueryOptions.Limit is 0.
	DefaultLimit = 25

	// MaxLimit caps the maximum number of returned hits per query.
	MaxLimit = 100

	KindProject   = "project"
	KindTask      = "task"
	KindChecklist = "checklist"
	KindConfig    = "config"
)

// QueryOptions configures a cross-repo search query.
type QueryOptions struct {
	Query    string
	Kind     string
	Limit    int
	Rebuild  bool
	ReadOnly bool
}

// Document represents one indexed, non-secret metadata record in the disposable search cache.
// Raw canonical handoff bodies, MarkdownPreview, and raw tool logs are never indexed.
type Document struct {
	Kind           string          `json:"kind"`
	Scope          project.Scope   `json:"scope"`
	ID             string          `json:"id"`
	ProjectID      string          `json:"project_id,omitempty"`
	RootID         string          `json:"root_id,omitempty"`
	Title          string          `json:"title"`
	Subtitle       string          `json:"subtitle,omitempty"`
	Classification string          `json:"classification,omitempty"`
	RelPath        string          `json:"rel_path,omitempty"`
	Line           int             `json:"line,omitempty"`
	Done           *bool           `json:"done,omitempty"`
	Section        string          `json:"section,omitempty"`
	Tool           string          `json:"tool,omitempty"`
	Surface        project.Surface `json:"surface,omitempty"`
	AllowedAgents  []string        `json:"allowed_agents,omitempty"`
	ExactKeys      []string        `json:"exact_keys,omitempty"`
	SearchText     string          `json:"search_text"`
}

// FileStamp records the observed identity, size, and timestamps of an allowlisted checklist file for cache invalidation.
type FileStamp struct {
	ProjectID string `json:"project_id"`
	RelPath   string `json:"rel_path"`
	Exists    bool   `json:"exists"`
	Dev       uint64 `json:"dev,omitempty"`
	Ino       uint64 `json:"ino,omitempty"`
	Size      int64  `json:"size,omitempty"`
	MtimeNano int64  `json:"mtime_nano,omitempty"`
	CtimeNano int64  `json:"ctime_nano,omitempty"`
}

// ScopeIndex is the disposable per-scope cache envelope stored at <scope>/cache/search-index.json.
type ScopeIndex struct {
	SchemaVersion   int           `json:"schema_version"`
	Scope           project.Scope `json:"scope"`
	BuiltAt         time.Time     `json:"built_at"`
	RegistryDigest  string        `json:"registry_digest"`
	ChecklistStamps []FileStamp   `json:"checklist_stamps,omitempty"`
	Documents       []Document    `json:"documents"`
}

// Hit is one ranked search result returned by Search.
type Hit struct {
	Kind           string          `json:"kind"`
	Scope          project.Scope   `json:"scope"`
	ID             string          `json:"id"`
	ProjectID      string          `json:"project_id,omitempty"`
	RootID         string          `json:"root_id,omitempty"`
	Title          string          `json:"title"`
	Subtitle       string          `json:"subtitle,omitempty"`
	Classification string          `json:"classification,omitempty"`
	RelPath        string          `json:"rel_path,omitempty"`
	Line           int             `json:"line,omitempty"`
	Done           *bool           `json:"done,omitempty"`
	Section        string          `json:"section,omitempty"`
	Tool           string          `json:"tool,omitempty"`
	Surface        project.Surface `json:"surface,omitempty"`
	AllowedAgents  []string        `json:"allowed_agents,omitempty"`
	MatchType      string          `json:"match_type"`
	Score          int             `json:"score"`
}

// Response is the deterministic search result envelope.
type Response struct {
	GeneratedAt  time.Time       `json:"generated_at"`
	Scopes       []project.Scope `json:"scopes"`
	Query        string          `json:"query"`
	Kind         string          `json:"kind,omitempty"`
	Limit        int             `json:"limit"`
	TotalMatches int             `json:"total_matches"`
	Truncated    bool            `json:"truncated"`
	Hits         []Hit           `json:"hits"`
}
