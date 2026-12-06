package board

import (
	"time"

	"github.com/agent-workbench/agent-workbench/internal/project"
)

const (
	// MaxMarkdownFileBytes caps each inspected repository Markdown file (256 KiB).
	MaxMarkdownFileBytes = 256 * 1024
	// MaxItemsPerDoc caps returned checklist items per Markdown document while keeping full counts.
	MaxItemsPerDoc = 200
	// MaxItemTextBytes caps normalized checklist item text length.
	MaxItemTextBytes = 512
	// MaxSectionBytes caps normalized Markdown heading text length.
	MaxSectionBytes = 256
	// MaxSpecDocs caps discovered spec/plan Markdown summaries per project.
	MaxSpecDocs = 20
	// MaxSpecTitleBytes caps normalized spec title length.
	MaxSpecTitleBytes = 256
	// MaxSpecStatusBytes caps normalized spec status hint length.
	MaxSpecStatusBytes = 160

	DocStatusOK          = "ok"
	DocStatusTooLarge    = "too_large"
	DocStatusInvalidUTF8 = "invalid_utf8"
	DocStatusSkipped     = "skipped"
)

// AllowlistedMarkdownDocs is the fixed set of repository-relative Markdown checklist paths.
var AllowlistedMarkdownDocs = []string{
	"TODO.md",
	"TASKS.md",
	"docs/TODO.md",
	"docs/TASKS.md",
}

// QueryOptions filters a read-only multi-repo task board query.
type QueryOptions struct {
	ProjectID       string
	Drift           bool
	Git             bool
	IncludeSpecDocs bool
}

// SpecDocSummary summarizes a discovered repository spec/plan Markdown file.
type SpecDocSummary struct {
	RelPath    string `json:"rel_path"`
	Title      string `json:"title"`
	StatusHint string `json:"status_hint,omitempty"`
}

// GitSummary holds bounded opt-in live Git status for a ProjectBoard.
type GitSummary struct {
	HeadState         string `json:"head_state,omitempty"`
	Branch            string `json:"branch,omitempty"`
	HeadShortSHA      string `json:"head_short_sha,omitempty"`
	LastCommitSubject string `json:"last_commit_subject,omitempty"`
	DirtyCount        *int   `json:"dirty_count,omitempty"`
	Status            string `json:"status"`
}

// BoardSummary holds aggregate counts across all projects in a Board snapshot.
type BoardSummary struct {
	ProjectCount     int `json:"project_count"`
	TrackedTaskCount int `json:"tracked_task_count"`
	CheckpointCount  int `json:"checkpoint_count"`
	HandoffCount     int `json:"handoff_count"`
	ChecklistOpen    int `json:"checklist_open"`
	ChecklistDone    int `json:"checklist_done"`
	ChecklistTotal   int `json:"checklist_total"`
}

// Board is the read-only multi-repo task board snapshot.
type Board struct {
	GeneratedAt time.Time       `json:"generated_at"`
	Scopes      []project.Scope `json:"scopes"`
	Summary     BoardSummary    `json:"summary"`
	Projects    []ProjectBoard  `json:"projects"`
}

// ProjectBoard groups one registered project's tracked tasks and allowlisted Markdown checklists.
type ProjectBoard struct {
	ProjectID             string           `json:"project_id"`
	Name                  string           `json:"name"`
	Scope                 project.Scope    `json:"scope"`
	DefaultClassification string           `json:"default_classification"`
	AllowedAgents         []string         `json:"allowed_agents"`
	RegistrationRevision  int              `json:"registration_revision"`
	DriftStatus           string           `json:"drift_status,omitempty"`
	RepoAccessible        bool             `json:"repo_accessible"`
	RepoWarning           string           `json:"repo_warning,omitempty"`
	TrackedTasks          []TrackedTask    `json:"tracked_tasks"`
	ChecklistDocs         []ChecklistDoc   `json:"checklist_docs"`
	SpecDocs              []SpecDocSummary `json:"spec_docs,omitempty"`
	SpecDocsIncomplete    bool             `json:"spec_docs_incomplete,omitempty"`
	GitSummary            *GitSummary      `json:"git_summary,omitempty"`
}

// TrackedTask joins a registered task mapping with its latest checkpoint and handoff metadata.
type TrackedTask struct {
	TaskID           string             `json:"task_id"`
	ExternalRef      string             `json:"external_ref"`
	Classification   string             `json:"classification"`
	CreatedAt        time.Time          `json:"created_at"`
	CheckpointCount  int                `json:"checkpoint_count"`
	HandoffCount     int                `json:"handoff_count"`
	LatestCheckpoint *CheckpointSummary `json:"latest_checkpoint,omitempty"`
	LatestHandoff    *HandoffSummary    `json:"latest_handoff,omitempty"`
}

// CheckpointSummary is a compact read-only summary of a task's most recent checkpoint.
type CheckpointSummary struct {
	ID                   string    `json:"id"`
	Branch               string    `json:"branch"`
	HeadSHA              string    `json:"head_sha"`
	Dirty                bool      `json:"dirty"`
	CaptureComplete      bool      `json:"capture_complete"`
	ChangedDuringCapture bool      `json:"changed_during_capture"`
	CapturedAt           time.Time `json:"captured_at"`
	NotesRevision        int       `json:"notes_revision"`
	Objective            string    `json:"objective,omitempty"`
	ObservedTestStatus   string    `json:"observed_test_status"`
}

// HandoffSummary is a compact read-only summary of a task's most recent handoff.
type HandoffSummary struct {
	ID             string    `json:"id"`
	HandoffKind    string    `json:"handoff_kind"`
	Classification string    `json:"classification"`
	TargetAgent    string    `json:"target_agent"`
	CreatedAt      time.Time `json:"created_at"`
}

// ChecklistDoc represents one allowlisted repository Markdown checklist file.
type ChecklistDoc struct {
	RelPath       string          `json:"rel_path"`
	Status        string          `json:"status"`
	Reason        string          `json:"reason,omitempty"`
	OpenCount     int             `json:"open_count"`
	DoneCount     int             `json:"done_count"`
	TotalCount    int             `json:"total_count"`
	Truncated     bool            `json:"truncated"`
	Items         []ChecklistItem `json:"items"`
	FileExists    bool            `json:"-"`
	FileDev       uint64          `json:"-"`
	FileIno       uint64          `json:"-"`
	FileSize      int64           `json:"-"`
	FileMtimeNano int64           `json:"-"`
	FileCtimeNano int64           `json:"-"`
}

// ChecklistItem is one parsed Markdown task list entry (`- [ ]` or `- [x]`).
type ChecklistItem struct {
	Line         int      `json:"line"`
	Done         bool     `json:"done"`
	Section      string   `json:"section,omitempty"`
	Text         string   `json:"text"`
	ChangedPaths []string `json:"changed_paths,omitempty"`
}
