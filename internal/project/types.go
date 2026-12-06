package project

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

const (
	// SchemaVersion is the only supported on-disk schema version for Phase 1 stores.
	SchemaVersion = 1
)

// Scope isolates personal and work state on disk and in APIs.
type Scope string

const (
	ScopePersonal Scope = "personal"
	ScopeWork     Scope = "work"
)

// Surface identifies where a native agent configuration root lives.
type Surface string

const (
	SurfaceWSLCLI         Surface = "wsl_cli"
	SurfaceWindowsDesktop Surface = "windows_desktop"
	SurfaceProjectLocal   Surface = "project_local"
)

var (
	// ErrUnsupportedSchema indicates an on-disk store or record has an unknown schema_version.
	ErrUnsupportedSchema = errors.New("unsupported schema version")
	// ErrInvalidInput indicates malformed caller arguments or validation failure.
	ErrInvalidInput = errors.New("invalid input")
	// ErrNotFound indicates the requested project or config root does not exist.
	ErrNotFound = errors.New("not found")
	// ErrConflict indicates a duplicate entry or optimistic-concurrency revision mismatch.
	ErrConflict = errors.New("conflict")
	// ErrCrossScopeConflict indicates a repository or config root would cross the personal/work boundary.
	ErrCrossScopeConflict = errors.New("cross-scope boundary conflict")
	// ErrNotGitRepo indicates the target path is not inside a Git working tree.
	ErrNotGitRepo = errors.New("not a git repository")
	// ErrSubdirectoryNotRoot indicates the path is a subdirectory of a Git repo rather than its top-level root.
	ErrSubdirectoryNotRoot = errors.New("path is a subdirectory, not the git repository root")
	// ErrStateInsideRepo indicates the agent-workbench state directory overlaps with a registered repository or config root.
	ErrStateInsideRepo = errors.New("state directory must not overlap repository or config root")
	// ErrInsecurePermissions indicates an on-disk state directory or file has permissive permissions or is a symlink.
	ErrInsecurePermissions = errors.New("insecure state directory or file permissions")
	// ErrDurabilityUncertain indicates an atomic rename succeeded but parent directory fsync failed.
	ErrDurabilityUncertain = errors.New("rename completed but directory sync failed")
	// ErrPartialCompletion indicates an earlier durable step committed before a later step failed.
	ErrPartialCompletion = errors.New("partial completion")
)

var allowedAgents = []string{
	"kiro-cli",
	"kiro-ide",
	"claude-code",
	"codex-cli",
	"codex-web",
	"agy-cli",
	"agy-desktop",
}

// ValidScope reports whether s is a supported scope.
func ValidScope(s Scope) bool {
	return s == ScopePersonal || s == ScopeWork
}

// AllScopes returns scopes in canonical lock acquisition order (personal before work).
func AllScopes() []Scope {
	return []Scope{ScopePersonal, ScopeWork}
}

// OtherScope returns the opposite scope.
func OtherScope(s Scope) Scope {
	if s == ScopePersonal {
		return ScopeWork
	}
	return ScopePersonal
}

// ValidSurface reports whether s is a supported config-root surface.
func ValidSurface(s Surface) bool {
	return s == SurfaceWSLCLI || s == SurfaceWindowsDesktop || s == SurfaceProjectLocal
}

// ValidAgent reports whether agent is in the supported surface-qualified agent allowlist.
func ValidAgent(agent string) bool {
	return slices.Contains(allowedAgents, agent)
}

// AllowedAgents returns a copy of the supported agent identifiers.
func AllowedAgents() []string {
	out := make([]string, len(allowedAgents))
	copy(out, allowedAgents)
	return out
}

// ValidateClassification validates and normalizes a project's default_classification for its scope.
func ValidateClassification(scope Scope, classification string) (string, error) {
	if !ValidScope(scope) {
		return "", fmt.Errorf("%w: invalid scope %q", ErrInvalidInput, scope)
	}
	c := strings.TrimSpace(classification)
	if c == "" {
		if scope == ScopePersonal {
			return "personal", nil
		}
		return "internal", nil
	}
	switch c {
	case "personal":
		if scope == ScopeWork {
			return "", fmt.Errorf("%w: classification %q cannot be used in work scope", ErrInvalidInput, c)
		}
		return c, nil
	case "internal", "general_development":
		if scope == ScopePersonal {
			return "", fmt.Errorf("%w: classification %q cannot be used in personal scope", ErrInvalidInput, c)
		}
		return c, nil
	case "sensitive":
		return c, nil
	default:
		return "", fmt.Errorf("%w: unsupported classification %q", ErrInvalidInput, c)
	}
}

// ClassificationRank orders classifications from least to most restrictive (0 when unsupported).
func ClassificationRank(c string) int {
	switch c {
	case "personal":
		return 1
	case "general_development":
		return 2
	case "internal":
		return 3
	case "sensitive":
		return 4
	default:
		return 0
	}
}

// IsValidProjectID reports whether id matches proj_<16 lowercase hex chars>.
func IsValidProjectID(id string) bool {
	return IsValidOpaqueID(id, "proj_")
}

// IsValidConfigRootID reports whether id matches cfg_<16 lowercase hex chars>.
func IsValidConfigRootID(id string) bool {
	return IsValidOpaqueID(id, "cfg_")
}

// IsValidTaskID reports whether id matches task_<16 lowercase hex chars>.
func IsValidTaskID(id string) bool {
	return IsValidOpaqueID(id, "task_")
}

// IsValidOpaqueID reports whether id matches <prefix><16 lowercase hex chars>.
func IsValidOpaqueID(id, prefix string) bool {
	if !strings.HasPrefix(id, prefix) {
		return false
	}
	rest := strings.TrimPrefix(id, prefix)
	if len(rest) != 16 {
		return false
	}
	for i := 0; i < len(rest); i++ {
		c := rest[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

// NewOpaqueID generates an opaque <prefix><16 lowercase hex chars> identifier.
func NewOpaqueID(prefix string) (string, error) {
	var raw [8]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("generate id: %w", err)
	}
	return prefix + hex.EncodeToString(raw[:]), nil
}

// Project represents a registered local Git repository root.
type Project struct {
	SchemaVersion         int       `json:"schema_version"`
	ID                    string    `json:"id"`
	Name                  string    `json:"name"`
	Scope                 Scope     `json:"scope"`
	RepoPath              string    `json:"repo_path"`
	GitCommonDir          string    `json:"git_common_dir"`
	DefaultClassification string    `json:"default_classification"`
	PolicyRevision        int       `json:"policy_revision"`
	AllowedAgents         []string  `json:"allowed_agents"`
	ConfigRootIDs         []string  `json:"config_root_ids"`
	RegistrationRevision  int       `json:"registration_revision"`
	CreatedAt             time.Time `json:"created_at"`
	UpdatedAt             time.Time `json:"updated_at"`
}

// ProjectStore is the on-disk envelope for registry/projects.json.
type ProjectStore struct {
	SchemaVersion int       `json:"schema_version"`
	Projects      []Project `json:"projects"`
}

// ConfigRoot represents a registered native agent configuration directory.
type ConfigRoot struct {
	SchemaVersion        int       `json:"schema_version"`
	ID                   string    `json:"id"`
	Tool                 string    `json:"tool"`
	Surface              Surface   `json:"surface"`
	Scope                Scope     `json:"scope"`
	LogicalPath          string    `json:"logical_path"`
	ExpectedResolvedPath string    `json:"expected_resolved_path"`
	ObservedResolvedPath *string   `json:"observed_resolved_path,omitempty"`
	ExpectedKind         string    `json:"expected_kind"`
	WritePolicy          string    `json:"write_policy"`
	RegistrationRevision int       `json:"registration_revision"`
	ObservedAt           time.Time `json:"observed_at"`
	IncludeGlobs         []string  `json:"include_globs"`
	ExcludeGlobs         []string  `json:"exclude_globs"`
	SnapshotExcludeGlobs []string  `json:"snapshot_exclude_globs"`
	Optional             bool      `json:"optional"`
	CreatedAt            time.Time `json:"created_at"`
	UpdatedAt            time.Time `json:"updated_at"`
}

// ConfigRootStore is the on-disk envelope for registry/config-roots.json.
type ConfigRootStore struct {
	SchemaVersion int          `json:"schema_version"`
	ConfigRoots   []ConfigRoot `json:"config_roots"`
}

// TaskMapping maps an opaque task_<16-hex> identifier to a project and external reference.
type TaskMapping struct {
	SchemaVersion int    `json:"schema_version"`
	TaskID        string `json:"task_id"`
	ProjectID     string `json:"project_id"`
	ExternalRef   string `json:"external_ref"`
	// Classification is the persisted, monotonically non-decreasing task classification floor.
	Classification               string    `json:"classification,omitempty"`
	ClassificationHistoryChecked bool      `json:"classification_history_checked,omitempty"`
	CreatedAt                    time.Time `json:"created_at"`
}

// TaskStore is the on-disk envelope for registry/tasks.json.
type TaskStore struct {
	SchemaVersion int           `json:"schema_version"`
	Tasks         []TaskMapping `json:"tasks"`
}

// AddProjectInput defines parameters for registering a project via the CLI.
type AddProjectInput struct {
	Scope                 Scope
	Name                  string
	RepoPath              string
	AllowedAgents         []string
	ConfigRootIDs         []string
	DefaultClassification string
}

// RebindProjectInput defines parameters for updating a registered project's repo_path.
type RebindProjectInput struct {
	ID               string
	NewRepoPath      string
	ExpectedRevision int
}

// AddConfigRootInput defines parameters for registering an agent config root.
type AddConfigRootInput struct {
	Scope                Scope
	Tool                 string
	Surface              Surface
	Path                 string
	IncludeGlobs         []string
	ExcludeGlobs         []string
	SnapshotExcludeGlobs []string
	Optional             bool
}

// GitResolution holds the canonicalized Git root and common dir paths.
type GitResolution struct {
	RepoPath     string
	GitCommonDir string
}

// ScopeInspection summarizes read-only doctor checks for one scope.
type ScopeInspection struct {
	Scope          Scope
	Exists         bool
	Projects       int
	ConfigRoots    int
	Tasks          int
	UsageRoots     int
	UnhealthyRoots []string
}
