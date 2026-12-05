package project

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/agent-workbench/agent-workbench/internal/executil"
)

const (
	registryDirName     = "registry"
	projectsFileName    = "projects.json"
	configRootsFileName = "config-roots.json"
	tasksFileName       = "tasks.json"
	gitCommandTimeout   = 5 * time.Second
	maxGitOutputBytes   = 64 << 10 // 64 KiB
)

// Store manages the split personal and work project registries on disk.
type Store struct {
	stateDir    string
	now         func() time.Time
	writeJSONFn func(regDir *os.File, fileName string, v any) error
	syncDirFn   func(regDir *os.File) error
}

// DefaultStateDir returns AGW_STATE_DIR if set, otherwise ~/.local/share/agent-workbench.
func DefaultStateDir() (string, error) {
	if override := strings.TrimSpace(os.Getenv("AGW_STATE_DIR")); override != "" {
		abs, err := filepath.Abs(override)
		if err != nil {
			return "", fmt.Errorf("resolve AGW_STATE_DIR: %w", err)
		}
		return filepath.Clean(abs), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("resolve home directory: %w", err)
	}
	return filepath.Join(home, ".local", "share", "agent-workbench"), nil
}

// NewStore constructs a Store rooted at stateDir.
func NewStore(stateDir string) (*Store, error) {
	if strings.TrimSpace(stateDir) == "" {
		return nil, fmt.Errorf("%w: state directory is required", ErrInvalidInput)
	}
	abs, err := filepath.Abs(stateDir)
	if err != nil {
		return nil, fmt.Errorf("resolve state directory: %w", err)
	}
	return &Store{
		stateDir:    filepath.Clean(abs),
		now:         func() time.Time { return time.Now().UTC() },
		writeJSONFn: WriteJSONAtomicAt,
		syncDirFn:   func(d *os.File) error { return d.Sync() },
	}, nil
}

// StateDir returns the store's root state directory.
func (s *Store) StateDir() string {
	return s.stateDir
}

// WithScopeWriteLock acquires an exclusive write lock for scope and invokes fn with the validated scope directory fd.
func (s *Store) WithScopeWriteLock(scope Scope, fn func(scopeDir *os.File) error) error {
	return s.WithScopeWriteLockFD(scope, func(scopeDir, _ *os.File) error {
		return fn(scopeDir)
	})
}

// WithScopeWriteLockFD acquires an exclusive write lock for scope and invokes fn with the
// validated scope directory fd and the locked .lock file descriptor.
func (s *Store) WithScopeWriteLockFD(scope Scope, fn func(scopeDir, lockFile *os.File) error) error {
	lk, err := lockScope(s.stateDir, scope)
	if err != nil {
		return err
	}
	defer lk.release()
	return fn(lk.scopeDir, lk.lockFile)
}

// WithScopeReadLock acquires a non-mutating shared read lock for scope and invokes fn with the validated scope directory fd.
func (s *Store) WithScopeReadLock(scope Scope, fn func(scopeDir *os.File, exists bool) error) error {
	lk, exists, err := lockScopeReadOnly(s.stateDir, scope)
	if err != nil {
		return err
	}
	if !exists || lk == nil {
		return fn(nil, false)
	}
	defer lk.release()
	return fn(lk.scopeDir, true)
}

// WithBothScopesWriteLock acquires exclusive write locks in canonical order (personal -> work)
// and invokes fn with both validated scope directory fds.
func (s *Store) WithBothScopesWriteLock(fn func(scopeDirs map[Scope]*os.File) error) error {
	locks, unlock, err := lockBothScopes(s.stateDir)
	if err != nil {
		return err
	}
	defer unlock()
	dirs := map[Scope]*os.File{
		ScopePersonal: locks[ScopePersonal].scopeDir,
		ScopeWork:     locks[ScopeWork].scopeDir,
	}
	return fn(dirs)
}

// CheckStateNotInsidePaths verifies none of paths overlaps the Workbench state directory.
func (s *Store) CheckStateNotInsidePaths(paths ...string) error {
	return s.checkStateNotInsidePaths(paths...)
}

// PathsOverlap reports whether a and b are equal or one is nested inside the other.
func PathsOverlap(a, b string) bool {
	return pathsOverlap(a, b)
}

// ResolveGitRepo resolves a candidate repository root using constrained, offline Git flags.
func ResolveGitRepo(path string) (GitResolution, error) {
	if strings.TrimSpace(path) == "" {
		return GitResolution{}, fmt.Errorf("%w: path is required", ErrInvalidInput)
	}
	absPath, err := filepath.Abs(path)
	if err != nil {
		return GitResolution{}, fmt.Errorf("%w: invalid path: %v", ErrInvalidInput, err)
	}
	info, err := os.Stat(absPath)
	if err != nil || !info.IsDir() {
		return GitResolution{}, fmt.Errorf("%w: path must be an existing directory", ErrInvalidInput)
	}
	canonicalPath, err := filepath.EvalSymlinks(absPath)
	if err != nil {
		return GitResolution{}, fmt.Errorf("%w: resolve symlinks: %v", ErrInvalidInput, err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), gitCommandTimeout)
	defer cancel()

	cmd := exec.CommandContext(
		ctx,
		"git",
		"--no-optional-locks",
		"-c", "core.fsmonitor=false",
		"-c", "core.hooksPath=/dev/null",
		"-c", "core.attributesFile=/dev/null",
		"-c", "core.sshCommand=/bin/false",
		"-c", "credential.helper=",
		"rev-parse",
		"--show-toplevel",
		"--git-common-dir",
	)
	cmd.Dir = canonicalPath
	cmd.Env = executil.SanitizedGitEnv()
	executil.ConfigureProcessGroup(cmd, 0)

	stdout := &executil.BoundedBuffer{Limit: maxGitOutputBytes, OnTruncate: cancel}
	stderr := &executil.BoundedBuffer{Limit: maxGitOutputBytes, OnTruncate: cancel}
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	runErr := cmd.Run()
	if stdout.Truncated() {
		return GitResolution{}, fmt.Errorf("%w: git rev-parse output exceeded %d bytes", ErrNotGitRepo, maxGitOutputBytes)
	}
	if stderr.Truncated() {
		return GitResolution{}, fmt.Errorf("%w: git rev-parse stderr exceeded %d bytes", ErrNotGitRepo, maxGitOutputBytes)
	}
	if runErr != nil {
		errText := strings.TrimSpace(stderr.String())
		if errText == "" {
			errText = runErr.Error()
		}
		return GitResolution{}, fmt.Errorf("%w: %s", ErrNotGitRepo, errText)
	}

	lines := strings.Split(strings.TrimSpace(stdout.String()), "\n")
	if len(lines) != 2 {
		return GitResolution{}, fmt.Errorf("%w: unexpected git rev-parse output", ErrNotGitRepo)
	}
	topLevel, err := filepath.EvalSymlinks(strings.TrimSpace(lines[0]))
	if err != nil {
		return GitResolution{}, fmt.Errorf("%w: resolve git toplevel: %v", ErrNotGitRepo, err)
	}
	rawCommon := strings.TrimSpace(lines[1])
	if !filepath.IsAbs(rawCommon) {
		rawCommon = filepath.Join(canonicalPath, rawCommon)
	}
	commonDir, err := filepath.EvalSymlinks(filepath.Clean(rawCommon))
	if err != nil {
		return GitResolution{}, fmt.Errorf("%w: resolve git common dir: %v", ErrNotGitRepo, err)
	}

	if canonicalPath != topLevel {
		return GitResolution{}, fmt.Errorf("%w: got %s, repo root is %s", ErrSubdirectoryNotRoot, canonicalPath, topLevel)
	}
	return GitResolution{
		RepoPath:     topLevel,
		GitCommonDir: commonDir,
	}, nil
}

// AddProject registers a Git repository root in the requested scope using canonical dual-scope locking.
func (s *Store) AddProject(input AddProjectInput) (Project, error) {
	if !ValidScope(input.Scope) {
		return Project{}, fmt.Errorf("%w: invalid scope %q", ErrInvalidInput, input.Scope)
	}
	name := strings.TrimSpace(input.Name)
	if name == "" {
		return Project{}, fmt.Errorf("%w: project name is required", ErrInvalidInput)
	}
	agents, err := normalizeAgents(input.AllowedAgents)
	if err != nil {
		return Project{}, err
	}
	classification, err := ValidateClassification(input.Scope, input.DefaultClassification)
	if err != nil {
		return Project{}, err
	}
	res, err := ResolveGitRepo(input.RepoPath)
	if err != nil {
		return Project{}, err
	}
	if err := s.checkStateNotInsidePaths(res.RepoPath, res.GitCommonDir); err != nil {
		return Project{}, err
	}

	locks, unlock, err := lockBothScopes(s.stateDir)
	if err != nil {
		return Project{}, err
	}
	defer unlock()

	targetReg := locks[input.Scope].regDir
	otherReg := locks[OtherScope(input.Scope)].regDir

	targetStore, err := s.readProjectsAt(targetReg, input.Scope)
	if err != nil {
		return Project{}, err
	}
	otherProjects, err := s.readProjectsAt(otherReg, OtherScope(input.Scope))
	if err != nil {
		return Project{}, err
	}
	otherConfigs, err := s.readConfigRootsAt(otherReg, OtherScope(input.Scope))
	if err != nil {
		return Project{}, err
	}

	if err := checkCrossScopeProjectConflict(otherProjects.Projects, otherConfigs.ConfigRoots, res); err != nil {
		return Project{}, err
	}
	if err := s.checkCrossScopeUsageRootConflict(otherReg, OtherScope(input.Scope), res.RepoPath, res.GitCommonDir); err != nil {
		return Project{}, err
	}
	for _, existing := range targetStore.Projects {
		if existing.RepoPath == res.RepoPath {
			return Project{}, fmt.Errorf("%w: repo_path %s is already registered in %s scope", ErrConflict, res.RepoPath, input.Scope)
		}
	}

	configIDs, err := s.validateConfigRootIDsAt(targetReg, input.Scope, input.ConfigRootIDs)
	if err != nil {
		return Project{}, err
	}

	id, err := NewOpaqueID("proj_")
	if err != nil {
		return Project{}, err
	}
	now := s.now()
	proj := Project{
		SchemaVersion:         SchemaVersion,
		ID:                    id,
		Name:                  name,
		Scope:                 input.Scope,
		RepoPath:              res.RepoPath,
		GitCommonDir:          res.GitCommonDir,
		DefaultClassification: classification,
		PolicyRevision:        1,
		AllowedAgents:         agents,
		ConfigRootIDs:         configIDs,
		RegistrationRevision:  1,
		CreatedAt:             now,
		UpdatedAt:             now,
	}
	targetStore.Projects = append(targetStore.Projects, proj)
	if err := writeJSONAtomicAt(targetReg, projectsFileName, targetStore); err != nil {
		return Project{}, err
	}
	return proj, nil
}

// ListProjects returns registered projects for the specified scopes (both scopes if none specified).
func (s *Store) ListProjects(scopes ...Scope) ([]Project, error) {
	selected, err := NormalizeScopeList(scopes)
	if err != nil {
		return nil, err
	}
	locks, unlock, err := lockSelectedScopesReadOnly(s.stateDir, selected)
	if err != nil {
		return nil, err
	}
	defer unlock()

	var out []Project
	for _, sc := range selected {
		lk := locks[sc]
		if lk == nil {
			continue
		}
		st, err := s.readProjectsAt(lk.regDir, sc)
		if err != nil {
			return nil, err
		}
		out = append(out, st.Projects...)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].ID < out[j].ID
		}
		return out[i].CreatedAt.Before(out[j].CreatedAt)
	})
	return out, nil
}

// GetProject returns a single project by opaque ID from the allowed scopes.
func (s *Store) GetProject(id string, scopes ...Scope) (Project, error) {
	if !IsValidProjectID(id) {
		return Project{}, fmt.Errorf("%w: invalid project id %q", ErrInvalidInput, id)
	}
	selected, err := NormalizeScopeList(scopes)
	if err != nil {
		return Project{}, err
	}
	locks, unlock, err := lockSelectedScopesReadOnly(s.stateDir, selected)
	if err != nil {
		return Project{}, err
	}
	defer unlock()

	for _, sc := range selected {
		lk := locks[sc]
		if lk == nil {
			continue
		}
		st, err := s.readProjectsAt(lk.regDir, sc)
		if err != nil {
			return Project{}, err
		}
		for _, p := range st.Projects {
			if p.ID == id {
				return p, nil
			}
		}
	}
	return Project{}, fmt.Errorf("%w: project %s", ErrNotFound, id)
}

// RebindProject updates an existing project's repo_path using optimistic concurrency (ExpectedRevision).
func (s *Store) RebindProject(input RebindProjectInput) (Project, error) {
	if !IsValidProjectID(input.ID) {
		return Project{}, fmt.Errorf("%w: invalid project id %q", ErrInvalidInput, input.ID)
	}
	if input.ExpectedRevision < 1 {
		return Project{}, fmt.Errorf("%w: expected_revision must be >= 1", ErrInvalidInput)
	}
	res, err := ResolveGitRepo(input.NewRepoPath)
	if err != nil {
		return Project{}, err
	}
	if err := s.checkStateNotInsidePaths(res.RepoPath, res.GitCommonDir); err != nil {
		return Project{}, err
	}

	locks, unlock, err := lockBothScopes(s.stateDir)
	if err != nil {
		return Project{}, err
	}
	defer unlock()

	for _, sc := range AllScopes() {
		targetReg := locks[sc].regDir
		otherReg := locks[OtherScope(sc)].regDir

		targetStore, err := s.readProjectsAt(targetReg, sc)
		if err != nil {
			return Project{}, err
		}
		idx := -1
		for i := range targetStore.Projects {
			if targetStore.Projects[i].ID == input.ID {
				idx = i
				break
			}
		}
		if idx == -1 {
			continue
		}

		proj := targetStore.Projects[idx]
		if proj.RegistrationRevision != input.ExpectedRevision {
			return Project{}, fmt.Errorf("%w: expected revision %d, actual %d", ErrConflict, input.ExpectedRevision, proj.RegistrationRevision)
		}

		otherProjects, err := s.readProjectsAt(otherReg, OtherScope(sc))
		if err != nil {
			return Project{}, err
		}
		otherConfigs, err := s.readConfigRootsAt(otherReg, OtherScope(sc))
		if err != nil {
			return Project{}, err
		}
		if err := checkCrossScopeProjectConflict(otherProjects.Projects, otherConfigs.ConfigRoots, res); err != nil {
			return Project{}, err
		}
		if err := s.checkCrossScopeUsageRootConflict(otherReg, OtherScope(sc), res.RepoPath, res.GitCommonDir); err != nil {
			return Project{}, err
		}
		for i, existing := range targetStore.Projects {
			if i != idx && existing.RepoPath == res.RepoPath {
				return Project{}, fmt.Errorf("%w: repo_path %s is already registered in %s scope", ErrConflict, res.RepoPath, sc)
			}
		}

		proj.RepoPath = res.RepoPath
		proj.GitCommonDir = res.GitCommonDir
		proj.RegistrationRevision++
		proj.UpdatedAt = s.now()
		targetStore.Projects[idx] = proj
		if err := writeJSONAtomicAt(targetReg, projectsFileName, targetStore); err != nil {
			return Project{}, err
		}
		return proj, nil
	}

	return Project{}, fmt.Errorf("%w: project %s", ErrNotFound, input.ID)
}

// AddConfigRoot registers a native agent config directory in the requested scope.
func (s *Store) AddConfigRoot(input AddConfigRootInput) (ConfigRoot, error) {
	if !ValidScope(input.Scope) {
		return ConfigRoot{}, fmt.Errorf("%w: invalid scope %q", ErrInvalidInput, input.Scope)
	}
	if !ValidAgent(input.Tool) {
		return ConfigRoot{}, fmt.Errorf("%w: unsupported tool %q", ErrInvalidInput, input.Tool)
	}
	surface := input.Surface
	if surface == "" {
		surface = SurfaceWSLCLI
	}
	if !ValidSurface(surface) {
		return ConfigRoot{}, fmt.Errorf("%w: unsupported surface %q", ErrInvalidInput, surface)
	}

	logicalPath, expectedResolved, observedResolved, expectedKind, err := resolveConfigRootPaths(input.Path, input.Optional)
	if err != nil {
		return ConfigRoot{}, err
	}
	if err := s.checkStateNotInsidePaths(logicalPath, expectedResolved); err != nil {
		return ConfigRoot{}, err
	}

	locks, unlock, err := lockBothScopes(s.stateDir)
	if err != nil {
		return ConfigRoot{}, err
	}
	defer unlock()

	targetReg := locks[input.Scope].regDir
	otherReg := locks[OtherScope(input.Scope)].regDir

	targetStore, err := s.readConfigRootsAt(targetReg, input.Scope)
	if err != nil {
		return ConfigRoot{}, err
	}
	otherConfigs, err := s.readConfigRootsAt(otherReg, OtherScope(input.Scope))
	if err != nil {
		return ConfigRoot{}, err
	}
	otherProjects, err := s.readProjectsAt(otherReg, OtherScope(input.Scope))
	if err != nil {
		return ConfigRoot{}, err
	}

	for _, existing := range otherConfigs.ConfigRoots {
		if pathsOverlap(existing.ExpectedResolvedPath, expectedResolved) || pathsOverlap(existing.LogicalPath, logicalPath) {
			return ConfigRoot{}, fmt.Errorf("%w: config root %s overlaps %s in %s scope", ErrCrossScopeConflict, expectedResolved, existing.ExpectedResolvedPath, OtherScope(input.Scope))
		}
	}
	for _, existing := range otherProjects.Projects {
		if pathsOverlap(existing.RepoPath, expectedResolved) || pathsOverlap(existing.RepoPath, logicalPath) ||
			pathsOverlap(existing.GitCommonDir, expectedResolved) || pathsOverlap(existing.GitCommonDir, logicalPath) {
			return ConfigRoot{}, fmt.Errorf("%w: config root %s overlaps project %s in %s scope", ErrCrossScopeConflict, expectedResolved, existing.RepoPath, OtherScope(input.Scope))
		}
	}
	if err := s.checkCrossScopeUsageRootConflict(otherReg, OtherScope(input.Scope), expectedResolved, logicalPath); err != nil {
		return ConfigRoot{}, err
	}
	for _, existing := range targetStore.ConfigRoots {
		if existing.Tool == input.Tool && existing.Surface == surface &&
			(existing.ExpectedResolvedPath == expectedResolved || existing.LogicalPath == logicalPath) {
			return ConfigRoot{}, fmt.Errorf("%w: config root (%s, %s, %s) already registered", ErrConflict, input.Tool, surface, logicalPath)
		}
	}

	id, err := NewOpaqueID("cfg_")
	if err != nil {
		return ConfigRoot{}, err
	}
	now := s.now()
	root := ConfigRoot{
		SchemaVersion:        SchemaVersion,
		ID:                   id,
		Tool:                 input.Tool,
		Surface:              surface,
		Scope:                input.Scope,
		LogicalPath:          logicalPath,
		ExpectedResolvedPath: expectedResolved,
		ObservedResolvedPath: observedResolved,
		ExpectedKind:         expectedKind,
		WritePolicy:          "read_only",
		RegistrationRevision: 1,
		ObservedAt:           now,
		IncludeGlobs:         nonNilSlice(input.IncludeGlobs),
		ExcludeGlobs:         nonNilSlice(input.ExcludeGlobs),
		SnapshotExcludeGlobs: nonNilSlice(input.SnapshotExcludeGlobs),
		Optional:             input.Optional,
		CreatedAt:            now,
		UpdatedAt:            now,
	}
	targetStore.ConfigRoots = append(targetStore.ConfigRoots, root)
	if err := writeJSONAtomicAt(targetReg, configRootsFileName, targetStore); err != nil {
		return ConfigRoot{}, err
	}
	return root, nil
}

// ListConfigRoots returns registered config roots for the specified scopes (both scopes if none specified).
func (s *Store) ListConfigRoots(scopes ...Scope) ([]ConfigRoot, error) {
	selected, err := NormalizeScopeList(scopes)
	if err != nil {
		return nil, err
	}
	locks, unlock, err := lockSelectedScopesReadOnly(s.stateDir, selected)
	if err != nil {
		return nil, err
	}
	defer unlock()

	var out []ConfigRoot
	for _, sc := range selected {
		lk := locks[sc]
		if lk == nil {
			continue
		}
		st, err := s.readConfigRootsAt(lk.regDir, sc)
		if err != nil {
			return nil, err
		}
		out = append(out, st.ConfigRoots...)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].ID < out[j].ID
		}
		return out[i].CreatedAt.Before(out[j].CreatedAt)
	})
	return out, nil
}

// ListConfigRootsInScopeLocked reads all config roots in scopeDir for callers already holding the scope lock.
func (s *Store) ListConfigRootsInScopeLocked(scopeDir *os.File, scope Scope) ([]ConfigRoot, error) {
	if !ValidScope(scope) {
		return nil, fmt.Errorf("%w: invalid scope %q", ErrInvalidInput, scope)
	}
	regDir, exists, err := OpenDirAtReadOnly(int(scopeDir.Fd()), registryDirName)
	if err != nil {
		return nil, err
	}
	if !exists {
		return []ConfigRoot{}, nil
	}
	defer regDir.Close()
	st, err := s.readConfigRootsAt(regDir, scope)
	if err != nil {
		return nil, err
	}
	if st.ConfigRoots == nil {
		return []ConfigRoot{}, nil
	}
	return st.ConfigRoots, nil
}

type usageRootRef struct {
	SchemaVersion int    `json:"schema_version"`
	ID            string `json:"id"`
	Scope         Scope  `json:"scope"`
	ResolvedPath  string `json:"resolved_path"`
}

type usageRootStoreRef struct {
	SchemaVersion int            `json:"schema_version"`
	Roots         []usageRootRef `json:"roots"`
}

func (s *Store) checkCrossScopeUsageRootConflict(otherReg *os.File, otherScope Scope, paths ...string) error {
	st, err := ReadJSONFileAt(
		otherReg,
		"usage-roots.json",
		usageRootStoreRef{SchemaVersion: SchemaVersion, Roots: []usageRootRef{}},
		func(u usageRootStoreRef) error {
			if u.SchemaVersion != SchemaVersion {
				return fmt.Errorf("%w: usage-roots schema_version=%d", ErrUnsupportedSchema, u.SchemaVersion)
			}
			for _, r := range u.Roots {
				if r.SchemaVersion != SchemaVersion || !IsValidOpaqueID(r.ID, "use_") || r.ResolvedPath == "" {
					return fmt.Errorf("%w: invalid usage root record", ErrUnsupportedSchema)
				}
				if r.Scope != otherScope {
					return fmt.Errorf("%w: usage root %s scope=%s", ErrCrossScopeConflict, r.ID, r.Scope)
				}
			}
			return nil
		},
	)
	if err != nil {
		return err
	}
	for _, r := range st.Roots {
		for _, p := range paths {
			if p == "" {
				continue
			}
			if pathsOverlap(r.ResolvedPath, p) {
				return fmt.Errorf("%w: path %s overlaps usage root %s in %s scope", ErrCrossScopeConflict, p, r.ResolvedPath, otherScope)
			}
		}
	}
	return nil
}

// ResolveTaskID returns an existing opaque task_<16-hex> mapping or creates a new one for (projectID, externalRef).
func (s *Store) ResolveTaskID(scope Scope, projectID, externalRef string) (TaskMapping, error) {
	if !ValidScope(scope) {
		return TaskMapping{}, fmt.Errorf("%w: invalid scope %q", ErrInvalidInput, scope)
	}
	if !IsValidProjectID(projectID) {
		return TaskMapping{}, fmt.Errorf("%w: invalid project id %q", ErrInvalidInput, projectID)
	}
	ref := strings.TrimSpace(externalRef)
	if ref == "" || strings.ContainsAny(ref, "\r\n\x00") {
		return TaskMapping{}, fmt.Errorf("%w: invalid external task ref", ErrInvalidInput)
	}

	lk, err := lockScope(s.stateDir, scope)
	if err != nil {
		return TaskMapping{}, err
	}
	defer lk.release()

	projStore, err := s.readProjectsAt(lk.regDir, scope)
	if err != nil {
		return TaskMapping{}, err
	}
	foundProject := false
	for _, p := range projStore.Projects {
		if p.ID == projectID {
			foundProject = true
			break
		}
	}
	if !foundProject {
		return TaskMapping{}, fmt.Errorf("%w: project %s in scope %s", ErrNotFound, projectID, scope)
	}

	taskStore, err := s.readTasksAt(lk.regDir)
	if err != nil {
		return TaskMapping{}, err
	}
	for _, t := range taskStore.Tasks {
		if t.ProjectID == projectID && t.ExternalRef == ref {
			return t, nil
		}
	}

	taskID, err := NewOpaqueID("task_")
	if err != nil {
		return TaskMapping{}, err
	}
	mapping := TaskMapping{
		SchemaVersion: SchemaVersion,
		TaskID:        taskID,
		ProjectID:     projectID,
		ExternalRef:   ref,
		CreatedAt:     s.now(),
	}
	taskStore.Tasks = append(taskStore.Tasks, mapping)
	if err := writeJSONAtomicAt(lk.regDir, tasksFileName, taskStore); err != nil {
		return TaskMapping{}, err
	}
	return mapping, nil
}

// GetConfigRootInScopeLocked reads a config root from scopeDir's registry for callers
// already holding the scope lock.
func (s *Store) GetConfigRootInScopeLocked(scopeDir *os.File, scope Scope, rootID string) (ConfigRoot, error) {
	if !IsValidConfigRootID(rootID) {
		return ConfigRoot{}, fmt.Errorf("%w: invalid config root id %q", ErrInvalidInput, rootID)
	}
	regDir, exists, err := OpenDirAtReadOnly(int(scopeDir.Fd()), registryDirName)
	if err != nil {
		return ConfigRoot{}, err
	}
	if !exists {
		return ConfigRoot{}, fmt.Errorf("%w: config root %s", ErrNotFound, rootID)
	}
	defer regDir.Close()
	st, err := s.readConfigRootsAt(regDir, scope)
	if err != nil {
		return ConfigRoot{}, err
	}
	for _, r := range st.ConfigRoots {
		if r.ID == rootID {
			return r, nil
		}
	}
	return ConfigRoot{}, fmt.Errorf("%w: config root %s", ErrNotFound, rootID)
}

// RemoveConfigRootResult reports a removed config root and any projects whose ConfigRootIDs were pruned.
type RemoveConfigRootResult struct {
	Root             ConfigRoot `json:"root"`
	PrunedProjectIDs []string   `json:"pruned_project_ids"`
}

func (s *Store) findProjectOwnerScopeReadOnly(id string) (Scope, bool, error) {
	for _, sc := range AllScopes() {
		var found bool
		err := s.WithScopeReadLock(sc, func(scopeDir *os.File, exists bool) error {
			if !exists || scopeDir == nil {
				return nil
			}
			_, err := s.GetProjectInScopeLocked(scopeDir, sc, id)
			if err == nil {
				found = true
				return nil
			}
			if errors.Is(err, ErrNotFound) {
				return nil
			}
			return err
		})
		if err != nil {
			return "", false, err
		}
		if found {
			return sc, true, nil
		}
	}
	return "", false, nil
}

func (s *Store) findConfigRootOwnerScopeReadOnly(id string) (Scope, bool, error) {
	for _, sc := range AllScopes() {
		var found bool
		err := s.WithScopeReadLock(sc, func(scopeDir *os.File, exists bool) error {
			if !exists || scopeDir == nil {
				return nil
			}
			_, err := s.GetConfigRootInScopeLocked(scopeDir, sc, id)
			if err == nil {
				found = true
				return nil
			}
			if errors.Is(err, ErrNotFound) {
				return nil
			}
			return err
		})
		if err != nil {
			return "", false, err
		}
		if found {
			return sc, true, nil
		}
	}
	return "", false, nil
}

// RemoveProject removes a registered project from projects.json without deleting historical
// checkpoints, handoffs, exports, or task mappings on disk.
func (s *Store) RemoveProject(id string) (Project, error) {
	if !IsValidProjectID(id) {
		return Project{}, fmt.Errorf("%w: invalid project id %q", ErrInvalidInput, id)
	}
	ownerScope, found, err := s.findProjectOwnerScopeReadOnly(id)
	if err != nil {
		return Project{}, err
	}
	if !found {
		return Project{}, fmt.Errorf("%w: project %s", ErrNotFound, id)
	}

	var removed Project
	err = s.WithScopeWriteLock(ownerScope, func(scopeDir *os.File) error {
		regDir, exists, err := OpenDirAtReadOnly(int(scopeDir.Fd()), registryDirName)
		if err != nil {
			return err
		}
		if !exists {
			return fmt.Errorf("%w: project %s", ErrNotFound, id)
		}
		defer regDir.Close()

		st, err := s.readProjectsAt(regDir, ownerScope)
		if err != nil {
			return err
		}
		idx := -1
		for i, p := range st.Projects {
			if p.ID == id {
				idx = i
				removed = p
				break
			}
		}
		if idx < 0 {
			return fmt.Errorf("%w: project %s", ErrNotFound, id)
		}
		updated := make([]Project, 0, len(st.Projects)-1)
		updated = append(updated, st.Projects[:idx]...)
		updated = append(updated, st.Projects[idx+1:]...)
		st.Projects = updated
		return s.writeJSONFn(regDir, projectsFileName, st)
	})
	if err != nil {
		return Project{}, err
	}
	return removed, nil
}

// RemoveConfigRoot durably prunes references from projects.json before removing the config root
// from config-roots.json, preserving historical snapshots and restore previews on disk.
func (s *Store) RemoveConfigRoot(id string) (RemoveConfigRootResult, error) {
	if !IsValidConfigRootID(id) {
		return RemoveConfigRootResult{}, fmt.Errorf("%w: invalid config root id %q", ErrInvalidInput, id)
	}
	ownerScope, found, err := s.findConfigRootOwnerScopeReadOnly(id)
	if err != nil {
		return RemoveConfigRootResult{}, err
	}
	if !found {
		return RemoveConfigRootResult{}, fmt.Errorf("%w: config root %s", ErrNotFound, id)
	}

	res := RemoveConfigRootResult{PrunedProjectIDs: []string{}}
	err = s.WithScopeWriteLock(ownerScope, func(scopeDir *os.File) error {
		regDir, exists, err := OpenDirAtReadOnly(int(scopeDir.Fd()), registryDirName)
		if err != nil {
			return err
		}
		if !exists {
			return fmt.Errorf("%w: config root %s", ErrNotFound, id)
		}
		defer regDir.Close()

		cfgStore, err := s.readConfigRootsAt(regDir, ownerScope)
		if err != nil {
			return err
		}
		cfgIdx := -1
		for i, r := range cfgStore.ConfigRoots {
			if r.ID == id {
				cfgIdx = i
				res.Root = r
				break
			}
		}
		if cfgIdx < 0 {
			return fmt.Errorf("%w: config root %s", ErrNotFound, id)
		}

		projStore, err := s.readProjectsAt(regDir, ownerScope)
		if err != nil {
			return err
		}
		now := s.now()
		projectsChanged := false
		for i := range projStore.Projects {
			p := &projStore.Projects[i]
			if len(p.ConfigRootIDs) == 0 {
				continue
			}
			filtered := make([]string, 0, len(p.ConfigRootIDs))
			pruned := false
			for _, cid := range p.ConfigRootIDs {
				if cid == id {
					pruned = true
					continue
				}
				filtered = append(filtered, cid)
			}
			if pruned {
				p.ConfigRootIDs = filtered
				p.RegistrationRevision++
				p.UpdatedAt = now
				projectsChanged = true
				res.PrunedProjectIDs = append(res.PrunedProjectIDs, p.ID)
			}
		}

		if projectsChanged {
			if err := s.writeJSONFn(regDir, projectsFileName, projStore); err != nil {
				return err
			}
		}
		// Enforce a durable registry-directory sync before deleting the root, even on a retry
		// where a prior rename already pruned projects.json but its dir sync failed.
		if err := s.syncDirFn(regDir); err != nil {
			return fmt.Errorf("%w: sync registry after project prune: %v", ErrDurabilityUncertain, err)
		}

		updatedRoots := make([]ConfigRoot, 0, len(cfgStore.ConfigRoots)-1)
		updatedRoots = append(updatedRoots, cfgStore.ConfigRoots[:cfgIdx]...)
		updatedRoots = append(updatedRoots, cfgStore.ConfigRoots[cfgIdx+1:]...)
		cfgStore.ConfigRoots = updatedRoots
		if err := s.writeJSONFn(regDir, configRootsFileName, cfgStore); err != nil {
			if projectsChanged && !errors.Is(err, ErrDurabilityUncertain) {
				return fmt.Errorf("%w: pruned %d project link(s) from %s, but removing config root %s failed (root remains registered; retry is safe): %w",
					ErrPartialCompletion, len(res.PrunedProjectIDs), projectsFileName, id, err)
			}
			return err
		}
		return nil
	})
	if err != nil {
		if errors.Is(err, ErrPartialCompletion) {
			return res, err
		}
		return RemoveConfigRootResult{}, err
	}
	return res, nil
}

// GetProjectInScopeLocked reads a project from scopeDir's registry for callers already
// holding the scope lock (via WithScopeWriteLock).
func (s *Store) GetProjectInScopeLocked(scopeDir *os.File, scope Scope, projectID string) (Project, error) {
	if !IsValidProjectID(projectID) {
		return Project{}, fmt.Errorf("%w: invalid project id %q", ErrInvalidInput, projectID)
	}
	regDir, exists, err := OpenDirAtReadOnly(int(scopeDir.Fd()), registryDirName)
	if err != nil {
		return Project{}, err
	}
	if !exists {
		return Project{}, fmt.Errorf("%w: project %s", ErrNotFound, projectID)
	}
	defer regDir.Close()
	st, err := s.readProjectsAt(regDir, scope)
	if err != nil {
		return Project{}, err
	}
	for _, p := range st.Projects {
		if p.ID == projectID {
			return p, nil
		}
	}
	return Project{}, fmt.Errorf("%w: project %s", ErrNotFound, projectID)
}

// GetTaskInScopeLocked reads a TaskMapping from scopeDir's registry for callers already
// holding the scope lock (never reacquiring the lock).
func (s *Store) GetTaskInScopeLocked(scopeDir *os.File, projectID, taskID string) (TaskMapping, error) {
	if !IsValidProjectID(projectID) {
		return TaskMapping{}, fmt.Errorf("%w: invalid project id %q", ErrInvalidInput, projectID)
	}
	if !IsValidTaskID(taskID) {
		return TaskMapping{}, fmt.Errorf("%w: invalid task id %q", ErrInvalidInput, taskID)
	}
	regDir, exists, err := OpenDirAtReadOnly(int(scopeDir.Fd()), registryDirName)
	if err != nil {
		return TaskMapping{}, err
	}
	if !exists {
		return TaskMapping{}, fmt.Errorf("%w: task %s", ErrNotFound, taskID)
	}
	defer regDir.Close()
	ts, err := s.readTasksAt(regDir)
	if err != nil {
		return TaskMapping{}, err
	}
	for _, t := range ts.Tasks {
		if t.ProjectID == projectID && t.TaskID == taskID {
			return t, nil
		}
	}
	return TaskMapping{}, fmt.Errorf("%w: task %s", ErrNotFound, taskID)
}

// ListProjectsInScopeLocked reads all projects in scopeDir for callers already holding the scope lock.
func (s *Store) ListProjectsInScopeLocked(scopeDir *os.File, scope Scope) ([]Project, error) {
	if !ValidScope(scope) {
		return nil, fmt.Errorf("%w: invalid scope %q", ErrInvalidInput, scope)
	}
	regDir, exists, err := OpenDirAtReadOnly(int(scopeDir.Fd()), registryDirName)
	if err != nil {
		return nil, err
	}
	if !exists {
		return []Project{}, nil
	}
	defer regDir.Close()
	st, err := s.readProjectsAt(regDir, scope)
	if err != nil {
		return nil, err
	}
	if st.Projects == nil {
		return []Project{}, nil
	}
	return st.Projects, nil
}

// ListTasksInScopeLocked reads tasks in scopeDir (optionally filtered by projectID)
// for callers already holding the scope lock.
func (s *Store) ListTasksInScopeLocked(scopeDir *os.File, projectID string) ([]TaskMapping, error) {
	if projectID != "" && !IsValidProjectID(projectID) {
		return nil, fmt.Errorf("%w: invalid project id %q", ErrInvalidInput, projectID)
	}
	regDir, exists, err := OpenDirAtReadOnly(int(scopeDir.Fd()), registryDirName)
	if err != nil {
		return nil, err
	}
	if !exists {
		return []TaskMapping{}, nil
	}
	defer regDir.Close()
	ts, err := s.readTasksAt(regDir)
	if err != nil {
		return nil, err
	}
	out := make([]TaskMapping, 0, len(ts.Tasks))
	for _, t := range ts.Tasks {
		if projectID != "" && t.ProjectID != projectID {
			continue
		}
		out = append(out, t)
	}
	return out, nil
}

// RaiseTaskClassificationLocked merges the proposed floor with the current mapping.
// The caller holds the scope write lock and includes historical handoffs in the
// proposed floor on the first publication after upgrading.
func (s *Store) RaiseTaskClassificationLocked(scopeDir *os.File, scope Scope, projectID, taskID, class string) (TaskMapping, error) {
	norm, err := ValidateClassification(scope, class)
	if err != nil {
		return TaskMapping{}, err
	}
	reg, exists, err := OpenDirAtReadOnly(int(scopeDir.Fd()), registryDirName)
	if err != nil {
		return TaskMapping{}, err
	}
	if !exists {
		return TaskMapping{}, ErrNotFound
	}
	defer reg.Close()
	tasks, err := s.readTasksAt(reg)
	if err != nil {
		return TaskMapping{}, err
	}
	for i := range tasks.Tasks {
		t := &tasks.Tasks[i]
		if t.ProjectID != projectID || t.TaskID != taskID {
			continue
		}
		if ClassificationRank(norm) > ClassificationRank(t.Classification) {
			t.Classification = norm
		} else if t.ClassificationHistoryChecked {
			return *t, nil
		}
		t.ClassificationHistoryChecked = true
		if err := writeJSONAtomicAt(reg, tasksFileName, tasks); err != nil {
			return TaskMapping{}, err
		}
		return *t, nil
	}
	return TaskMapping{}, fmt.Errorf("%w: task %s", ErrNotFound, taskID)
}

// InspectScopeReadOnly performs non-mutating permission, schema, and registered-root health checks for doctor.
func (s *Store) InspectScopeReadOnly(scope Scope) (ScopeInspection, error) {
	if !ValidScope(scope) {
		return ScopeInspection{}, fmt.Errorf("%w: invalid scope %q", ErrInvalidInput, scope)
	}
	lk, exists, err := lockScopeReadOnly(s.stateDir, scope)
	if err != nil {
		return ScopeInspection{}, err
	}
	if !exists {
		return ScopeInspection{Scope: scope, Exists: false}, nil
	}
	defer lk.release()

	projs, err := s.readProjectsAt(lk.regDir, scope)
	if err != nil {
		return ScopeInspection{}, err
	}
	cfgs, err := s.readConfigRootsAt(lk.regDir, scope)
	if err != nil {
		return ScopeInspection{}, err
	}
	tasks, err := s.readTasksAt(lk.regDir)
	if err != nil {
		return ScopeInspection{}, err
	}
	usageRoots, err := s.readUsageRootsAt(lk.regDir, scope)
	if err != nil {
		return ScopeInspection{}, err
	}

	var unhealthy []string
	for _, p := range projs.Projects {
		res, err := ResolveGitRepo(p.RepoPath)
		if err != nil {
			unhealthy = append(unhealthy, fmt.Sprintf("project %s (%s): %v", p.ID, p.RepoPath, err))
			continue
		}
		if res.RepoPath != p.RepoPath || res.GitCommonDir != p.GitCommonDir {
			unhealthy = append(unhealthy, fmt.Sprintf("project %s (%s): repository identity drifted", p.ID, p.RepoPath))
		}
	}
	for _, c := range cfgs.ConfigRoots {
		if c.Optional {
			if _, lerr := os.Lstat(c.LogicalPath); errors.Is(lerr, os.ErrNotExist) {
				continue
			}
		}
		_, resolved, _, observedKind, err := resolveConfigRootPaths(c.LogicalPath, false)
		if err != nil {
			unhealthy = append(unhealthy, fmt.Sprintf("config_root %s (%s): %v", c.ID, c.LogicalPath, err))
			continue
		}
		if observedKind != c.ExpectedKind {
			unhealthy = append(unhealthy, fmt.Sprintf("config_root %s (%s): kind drifted (expected %s, got %s)", c.ID, c.LogicalPath, c.ExpectedKind, observedKind))
			continue
		}
		if resolved != c.ExpectedResolvedPath {
			unhealthy = append(unhealthy, fmt.Sprintf("config_root %s (%s): resolved target drifted (expected %s, got %s)", c.ID, c.LogicalPath, c.ExpectedResolvedPath, resolved))
		}
	}
	for _, u := range usageRoots.Roots {
		if u.Disabled {
			continue
		}
		dirF, err := OpenAbsDirChainNoFollow(u.ResolvedPath)
		if err != nil {
			unhealthy = append(unhealthy, fmt.Sprintf("usage_root %s (%s): %v", u.ID, u.ResolvedPath, err))
			continue
		}
		_ = dirF.Close()
	}

	return ScopeInspection{
		Scope:          scope,
		Exists:         true,
		Projects:       len(projs.Projects),
		ConfigRoots:    len(cfgs.ConfigRoots),
		Tasks:          len(tasks.Tasks),
		UsageRoots:     len(usageRoots.Roots),
		UnhealthyRoots: unhealthy,
	}, nil
}

type usageRootRecord struct {
	SchemaVersion int    `json:"schema_version"`
	ID            string `json:"id"`
	Scope         Scope  `json:"scope"`
	Tool          string `json:"tool"`
	ResolvedPath  string `json:"resolved_path"`
	Disabled      bool   `json:"disabled,omitempty"`
}

type usageRootStoreRecord struct {
	SchemaVersion int               `json:"schema_version"`
	Roots         []usageRootRecord `json:"roots"`
}

func isValidUsageTool(tool string) bool {
	switch tool {
	case "claude-code", "codex-cli", "kiro-cli", "agy-cli", "generic-jsonl":
		return true
	default:
		return false
	}
}

func (s *Store) readUsageRootsAt(regDir *os.File, scope Scope) (usageRootStoreRecord, error) {
	return readJSONFileAt(regDir, "usage-roots.json", usageRootStoreRecord{
		SchemaVersion: SchemaVersion,
		Roots:         []usageRootRecord{},
	}, func(st usageRootStoreRecord) error {
		seen := make(map[string]bool, len(st.Roots))
		for i, r := range st.Roots {
			if r.SchemaVersion != SchemaVersion {
				return fmt.Errorf("%w: usage_root[%d] schema_version=%d", ErrUnsupportedSchema, i, r.SchemaVersion)
			}
			if !IsValidOpaqueID(r.ID, "use_") {
				return fmt.Errorf("%w: usage_root[%d] invalid id %q", ErrUnsupportedSchema, i, r.ID)
			}
			if seen[r.ID] {
				return fmt.Errorf("%w: duplicate usage_root id %q", ErrUnsupportedSchema, r.ID)
			}
			seen[r.ID] = true
			if r.Scope != scope {
				return fmt.Errorf("%w: usage_root %s scope=%q in %s store", ErrUnsupportedSchema, r.ID, r.Scope, scope)
			}
			if !isValidUsageTool(r.Tool) {
				return fmt.Errorf("%w: usage_root %s invalid tool %q", ErrUnsupportedSchema, r.ID, r.Tool)
			}
			if !filepath.IsAbs(r.ResolvedPath) {
				return fmt.Errorf("%w: usage_root %s resolved_path %q must be absolute", ErrUnsupportedSchema, r.ID, r.ResolvedPath)
			}
		}
		return nil
	})
}

func (s *Store) readProjectsAt(regDir *os.File, scope Scope) (ProjectStore, error) {
	return readJSONFileAt(regDir, projectsFileName, ProjectStore{
		SchemaVersion: SchemaVersion,
		Projects:      []Project{},
	}, func(st ProjectStore) error {
		for i, p := range st.Projects {
			if p.SchemaVersion != SchemaVersion {
				return fmt.Errorf("%w: project[%d] schema_version=%d", ErrUnsupportedSchema, i, p.SchemaVersion)
			}
			if p.Scope != scope {
				return fmt.Errorf("%w: project[%d] scope=%q inside %s store", ErrCrossScopeConflict, i, p.Scope, scope)
			}
		}
		return nil
	})
}

func (s *Store) readConfigRootsAt(regDir *os.File, scope Scope) (ConfigRootStore, error) {
	return readJSONFileAt(regDir, configRootsFileName, ConfigRootStore{
		SchemaVersion: SchemaVersion,
		ConfigRoots:   []ConfigRoot{},
	}, func(st ConfigRootStore) error {
		for i, c := range st.ConfigRoots {
			if c.SchemaVersion != SchemaVersion {
				return fmt.Errorf("%w: config_root[%d] schema_version=%d", ErrUnsupportedSchema, i, c.SchemaVersion)
			}
			if c.Scope != scope {
				return fmt.Errorf("%w: config_root[%d] scope=%q inside %s store", ErrCrossScopeConflict, i, c.Scope, scope)
			}
		}
		return nil
	})
}

func (s *Store) readTasksAt(regDir *os.File) (TaskStore, error) {
	return readJSONFileAt(regDir, tasksFileName, TaskStore{
		SchemaVersion: SchemaVersion,
		Tasks:         []TaskMapping{},
	}, func(st TaskStore) error {
		for i, t := range st.Tasks {
			if t.SchemaVersion != SchemaVersion {
				return fmt.Errorf("%w: task[%d] schema_version=%d", ErrUnsupportedSchema, i, t.SchemaVersion)
			}
			if t.Classification != "" && ClassificationRank(t.Classification) == 0 {
				return fmt.Errorf("%w: task[%d] classification %q", ErrUnsupportedSchema, i, t.Classification)
			}
			if t.ClassificationHistoryChecked && strings.TrimSpace(t.Classification) == "" {
				return fmt.Errorf("%w: task[%d] marked classification_history_checked with empty classification", ErrUnsupportedSchema, i)
			}
		}
		return nil
	})
}

func (s *Store) validateConfigRootIDsAt(regDir *os.File, scope Scope, ids []string) ([]string, error) {
	if len(ids) == 0 {
		return []string{}, nil
	}
	cfgStore, err := s.readConfigRootsAt(regDir, scope)
	if err != nil {
		return nil, err
	}
	known := make(map[string]struct{}, len(cfgStore.ConfigRoots))
	for _, cr := range cfgStore.ConfigRoots {
		known[cr.ID] = struct{}{}
	}
	out := make([]string, 0, len(ids))
	for _, id := range ids {
		trimmed := strings.TrimSpace(id)
		if !IsValidConfigRootID(trimmed) {
			return nil, fmt.Errorf("%w: invalid config_root_id %q", ErrInvalidInput, id)
		}
		if _, ok := known[trimmed]; !ok {
			return nil, fmt.Errorf("%w: config_root_id %s not found in %s scope", ErrNotFound, trimmed, scope)
		}
		if !slices.Contains(out, trimmed) {
			out = append(out, trimmed)
		}
	}
	return out, nil
}

func (s *Store) checkStateNotInsidePaths(paths ...string) error {
	stateResolved := resolveExistingOrClean(s.stateDir)
	for _, p := range paths {
		if p == "" {
			continue
		}
		if pathsOverlap(stateResolved, p) {
			return fmt.Errorf("%w: state=%s path=%s", ErrStateInsideRepo, stateResolved, p)
		}
	}
	return nil
}

func checkCrossScopeProjectConflict(otherProjects []Project, otherConfigs []ConfigRoot, res GitResolution) error {
	for _, p := range otherProjects {
		if pathsOverlap(p.GitCommonDir, res.GitCommonDir) {
			return fmt.Errorf("%w: git_common_dir %s overlaps %s in %s scope", ErrCrossScopeConflict, res.GitCommonDir, p.GitCommonDir, p.Scope)
		}
		if pathsOverlap(p.RepoPath, res.RepoPath) {
			return fmt.Errorf("%w: repo_path %s overlaps %s in %s scope", ErrCrossScopeConflict, res.RepoPath, p.RepoPath, p.Scope)
		}
		if pathsOverlap(p.GitCommonDir, res.RepoPath) {
			return fmt.Errorf("%w: repo_path %s overlaps git_common_dir %s in %s scope", ErrCrossScopeConflict, res.RepoPath, p.GitCommonDir, p.Scope)
		}
		if pathsOverlap(p.RepoPath, res.GitCommonDir) {
			return fmt.Errorf("%w: git_common_dir %s overlaps repo_path %s in %s scope", ErrCrossScopeConflict, res.GitCommonDir, p.RepoPath, p.Scope)
		}
	}
	for _, c := range otherConfigs {
		if pathsOverlap(c.ExpectedResolvedPath, res.RepoPath) || pathsOverlap(c.LogicalPath, res.RepoPath) ||
			pathsOverlap(c.ExpectedResolvedPath, res.GitCommonDir) || pathsOverlap(c.LogicalPath, res.GitCommonDir) {
			return fmt.Errorf("%w: repo_path %s overlaps config root %s in %s scope", ErrCrossScopeConflict, res.RepoPath, c.ExpectedResolvedPath, c.Scope)
		}
	}
	return nil
}

func normalizeAgents(agents []string) ([]string, error) {
	if len(agents) == 0 {
		return nil, fmt.Errorf("%w: at least one allowed agent is required", ErrInvalidInput)
	}
	out := make([]string, 0, len(agents))
	for _, a := range agents {
		trimmed := strings.TrimSpace(a)
		if !ValidAgent(trimmed) {
			return nil, fmt.Errorf("%w: unsupported agent %q", ErrInvalidInput, a)
		}
		if !slices.Contains(out, trimmed) {
			out = append(out, trimmed)
		}
	}
	return out, nil
}

func nonNilSlice(in []string) []string {
	if len(in) == 0 {
		return []string{}
	}
	out := make([]string, len(in))
	copy(out, in)
	return out
}

// NormalizeScopeList validates scopes and returns them in canonical lock order (personal before work).
func NormalizeScopeList(scopes []Scope) ([]Scope, error) {
	if len(scopes) == 0 {
		return AllScopes(), nil
	}
	var hasPersonal, hasWork bool
	for _, sc := range scopes {
		if !ValidScope(sc) {
			return nil, fmt.Errorf("%w: invalid scope %q", ErrInvalidInput, sc)
		}
		if sc == ScopePersonal {
			hasPersonal = true
		} else {
			hasWork = true
		}
	}
	var out []Scope
	if hasPersonal {
		out = append(out, ScopePersonal)
	}
	if hasWork {
		out = append(out, ScopeWork)
	}
	return out, nil
}

func resolveConfigRootPaths(path string, optional bool) (logicalPath, expectedResolved string, observedResolved *string, expectedKind string, err error) {
	if strings.TrimSpace(path) == "" {
		return "", "", nil, "", fmt.Errorf("%w: config root path is required", ErrInvalidInput)
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", "", nil, "", fmt.Errorf("%w: invalid path: %v", ErrInvalidInput, err)
	}
	abs = filepath.Clean(abs)

	linfo, err := os.Lstat(abs)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) && optional {
			resolved := resolveExistingOrClean(abs)
			return abs, resolved, nil, "directory", nil
		}
		return "", "", nil, "", fmt.Errorf("%w: stat config root path %s: %v", ErrInvalidInput, abs, err)
	}

	switch {
	case linfo.Mode()&os.ModeSymlink != 0:
		expectedKind = "symlink"
	case linfo.IsDir():
		expectedKind = "directory"
	case linfo.Mode().IsRegular():
		expectedKind = "regular_file"
	default:
		return "", "", nil, "", fmt.Errorf("%w: unsupported config root file type", ErrInvalidInput)
	}

	resolved, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return "", "", nil, "", fmt.Errorf("%w: resolve symlinks for %s: %v", ErrInvalidInput, abs, err)
	}
	tinfo, err := os.Stat(resolved)
	if err != nil {
		return "", "", nil, "", fmt.Errorf("%w: stat resolved config root %s: %v", ErrInvalidInput, resolved, err)
	}
	if !tinfo.IsDir() && !tinfo.Mode().IsRegular() {
		return "", "", nil, "", fmt.Errorf("%w: resolved config root %s must be a regular file or directory", ErrInvalidInput, resolved)
	}
	return abs, resolved, &resolved, expectedKind, nil
}

func resolveExistingOrClean(p string) string {
	clean := filepath.Clean(p)
	if resolved, err := filepath.EvalSymlinks(clean); err == nil {
		return resolved
	}
	var tail []string
	cur := clean
	for {
		parent := filepath.Dir(cur)
		if parent == cur {
			return clean
		}
		tail = append(tail, filepath.Base(cur))
		if resolved, err := filepath.EvalSymlinks(parent); err == nil {
			parts := make([]string, 0, len(tail)+1)
			parts = append(parts, resolved)
			for i := len(tail) - 1; i >= 0; i-- {
				parts = append(parts, tail[i])
			}
			return filepath.Join(parts...)
		}
		cur = parent
	}
}

func pathsOverlap(a, b string) bool {
	ca := filepath.Clean(a)
	cb := filepath.Clean(b)
	return ca == cb || isSubpath(ca, cb) || isSubpath(cb, ca)
}

func isSubpath(child, parent string) bool {
	rel, err := filepath.Rel(parent, child)
	if err != nil {
		return false
	}
	return rel != "." && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}
