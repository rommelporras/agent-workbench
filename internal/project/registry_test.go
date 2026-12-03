package project

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

func initGitRepo(t *testing.T, dir string) string {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", dir, err)
	}
	runGit(t, dir, "init")
	runGit(t, dir, "config", "user.name", "Test User")
	runGit(t, dir, "config", "user.email", "test@example.com")
	if err := os.WriteFile(filepath.Join(dir, "README.md"), []byte("# test\n"), 0o644); err != nil {
		t.Fatalf("write README: %v", err)
	}
	runGit(t, dir, "add", "README.md")
	runGit(t, dir, "commit", "-m", "init")
	resolved, err := filepath.EvalSymlinks(dir)
	if err != nil {
		t.Fatalf("eval symlinks %s: %v", dir, err)
	}
	return resolved
}

func addGitWorktree(t *testing.T, mainRepo, worktreeDir, branch string) string {
	t.Helper()
	runGit(t, mainRepo, "worktree", "add", "-b", branch, worktreeDir)
	resolved, err := filepath.EvalSymlinks(worktreeDir)
	if err != nil {
		t.Fatalf("eval symlinks %s: %v", worktreeDir, err)
	}
	return resolved
}

func runGit(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %v in %s failed: %v\n%s", args, dir, err, string(out))
	}
}

func TestAddProjectAndPermissions(t *testing.T) {
	base := t.TempDir()
	stateDir := filepath.Join(base, "state")
	repoDir := initGitRepo(t, filepath.Join(base, "repos", "alpha"))

	store, err := NewStore(stateDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	proj, err := store.AddProject(AddProjectInput{
		Scope:         ScopePersonal,
		Name:          "alpha",
		RepoPath:      repoDir,
		AllowedAgents: []string{"codex-cli", "agy-cli", "codex-cli"},
	})
	if err != nil {
		t.Fatalf("AddProject: %v", err)
	}
	if !IsValidProjectID(proj.ID) {
		t.Fatalf("invalid project id %q", proj.ID)
	}
	if proj.RegistrationRevision != 1 || proj.PolicyRevision != 1 || proj.DefaultClassification != "personal" || len(proj.AllowedAgents) != 2 {
		t.Fatalf("unexpected project fields: %+v", proj)
	}

	// Verify 0700 dirs and 0600 files under <stateDir>/<scope>/registry/.
	for _, dir := range []string{
		stateDir,
		filepath.Join(stateDir, "personal"),
		filepath.Join(stateDir, "personal", "registry"),
	} {
		info, err := os.Stat(dir)
		if err != nil {
			t.Fatalf("stat %s: %v", dir, err)
		}
		if perm := info.Mode().Perm(); perm != 0o700 {
			t.Fatalf("dir %s perm = %o, want 0700", dir, perm)
		}
	}
	for _, file := range []string{
		filepath.Join(stateDir, "personal", ".lock"),
		filepath.Join(stateDir, "personal", "registry", "projects.json"),
	} {
		info, err := os.Stat(file)
		if err != nil {
			t.Fatalf("stat %s: %v", file, err)
		}
		if perm := info.Mode().Perm(); perm != 0o600 {
			t.Fatalf("file %s perm = %o, want 0600", file, perm)
		}
	}

	got, err := store.GetProject(proj.ID)
	if err != nil {
		t.Fatalf("GetProject: %v", err)
	}
	if got.RepoPath != repoDir {
		t.Fatalf("RepoPath = %s, want %s", got.RepoPath, repoDir)
	}
}

func TestAddProjectValidationRejections(t *testing.T) {
	base := t.TempDir()
	stateDir := filepath.Join(base, "state")
	repoDir := initGitRepo(t, filepath.Join(base, "repo"))
	subDir := filepath.Join(repoDir, "nested")
	if err := os.MkdirAll(subDir, 0o755); err != nil {
		t.Fatalf("mkdir subdir: %v", err)
	}
	nonGitDir := filepath.Join(base, "not-git")
	if err := os.MkdirAll(nonGitDir, 0o755); err != nil {
		t.Fatalf("mkdir non-git: %v", err)
	}

	store, err := NewStore(stateDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	tests := []struct {
		name    string
		input   AddProjectInput
		wantErr error
	}{
		{
			name: "non-git dir",
			input: AddProjectInput{
				Scope:         ScopePersonal,
				Name:          "ng",
				RepoPath:      nonGitDir,
				AllowedAgents: []string{"codex-cli"},
			},
			wantErr: ErrNotGitRepo,
		},
		{
			name: "subdirectory not root",
			input: AddProjectInput{
				Scope:         ScopePersonal,
				Name:          "sub",
				RepoPath:      subDir,
				AllowedAgents: []string{"codex-cli"},
			},
			wantErr: ErrSubdirectoryNotRoot,
		},
		{
			name: "invalid agent",
			input: AddProjectInput{
				Scope:         ScopePersonal,
				Name:          "bad-agent",
				RepoPath:      repoDir,
				AllowedAgents: []string{"unknown-agent"},
			},
			wantErr: ErrInvalidInput,
		},
		{
			name: "personal classification in work scope",
			input: AddProjectInput{
				Scope:                 ScopeWork,
				Name:                  "bad-class",
				RepoPath:              repoDir,
				AllowedAgents:         []string{"codex-cli"},
				DefaultClassification: "personal",
			},
			wantErr: ErrInvalidInput,
		},
		{
			name: "internal classification in personal scope",
			input: AddProjectInput{
				Scope:                 ScopePersonal,
				Name:                  "bad-class-2",
				RepoPath:              repoDir,
				AllowedAgents:         []string{"codex-cli"},
				DefaultClassification: "internal",
			},
			wantErr: ErrInvalidInput,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := store.AddProject(tc.input)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("AddProject error = %v, want %v", err, tc.wantErr)
			}
		})
	}

	// State dir inside repo must be rejected.
	insideStore, err := NewStore(filepath.Join(repoDir, ".agw-state"))
	if err != nil {
		t.Fatalf("NewStore inside: %v", err)
	}
	_, err = insideStore.AddProject(AddProjectInput{
		Scope:         ScopePersonal,
		Name:          "inside",
		RepoPath:      repoDir,
		AllowedAgents: []string{"codex-cli"},
	})
	if !errors.Is(err, ErrStateInsideRepo) {
		t.Fatalf("state inside repo error = %v, want ErrStateInsideRepo", err)
	}
}

func TestUnsupportedSchemaAndInsecureStateFailClosed(t *testing.T) {
	base := t.TempDir()
	stateDir := filepath.Join(base, "state")
	regDir := filepath.Join(stateDir, "personal", "registry")
	if err := os.MkdirAll(regDir, 0o700); err != nil {
		t.Fatalf("mkdir personal/registry: %v", err)
	}
	if err := os.Chmod(filepath.Join(stateDir, "personal"), 0o700); err != nil {
		t.Fatal(err)
	}

	// Top-level unknown schema_version fails closed.
	if err := os.WriteFile(filepath.Join(stateDir, "personal", ".lock"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	projFile := filepath.Join(regDir, "projects.json")
	if err := os.WriteFile(projFile, []byte(`{"schema_version":99,"projects":[]}`), 0o600); err != nil {
		t.Fatalf("write bad schema: %v", err)
	}
	store, err := NewStore(stateDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	if _, err := store.ListProjects(ScopePersonal); !errors.Is(err, ErrUnsupportedSchema) {
		t.Fatalf("ListProjects error = %v, want ErrUnsupportedSchema", err)
	}

	// Per-record unknown schema_version also fails closed.
	if err := os.WriteFile(projFile, []byte(`{"schema_version":1,"projects":[{"schema_version":2,"id":"proj_0123456789abcdef"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := store.ListProjects(ScopePersonal); !errors.Is(err, ErrUnsupportedSchema) {
		t.Fatalf("per-record schema_version error = %v, want ErrUnsupportedSchema", err)
	}

	// Symlinked scope dir fails closed.
	symState := filepath.Join(base, "sym-state")
	if err := os.MkdirAll(symState, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(stateDir, "personal"), filepath.Join(symState, "personal")); err != nil {
		t.Fatal(err)
	}
	symStore, err := NewStore(symState)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := symStore.ListProjects(ScopePersonal); !errors.Is(err, ErrInsecurePermissions) {
		t.Fatalf("symlinked scope dir error = %v, want ErrInsecurePermissions", err)
	}
}

func TestLinkedWorktreesAndCrossScopeConflicts(t *testing.T) {
	base := t.TempDir()
	stateDir := filepath.Join(base, "state")
	mainRepo := initGitRepo(t, filepath.Join(base, "main-repo"))
	wtSameScope := addGitWorktree(t, mainRepo, filepath.Join(base, "wt-personal"), "feat-p")
	wtOtherScope := addGitWorktree(t, mainRepo, filepath.Join(base, "wt-work"), "feat-w")

	store, err := NewStore(stateDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	if _, err := store.AddProject(AddProjectInput{
		Scope:         ScopePersonal,
		Name:          "main",
		RepoPath:      mainRepo,
		AllowedAgents: []string{"codex-cli"},
	}); err != nil {
		t.Fatalf("AddProject main: %v", err)
	}

	// Linked worktree in the SAME scope is allowed.
	if _, err := store.AddProject(AddProjectInput{
		Scope:         ScopePersonal,
		Name:          "wt-personal",
		RepoPath:      wtSameScope,
		AllowedAgents: []string{"codex-cli"},
	}); err != nil {
		t.Fatalf("AddProject same-scope worktree: %v", err)
	}

	// Linked worktree in the OTHER scope must fail closed.
	_, err = store.AddProject(AddProjectInput{
		Scope:         ScopeWork,
		Name:          "wt-work",
		RepoPath:      wtOtherScope,
		AllowedAgents: []string{"codex-cli"},
	})
	if !errors.Is(err, ErrCrossScopeConflict) {
		t.Fatalf("cross-scope worktree error = %v, want ErrCrossScopeConflict", err)
	}

	// Overlapping physical root in work scope must fail.
	nestedRepo := initGitRepo(t, filepath.Join(mainRepo, "nested-repo"))
	_, err = store.AddProject(AddProjectInput{
		Scope:         ScopeWork,
		Name:          "nested-work",
		RepoPath:      nestedRepo,
		AllowedAgents: []string{"codex-cli"},
	})
	if !errors.Is(err, ErrCrossScopeConflict) {
		t.Fatalf("overlapping root error = %v, want ErrCrossScopeConflict", err)
	}
}

func TestConcurrentCrossScopeRegistrationRace(t *testing.T) {
	base := t.TempDir()
	stateDir := filepath.Join(base, "state")
	mainRepo := initGitRepo(t, filepath.Join(base, "race-main"))
	wtRepo := addGitWorktree(t, mainRepo, filepath.Join(base, "race-wt"), "race-branch")

	store, err := NewStore(stateDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	start := make(chan struct{})
	var wg sync.WaitGroup
	errs := make([]error, 2)

	wg.Add(2)
	go func() {
		defer wg.Done()
		<-start
		_, errs[0] = store.AddProject(AddProjectInput{
			Scope:         ScopePersonal,
			Name:          "race-p",
			RepoPath:      mainRepo,
			AllowedAgents: []string{"codex-cli"},
		})
	}()
	go func() {
		defer wg.Done()
		<-start
		_, errs[1] = store.AddProject(AddProjectInput{
			Scope:         ScopeWork,
			Name:          "race-w",
			RepoPath:      wtRepo,
			AllowedAgents: []string{"codex-cli"},
		})
	}()

	close(start)
	wg.Wait()

	successCount := 0
	conflictCount := 0
	for _, e := range errs {
		if e == nil {
			successCount++
		} else if errors.Is(e, ErrCrossScopeConflict) {
			conflictCount++
		} else {
			t.Fatalf("unexpected race error: %v", e)
		}
	}
	if successCount != 1 || conflictCount != 1 {
		t.Fatalf("expected 1 success and 1 ErrCrossScopeConflict, got errs=%v", errs)
	}
}

func TestRebindProjectOptimisticConcurrency(t *testing.T) {
	base := t.TempDir()
	stateDir := filepath.Join(base, "state")
	repoA := initGitRepo(t, filepath.Join(base, "repo-a"))
	repoB := initGitRepo(t, filepath.Join(base, "repo-b"))
	workRepo := initGitRepo(t, filepath.Join(base, "repo-work"))

	store, err := NewStore(stateDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	proj, err := store.AddProject(AddProjectInput{
		Scope:         ScopePersonal,
		Name:          "rebind-test",
		RepoPath:      repoA,
		AllowedAgents: []string{"codex-cli"},
	})
	if err != nil {
		t.Fatalf("AddProject: %v", err)
	}
	if _, err := store.AddProject(AddProjectInput{
		Scope:         ScopeWork,
		Name:          "work-proj",
		RepoPath:      workRepo,
		AllowedAgents: []string{"codex-cli"},
	}); err != nil {
		t.Fatalf("AddProject work: %v", err)
	}

	if _, err := store.RebindProject(RebindProjectInput{
		ID:               proj.ID,
		NewRepoPath:      repoB,
		ExpectedRevision: 99,
	}); !errors.Is(err, ErrConflict) {
		t.Fatalf("stale revision error = %v, want ErrConflict", err)
	}

	if _, err := store.RebindProject(RebindProjectInput{
		ID:               proj.ID,
		NewRepoPath:      workRepo,
		ExpectedRevision: 1,
	}); !errors.Is(err, ErrCrossScopeConflict) {
		t.Fatalf("cross-scope rebind error = %v, want ErrCrossScopeConflict", err)
	}

	updated, err := store.RebindProject(RebindProjectInput{
		ID:               proj.ID,
		NewRepoPath:      repoB,
		ExpectedRevision: 1,
	})
	if err != nil {
		t.Fatalf("RebindProject: %v", err)
	}
	if updated.RegistrationRevision != 2 || updated.RepoPath != repoB {
		t.Fatalf("unexpected rebound project: %+v", updated)
	}
}

func TestConfigRootsAndOpaqueTaskMapping(t *testing.T) {
	base := t.TempDir()
	stateDir := filepath.Join(base, "state")
	realCfg := filepath.Join(base, "real-codex")
	if err := os.MkdirAll(realCfg, 0o755); err != nil {
		t.Fatalf("mkdir realCfg: %v", err)
	}
	symCfg := filepath.Join(base, "sym-codex")
	if err := os.Symlink(realCfg, symCfg); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	realCfgResolved, err := filepath.EvalSymlinks(realCfg)
	if err != nil {
		t.Fatal(err)
	}
	symCfgAbs, err := filepath.Abs(symCfg)
	if err != nil {
		t.Fatal(err)
	}

	// Symlink cycle must fail even with Optional: true.
	loopA := filepath.Join(base, "loop-a")
	loopB := filepath.Join(base, "loop-b")
	if err := os.Symlink(loopB, loopA); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(loopA, loopB); err != nil {
		t.Fatal(err)
	}

	store, err := NewStore(stateDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	if _, err := store.AddConfigRoot(AddConfigRootInput{
		Scope:    ScopePersonal,
		Tool:     "codex-cli",
		Surface:  SurfaceWSLCLI,
		Path:     loopA,
		Optional: true,
	}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("symlink cycle error = %v, want ErrInvalidInput", err)
	}

	// Missing non-optional config root fails.
	missingCfg := filepath.Join(base, "does-not-exist")
	if _, err := store.AddConfigRoot(AddConfigRootInput{
		Scope:    ScopePersonal,
		Tool:     "codex-cli",
		Surface:  SurfaceWSLCLI,
		Path:     missingCfg,
		Optional: false,
	}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("missing non-optional error = %v, want ErrInvalidInput", err)
	}

	// Missing optional config root succeeds with nil ObservedResolvedPath.
	optRoot, err := store.AddConfigRoot(AddConfigRootInput{
		Scope:    ScopePersonal,
		Tool:     "kiro-cli",
		Surface:  SurfaceWSLCLI,
		Path:     missingCfg,
		Optional: true,
	})
	if err != nil {
		t.Fatalf("missing optional error = %v", err)
	}
	if optRoot.ObservedResolvedPath != nil {
		t.Fatalf("expected nil ObservedResolvedPath for missing optional root")
	}

	// Symlinked existing config root preserves LogicalPath AND ExpectedResolvedPath.
	cr, err := store.AddConfigRoot(AddConfigRootInput{
		Scope:        ScopePersonal,
		Tool:         "codex-cli",
		Surface:      SurfaceWSLCLI,
		Path:         symCfg,
		IncludeGlobs: []string{"skills/**"},
	})
	if err != nil {
		t.Fatalf("AddConfigRoot symlink: %v", err)
	}
	if !IsValidConfigRootID(cr.ID) || cr.LogicalPath != symCfgAbs || cr.ExpectedResolvedPath != realCfgResolved || cr.ExpectedKind != "symlink" {
		t.Fatalf("unexpected config root: %+v", cr)
	}

	// Cross-scope overlap fails.
	if _, err := store.AddConfigRoot(AddConfigRootInput{
		Scope:   ScopeWork,
		Tool:    "codex-cli",
		Surface: SurfaceWSLCLI,
		Path:    realCfg,
	}); !errors.Is(err, ErrCrossScopeConflict) {
		t.Fatalf("cross-scope config root error = %v, want ErrCrossScopeConflict", err)
	}

	// Register a project and verify opaque task ID mapping with hostile ref.
	repoDir := initGitRepo(t, filepath.Join(base, "task-repo"))
	proj, err := store.AddProject(AddProjectInput{
		Scope:         ScopePersonal,
		Name:          "task-proj",
		RepoPath:      repoDir,
		AllowedAgents: []string{"codex-cli"},
		ConfigRootIDs: []string{cr.ID},
	})
	if err != nil {
		t.Fatalf("AddProject: %v", err)
	}

	// Cross-scope project-local config root inside personal repo must fail.
	if _, err := store.AddConfigRoot(AddConfigRootInput{
		Scope:   ScopeWork,
		Tool:    "kiro-cli",
		Surface: SurfaceProjectLocal,
		Path:    repoDir,
	}); !errors.Is(err, ErrCrossScopeConflict) {
		t.Fatalf("cross-scope config root inside project error = %v, want ErrCrossScopeConflict", err)
	}

	hostileRef := "../../etc/passwd"
	m1, err := store.ResolveTaskID(ScopePersonal, proj.ID, hostileRef)
	if err != nil {
		t.Fatalf("ResolveTaskID: %v", err)
	}
	if !IsValidTaskID(m1.TaskID) {
		t.Fatalf("invalid task id %q", m1.TaskID)
	}
	m2, err := store.ResolveTaskID(ScopePersonal, proj.ID, hostileRef)
	if err != nil {
		t.Fatalf("ResolveTaskID second call: %v", err)
	}
	if m1.TaskID != m2.TaskID {
		t.Fatalf("task id not deterministic/idempotent: %s != %s", m1.TaskID, m2.TaskID)
	}
}

func TestReadOnlyNonMutatingAndCrossScopeEdgeCases(t *testing.T) {
	base := t.TempDir()
	freshState := filepath.Join(base, "fresh-state")
	freshStore, err := NewStore(freshState)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Reads on non-existent stateDir must not create any directories or lock files.
	if projs, err := freshStore.ListProjects(); err != nil || len(projs) != 0 {
		t.Fatalf("ListProjects on fresh state = (%v, %v)", projs, err)
	}
	if cfgs, err := freshStore.ListConfigRoots(); err != nil || len(cfgs) != 0 {
		t.Fatalf("ListConfigRoots on fresh state = (%v, %v)", cfgs, err)
	}
	if _, err := freshStore.GetProject("proj_0123456789abcdef"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("GetProject on fresh state = %v, want ErrNotFound", err)
	}
	if _, err := os.Stat(freshState); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("read operations mutated freshState: stat err = %v", err)
	}

	// 2. GitCommonDir inside opposite scope's RepoPath must be rejected.
	stateDir := filepath.Join(base, "state")
	store, err := NewStore(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	outerRepo := initGitRepo(t, filepath.Join(base, "outer-repo"))
	// Create a bare git common dir inside outerRepo's subdirectory and a detached worktree pointing to it.
	innerCommon := filepath.Join(outerRepo, "embedded-common.git")
	runGit(t, outerRepo, "init", "--bare", innerCommon)
	// Register outerRepo in personal scope.
	if _, err := store.AddProject(AddProjectInput{
		Scope:         ScopePersonal,
		Name:          "outer",
		RepoPath:      outerRepo,
		AllowedAgents: []string{"codex-cli"},
	}); err != nil {
		t.Fatal(err)
	}
	// Separate checkout outside outerRepo using --separate-git-dir inside outerRepo.
	sepCheckout := filepath.Join(base, "sep-checkout")
	if err := os.MkdirAll(sepCheckout, 0o755); err != nil {
		t.Fatal(err)
	}
	runGit(t, sepCheckout, "init", "--separate-git-dir", filepath.Join(outerRepo, "sep-gitdir"))
	if _, err := store.AddProject(AddProjectInput{
		Scope:         ScopeWork,
		Name:          "sep-work",
		RepoPath:      sepCheckout,
		AllowedAgents: []string{"codex-cli"},
	}); !errors.Is(err, ErrCrossScopeConflict) {
		t.Fatalf("git_common_dir inside opposite RepoPath error = %v, want ErrCrossScopeConflict", err)
	}

	// 3. Symlinked ConfigRoot pointing to FIFO must be rejected.
	fifoPath := filepath.Join(base, "test.fifo")
	if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatalf("mkfifo: %v", err)
	}
	symFifo := filepath.Join(base, "sym-fifo")
	if err := os.Symlink(fifoPath, symFifo); err != nil {
		t.Fatal(err)
	}
	if _, err := store.AddConfigRoot(AddConfigRootInput{
		Scope:   ScopePersonal,
		Tool:    "codex-cli",
		Surface: SurfaceWSLCLI,
		Path:    symFifo,
	}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("symlink to FIFO error = %v, want ErrInvalidInput", err)
	}

	// 4. Misplaced work record inside personal projects.json or config-roots.json fails closed.
	projFile := filepath.Join(stateDir, "personal", "registry", "projects.json")
	if err := os.WriteFile(projFile, []byte(`{"schema_version":1,"projects":[{"schema_version":1,"id":"proj_0123456789abcdef","scope":"work"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := store.ListProjects(ScopePersonal); !errors.Is(err, ErrCrossScopeConflict) {
		t.Fatalf("misplaced work project error = %v, want ErrCrossScopeConflict", err)
	}
}

func TestInspectScopeReadOnlyChecksStateDirAndRootHealth(t *testing.T) {
	base := t.TempDir()
	stateDir := filepath.Join(base, "state")
	store, err := NewStore(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	repoDir := initGitRepo(t, filepath.Join(base, "health-repo"))
	if _, err := store.AddProject(AddProjectInput{
		Scope:         ScopePersonal,
		Name:          "health-proj",
		RepoPath:      repoDir,
		AllowedAgents: []string{"codex-cli"},
	}); err != nil {
		t.Fatal(err)
	}

	// Healthy initially.
	insp, err := store.InspectScopeReadOnly(ScopePersonal)
	if err != nil {
		t.Fatalf("InspectScopeReadOnly: %v", err)
	}
	if len(insp.UnhealthyRoots) != 0 {
		t.Fatalf("expected 0 unhealthy roots, got %v", insp.UnhealthyRoots)
	}

	// Moving registered checkout reports unhealthy root.
	movedDir := filepath.Join(base, "moved-repo")
	if err := os.Rename(repoDir, movedDir); err != nil {
		t.Fatal(err)
	}
	insp, err = store.InspectScopeReadOnly(ScopePersonal)
	if err != nil {
		t.Fatalf("InspectScopeReadOnly after move: %v", err)
	}
	if len(insp.UnhealthyRoots) != 1 {
		t.Fatalf("expected 1 unhealthy root after move, got %v", insp.UnhealthyRoots)
	}

	// Permissive stateDir (0755), restrictive (0500), and special-bit (02700) fail with ErrInsecurePermissions.
	for _, badMode := range []os.FileMode{0o755, 0o500, os.ModeSetgid | 0o700} {
		if err := os.Chmod(stateDir, badMode); err != nil {
			t.Fatal(err)
		}
		if _, err := store.InspectScopeReadOnly(ScopePersonal); !errors.Is(err, ErrInsecurePermissions) {
			t.Fatalf("expected ErrInsecurePermissions for %04o stateDir, got %v", badMode, err)
		}
		if _, err := store.ListProjects(ScopePersonal); !errors.Is(err, ErrInsecurePermissions) {
			t.Fatalf("expected ErrInsecurePermissions on ListProjects for %04o stateDir, got %v", badMode, err)
		}
	}
	if err := os.Chmod(stateDir, 0o700); err != nil {
		t.Fatal(err)
	}

	// Populated scope missing .lock must fail closed on read-only operations.
	lockPath := filepath.Join(stateDir, "personal", ".lock")
	if err := os.Remove(lockPath); err != nil {
		t.Fatal(err)
	}
	if _, err := store.ListProjects(ScopePersonal); !errors.Is(err, ErrInsecurePermissions) {
		t.Fatalf("populated scope missing .lock ListProjects = %v, want ErrInsecurePermissions", err)
	}
	if _, err := store.ListConfigRoots(ScopePersonal); !errors.Is(err, ErrInsecurePermissions) {
		t.Fatalf("populated scope missing .lock ListConfigRoots = %v, want ErrInsecurePermissions", err)
	}
	if _, err := store.InspectScopeReadOnly(ScopePersonal); !errors.Is(err, ErrInsecurePermissions) {
		t.Fatalf("populated scope missing .lock InspectScopeReadOnly = %v, want ErrInsecurePermissions", err)
	}
}

func TestHardlinkedLocksAndConfigDriftDoctorChecks(t *testing.T) {
	base := t.TempDir()
	stateDir := filepath.Join(base, "state")
	store, err := NewStore(stateDir)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Registered directory replaced by regular file at same path flags UnhealthyRoots.
	cfgDir := filepath.Join(base, "dir-to-file")
	if err := os.MkdirAll(cfgDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := store.AddConfigRoot(AddConfigRootInput{
		Scope:   ScopePersonal,
		Tool:    "codex-cli",
		Surface: SurfaceWSLCLI,
		Path:    cfgDir,
	}); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(cfgDir); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfgDir, []byte("not-a-dir"), 0o600); err != nil {
		t.Fatal(err)
	}

	// 2. Present optional symlink changing target flags UnhealthyRoots.
	optTarget1 := filepath.Join(base, "opt-target-1")
	optTarget2 := filepath.Join(base, "opt-target-2")
	if err := os.MkdirAll(optTarget1, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(optTarget2, 0o755); err != nil {
		t.Fatal(err)
	}
	optSym := filepath.Join(base, "opt-sym")
	if err := os.Symlink(optTarget1, optSym); err != nil {
		t.Fatal(err)
	}
	if _, err := store.AddConfigRoot(AddConfigRootInput{
		Scope:    ScopePersonal,
		Tool:     "kiro-cli",
		Surface:  SurfaceWSLCLI,
		Path:     optSym,
		Optional: true,
	}); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(optSym); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(optTarget2, optSym); err != nil {
		t.Fatal(err)
	}

	insp, err := store.InspectScopeReadOnly(ScopePersonal)
	if err != nil {
		t.Fatalf("InspectScopeReadOnly: %v", err)
	}
	if len(insp.UnhealthyRoots) != 2 {
		t.Fatalf("expected 2 unhealthy roots (kind drift + optional symlink drift), got %d: %v", len(insp.UnhealthyRoots), insp.UnhealthyRoots)
	}

	// 3. Hardlinked personal/.lock and work/.lock must be rejected.
	workLock := filepath.Join(stateDir, "work", ".lock")
	_ = os.Remove(workLock)
	if err := os.Link(filepath.Join(stateDir, "personal", ".lock"), workLock); err != nil {
		t.Fatal(err)
	}
	repoDir := initGitRepo(t, filepath.Join(base, "hardlink-repo"))
	if _, err := store.AddProject(AddProjectInput{
		Scope:         ScopeWork,
		Name:          "hardlink-proj",
		RepoPath:      repoDir,
		AllowedAgents: []string{"codex-cli"},
	}); !errors.Is(err, ErrInsecurePermissions) {
		t.Fatalf("hardlinked locks error = %v, want ErrInsecurePermissions", err)
	}
}

func TestWriterFailsClosedWhenPopulatedScopeLosesLock(t *testing.T) {
	base := t.TempDir()
	stateDir := filepath.Join(base, "state")
	repoDir := initGitRepo(t, filepath.Join(base, "repo"))
	store, err := NewStore(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	proj, err := store.AddProject(AddProjectInput{Scope: ScopePersonal, Name: "p", RepoPath: repoDir, AllowedAgents: []string{"codex-cli"}})
	if err != nil {
		t.Fatal(err)
	}
	lockPath := filepath.Join(stateDir, "personal", ".lock")
	if err := os.Remove(lockPath); err != nil {
		t.Fatal(err)
	}

	if _, err := store.ResolveTaskID(ScopePersonal, proj.ID, "PROJ-1"); !errors.Is(err, ErrInsecurePermissions) {
		t.Fatalf("ResolveTaskID err = %v, want ErrInsecurePermissions", err)
	}
	if err := store.WithScopeWriteLock(ScopePersonal, func(*os.File) error { return nil }); !errors.Is(err, ErrInsecurePermissions) {
		t.Fatalf("WithScopeWriteLock err = %v, want ErrInsecurePermissions", err)
	}
	if _, err := store.AddProject(AddProjectInput{Scope: ScopePersonal, Name: "q", RepoPath: initGitRepo(t, filepath.Join(base, "repo2")), AllowedAgents: []string{"codex-cli"}}); !errors.Is(err, ErrInsecurePermissions) {
		t.Fatalf("AddProject err = %v, want ErrInsecurePermissions", err)
	}
	if _, err := os.Lstat(lockPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf(".lock must not be recreated, lstat err = %v", err)
	}
}

func TestReadJSONRejectsOversizeStoreFile(t *testing.T) {
	base := t.TempDir()
	stateDir := filepath.Join(base, "state")
	repoDir := initGitRepo(t, filepath.Join(base, "repo"))
	store, err := NewStore(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.AddProject(AddProjectInput{
		Scope:         ScopePersonal,
		Name:          "p",
		RepoPath:      repoDir,
		AllowedAgents: []string{"codex-cli"},
	}); err != nil {
		t.Fatal(err)
	}

	projectsPath := filepath.Join(stateDir, "personal", "registry", "projects.json")
	prefix := []byte(`{"schema_version":1,"projects":[]}`)

	exactPayload := make([]byte, maxStoreJSONBytes)
	copy(exactPayload, prefix)
	for i := len(prefix); i < len(exactPayload); i++ {
		exactPayload[i] = ' '
	}
	if err := os.WriteFile(projectsPath, exactPayload, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := store.ListProjects(ScopePersonal); err != nil {
		t.Fatalf("exact limit ListProjects err = %v, want nil", err)
	}

	payload := append(exactPayload, ' ')
	if err := os.WriteFile(projectsPath, payload, 0o600); err != nil {
		t.Fatal(err)
	}

	if _, err := store.ListProjects(ScopePersonal); !errors.Is(err, ErrUnsupportedSchema) {
		t.Fatalf("oversize ListProjects err = %v, want ErrUnsupportedSchema", err)
	}
}

func TestWriteJSONRejectsOversizeAndPreservesPriorBytes(t *testing.T) {
	base := t.TempDir()
	stateDir := filepath.Join(base, "state")
	repo1 := initGitRepo(t, filepath.Join(base, "repo1"))
	repo2 := initGitRepo(t, filepath.Join(base, "repo2"))

	store, err := NewStore(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.AddProject(AddProjectInput{
		Scope:         ScopePersonal,
		Name:          "seed",
		RepoPath:      repo1,
		AllowedAgents: []string{"codex-cli"},
	}); err != nil {
		t.Fatal(err)
	}

	// 1. Exact boundary WriteJSONAtomicAt (including trailing '\n') succeeds, while maxStoreJSONBytes+1 fails and preserves prior file.
	regDir, err := os.Open(filepath.Join(stateDir, "personal", "registry"))
	if err != nil {
		t.Fatal(err)
	}
	defer regDir.Close()

	probe := struct {
		SchemaVersion int    `json:"schema_version"`
		Pad           string `json:"pad"`
	}{SchemaVersion: SchemaVersion}
	emptyJSONLen := len("{\n  \"schema_version\": 1,\n  \"pad\": \"\"\n}\n")
	probe.Pad = strings.Repeat("a", maxStoreJSONBytes-emptyJSONLen)
	if err := WriteJSONAtomicAt(regDir, "boundary.json", probe); err != nil {
		t.Fatalf("WriteJSONAtomicAt at exact limit failed: %v", err)
	}
	boundaryBytes, err := os.ReadFile(filepath.Join(stateDir, "personal", "registry", "boundary.json"))
	if err != nil {
		t.Fatal(err)
	}
	if len(boundaryBytes) != maxStoreJSONBytes {
		t.Fatalf("expected boundary.json length %d, got %d", maxStoreJSONBytes, len(boundaryBytes))
	}

	probe.Pad = strings.Repeat("a", maxStoreJSONBytes-emptyJSONLen+1)
	if err := WriteJSONAtomicAt(regDir, "boundary.json", probe); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("WriteJSONAtomicAt above limit err = %v, want ErrInvalidInput", err)
	}
	afterBoundary, err := os.ReadFile(filepath.Join(stateDir, "personal", "registry", "boundary.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(boundaryBytes, afterBoundary) {
		t.Fatalf("oversize WriteJSONAtomicAt altered boundary.json")
	}
	_ = os.Remove(filepath.Join(stateDir, "personal", "registry", "boundary.json"))

	// 2. Real AddProject that would push projects.json past 16 MiB must fail and leave prior projects.json readable & unchanged.
	stateDir2 := filepath.Join(base, "state2")
	store2, err := NewStore(stateDir2)
	if err != nil {
		t.Fatal(err)
	}
	largeName := strings.Repeat("a", maxStoreJSONBytes-2048)
	if _, err := store2.AddProject(AddProjectInput{
		Scope:         ScopePersonal,
		Name:          largeName,
		RepoPath:      repo1,
		AllowedAgents: []string{"codex-cli"},
	}); err != nil {
		t.Fatalf("seed near-limit project failed: %v", err)
	}
	projectsPath2 := filepath.Join(stateDir2, "personal", "registry", projectsFileName)
	beforeBytes, err := os.ReadFile(projectsPath2)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := store2.AddProject(AddProjectInput{
		Scope:         ScopePersonal,
		Name:          strings.Repeat("b", 4096),
		RepoPath:      repo2,
		AllowedAgents: []string{"codex-cli"},
	}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("AddProject crossing 16 MiB err = %v, want ErrInvalidInput", err)
	}
	afterBytes, err := os.ReadFile(projectsPath2)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(beforeBytes, afterBytes) {
		t.Fatalf("rejected oversize AddProject modified projects.json on disk")
	}
	listed, err := store2.ListProjects(ScopePersonal)
	if err != nil || len(listed) != 1 {
		t.Fatalf("ListProjects after rejected AddProject failed: len=%d err=%v", len(listed), err)
	}
	ents, err := os.ReadDir(filepath.Join(stateDir2, "personal", "registry"))
	if err != nil {
		t.Fatal(err)
	}
	for _, ent := range ents {
		if strings.HasPrefix(ent.Name(), ".tmp-") {
			t.Fatalf("leftover temp file %q after rejected write", ent.Name())
		}
	}
}

func TestFIFOStateFilesFailFastWithoutBlocking(t *testing.T) {
	runWithTimeout := func(t *testing.T, fn func()) {
		t.Helper()
		done := make(chan struct{})
		go func() {
			fn()
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Fatalf("operation blocked on FIFO state file without writer")
		}
	}

	t.Run("FIFO projects.json", func(t *testing.T) {
		base := t.TempDir()
		stateDir := filepath.Join(base, "state")
		repo := initGitRepo(t, filepath.Join(base, "repo"))
		store, err := NewStore(stateDir)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := store.AddProject(AddProjectInput{
			Scope:         ScopePersonal,
			Name:          "fifo-proj",
			RepoPath:      repo,
			AllowedAgents: []string{"codex-cli"},
		}); err != nil {
			t.Fatal(err)
		}
		projectsPath := filepath.Join(stateDir, "personal", "registry", projectsFileName)
		if err := os.Remove(projectsPath); err != nil {
			t.Fatal(err)
		}
		if err := syscall.Mkfifo(projectsPath, 0o600); err != nil {
			t.Fatal(err)
		}

		runWithTimeout(t, func() {
			if _, err := store.ListProjects(ScopePersonal); !errors.Is(err, ErrInsecurePermissions) {
				t.Fatalf("ListProjects on FIFO projects.json err = %v, want ErrInsecurePermissions", err)
			}
			if _, err := store.InspectScopeReadOnly(ScopePersonal); !errors.Is(err, ErrInsecurePermissions) {
				t.Fatalf("InspectScopeReadOnly on FIFO projects.json err = %v, want ErrInsecurePermissions", err)
			}
		})
	})

	t.Run("FIFO .lock file", func(t *testing.T) {
		base := t.TempDir()
		stateDir := filepath.Join(base, "state")
		repo := initGitRepo(t, filepath.Join(base, "repo"))
		repo2 := initGitRepo(t, filepath.Join(base, "repo2"))
		store, err := NewStore(stateDir)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := store.AddProject(AddProjectInput{
			Scope:         ScopePersonal,
			Name:          "fifo-lock",
			RepoPath:      repo,
			AllowedAgents: []string{"codex-cli"},
		}); err != nil {
			t.Fatal(err)
		}
		lockPath := filepath.Join(stateDir, "personal", ".lock")
		if err := os.Remove(lockPath); err != nil {
			t.Fatal(err)
		}
		if err := syscall.Mkfifo(lockPath, 0o600); err != nil {
			t.Fatal(err)
		}

		runWithTimeout(t, func() {
			if _, err := store.ListProjects(ScopePersonal); !errors.Is(err, ErrInsecurePermissions) {
				t.Fatalf("ListProjects on FIFO .lock err = %v, want ErrInsecurePermissions", err)
			}
			if _, err := store.InspectScopeReadOnly(ScopePersonal); !errors.Is(err, ErrInsecurePermissions) {
				t.Fatalf("InspectScopeReadOnly on FIFO .lock err = %v, want ErrInsecurePermissions", err)
			}
			if _, err := store.AddProject(AddProjectInput{
				Scope:         ScopePersonal,
				Name:          "second",
				RepoPath:      repo2,
				AllowedAgents: []string{"codex-cli"},
			}); !errors.Is(err, ErrInsecurePermissions) {
				t.Fatalf("AddProject on FIFO .lock err = %v, want ErrInsecurePermissions", err)
			}
		})
	})
}

func TestResolveGitRepoIgnoresHostileInheritedGitConfig(t *testing.T) {
	base := t.TempDir()
	repo := initGitRepo(t, filepath.Join(base, "repo"))
	other := initGitRepo(t, filepath.Join(base, "other"))
	evilHome := filepath.Join(base, "evil-home")
	if err := os.MkdirAll(evilHome, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(evilHome, ".gitconfig"), []byte("[core]\n\tfsmonitor = /nonexistent/evil\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", evilHome)
	t.Setenv("GIT_CONFIG_GLOBAL", filepath.Join(evilHome, ".gitconfig"))
	t.Setenv("GIT_DIR", filepath.Join(other, ".git"))
	t.Setenv("GIT_WORK_TREE", other)

	res, err := ResolveGitRepo(repo)
	if err != nil {
		t.Fatalf("ResolveGitRepo failed under hostile env: %v", err)
	}
	if res.RepoPath != repo {
		t.Fatalf("RepoPath = %s, want %s (must ignore inherited GIT_WORK_TREE/GIT_DIR)", res.RepoPath, repo)
	}
}

func TestInspectScopeReadOnly_UsageRootsValidation(t *testing.T) {
	base := t.TempDir()
	stateDir := filepath.Join(base, "state")
	store, err := NewStore(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	validUsageDir := filepath.Join(base, "usage-valid")
	missingUsageDir := filepath.Join(base, "usage-missing")
	if err := os.MkdirAll(validUsageDir, 0o700); err != nil {
		t.Fatal(err)
	}

	writeUsageRoots := func(payload string) {
		if err := store.WithScopeWriteLock(ScopePersonal, func(scopeDir *os.File) error {
			regDir, _, err := OpenDirAtReadOnly(int(scopeDir.Fd()), "registry")
			if err != nil {
				return err
			}
			defer regDir.Close()
			return WriteBytesAtomicAt(regDir, "usage-roots.json", []byte(payload))
		}); err != nil {
			t.Fatal(err)
		}
	}

	// 1. Valid usage root passes cleanly; missing root surfaces in UnhealthyRoots.
	writeUsageRoots(`{"schema_version":1,"roots":[` +
		`{"schema_version":1,"id":"use_0011223344556677","scope":"personal","tool":"claude-code","resolved_path":` + `"` + validUsageDir + `"},` +
		`{"schema_version":1,"id":"use_8899aabbccddeeff","scope":"personal","tool":"codex-cli","resolved_path":` + `"` + missingUsageDir + `"}` +
		`]}`)
	insp, err := store.InspectScopeReadOnly(ScopePersonal)
	if err != nil {
		t.Fatalf("InspectScopeReadOnly: %v", err)
	}
	if insp.UsageRoots != 2 || len(insp.UnhealthyRoots) != 1 || !strings.Contains(insp.UnhealthyRoots[0], "use_8899aabbccddeeff") {
		t.Fatalf("unexpected usage-roots inspection: %+v", insp)
	}

	// 2. Wrong scope or invalid ID fails closed with ErrUnsupportedSchema.
	writeUsageRoots(`{"schema_version":1,"roots":[{"schema_version":1,"id":"use_0011223344556677","scope":"work","tool":"claude-code","resolved_path":` + `"` + validUsageDir + `"}]}`)
	if _, err := store.InspectScopeReadOnly(ScopePersonal); !errors.Is(err, ErrUnsupportedSchema) {
		t.Fatalf("expected ErrUnsupportedSchema for scope mismatch, got %v", err)
	}

	// 3. Corrupt JSON fails closed with ErrUnsupportedSchema.
	writeUsageRoots(`{bad`)
	if _, err := store.InspectScopeReadOnly(ScopePersonal); !errors.Is(err, ErrUnsupportedSchema) {
		t.Fatalf("expected ErrUnsupportedSchema for corrupt usage-roots.json, got %v", err)
	}
}

func TestLockLossDetectionIncludesCacheDir(t *testing.T) {
	stateDir := filepath.Join(t.TempDir(), "state")
	store, err := NewStore(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.WithScopeWriteLock(ScopePersonal, func(scopeDir *os.File) error {
		cacheDir, err := EnsurePrivateDirAt(int(scopeDir.Fd()), "cache")
		if err != nil {
			return err
		}
		defer cacheDir.Close()
		return WriteBytesAtomicAt(cacheDir, "search-index.json", []byte(`{}`))
	}); err != nil {
		t.Fatal(err)
	}

	// Hold original .lock FD while unlinking .lock path.
	lockPath := filepath.Join(stateDir, "personal", ".lock")
	origFD, err := syscall.Open(lockPath, syscall.O_RDONLY|syscall.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.Close(origFD)
	if err := os.Remove(lockPath); err != nil {
		t.Fatal(err)
	}

	if err := store.WithScopeReadLock(ScopePersonal, func(*os.File, bool) error { return nil }); !errors.Is(err, ErrInsecurePermissions) {
		t.Fatalf("expected ErrInsecurePermissions on read with cache/ and missing .lock, got %v", err)
	}
	if err := store.WithScopeWriteLock(ScopePersonal, func(*os.File) error { return nil }); !errors.Is(err, ErrInsecurePermissions) {
		t.Fatalf("expected ErrInsecurePermissions on write with cache/ and missing .lock, got %v", err)
	}
}
