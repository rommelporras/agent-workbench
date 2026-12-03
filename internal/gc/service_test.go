package gc

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/agent-workbench/agent-workbench/internal/configstudio"
	"github.com/agent-workbench/agent-workbench/internal/project"
	"github.com/agent-workbench/agent-workbench/internal/snapshots"
)

func seedScopeLayout(t *testing.T) (*project.Store, string) {
	t.Helper()
	stateDir := filepath.Join(t.TempDir(), "state")
	store, err := project.NewStore(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	// Initialize personal scope lock and registry.
	if err := store.WithScopeWriteLock(project.ScopePersonal, func(scopeDir *os.File) error {
		for _, sub := range []string{"checkpoints", "handoffs", "exports"} {
			d, err := project.EnsurePrivateDirAt(int(scopeDir.Fd()), sub)
			if err != nil {
				return err
			}
			_ = d.Close()
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return store, stateDir
}

func TestGC_DryRunApplyAndProtectedDirs(t *testing.T) {
	store, stateDir := seedScopeLayout(t)
	svc, err := NewService(store)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	pScope := filepath.Join(stateDir, "personal")
	previewsDir := filepath.Join(pScope, "restores", "previews")
	cacheDir := filepath.Join(pScope, "cache")
	if err := os.MkdirAll(previewsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(cacheDir, 0o700); err != nil {
		t.Fatal(err)
	}
	// Ensure restores dir is 0700.
	if err := os.Chmod(filepath.Join(pScope, "restores"), 0o700); err != nil {
		t.Fatal(err)
	}

	expiredJSON, _ := json.Marshal(map[string]any{"expires_at": time.Now().UTC().Add(-1 * time.Hour)})
	validJSON, _ := json.Marshal(map[string]any{"expires_at": time.Now().UTC().Add(1 * time.Hour)})
	expiredPath := filepath.Join(previewsDir, "rst_0011223344556677.json")
	validPath := filepath.Join(previewsDir, "rst_8899aabbccddeeff.json")
	cachePath := filepath.Join(cacheDir, "search-index.json")

	for p, data := range map[string][]byte{
		expiredPath: expiredJSON,
		validPath:   validJSON,
		cachePath:   []byte(`{"schema_version":1}`),
	} {
		if err := os.WriteFile(p, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	// Protected marker files must survive GC untouched.
	protectedFiles := []string{
		filepath.Join(pScope, "registry", "projects.json"),
		filepath.Join(pScope, "checkpoints", "keep.json"),
		filepath.Join(pScope, "handoffs", "keep.json"),
		filepath.Join(pScope, "exports", "keep.md"),
	}
	if err := os.WriteFile(protectedFiles[0], []byte(`{"schema_version":1,"projects":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, pf := range protectedFiles[1:] {
		if err := os.WriteFile(pf, []byte("keep"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	// 1. Dry-run by default reports candidates without deleting anything.
	dryRep, err := svc.Run(ctx, Options{Scope: project.ScopePersonal})
	if err != nil {
		t.Fatalf("dry-run Run: %v", err)
	}
	if !dryRep.DryRun || dryRep.DeletedCount != 0 || len(dryRep.Candidates) != 2 {
		t.Fatalf("unexpected dry-run report: %+v", dryRep)
	}
	for _, p := range []string{expiredPath, validPath, cachePath} {
		if _, err := os.Stat(p); err != nil {
			t.Fatalf("dry-run must not delete %s: %v", p, err)
		}
	}

	// 2. Apply deletes expired preview + cache, keeps valid preview + protected dirs.
	applyRep, err := svc.Run(ctx, Options{Scope: project.ScopePersonal, Apply: true})
	if err != nil {
		t.Fatalf("apply Run: %v", err)
	}
	if applyRep.DryRun || applyRep.DeletedCount != 2 || applyRep.ReclaimedBytes <= 0 {
		t.Fatalf("unexpected apply report: %+v", applyRep)
	}
	if _, err := os.Stat(expiredPath); !os.IsNotExist(err) {
		t.Fatalf("expected expired preview deleted, got %v", err)
	}
	if _, err := os.Stat(cachePath); !os.IsNotExist(err) {
		t.Fatalf("expected cache deleted, got %v", err)
	}
	if _, err := os.Stat(validPath); err != nil {
		t.Fatalf("expected valid preview preserved, got %v", err)
	}
	for _, pf := range protectedFiles {
		if _, err := os.Stat(pf); err != nil {
			t.Fatalf("protected file %s must never be deleted: %v", pf, err)
		}
	}
}

func TestGC_RejectsSymlinkAndFIFOFailClosed(t *testing.T) {
	store, stateDir := seedScopeLayout(t)
	svc, err := NewService(store)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	cacheDir := filepath.Join(stateDir, "personal", "cache")
	if err := os.MkdirAll(cacheDir, 0o700); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(t.TempDir(), "outside.json")
	if err := os.WriteFile(outside, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Symlink in cache/ must fail closed without unlinking target.
	symPath := filepath.Join(cacheDir, "search-index.json")
	if err := os.Symlink(outside, symPath); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Run(ctx, Options{Scope: project.ScopePersonal, Apply: true}); !errors.Is(err, project.ErrInsecurePermissions) {
		t.Fatalf("expected ErrInsecurePermissions on symlink, got %v", err)
	}
	if _, err := os.Stat(outside); err != nil {
		t.Fatalf("outside target must remain intact: %v", err)
	}
	_ = os.Remove(symPath)

	// FIFO in cache/ must fail closed without blocking or unlinking earlier valid candidates.
	previewsDir := filepath.Join(stateDir, "personal", "restores", "previews")
	if err := os.MkdirAll(previewsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(stateDir, "personal", "restores"), 0o700); err != nil {
		t.Fatal(err)
	}
	expiredJSON, _ := json.Marshal(map[string]any{"expires_at": time.Now().UTC().Add(-1 * time.Hour)})
	expiredPath := filepath.Join(previewsDir, "rst_0011223344556677.json")
	if err := os.WriteFile(expiredPath, expiredJSON, 0o600); err != nil {
		t.Fatal(err)
	}

	fifoPath := filepath.Join(cacheDir, "search-index.json")
	if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Run(ctx, Options{Scope: project.ScopePersonal, Apply: true}); !errors.Is(err, project.ErrInsecurePermissions) {
		t.Fatalf("expected ErrInsecurePermissions on FIFO, got %v", err)
	}
	if _, err := os.Stat(expiredPath); err != nil {
		t.Fatalf("preflight failure must not partially unlink earlier candidates: %v", err)
	}
}

func TestGC_PruneSnapshotsGit(t *testing.T) {
	store, stateDir := seedScopeLayout(t)
	svc, err := NewService(store)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	snapsDir := filepath.Join(stateDir, "personal", "snapshots")
	configsGit := filepath.Join(snapsDir, "configs.git")
	if err := os.MkdirAll(configsGit, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(snapsDir, 0o700); err != nil {
		t.Fatal(err)
	}

	cmd := exec.Command("git", "init", "--bare", configsGit)
	cmd.Env = []string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=/nonexistent",
		"GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_CONFIG_NOSYSTEM=1",
		"LC_ALL=C",
	}
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git init --bare failed: %v\n%s", err, out)
	}

	// Tighten permissions first so OpenDirAtReadOnly passes.
	if err := filepath.Walk(configsGit, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.IsDir() {
			return os.Chmod(path, 0o700)
		}
		return os.Chmod(path, 0o600)
	}); err != nil {
		t.Fatal(err)
	}

	// Dry-run reports would_prune.
	dryRep, err := svc.Run(ctx, Options{Scope: project.ScopePersonal, PruneSnapshots: true})
	if err != nil {
		t.Fatalf("dry-run prune-snapshots: %v", err)
	}
	if dryRep.SnapshotsPruned || len(dryRep.Candidates) != 1 || dryRep.Candidates[0].Action != "would_prune" {
		t.Fatalf("unexpected dry-run prune report: %+v", dryRep)
	}

	// Apply runs git gc --prune=now and keeps 0700/0600 permissions.
	applyRep, err := svc.Run(ctx, Options{Scope: project.ScopePersonal, Apply: true, PruneSnapshots: true})
	if err != nil {
		t.Fatalf("apply prune-snapshots: %v", err)
	}
	if !applyRep.SnapshotsPruned {
		t.Fatalf("expected SnapshotsPruned=true, got %+v", applyRep)
	}
	var st syscall.Stat_t
	if err := syscall.Stat(filepath.Join(configsGit, "HEAD"), &st); err != nil {
		t.Fatal(err)
	}
	if st.Mode&0o7777 != 0o600 {
		t.Fatalf("expected configs.git/HEAD mode 0600 after gc, got %04o", st.Mode&0o7777)
	}
}

func initBareTestGit(t *testing.T, dir string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("git", "init", "--bare", dir)
	cmd.Env = []string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=/nonexistent",
		"GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_CONFIG_NOSYSTEM=1",
		"LC_ALL=C",
	}
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git init --bare failed: %v\n%s", err, out)
	}
	if err := filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.IsDir() {
			return os.Chmod(path, 0o700)
		}
		return os.Chmod(path, 0o600)
	}); err != nil {
		t.Fatal(err)
	}
}

func TestGC_RejectsRedirectedAndDisallowedGitConfigAndHardlinkAndInsecureMode(t *testing.T) {
	store, stateDir := seedScopeLayout(t)
	svc, err := NewService(store)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	snapsDir := filepath.Join(stateDir, "personal", "snapshots")
	if err := os.MkdirAll(snapsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(snapsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	configsGit := filepath.Join(snapsDir, "configs.git")
	initBareTestGit(t, configsGit)

	// 1. Standalone bare repo check: commondir redirect rejected before touching other repo.
	otherRepo := filepath.Join(t.TempDir(), "other.git")
	initBareTestGit(t, otherRepo)
	commondirPath := filepath.Join(configsGit, "commondir")
	if err := os.WriteFile(commondirPath, []byte(otherRepo+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Run(ctx, Options{Scope: project.ScopePersonal, Apply: true, PruneSnapshots: true}); !errors.Is(err, project.ErrInsecurePermissions) {
		t.Fatalf("expected ErrInsecurePermissions on commondir redirect, got %v", err)
	}
	_ = os.Remove(commondirPath)

	// 2. Disallowed [maintenance] / core.fsmonitor in configs.git/config rejected without starting Git.
	cfgPath := filepath.Join(configsGit, "config")
	origCfg, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfgPath, append(origCfg, []byte("[maintenance]\n\tauto = true\n")...), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", "") // Ensure git cannot even be spawned.
	if _, err := svc.Run(ctx, Options{Scope: project.ScopePersonal, Apply: true, PruneSnapshots: true}); !errors.Is(err, project.ErrInsecurePermissions) {
		t.Fatalf("expected ErrInsecurePermissions on disallowed [maintenance], got %v", err)
	}
	if err := os.WriteFile(cfgPath, origCfg, 0o600); err != nil {
		t.Fatal(err)
	}

	// 4. Hard-linked file in configs.git rejected during preflight; external mode unchanged.
	extFile := filepath.Join(t.TempDir(), "external.txt")
	if err := os.WriteFile(extFile, []byte("keep"), 0o644); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(extFile, 0o600)
	hardLink := filepath.Join(configsGit, "linked-marker")
	if err := os.Link(extFile, hardLink); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(extFile, 0o644)
	if _, err := svc.Run(ctx, Options{Scope: project.ScopePersonal, Apply: true, PruneSnapshots: true}); !errors.Is(err, project.ErrInsecurePermissions) {
		t.Fatalf("expected ErrInsecurePermissions on hard-linked file, got %v", err)
	}
	var extSt syscall.Stat_t
	if err := syscall.Stat(extFile, &extSt); err != nil {
		t.Fatal(err)
	}
	if extSt.Mode&0o7777 != 0o644 {
		t.Fatalf("expected external file to retain 0644 mode, got %04o", extSt.Mode&0o7777)
	}
	_ = os.Remove(hardLink)

	// 13. Insecure 0644 preview alongside valid 0600 candidate fails closed with zero deletions.
	previewsDir := filepath.Join(stateDir, "personal", "restores", "previews")
	if err := os.MkdirAll(previewsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(stateDir, "personal", "restores"), 0o700); err != nil {
		t.Fatal(err)
	}
	expiredJSON, _ := json.Marshal(map[string]any{"expires_at": time.Now().UTC().Add(-1 * time.Hour)})
	validCand := filepath.Join(previewsDir, "rst_0011223344556677.json")
	badPermCand := filepath.Join(previewsDir, "rst_8899aabbccddeeff.json")
	if err := os.WriteFile(validCand, expiredJSON, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(badPermCand, expiredJSON, 0o644); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(badPermCand, 0o644)
	if _, err := svc.Run(ctx, Options{Scope: project.ScopePersonal, Apply: true}); !errors.Is(err, project.ErrInsecurePermissions) {
		t.Fatalf("expected ErrInsecurePermissions on 0644 preview, got %v", err)
	}
	if _, err := os.Stat(validCand); err != nil {
		t.Fatalf("valid candidate must not be deleted when insecure sibling fails preflight: %v", err)
	}
}

func TestGC_ReturnsPartialReportWhenGitGCFailsAfterDeletion(t *testing.T) {
	store, stateDir := seedScopeLayout(t)
	svc, err := NewService(store)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	previewsDir := filepath.Join(stateDir, "personal", "restores", "previews")
	if err := os.MkdirAll(previewsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(stateDir, "personal", "restores"), 0o700); err != nil {
		t.Fatal(err)
	}
	expiredJSON, _ := json.Marshal(map[string]any{"expires_at": time.Now().UTC().Add(-1 * time.Hour)})
	if err := os.WriteFile(filepath.Join(previewsDir, "rst_0011223344556677.json"), expiredJSON, 0o600); err != nil {
		t.Fatal(err)
	}

	snapsDir := filepath.Join(stateDir, "personal", "snapshots")
	if err := os.MkdirAll(snapsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(snapsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	initBareTestGit(t, filepath.Join(snapsDir, "configs.git"))

	// Force git lookup failure during maintenance after preview deletion succeeds.
	t.Setenv("PATH", "")
	rep, err := svc.Run(ctx, Options{Scope: project.ScopePersonal, Apply: true, PruneSnapshots: true})
	if err == nil {
		t.Fatal("expected error when git binary is unavailable")
	}
	if rep.DeletedCount != 1 || len(rep.Candidates) != 1 {
		t.Fatalf("expected partial report with DeletedCount=1, got %+v", rep)
	}
}

func TestGC_PruneRealSnapshotServiceStoreTwice(t *testing.T) {
	base := t.TempDir()
	stateDir := filepath.Join(base, "state")
	cfgDir := filepath.Join(base, "agent-cfg")
	if err := os.MkdirAll(filepath.Join(cfgDir, "skills"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cfgDir, "skills", "demo.md"), []byte("# demo skill\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	store, err := project.NewStore(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	root, err := store.AddConfigRoot(project.AddConfigRootInput{
		Scope:        project.ScopePersonal,
		Tool:         "codex-cli",
		Surface:      project.SurfaceWSLCLI,
		Path:         cfgDir,
		IncludeGlobs: []string{"skills/**"},
	})
	if err != nil {
		t.Fatal(err)
	}
	csSvc, err := configstudio.NewService(store)
	if err != nil {
		t.Fatal(err)
	}
	snapSvc, err := snapshots.NewService(store, csSvc)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := snapSvc.CreateSnapshot(snapshots.CreateSnapshotInput{
		RootID: root.ID,
		Reason: "gc-repack-test",
	}, project.ScopePersonal); err != nil {
		t.Fatal(err)
	}

	gcSvc, err := NewService(store)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	// Dry-run succeeds on real --shared=0600 snapshot store (receive.denyNonFastForwards=true).
	dryRep, err := gcSvc.Run(ctx, Options{Scope: project.ScopePersonal, PruneSnapshots: true})
	if err != nil {
		t.Fatalf("dry-run on real snapshot store failed: %v", err)
	}
	if len(dryRep.Candidates) != 1 || dryRep.Candidates[0].Action != "would_prune" {
		t.Fatalf("unexpected dry-run report: %+v", dryRep)
	}

	// Run --apply --prune-snapshots twice: first pass repacks loose objects into pack files,
	// second pass verifies post-repack pack files were normalized to 0600 and pass preflight.
	for pass := 1; pass <= 2; pass++ {
		rep, err := gcSvc.Run(ctx, Options{Scope: project.ScopePersonal, Apply: true, PruneSnapshots: true})
		if err != nil {
			t.Fatalf("apply prune pass %d failed: %v", pass, err)
		}
		if !rep.SnapshotsPruned {
			t.Fatalf("pass %d expected SnapshotsPruned=true", pass)
		}
	}
}
