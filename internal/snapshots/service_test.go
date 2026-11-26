package snapshots

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/agent-workbench/agent-workbench/internal/configstudio"
	"github.com/agent-workbench/agent-workbench/internal/project"
)

func setupSnapshotTest(t *testing.T, fsType string) (string, *project.Store, *configstudio.Service, *Service) {
	t.Helper()
	base := t.TempDir()
	store, err := project.NewStore(filepath.Join(base, "state"))
	if err != nil {
		t.Fatal(err)
	}
	cs, err := configstudio.NewService(store)
	if err != nil {
		t.Fatal(err)
	}
	if fsType != "" {
		cs = cs.WithStatFS(func(int) string { return fsType })
	}
	svc, err := NewService(store, cs)
	if err != nil {
		t.Fatal(err)
	}
	return base, store, cs, svc
}

func TestSnapshotExcludesSecretsAndNeverWritesSecretBlobs(t *testing.T) {
	base, store, _, svc := setupSnapshotTest(t, "ext4")
	rootDir := filepath.Join(base, "kiro")
	if err := os.MkdirAll(filepath.Join(rootDir, "agents"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(rootDir, "sessions"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rootDir, "agents", "clean.md"), []byte("# clean agent\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	syntheticSecret := "ghp_" + "AbCdEfGhIjKlMnOpQrStUvWxYz123456"
	if err := os.WriteFile(filepath.Join(rootDir, "agents", "leaky.md"), []byte("token="+syntheticSecret+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rootDir, "agents", "settings.json"), []byte(`{"model":"x"}`+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rootDir, "sessions", "s1.json"), []byte("ignored\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	cfg, err := store.AddConfigRoot(project.AddConfigRootInput{
		Scope:                project.ScopePersonal,
		Tool:                 "kiro-cli",
		Surface:              project.SurfaceWSLCLI,
		Path:                 rootDir,
		IncludeGlobs:         []string{"agents/**"},
		SnapshotExcludeGlobs: []string{"agents/settings.json"},
	})
	if err != nil {
		t.Fatal(err)
	}

	snap, err := svc.CreateSnapshot(CreateSnapshotInput{RootID: cfg.ID, Reason: "pre-edit"})
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.FileManifest) != 1 || snap.FileManifest[0].RelativePath != "agents/clean.md" {
		t.Fatalf("unexpected manifest: %+v", snap.FileManifest)
	}
	if snap.ManifestComplete {
		t.Fatalf("expected ManifestComplete=false when leaky file was excluded")
	}

	joinedWarnings := strings.Join(snap.CaptureWarnings, "\n")
	if strings.Contains(joinedWarnings, syntheticSecret) {
		t.Fatalf("secret leaked into capture warnings: %s", joinedWarnings)
	}
	if !strings.Contains(joinedWarnings, "github_token") {
		t.Fatalf("expected rule id in warning, got: %s", joinedWarnings)
	}

	// Verify configs.git contains zero objects matching the secret.
	gitDir := filepath.Join(store.StateDir(), "personal", "snapshots", "configs.git")
	out, err := exec.Command("git", "--git-dir", gitDir, "rev-list", "--objects", "--all").CombinedOutput()
	if err != nil {
		t.Fatalf("rev-list: %v\n%s", err, out)
	}
	if strings.Contains(string(out), "leaky.md") || strings.Contains(string(out), "settings.json") {
		t.Fatalf("excluded file present in configs.git objects:\n%s", out)
	}

	blob, err := svc.ReadSnapshotBlob(cfg.ID, snap.ID, "agents/clean.md")
	if err != nil {
		t.Fatal(err)
	}
	if string(blob) != "# clean agent\n" {
		t.Fatalf("blob = %q", blob)
	}
}

func TestSnapshotZeroTOCTOUCommitsScannedBuffer(t *testing.T) {
	base, store, _, svc := setupSnapshotTest(t, "ext4")
	rootDir := filepath.Join(base, "kiro")
	if err := os.MkdirAll(filepath.Join(rootDir, "agents"), 0o755); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(rootDir, "agents", "a.md")
	if err := os.WriteFile(target, []byte("# original clean\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err := store.AddConfigRoot(project.AddConfigRootInput{
		Scope:        project.ScopePersonal,
		Tool:         "kiro-cli",
		Surface:      project.SurfaceWSLCLI,
		Path:         rootDir,
		IncludeGlobs: []string{"agents/**"},
	})
	if err != nil {
		t.Fatal(err)
	}

	syntheticSecret := "ghp_" + "ZxYwVuTsRqPoNmLkJiHgFeDcBa987654"
	svc.afterScanBeforeWriteHook = func() error {
		return os.WriteFile(target, []byte("mutated="+syntheticSecret+"\n"), 0o644)
	}

	snap, err := svc.CreateSnapshot(CreateSnapshotInput{RootID: cfg.ID, Reason: "toctou-check"})
	if err != nil {
		t.Fatal(err)
	}
	blob, err := svc.ReadSnapshotBlob(cfg.ID, snap.ID, "agents/a.md")
	if err != nil {
		t.Fatal(err)
	}
	if string(blob) != "# original clean\n" {
		t.Fatalf("expected original scanned buffer in git, got %q", blob)
	}
	if bytes.Contains(blob, []byte(syntheticSecret)) {
		t.Fatalf("secret from post-scan disk mutation entered git")
	}
}

func TestSnapshotCrashRecoveryRollForwardAndRollback(t *testing.T) {
	base, store, _, svc := setupSnapshotTest(t, "ext4")
	rootDir := filepath.Join(base, "kiro")
	if err := os.MkdirAll(filepath.Join(rootDir, "agents"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rootDir, "agents", "a.md"), []byte("# a\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err := store.AddConfigRoot(project.AddConfigRootInput{
		Scope:        project.ScopePersonal,
		Tool:         "kiro-cli",
		Surface:      project.SurfaceWSLCLI,
		Path:         rootDir,
		IncludeGlobs: []string{"agents/**"},
	})
	if err != nil {
		t.Fatal(err)
	}

	// Simulate crash after git update-ref succeeded, before final manifest publish.
	boom := errors.New("simulated crash before manifest publish")
	svc.beforeManifestPublishHook = func() error { return boom }
	_, err = svc.CreateSnapshot(CreateSnapshotInput{RootID: cfg.ID, Reason: "crash-test"})
	if !errors.Is(err, boom) {
		t.Fatalf("expected simulated crash error, got %v", err)
	}
	svc.beforeManifestPublishHook = nil

	// Also plant an orphaned .pending manifest with no git ref (roll-back case).
	rootManifestDir := filepath.Join(store.StateDir(), "personal", "snapshots", "manifests", cfg.ID)
	orphan := ConfigSnapshot{
		SchemaVersion:      SchemaVersion,
		ID:                 "snap_0000000000000001",
		Scope:              project.ScopePersonal,
		RootID:             cfg.ID,
		ImmutableCommitSHA: strings.Repeat("a", 40),
	}
	rootManifestDirF, err := os.Open(rootManifestDir)
	if err != nil {
		t.Fatal(err)
	}
	if err := project.WriteJSONAtomicAt(rootManifestDirF, ".pending-snap_0000000000000001.json", orphan); err != nil {
		_ = rootManifestDirF.Close()
		t.Fatal(err)
	}
	_ = rootManifestDirF.Close()

	// ListSnapshots reconciles both: rolls forward the published ref, rolls back the orphan.
	snaps, err := svc.ListSnapshots(cfg.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(snaps) != 1 || snaps[0].Reason != "crash-test" {
		t.Fatalf("expected 1 recovered snapshot, got %+v", snaps)
	}
	ents, err := os.ReadDir(rootManifestDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, ent := range ents {
		if strings.HasPrefix(ent.Name(), ".pending-") {
			t.Fatalf("expected pending files cleaned up, found %s", ent.Name())
		}
	}
}

func TestSnapshotRejectsWindowsMountDriftAndUnknownSchema(t *testing.T) {
	base, store, _, svc9p := setupSnapshotTest(t, "9p")
	winDir := filepath.Join(base, "win")
	if err := os.MkdirAll(winDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(winDir, "a.md"), []byte("x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	winCfg, err := store.AddConfigRoot(project.AddConfigRootInput{
		Scope:        project.ScopePersonal,
		Tool:         "kiro-ide",
		Surface:      project.SurfaceWindowsDesktop,
		Path:         winDir,
		IncludeGlobs: []string{"*.md"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc9p.CreateSnapshot(CreateSnapshotInput{RootID: winCfg.ID}); !errors.Is(err, ErrUnsupportedFS) {
		t.Fatalf("expected ErrUnsupportedFS for 9p root, got %v", err)
	}

	// Regular-file ext4 root works, and unknown schema_version fails closed on ListSnapshots.
	_, store2, _, svcExt4 := setupSnapshotTest(t, "ext4")
	regFile := filepath.Join(base, "single.json")
	if err := os.WriteFile(regFile, []byte(`{"ok":true}`+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	regCfg, err := store2.AddConfigRoot(project.AddConfigRootInput{
		Scope:        project.ScopePersonal,
		Tool:         "claude-code",
		Surface:      project.SurfaceWSLCLI,
		Path:         regFile,
		IncludeGlobs: []string{"single.json"},
	})
	if err != nil {
		t.Fatal(err)
	}
	snap, err := svcExt4.CreateSnapshot(CreateSnapshotInput{RootID: regCfg.ID})
	if err != nil {
		t.Fatal(err)
	}
	manifestPath := filepath.Join(store2.StateDir(), "personal", "snapshots", "manifests", regCfg.ID, snap.ID+".json")
	if err := os.WriteFile(manifestPath, []byte(`{"schema_version":999}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := svcExt4.ListSnapshots(regCfg.ID); !errors.Is(err, ErrUnsupportedSchema) {
		t.Fatalf("expected ErrUnsupportedSchema, got %v", err)
	}
}

func TestSnapshotExcludes9pLeafAndRejectsSymlinkedStateDir(t *testing.T) {
	base := t.TempDir()
	store, err := project.NewStore(filepath.Join(base, "state"))
	if err != nil {
		t.Fatal(err)
	}
	rootDir := filepath.Join(base, "kiro")
	if err := os.MkdirAll(filepath.Join(rootDir, "agents"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rootDir, "agents", "keep.md"), []byte("keep\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	winLeaf := filepath.Join(rootDir, "agents", "win.md")
	if err := os.WriteFile(winLeaf, []byte("win\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	winInfo, err := os.Lstat(winLeaf)
	if err != nil {
		t.Fatal(err)
	}
	winSt, ok := winInfo.Sys().(*syscall.Stat_t)
	if !ok {
		t.Fatal("missing Stat_t")
	}
	cs, err := configstudio.NewService(store)
	if err != nil {
		t.Fatal(err)
	}
	cs = cs.WithStatFS(func(fd int) string {
		var st syscall.Stat_t
		if err := syscall.Fstat(fd, &st); err == nil && st.Dev == winSt.Dev && st.Ino == winSt.Ino {
			return "9p"
		}
		return "ext4"
	})
	svc, err := NewService(store, cs)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := store.AddConfigRoot(project.AddConfigRootInput{
		Scope:        project.ScopePersonal,
		Tool:         "kiro-cli",
		Surface:      project.SurfaceWSLCLI,
		Path:         rootDir,
		IncludeGlobs: []string{"agents/**"},
	})
	if err != nil {
		t.Fatal(err)
	}
	snap, err := svc.CreateSnapshot(CreateSnapshotInput{RootID: cfg.ID})
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.FileManifest) != 1 || snap.FileManifest[0].RelativePath != "agents/keep.md" {
		t.Fatalf("expected only ext4 leaf in manifest, got %+v", snap.FileManifest)
	}

	// Replacing snapshots dir with a symlink fails closed with ErrInsecurePermissions.
	snapDir := filepath.Join(store.StateDir(), "personal", "snapshots")
	if err := os.RemoveAll(snapDir); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(base, "outside")
	if err := os.MkdirAll(outside, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, snapDir); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.CreateSnapshot(CreateSnapshotInput{RootID: cfg.ID}); !errors.Is(err, project.ErrInsecurePermissions) {
		t.Fatalf("expected ErrInsecurePermissions on symlinked snapshots dir, got %v", err)
	}
}
