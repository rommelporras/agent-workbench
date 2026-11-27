package snapshots

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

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

	for _, name := range []string{syntheticSecret + ".md", syntheticSecret + ".skip", "invalid-\xff.md"} {
		if err := os.WriteFile(filepath.Join(rootDir, "agents", name), []byte(name), 0600); err != nil {
			t.Fatal(err)
		}
	}
	cfg, err := store.AddConfigRoot(project.AddConfigRootInput{
		Scope:                project.ScopePersonal,
		Tool:                 "kiro-cli",
		Surface:              project.SurfaceWSLCLI,
		Path:                 rootDir,
		IncludeGlobs:         []string{"**"},
		SnapshotExcludeGlobs: []string{"agents/settings.json", "agents/*.skip"},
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
	out, err := exec.Command("git", "--git-dir", gitDir, "cat-file", "--batch-all-objects", "--batch-check=%(objecttype) %(objectname)").CombinedOutput()
	if err != nil {
		t.Fatalf("enumerate all objects: %v", err)
	}
	var blobs int
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		fields := strings.Fields(line)
		if fields[0] != "blob" {
			continue
		}
		data, err := exec.Command("git", "--git-dir", gitDir, "cat-file", "blob", fields[1]).Output()
		if err != nil || string(data) != "# clean agent\n" {
			t.Fatal("unexpected blob in private object store")
		}
		blobs++
	}
	if blobs != 1 {
		t.Fatalf("found %d blobs, want one", blobs)
	}
	err = filepath.Walk(gitDir, func(_ string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		want := os.FileMode(0600)
		if info.IsDir() {
			want = 0700
		}
		if info.Mode().Perm() != want {
			t.Errorf("mode %o, want %o", info.Mode().Perm(), want)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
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

	// A read cannot publish the matching pending manifest or delete the orphan.
	visible, err := svc.ListSnapshots(cfg.ID)
	if err != nil || len(visible) != 1 || visible[0].Reason != "crash-test" {
		t.Fatalf("read interrupted state: %v %+v", err, visible)
	}
	pending, err := os.ReadDir(rootManifestDir)
	if err != nil || len(pending) != 2 {
		t.Fatalf("read mutated pending files: %v %v", pending, err)
	}
	for _, ent := range pending {
		if !strings.HasPrefix(ent.Name(), ".pending-") {
			t.Fatal("read published pending manifest")
		}
	}
	if err := svc.ReconcileScope(project.ScopePersonal); err != nil {
		t.Fatal(err)
	}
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

func TestSnapshotRedactsSecretFilenameRejectsSecretReasonAndEnforces0700_0600(t *testing.T) {
	base, store, _, svc := setupSnapshotTest(t, "ext4")
	rootDir := filepath.Join(base, "kiro")
	if err := os.MkdirAll(filepath.Join(rootDir, "agents"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rootDir, "agents", "good.md"), []byte("# ok\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	secretToken := "ghp_" + "AbCdEfGhIjKlMnOpQrStUvWxYz123456"
	if err := os.WriteFile(filepath.Join(rootDir, "agents", secretToken+".md"), []byte("clean body\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Non-UTF-8 filename on ext4 must be skipped cleanly so manifest & git tree agree.
	if err := os.WriteFile(filepath.Join(rootDir, "agents", "bad\xffname.md"), []byte("nonutf8\n"), 0o644); err != nil {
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

	if _, err := svc.CreateSnapshot(CreateSnapshotInput{RootID: cfg.ID, Reason: "token=" + secretToken}); !errors.Is(err, ErrPolicyDenied) {
		t.Fatalf("expected ErrPolicyDenied for secret in reason, got %v", err)
	}

	snap, err := svc.CreateSnapshot(CreateSnapshotInput{RootID: cfg.ID, Reason: "safe reason"})
	if err != nil {
		t.Fatal(err)
	}
	if snap.ManifestComplete {
		t.Fatalf("expected ManifestComplete=false when secret/non-UTF-8 files skipped")
	}
	if len(snap.FileManifest) != 1 || snap.FileManifest[0].RelativePath != "agents/good.md" {
		t.Fatalf("unexpected manifest: %+v", snap.FileManifest)
	}
	joined := strings.Join(snap.CaptureWarnings, "\n")
	if strings.Contains(joined, secretToken) {
		t.Fatalf("secret token leaked in capture_warnings: %s", joined)
	}
	if !strings.Contains(joined, "[REDACTED_PATH]") {
		t.Fatalf("expected [REDACTED_PATH] in warnings, got: %s", joined)
	}

	// Walk entire snapshots store and assert 0700 dirs and 0600 regular files.
	snapshotsRoot := filepath.Join(store.StateDir(), "personal", "snapshots")
	if err := filepath.WalkDir(snapshotsRoot, func(p string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		perm := info.Mode().Perm()
		if d.IsDir() {
			if perm != 0o700 {
				t.Fatalf("dir %s has perm %04o, want 0700", p, perm)
			}
		} else if info.Mode().IsRegular() {
			if perm != 0o600 {
				t.Fatalf("file %s has perm %04o, want 0600", p, perm)
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestSnapshotReadIsSideEffectFreeAndPendingErrorsFailClosed(t *testing.T) {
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

	boom := errors.New("crash before final manifest")
	svc.beforeManifestPublishHook = func() error { return boom }
	if _, err := svc.CreateSnapshot(CreateSnapshotInput{RootID: cfg.ID, Reason: "pending-read"}); !errors.Is(err, boom) {
		t.Fatalf("expected boom, got %v", err)
	}
	svc.beforeManifestPublishHook = nil

	// ListSnapshots surfaces the pending snapshot whose ref landed, WITHOUT mutating disk.
	snaps, err := svc.ListSnapshots(cfg.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(snaps) != 1 || snaps[0].Reason != "pending-read" {
		t.Fatalf("unexpected snaps: %+v", snaps)
	}
	// ReadSnapshotBlob and ReadSnapshotBlobAtCommit work on the surfaced .pending- snapshot,
	// and nonexistent snapshot IDs return ErrNotFound (never ErrUnsupportedSchema).
	if blob, err := svc.ReadSnapshotBlob(cfg.ID, snaps[0].ID, "agents/a.md"); err != nil || string(blob) != "# a\n" {
		t.Fatalf("ReadSnapshotBlob on surfaced pending snapshot: err=%v blob=%q", err, blob)
	}
	if blob, err := svc.ReadSnapshotBlobAtCommit(cfg.ID, snaps[0].ID, snaps[0].ImmutableCommitSHA, "agents/a.md"); err != nil || string(blob) != "# a\n" {
		t.Fatalf("ReadSnapshotBlobAtCommit on surfaced pending snapshot: err=%v blob=%q", err, blob)
	}
	if _, err := svc.ReadSnapshotBlob(cfg.ID, "snap_0123456789abcdef", "agents/a.md"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound for missing snapshot, got %v", err)
	}
	if _, err := svc.ReadSnapshotBlobAtCommit(cfg.ID, "snap_0123456789abcdef", strings.Repeat("a", 40), "agents/a.md"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound for missing snapshot AtCommit, got %v", err)
	}
	rootManifestDir := filepath.Join(store.StateDir(), "personal", "snapshots", "manifests", cfg.ID)
	if _, err := os.Stat(filepath.Join(rootManifestDir, snaps[0].ID+".json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("ListSnapshots must not publish final manifest; stat err=%v", err)
	}
	pendingPath := filepath.Join(rootManifestDir, ".pending-"+snaps[0].ID+".json")
	if _, err := os.Stat(pendingPath); err != nil {
		t.Fatalf("ListSnapshots must not remove pending manifest: %v", err)
	}

	// Explicit ReconcileScope durably publishes final manifest and removes pending.
	if err := svc.ReconcileScope(project.ScopePersonal); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(rootManifestDir, snaps[0].ID+".json")); err != nil {
		t.Fatalf("expected final manifest after ReconcileScope: %v", err)
	}
	if _, err := os.Stat(pendingPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected pending manifest removed after ReconcileScope, got err=%v", err)
	}

	// Corrupt/unsupported pending manifest must fail closed and NOT be deleted.
	badPending := filepath.Join(rootManifestDir, ".pending-snap_deadbeefdeadbeef.json")
	if err := os.WriteFile(badPending, []byte(`{"schema_version":999}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := svc.ReconcileScope(project.ScopePersonal); !errors.Is(err, ErrUnsupportedSchema) {
		t.Fatalf("expected ErrUnsupportedSchema on unsupported pending manifest, got %v", err)
	}
	if _, err := os.Stat(badPending); err != nil {
		t.Fatalf("unsupported pending manifest must be preserved on fail-closed error: %v", err)
	}
}

func TestSnapshotMissingHeadFailClosedNonUTF8TokenLeakFreeAndFailPathPermissions(t *testing.T) {
	base, store, _, svc := setupSnapshotTest(t, "ext4")
	rootDir := filepath.Join(base, "kiro")
	if err := os.MkdirAll(filepath.Join(rootDir, "agents"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rootDir, "agents", "clean.md"), []byte("ok\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Non-UTF-8 byte adjacent to a synthetic token: token must NOT appear in warnings.
	tok := "ghp_" + "AbCdEfGhIjKlMnOpQrStUvWxYz998877"
	if err := os.WriteFile(filepath.Join(rootDir, "agents", "bad\xff"+tok+".md"), []byte("clean\n"), 0o644); err != nil {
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

	// Simulate an interrupted write before final manifest publish: permissions in configs.git must still be 0700/0600!
	boom := errors.New("interrupted before publish")
	svc.beforeManifestPublishHook = func() error { return boom }
	if _, err := svc.CreateSnapshot(CreateSnapshotInput{RootID: cfg.ID, Reason: "perm-check"}); !errors.Is(err, boom) {
		t.Fatalf("expected boom, got %v", err)
	}
	svc.beforeManifestPublishHook = nil

	gitDir := filepath.Join(store.StateDir(), "personal", "snapshots", "configs.git")
	if err := filepath.WalkDir(gitDir, func(p string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		perm := info.Mode().Perm()
		if d.IsDir() && perm != 0o700 {
			t.Fatalf("dir %s has perm %04o on failure path, want 0700", p, perm)
		}
		if info.Mode().IsRegular() && perm != 0o600 {
			t.Fatalf("file %s has perm %04o on failure path, want 0600", p, perm)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// Delete HEAD in populated configs.git: next CreateSnapshot must fail closed WITHOUT deleting the pending manifest!
	headPath := filepath.Join(gitDir, "HEAD")
	if err := os.Remove(headPath); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.CreateSnapshot(CreateSnapshotInput{RootID: cfg.ID}); !errors.Is(err, ErrConflict) {
		t.Fatalf("expected ErrConflict when HEAD missing in populated configs.git, got %v", err)
	}
	rootManifestDir := filepath.Join(store.StateDir(), "personal", "snapshots", "manifests", cfg.ID)
	pendingCount := 0
	ents, err := os.ReadDir(rootManifestDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, ent := range ents {
		if strings.HasPrefix(ent.Name(), ".pending-") {
			pendingCount++
		}
	}
	if pendingCount != 1 {
		t.Fatalf("expected pending manifest preserved on missing-HEAD failure, got count=%d", pendingCount)
	}

	// Restore HEAD and verify non-UTF-8 warning omits the adjacent token completely.
	if err := os.WriteFile(headPath, []byte("ref: refs/heads/main\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	snap, err := svc.CreateSnapshot(CreateSnapshotInput{RootID: cfg.ID})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.Join(snap.CaptureWarnings, "\n"), tok) {
		t.Fatalf("non-UTF-8 adjacent token leaked into capture_warnings: %v", snap.CaptureWarnings)
	}
}

func TestSnapshotReconcileMissingHeadZeroPendingAndGitFsckAndCreationModes(t *testing.T) {
	oldUmask := syscall.Umask(0o022)
	defer syscall.Umask(oldUmask)

	base, store, _, svc := setupSnapshotTest(t, "ext4")
	rootDir := filepath.Join(base, "kiro")
	if err := os.MkdirAll(filepath.Join(rootDir, "agents", "foo"), 0o755); err != nil {
		t.Fatal(err)
	}
	// Include foo-bar, foo/a.md, and executable script to exercise Git's trailing-'/' tree sort and 100755 mode.
	if err := os.WriteFile(filepath.Join(rootDir, "agents", "foo-bar.md"), []byte("bar\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rootDir, "agents", "foo", "a.md"), []byte("nested\n"), 0o755); err != nil {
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

	// Create 1st snapshot cleanly and verify git fsck --strict passes.
	snap1, err := svc.CreateSnapshot(CreateSnapshotInput{RootID: cfg.ID, Reason: "fsck-check"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.ReadSnapshotBlob(cfg.ID, snap1.ID, "agents/foo/a.md"); err != nil {
		t.Fatal(err)
	}
	gitDir := filepath.Join(store.StateDir(), "personal", "snapshots", "configs.git")
	if out, err := exec.Command("git", "--git-dir", gitDir, "fsck", "--strict").CombinedOutput(); err != nil {
		t.Fatalf("git fsck --strict failed: %v\n%s", err, out)
	}

	// Verify loose objects & repo dirs created directly under umask 0022 WITHOUT tightenPrivateTreeAt are 0700/0600!
	rawGitDir := filepath.Join(base, "direct-git")
	if err := os.MkdirAll(rawGitDir, 0o700); err != nil {
		t.Fatal(err)
	}
	gitF, err := os.Open(rawGitDir)
	if err != nil {
		t.Fatal(err)
	}
	defer gitF.Close()
	if _, err := runSnapshotGit(gitF, nil, nil, "init", "--bare", "--initial-branch=main", "--shared=0600", "--template="); err != nil {
		t.Fatal(err)
	}
	blobSHA, err := writeGitBlobFromBytes(gitF, []byte("direct\n"))
	if err != nil {
		t.Fatal(err)
	}
	treeSHA, err := buildGitTree(gitF, []treeLeaf{{relPath: "a/b.md", mode: "100644", sha: blobSHA}})
	if err != nil {
		t.Fatal(err)
	}
	commitSHA, err := createGitCommit(gitF, treeSHA, "", snap1.CreatedAt, "direct commit")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runSnapshotGit(gitF, strings.NewReader(fmt.Sprintf("create refs/agw/test/snap1 %s\n", commitSHA)), nil, "update-ref", "--stdin"); err != nil {
		t.Fatal(err)
	}
	assertPrivateTreeModes(t, rawGitDir)

	// Remove configs.git/HEAD with ZERO pending manifests (only published snap1): ReconcileScope must return ErrConflict!
	if err := os.Remove(filepath.Join(gitDir, "HEAD")); err != nil {
		t.Fatal(err)
	}
	if err := svc.ReconcileScope(project.ScopePersonal); !errors.Is(err, ErrConflict) {
		t.Fatalf("expected ErrConflict from ReconcileScope on populated store missing HEAD with 0 pending manifests, got %v", err)
	}
}

func assertPrivateTreeModes(t *testing.T, root string) {
	t.Helper()
	if err := filepath.WalkDir(root, func(p string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		perm := info.Mode().Perm()
		if d.IsDir() && perm != 0o700 {
			t.Fatalf("created dir %s has perm %04o under umask 0022, want 0700", p, perm)
		}
		if info.Mode().IsRegular() && perm != 0o600 {
			t.Fatalf("created file %s has perm %04o under umask 0022, want 0600", p, perm)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestSnapshotGitChildUmaskBeforeCreation(t *testing.T) {
	oldUmask := syscall.Umask(0o022)
	defer syscall.Umask(oldUmask)

	base := t.TempDir()

	// Part B: real git init and update-ref with core.sharedRepository=false (no post-creation chmod)
	// must still create every directory as 0700 and every file as 0600 solely via child umask 0077.
	realGitDir := filepath.Join(base, "real-git")
	if err := os.MkdirAll(realGitDir, 0o700); err != nil {
		t.Fatal(err)
	}
	realGitF, err := os.Open(realGitDir)
	if err != nil {
		t.Fatal(err)
	}
	defer realGitF.Close()

	if _, err := runSnapshotGit(realGitF, nil, nil, "-c", "core.sharedRepository=false", "init", "--bare", "--initial-branch=main", "--template="); err != nil {
		t.Fatal(err)
	}
	blobSHA, err := writeGitBlobFromBytes(realGitF, []byte("umask-check\n"))
	if err != nil {
		t.Fatal(err)
	}
	treeSHA, err := buildGitTree(realGitF, []treeLeaf{{relPath: "agents/test.md", mode: "100644", sha: blobSHA}})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 11, 26, 0, 0, 0, 0, time.UTC)
	commitSHA, err := createGitCommit(realGitF, treeSHA, "", now, "umask test commit")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runSnapshotGit(realGitF, strings.NewReader(fmt.Sprintf("create refs/agw/umask-test/s1 %s\n", commitSHA)), nil, "-c", "core.sharedRepository=false", "update-ref", "--stdin"); err != nil {
		t.Fatal(err)
	}
	assertPrivateTreeModes(t, realGitDir)

	// Part A: intercept PATH git to verify child Umask is 0077 before any entry creation,
	// without any chmod cleanup, while parent umask remains 0022.
	binDir := filepath.Join(base, "bin")
	if err := os.MkdirAll(binDir, 0o700); err != nil {
		t.Fatal(err)
	}
	probeGitDir := filepath.Join(base, "probe-git")
	if err := os.MkdirAll(probeGitDir, 0o700); err != nil {
		t.Fatal(err)
	}
	probeGitF, err := os.Open(probeGitDir)
	if err != nil {
		t.Fatal(err)
	}
	defer probeGitF.Close()

	fakeGit := filepath.Join(binDir, "git")
	script := `#!/bin/sh
set -eu
grep '^Umask:' /proc/self/status
mkdir /proc/self/fd/3/probe-dir
: > /proc/self/fd/3/probe-dir/probe.lock
`
	if err := os.WriteFile(fakeGit, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+":"+os.Getenv("PATH"))

	out, err := runSnapshotGit(probeGitF, nil, nil, "status")
	if err != nil {
		t.Fatalf("probe runSnapshotGit failed: %v", err)
	}
	if !strings.Contains(string(out), "Umask:\t0077") {
		t.Fatalf("expected child /proc/self/status Umask:\\t0077, got %q", string(out))
	}
	dirInfo, err := os.Stat(filepath.Join(probeGitDir, "probe-dir"))
	if err != nil {
		t.Fatal(err)
	}
	if perm := dirInfo.Mode().Perm(); perm != 0o700 {
		t.Fatalf("probe-dir perm = %04o, want 0700", perm)
	}
	fileInfo, err := os.Stat(filepath.Join(probeGitDir, "probe-dir", "probe.lock"))
	if err != nil {
		t.Fatal(err)
	}
	if perm := fileInfo.Mode().Perm(); perm != 0o600 {
		t.Fatalf("probe.lock perm = %04o, want 0600", perm)
	}
	curParentUmask := syscall.Umask(0o022)
	syscall.Umask(curParentUmask)
	if curParentUmask != 0o022 {
		t.Fatalf("parent umask mutated to %04o, want 0022", curParentUmask)
	}
}

func TestSnapshotReconcileClearsStaleRefLocksAndRejectsSpecialFiles(t *testing.T) {
	base, store, _, svc := setupSnapshotTest(t, "ext4")
	rootDir := filepath.Join(base, "cfg")
	if err := os.MkdirAll(filepath.Join(rootDir, "agents"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rootDir, "agents", "rule.md"), []byte("# v1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := store.AddConfigRoot(project.AddConfigRootInput{
		Scope:        project.ScopePersonal,
		Tool:         "kiro-cli",
		Surface:      project.SurfaceWSLCLI,
		Path:         rootDir,
		IncludeGlobs: []string{"**"},
	})
	if err != nil {
		t.Fatal(err)
	}
	snap1, err := svc.CreateSnapshot(CreateSnapshotInput{RootID: cfg.ID, Reason: "baseline"})
	if err != nil {
		t.Fatalf("baseline CreateSnapshot: %v", err)
	}

	gitDir := filepath.Join(base, "state", "personal", "snapshots", "configs.git")
	manifestDir := filepath.Join(base, "state", "personal", "snapshots", "manifests", cfg.ID)

	// 1. Stale ref locks + uncommitted pending manifest must be cleared automatically by next CreateSnapshot.
	branchLock := filepath.Join(gitDir, "refs", "heads", "roots", cfg.ID+".lock")
	snapLockDir := filepath.Join(gitDir, "refs", "agw", "snapshots", cfg.ID)
	if err := os.MkdirAll(filepath.Dir(branchLock), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(snapLockDir, 0o700); err != nil {
		t.Fatal(err)
	}
	snapLock := filepath.Join(snapLockDir, "snap_deadbeef00000002.lock")
	if err := os.WriteFile(branchLock, []byte(snap1.ImmutableCommitSHA+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(snapLock, []byte(snap1.ImmutableCommitSHA+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	pendingManifest := filepath.Join(manifestDir, ".pending-snap_deadbeef00000002.json")
	pendingJSON := fmt.Sprintf(`{"schema_version":1,"id":"snap_deadbeef00000002","scope":"personal","root_id":%q,"registration_revision":1,"immutable_commit_sha":%q,"created_at":"2026-11-26T00:00:00Z","manifest_complete":true,"capture_warnings":[],"file_manifest":[]}`+"\n", cfg.ID, strings.Repeat("a", 40))
	if err := os.WriteFile(pendingManifest, []byte(pendingJSON), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(filepath.Join(rootDir, "agents", "rule.md"), []byte("# v2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	snap2, err := svc.CreateSnapshot(CreateSnapshotInput{RootID: cfg.ID, Reason: "after-crash"})
	if err != nil {
		t.Fatalf("CreateSnapshot with stale ref locks failed: %v", err)
	}
	if _, err := os.Lstat(branchLock); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("stale branch lock remained: %v", err)
	}
	if _, err := os.Lstat(snapLock); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("stale snapshot lock remained: %v", err)
	}
	if _, err := os.Lstat(pendingManifest); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("uncommitted pending manifest remained: %v", err)
	}
	fsck := exec.Command("git", "--git-dir", gitDir, "fsck", "--strict")
	if out, err := fsck.CombinedOutput(); err != nil {
		t.Fatalf("git fsck --strict failed: %v\n%s", err, out)
	}

	// 2. FIFO or symlink inside configs.git must fail closed promptly (no hang, ErrInsecurePermissions).
	runBounded := func(fn func() error) error {
		ch := make(chan error, 1)
		go func() { ch <- fn() }()
		select {
		case err := <-ch:
			return err
		case <-time.After(3 * time.Second):
			t.Fatalf("snapshot operation blocked on special file in configs.git")
			return nil
		}
	}

	rogueFIFO := filepath.Join(gitDir, "refs", "rogue.fifo")
	if err := syscall.Mkfifo(rogueFIFO, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := runBounded(func() error { return svc.ReconcileScope(project.ScopePersonal) }); !errors.Is(err, project.ErrInsecurePermissions) {
		t.Fatalf("ReconcileScope on FIFO in configs.git/refs err = %v, want ErrInsecurePermissions", err)
	}
	if err := runBounded(func() error {
		_, e := svc.CreateSnapshot(CreateSnapshotInput{RootID: cfg.ID, Reason: "blocked-by-fifo"})
		return e
	}); !errors.Is(err, project.ErrInsecurePermissions) {
		t.Fatalf("CreateSnapshot on FIFO in configs.git/refs err = %v, want ErrInsecurePermissions", err)
	}
	_ = os.Remove(rogueFIFO)

	rogueLink := filepath.Join(gitDir, "refs", "rogue.link")
	if err := os.Symlink(filepath.Join(base, "outside"), rogueLink); err != nil {
		t.Fatal(err)
	}
	if err := runBounded(func() error { return svc.ReconcileScope(project.ScopePersonal) }); !errors.Is(err, project.ErrInsecurePermissions) {
		t.Fatalf("ReconcileScope on symlink in configs.git/refs err = %v, want ErrInsecurePermissions", err)
	}
	_ = os.Remove(rogueLink)

	headPath := filepath.Join(gitDir, "HEAD")
	headBytes, err := os.ReadFile(headPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(headPath); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(headPath, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := runBounded(func() error { return svc.ReconcileScope(project.ScopePersonal) }); !errors.Is(err, project.ErrInsecurePermissions) {
		t.Fatalf("ReconcileScope on FIFO HEAD err = %v, want ErrInsecurePermissions", err)
	}
	_ = os.Remove(headPath)
	if err := os.WriteFile(headPath, headBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	_ = snap2
}

func TestSnapshotWriteLockInheritedByGitChild(t *testing.T) {
	base, store, _, _ := setupSnapshotTest(t, "ext4")
	binDir := filepath.Join(base, "bin")
	if err := os.MkdirAll(binDir, 0o700); err != nil {
		t.Fatal(err)
	}
	fakeGit := filepath.Join(binDir, "git")
	script := `#!/bin/sh
set -eu
test -e /proc/self/fd/4
ls -l /proc/self/fd/4
`
	if err := os.WriteFile(fakeGit, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+":"+os.Getenv("PATH"))

	err := store.WithScopeWriteLockFD(project.ScopePersonal, func(scopeDir, lockFile *os.File) error {
		if lockFile == nil {
			t.Fatal("expected non-nil lockFile from WithScopeWriteLockFD")
		}
		snapsDir, err := project.EnsurePrivateDirAt(int(scopeDir.Fd()), "snapshots")
		if err != nil {
			return err
		}
		defer snapsDir.Close()
		gitDirF, err := project.EnsurePrivateDirAt(int(snapsDir.Fd()), "configs.git")
		if err != nil {
			return err
		}
		defer gitDirF.Close()

		out, err := runSnapshotGitLocked(gitDirF, lockFile, nil, nil, "status")
		if err != nil {
			return fmt.Errorf("runSnapshotGitLocked failed: %w", err)
		}
		if !strings.Contains(string(out), "/personal/.lock") {
			return fmt.Errorf("expected /proc/self/fd/4 -> /personal/.lock, got %q", string(out))
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestSnapshotHEADSymlinkCorruptLooseObjectAndTightenError(t *testing.T) {
	base, store, _, svc := setupSnapshotTest(t, "ext4")
	rootDir := filepath.Join(base, "root")
	if err := os.MkdirAll(rootDir, 0o755); err != nil {
		t.Fatal(err)
	}
	rulePath := filepath.Join(rootDir, "rule.md")
	if err := os.WriteFile(rulePath, []byte("hello snapshot\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := store.AddConfigRoot(project.AddConfigRootInput{
		Scope: project.ScopePersonal, Tool: "kiro-cli", Surface: project.SurfaceWSLCLI,
		Path: rootDir, IncludeGlobs: []string{"*.md"},
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. Seed a snapshot, then inject a symlink into configs.git via hook to verify tightenPrivateTreeAt error propagates.
	if _, err := svc.CreateSnapshot(CreateSnapshotInput{RootID: cfg.ID, Reason: "seed"}, project.ScopePersonal); err != nil {
		t.Fatal(err)
	}
	gitDir := filepath.Join(base, "state", "personal", "snapshots", "configs.git")

	svc.beforeManifestPublishHook = func() error {
		return os.Symlink("/etc/passwd", filepath.Join(gitDir, "badlink"))
	}
	if err := os.WriteFile(rulePath, []byte("hello snapshot v2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = svc.CreateSnapshot(CreateSnapshotInput{RootID: cfg.ID, Reason: "symlink-tighten"}, project.ScopePersonal)
	svc.beforeManifestPublishHook = nil
	if !errors.Is(err, project.ErrInsecurePermissions) {
		t.Fatalf("CreateSnapshot with injected symlink err = %v, want ErrInsecurePermissions", err)
	}
	_ = os.Remove(filepath.Join(gitDir, "badlink"))

	// 2. Corrupt existing loose object file for identical payload -> ErrConflict rather than silent reuse.
	err = store.WithScopeWriteLockFD(project.ScopePersonal, func(scopeDir, _ *os.File) error {
		snapsDir, err := project.EnsurePrivateDirAt(int(scopeDir.Fd()), "snapshots")
		if err != nil {
			return err
		}
		defer snapsDir.Close()
		gitDirF, err := project.EnsurePrivateDirAt(int(snapsDir.Fd()), "configs.git")
		if err != nil {
			return err
		}
		defer gitDirF.Close()
		sha, err := writeLooseGitObjectAt(gitDirF, "blob", []byte("corrupt-check\n"))
		if err != nil {
			return err
		}
		targetObj := filepath.Join(gitDir, "objects", sha[:2], sha[2:])
		if err := os.Chmod(targetObj, 0o644); err != nil {
			return err
		}
		if reusedSHA, err := writeLooseGitObjectAt(gitDirF, "blob", []byte("corrupt-check\n")); err != nil || reusedSHA != sha {
			return fmt.Errorf("valid loose object reuse failed: sha=%q err=%v", reusedSHA, err)
		}
		stObj, err := os.Stat(targetObj)
		if err != nil {
			return err
		}
		if stObj.Mode().Perm() != 0o600 {
			return fmt.Errorf("reused loose object mode = %04o, want 0600", stObj.Mode().Perm())
		}
		if err := os.WriteFile(targetObj, []byte("not-zlib"), 0o600); err != nil {
			return err
		}
		if _, err := writeLooseGitObjectAt(gitDirF, "blob", []byte("corrupt-check\n")); !errors.Is(err, ErrConflict) {
			return fmt.Errorf("expected ErrConflict on corrupt loose object, got %v", err)
		}
		if err := os.Remove(targetObj); err != nil {
			return err
		}
		if err := os.Symlink("/etc/passwd", targetObj); err != nil {
			return err
		}
		_, symErr := writeLooseGitObjectAt(gitDirF, "blob", []byte("corrupt-check\n"))
		_ = os.Remove(targetObj)
		if !errors.Is(symErr, project.ErrInsecurePermissions) {
			return fmt.Errorf("expected ErrInsecurePermissions on symlink loose object, got %v", symErr)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	// 3. HEAD symlink triggers ErrInsecurePermissions (ELOOP).
	headPath := filepath.Join(gitDir, "HEAD")
	headBytes, err := os.ReadFile(headPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(headPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/etc/passwd", headPath); err != nil {
		t.Fatal(err)
	}
	if err := svc.ReconcileScope(project.ScopePersonal); !errors.Is(err, project.ErrInsecurePermissions) {
		t.Fatalf("ReconcileScope on HEAD symlink err = %v, want ErrInsecurePermissions", err)
	}
	_ = os.Remove(headPath)
	_ = os.WriteFile(headPath, headBytes, 0o600)
}
