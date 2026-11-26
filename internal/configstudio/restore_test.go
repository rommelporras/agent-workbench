package configstudio

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/agent-workbench/agent-workbench/internal/project"
)

type fakeSnapshotStore struct {
	snaps       map[string]SnapshotRecord
	blobs       map[string][]byte
	backupCalls int
	lastBackup  []byte
}

func newFakeSnapshotStore() *fakeSnapshotStore {
	return &fakeSnapshotStore{
		snaps: make(map[string]SnapshotRecord),
		blobs: make(map[string][]byte),
	}
}

func (f *fakeSnapshotStore) GetSnapshot(rootID, snapshotID string, _ ...project.Scope) (SnapshotRecord, error) {
	s, ok := f.snaps[rootID+":"+snapshotID]
	if !ok {
		return SnapshotRecord{}, ErrNotFound
	}
	return s, nil
}

func (f *fakeSnapshotStore) ReadSnapshotBlob(rootID, snapshotID, relPath string, _ ...project.Scope) ([]byte, error) {
	b, ok := f.blobs[rootID+":"+snapshotID+":"+relPath]
	if !ok {
		return nil, ErrNotFound
	}
	return append([]byte(nil), b...), nil
}

func (f *fakeSnapshotStore) ReadSnapshotBlobAtCommit(rootID, snapshotID, expectedCommitSHA, relPath string, _ ...project.Scope) ([]byte, error) {
	rec, ok := f.snaps[rootID+":"+snapshotID]
	if !ok {
		return nil, ErrNotFound
	}
	if rec.ImmutableCommitSHA != expectedCommitSHA {
		return nil, ErrConflict
	}
	return f.ReadSnapshotBlob(rootID, snapshotID, relPath)
}

func (f *fakeSnapshotStore) BackupSingleFileBuffer(cfgRoot project.ConfigRoot, relPath string, mode os.FileMode, buf []byte, reason string) (SnapshotRecord, error) {
	f.backupCalls++
	f.lastBackup = append([]byte(nil), buf...)
	rec := SnapshotRecord{
		ID:                 "snap_0123456789abcdef",
		ImmutableCommitSHA: strings.Repeat("b", 40),
		CreatedAt:          time.Now().UTC(),
	}
	f.snaps[cfgRoot.ID+":"+rec.ID] = rec
	f.blobs[cfgRoot.ID+":"+rec.ID+":"+relPath] = append([]byte(nil), buf...)
	return rec, nil
}

func setupRestoreTest(t *testing.T) (string, *project.Store, *Service, *fakeSnapshotStore, *RestoreService) {
	t.Helper()
	base := t.TempDir()
	store, err := project.NewStore(filepath.Join(base, "state"))
	if err != nil {
		t.Fatal(err)
	}
	cs, err := NewService(store)
	if err != nil {
		t.Fatal(err)
	}
	cs = cs.WithStatFS(func(int) string { return "ext4" })
	fakes := newFakeSnapshotStore()
	rs, err := NewRestoreService(store, cs, fakes)
	if err != nil {
		t.Fatal(err)
	}
	return base, store, cs, fakes, rs
}

func TestRestoreNativeRepoGitHappyPathAndSingleUse(t *testing.T) {
	base, store, _, fakes, rs := setupRestoreTest(t)
	repo := filepath.Join(base, "repo")
	if err := os.MkdirAll(filepath.Join(repo, "agents"), 0o755); err != nil {
		t.Fatal(err)
	}
	runGitTest(t, repo, "init", "-b", "main")
	runGitTest(t, repo, "config", "user.email", "test@example.com")
	runGitTest(t, repo, "config", "user.name", "Test")

	target := filepath.Join(repo, "agents", "run.sh")
	if err := os.WriteFile(target, []byte("#!/bin/sh\necho v1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	runGitTest(t, repo, "add", "agents/run.sh")
	runGitTest(t, repo, "commit", "-m", "v1")

	if err := os.WriteFile(target, []byte("#!/bin/sh\necho v2\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	cfg, err := store.AddConfigRoot(project.AddConfigRootInput{
		Scope:        project.ScopePersonal,
		Tool:         "kiro-cli",
		Surface:      project.SurfaceWSLCLI,
		Path:         repo,
		IncludeGlobs: []string{"agents/**"},
	})
	if err != nil {
		t.Fatal(err)
	}

	prev, err := rs.CreateRestorePreview(CreateRestorePreviewInput{
		RootID:      cfg.ID,
		FileID:      "agents/run.sh",
		SourceStore: SourceStoreNativeRepoGit,
		CommitSHA:   "HEAD",
	})
	if err != nil {
		t.Fatal(err)
	}
	if !prev.HasDiff || !strings.Contains(prev.Diff, "+echo v1") {
		t.Fatalf("unexpected diff: %+v", prev)
	}

	res, err := rs.ExecuteRestore(ExecuteRestoreInput{
		PreviewID:                 prev.PreviewID,
		ConfirmTargetAgentStopped: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !res.Renamed || !res.PostWriteVerified || fakes.backupCalls != 1 {
		t.Fatalf("unexpected restore result: %+v backups=%d", res, fakes.backupCalls)
	}
	if string(fakes.lastBackup) != "#!/bin/sh\necho v2\n" {
		t.Fatalf("backup preimage = %q, want v2", fakes.lastBackup)
	}
	got, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "#!/bin/sh\necho v1\n" {
		t.Fatalf("restored bytes = %q, want v1", got)
	}
	info, err := os.Stat(target)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o755 {
		t.Fatalf("mode = %04o, want 0755", info.Mode().Perm())
	}

	// Single-use preview rejects second execute.
	if _, err := rs.ExecuteRestore(ExecuteRestoreInput{
		PreviewID:                 prev.PreviewID,
		ConfirmTargetAgentStopped: true,
	}); !errors.Is(err, ErrPreviewConsumed) {
		t.Fatalf("expected ErrPreviewConsumed, got %v", err)
	}
}

func TestRestoreRejectsBeforeBackup(t *testing.T) {
	base, store, cs, fakes, rs := setupRestoreTest(t)
	rootDir := filepath.Join(base, "kiro")
	if err := os.MkdirAll(filepath.Join(rootDir, "agents"), 0o755); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(rootDir, "agents", "rule.md")
	if err := os.WriteFile(target, []byte("current\n"), 0o644); err != nil {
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
	snapID := "snap_aaaaaaaaaaaaaaaa"
	fakes.snaps[cfg.ID+":"+snapID] = SnapshotRecord{ID: snapID, ImmutableCommitSHA: strings.Repeat("c", 40)}
	fakes.blobs[cfg.ID+":"+snapID+":agents/rule.md"] = []byte("restored\n")

	makePreview := func() RestorePreview {
		t.Helper()
		p, err := rs.CreateRestorePreview(CreateRestorePreviewInput{
			RootID:      cfg.ID,
			FileID:      "agents/rule.md",
			SourceStore: SourceStorePrivateConfigsGit,
			SnapshotID:  snapID,
		})
		if err != nil {
			t.Fatal(err)
		}
		return p
	}

	// 1. Missing confirmation.
	p1 := makePreview()
	if _, err := rs.ExecuteRestore(ExecuteRestoreInput{PreviewID: p1.PreviewID, ConfirmTargetAgentStopped: false}); !errors.Is(err, ErrPolicyDenied) {
		t.Fatalf("expected ErrPolicyDenied without confirm, got %v", err)
	}

	// 2. Expired preview.
	now := time.Now().UTC()
	rs.nowFn = func() time.Time { return now }
	pExp := makePreview()
	rs.nowFn = func() time.Time { return now.Add(DefaultRestorePreviewTTL + time.Minute) }
	if _, err := rs.ExecuteRestore(ExecuteRestoreInput{PreviewID: pExp.PreviewID, ConfirmTargetAgentStopped: true}); !errors.Is(err, ErrPreviewExpired) {
		t.Fatalf("expected ErrPreviewExpired, got %v", err)
	}
	rs.nowFn = func() time.Time { return time.Now().UTC() }

	// 3. Hard-linked target (nlink > 1) rejected before backup.
	pHard := makePreview()
	hardLink := filepath.Join(base, "hardlink.md")
	if err := os.Link(target, hardLink); err != nil {
		t.Fatal(err)
	}
	if _, err := rs.ExecuteRestore(ExecuteRestoreInput{PreviewID: pHard.PreviewID, ConfirmTargetAgentStopped: true}); !errors.Is(err, ErrRestoreIneligible) {
		t.Fatalf("expected ErrRestoreIneligible for hardlink, got %v", err)
	}
	_ = os.Remove(hardLink)

	// 4. Current disk hash mismatch rejected before backup.
	pMismatch := makePreview()
	if err := os.WriteFile(target, []byte("changed-on-disk\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := rs.ExecuteRestore(ExecuteRestoreInput{PreviewID: pMismatch.PreviewID, ConfirmTargetAgentStopped: true}); !errors.Is(err, ErrConflict) {
		t.Fatalf("expected ErrConflict on disk mismatch, got %v", err)
	}

	// 5. Secret in preimage buffer on disk rejected BEFORE backup (even when preview matches its hash).
	secretBody := []byte("token=" + "ghp_" + "AbCdEfGhIjKlMnOpQrStUvWxYz123456\n")
	if err := os.WriteFile(target, secretBody, 0o644); err != nil {
		t.Fatal(err)
	}
	secSum := sha256.Sum256(secretBody)
	pSec := pMismatch
	pSec.PreviewID = "rst_1111111111111111"
	pSec.ExpectedCurrentSHA256 = "sha256:" + hex.EncodeToString(secSum[:])
	if err := store.WithScopeWriteLock(project.ScopePersonal, func(scopeDir *os.File) error {
		rd, err := project.EnsurePrivateDirAt(int(scopeDir.Fd()), "restores")
		if err != nil {
			return err
		}
		defer rd.Close()
		pd, err := project.EnsurePrivateDirAt(int(rd.Fd()), "previews")
		if err != nil {
			return err
		}
		defer pd.Close()
		return project.WriteJSONAtomicAt(pd, pSec.PreviewID+".json", pSec)
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := rs.ExecuteRestore(ExecuteRestoreInput{PreviewID: pSec.PreviewID, ConfirmTargetAgentStopped: true}); !errors.Is(err, ErrPolicyDenied) {
		t.Fatalf("expected ErrPolicyDenied for secret in preimage, got %v", err)
	}

	// 6. Non-ext4 (9p) target rejected before backup.
	if err := os.WriteFile(target, []byte("current\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	p9p := makePreview()
	rs.cs = cs.WithStatFS(func(int) string { return "9p" })
	if _, err := rs.ExecuteRestore(ExecuteRestoreInput{PreviewID: p9p.PreviewID, ConfirmTargetAgentStopped: true}); !errors.Is(err, ErrUnsupportedFS) {
		t.Fatalf("expected ErrUnsupportedFS for 9p, got %v", err)
	}
	rs.cs = cs

	if fakes.backupCalls != 0 {
		t.Fatalf("expected zero backup calls on pre-backup rejections, got %d", fakes.backupCalls)
	}
}

func TestRestorePreRenameAbortAndPostRenameFailureReporting(t *testing.T) {
	base, store, _, _, rs := setupRestoreTest(t)
	rootDir := filepath.Join(base, "kiro")
	if err := os.MkdirAll(filepath.Join(rootDir, "agents"), 0o755); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(rootDir, "agents", "rule.md")
	if err := os.WriteFile(target, []byte("before\n"), 0o644); err != nil {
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
	snapID := "snap_bbbbbbbbbbbbbbbb"
	rs.snaps.(*fakeSnapshotStore).snaps[cfg.ID+":"+snapID] = SnapshotRecord{ID: snapID, ImmutableCommitSHA: strings.Repeat("d", 40)}
	rs.snaps.(*fakeSnapshotStore).blobs[cfg.ID+":"+snapID+":agents/rule.md"] = []byte("after\n")

	// Pre-rename modification aborts without overwriting.
	p1, err := rs.CreateRestorePreview(CreateRestorePreviewInput{
		RootID: cfg.ID, FileID: "agents/rule.md", SourceStore: SourceStorePrivateConfigsGit, SnapshotID: snapID,
	})
	if err != nil {
		t.Fatal(err)
	}
	rs.beforeRenameHook = func() error {
		return os.WriteFile(target, []byte("concurrent-edit\n"), 0o644)
	}
	res1, err := rs.ExecuteRestore(ExecuteRestoreInput{PreviewID: p1.PreviewID, ConfirmTargetAgentStopped: true})
	if !errors.Is(err, ErrConflict) || res1.Renamed {
		t.Fatalf("expected ErrConflict with Renamed=false, got err=%v res=%+v", err, res1)
	}
	rs.beforeRenameHook = nil

	// Post-rename modification reports Renamed=true + PostWriteVerified=false.
	if err := os.WriteFile(target, []byte("before\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	p2, err := rs.CreateRestorePreview(CreateRestorePreviewInput{
		RootID: cfg.ID, FileID: "agents/rule.md", SourceStore: SourceStorePrivateConfigsGit, SnapshotID: snapID,
	})
	if err != nil {
		t.Fatal(err)
	}
	rs.afterRenameHook = func() error {
		// Simulate external process modifying file immediately after Renameat.
		return os.WriteFile(target, []byte("clobbered-after-rename\n"), 0o644)
	}
	// Note: afterRenameHook returning error triggers ErrPostWriteVerificationFailed with Renamed=true.
	res2, err := rs.ExecuteRestore(ExecuteRestoreInput{PreviewID: p2.PreviewID, ConfirmTargetAgentStopped: true})
	if !errors.Is(err, ErrPostWriteVerificationFailed) || !res2.Renamed || res2.PostWriteVerified {
		t.Fatalf("expected ErrPostWriteVerificationFailed with Renamed=true, got err=%v res=%+v", err, res2)
	}
	_ = syscall.Errno(0)
}

func TestRestoreBlocksSecretReplacementTraversalModesDriftGitSymlinkAndAlias(t *testing.T) {
	base, store, _, fakes, rs := setupRestoreTest(t)
	repo := filepath.Join(base, "repo")
	if err := os.MkdirAll(filepath.Join(repo, "agents"), 0o755); err != nil {
		t.Fatal(err)
	}
	runGitTest(t, repo, "init", "-b", "main")
	runGitTest(t, repo, "config", "user.email", "test@example.com")
	runGitTest(t, repo, "config", "user.name", "Test")

	target := filepath.Join(repo, "agents", "rule.md")
	if err := os.WriteFile(target, []byte("clean\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("rule.md", filepath.Join(repo, "agents", "link.md")); err != nil {
		t.Fatal(err)
	}
	runGitTest(t, repo, "add", "agents/rule.md", "agents/link.md")
	runGitTest(t, repo, "commit", "-m", "init")

	cfg, err := store.AddConfigRoot(project.AddConfigRootInput{
		Scope:        project.ScopePersonal,
		Tool:         "kiro-cli",
		Surface:      project.SurfaceWSLCLI,
		Path:         repo,
		IncludeGlobs: []string{"agents/**"},
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. Secret in replacementBytes blocked at CreateRestorePreview.
	secretSnap := "snap_cccccccccccccccc"
	fakes.snaps[cfg.ID+":"+secretSnap] = SnapshotRecord{ID: secretSnap, ImmutableCommitSHA: strings.Repeat("e", 40)}
	fakes.blobs[cfg.ID+":"+secretSnap+":agents/rule.md"] = []byte("tok=" + "ghp_" + "AbCdEfGhIjKlMnOpQrStUvWxYz123456\n")
	if _, err := rs.CreateRestorePreview(CreateRestorePreviewInput{
		RootID: cfg.ID, FileID: "agents/rule.md", SourceStore: SourceStorePrivateConfigsGit, SnapshotID: secretSnap,
	}); !errors.Is(err, ErrPolicyDenied) {
		t.Fatalf("expected ErrPolicyDenied for secret in replacementBytes, got %v", err)
	}

	// 2. Traversal ".." in file_id rejected.
	if _, err := rs.CreateRestorePreview(CreateRestorePreviewInput{
		RootID: cfg.ID, FileID: "agents/../agents/rule.md", SourceStore: SourceStoreNativeRepoGit, CommitSHA: "HEAD",
	}); !errors.Is(err, ErrPathEscape) {
		t.Fatalf("expected ErrPathEscape for traversal file_id, got %v", err)
	}

	// 3. Disallowed mode bits (0666, 0444) rejected before backup.
	for _, perm := range []os.FileMode{0o666, 0o444} {
		if err := os.Chmod(target, perm); err != nil {
			t.Fatal(err)
		}
		if _, err := rs.CreateRestorePreview(CreateRestorePreviewInput{
			RootID: cfg.ID, FileID: "agents/rule.md", SourceStore: SourceStoreNativeRepoGit, CommitSHA: "HEAD",
		}); !errors.Is(err, ErrRestoreIneligible) {
			t.Fatalf("expected ErrRestoreIneligible for mode %04o, got %v", perm, err)
		}
	}
	if err := os.Chmod(target, 0o644); err != nil {
		t.Fatal(err)
	}

	// 4. Git symlink (120000) in native_repo_git rejected even if disk file is regular.
	_ = os.Remove(filepath.Join(repo, "agents", "link.md"))
	if err := os.WriteFile(filepath.Join(repo, "agents", "link.md"), []byte("regular\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := rs.CreateRestorePreview(CreateRestorePreviewInput{
		RootID: cfg.ID, FileID: "agents/link.md", SourceStore: SourceStoreNativeRepoGit, CommitSHA: "HEAD",
	}); !errors.Is(err, ErrRestoreIneligible) {
		t.Fatalf("expected ErrRestoreIneligible for Git symlink 120000, got %v", err)
	}

	// 5. Regular-file symlink alias (alias.json -> settings.json) rejects alias.json and blocks mutable settings.json.
	realSettings := filepath.Join(base, "settings.json")
	if err := os.WriteFile(realSettings, []byte("{}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	aliasPath := filepath.Join(base, "alias.json")
	if err := os.Symlink(realSettings, aliasPath); err != nil {
		t.Fatal(err)
	}
	aliasCfg, err := store.AddConfigRoot(project.AddConfigRootInput{
		Scope:        project.ScopePersonal,
		Tool:         "claude-code",
		Surface:      project.SurfaceWSLCLI,
		Path:         aliasPath,
		IncludeGlobs: []string{"alias.json", "settings.json"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rs.CreateRestorePreview(CreateRestorePreviewInput{
		RootID: aliasCfg.ID, FileID: "alias.json", SourceStore: SourceStorePrivateConfigsGit, SnapshotID: secretSnap,
	}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound for alias.json on regular-file root, got %v", err)
	}
	if _, err := rs.CreateRestorePreview(CreateRestorePreviewInput{
		RootID: aliasCfg.ID, FileID: "settings.json", SourceStore: SourceStorePrivateConfigsGit, SnapshotID: secretSnap,
	}); !errors.Is(err, ErrRestoreIneligible) {
		t.Fatalf("expected ErrRestoreIneligible for mutable settings.json, got %v", err)
	}

	// 6. RegistrationRevision drift rejected before backup.
	cleanSnap := "snap_dddddddddddddddd"
	fakes.snaps[cfg.ID+":"+cleanSnap] = SnapshotRecord{ID: cleanSnap, ImmutableCommitSHA: strings.Repeat("f", 40)}
	fakes.blobs[cfg.ID+":"+cleanSnap+":agents/rule.md"] = []byte("restored\n")
	pDrift, err := rs.CreateRestorePreview(CreateRestorePreviewInput{
		RootID: cfg.ID, FileID: "agents/rule.md", SourceStore: SourceStorePrivateConfigsGit, SnapshotID: cleanSnap,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.WithScopeWriteLock(project.ScopePersonal, func(scopeDir *os.File) error {
		regDir, _, err := project.OpenDirAtReadOnly(int(scopeDir.Fd()), "registry")
		if err != nil {
			return err
		}
		defer regDir.Close()
		csStore, err := project.ReadJSONFileAt[project.ConfigRootStore](regDir, "config-roots.json", project.ConfigRootStore{}, nil)
		if err != nil {
			return err
		}
		for i := range csStore.ConfigRoots {
			if csStore.ConfigRoots[i].ID == cfg.ID {
				csStore.ConfigRoots[i].RegistrationRevision++
			}
		}
		return project.WriteJSONAtomicAt(regDir, "config-roots.json", csStore)
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := rs.ExecuteRestore(ExecuteRestoreInput{PreviewID: pDrift.PreviewID, ConfirmTargetAgentStopped: true}); !errors.Is(err, ErrRootDrift) {
		t.Fatalf("expected ErrRootDrift on registration_revision drift, got %v", err)
	}
	if fakes.backupCalls != 0 {
		t.Fatalf("expected zero backup calls, got %d", fakes.backupCalls)
	}
}

func TestRestoreConcurrentSerializationParentMoveAndCommitCheck(t *testing.T) {
	base, store, _, fakes, rs := setupRestoreTest(t)
	rootDir := filepath.Join(base, "kiro")
	subDir := filepath.Join(rootDir, "agents", "nested")
	if err := os.MkdirAll(subDir, 0o755); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(subDir, "rule.md")
	if err := os.WriteFile(target, []byte("v2\n"), 0o644); err != nil {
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

	snapID := "snap_1234567890abcdef"
	origCommit := strings.Repeat("1", 40)
	fakes.snaps[cfg.ID+":"+snapID] = SnapshotRecord{ID: snapID, ImmutableCommitSHA: origCommit}
	fakes.blobs[cfg.ID+":"+snapID+":agents/nested/rule.md"] = []byte("v1\n")

	// 1. Concurrent ExecuteRestore on the same preview serializes and runs backup only once.
	pConc, err := rs.CreateRestorePreview(CreateRestorePreviewInput{
		RootID: cfg.ID, FileID: "agents/nested/rule.md", SourceStore: SourceStorePrivateConfigsGit, SnapshotID: snapID,
	})
	if err != nil {
		t.Fatal(err)
	}
	entered := make(chan struct{})
	release := make(chan struct{})
	rs.beforeRenameHook = func() error {
		close(entered)
		<-release
		return nil
	}
	type execOutcome struct {
		res RestoreResult
		err error
	}
	ch1 := make(chan execOutcome, 1)
	go func() {
		r, e := rs.ExecuteRestore(ExecuteRestoreInput{PreviewID: pConc.PreviewID, ConfirmTargetAgentStopped: true})
		ch1 <- execOutcome{r, e}
	}()
	<-entered
	ch2 := make(chan execOutcome, 1)
	go func() {
		r, e := rs.ExecuteRestore(ExecuteRestoreInput{PreviewID: pConc.PreviewID, ConfirmTargetAgentStopped: true})
		ch2 <- execOutcome{r, e}
	}()
	// Wait briefly to ensure goroutine 2 is blocked on .exec.lock before releasing goroutine 1.
	time.Sleep(30 * time.Millisecond)
	close(release)
	out1 := <-ch1
	out2 := <-ch2
	rs.beforeRenameHook = nil
	if out1.err != nil || !out1.res.Renamed || !out1.res.PostWriteVerified {
		t.Fatalf("goroutine 1 failed: err=%v res=%+v", out1.err, out1.res)
	}
	if !errors.Is(out2.err, ErrPreviewConsumed) || out2.res.Renamed {
		t.Fatalf("goroutine 2 should fail ErrPreviewConsumed before backup, got err=%v res=%+v", out2.err, out2.res)
	}
	if fakes.backupCalls != 1 {
		t.Fatalf("expected 1 backup call for serialized concurrent executes, got %d", fakes.backupCalls)
	}

	// 2. Private-source commit SHA change with identical bytes is rejected before backup.
	if err := os.WriteFile(target, []byte("v2\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	pCommit, err := rs.CreateRestorePreview(CreateRestorePreviewInput{
		RootID: cfg.ID, FileID: "agents/nested/rule.md", SourceStore: SourceStorePrivateConfigsGit, SnapshotID: snapID,
	})
	if err != nil {
		t.Fatal(err)
	}
	fakes.snaps[cfg.ID+":"+snapID] = SnapshotRecord{ID: snapID, ImmutableCommitSHA: strings.Repeat("2", 40)}
	if _, err := rs.ExecuteRestore(ExecuteRestoreInput{PreviewID: pCommit.PreviewID, ConfirmTargetAgentStopped: true}); !errors.Is(err, ErrConflict) {
		t.Fatalf("expected ErrConflict when snapshot commit SHA changed, got %v", err)
	}
	if fakes.backupCalls != 1 {
		t.Fatalf("expected no backup on commit mismatch, got %d", fakes.backupCalls)
	}
	fakes.snaps[cfg.ID+":"+snapID] = SnapshotRecord{ID: snapID, ImmutableCommitSHA: origCommit}

	// 3. Moved parent directory before Renameat aborts with ErrRootDrift and Renamed=false.
	pMoveBefore, err := rs.CreateRestorePreview(CreateRestorePreviewInput{
		RootID: cfg.ID, FileID: "agents/nested/rule.md", SourceStore: SourceStorePrivateConfigsGit, SnapshotID: snapID,
	})
	if err != nil {
		t.Fatal(err)
	}
	movedDir := filepath.Join(base, "moved-nested")
	rs.beforeRenameHook = func() error {
		if err := os.Rename(subDir, movedDir); err != nil {
			return err
		}
		return os.MkdirAll(subDir, 0o755)
	}
	resMoveBefore, err := rs.ExecuteRestore(ExecuteRestoreInput{PreviewID: pMoveBefore.PreviewID, ConfirmTargetAgentStopped: true})
	rs.beforeRenameHook = nil
	if !errors.Is(err, ErrRootDrift) || resMoveBefore.Renamed {
		t.Fatalf("expected ErrRootDrift with Renamed=false on parent move before rename, got err=%v res=%+v", err, resMoveBefore)
	}
	_ = os.RemoveAll(subDir)
	if err := os.Rename(movedDir, subDir); err != nil {
		t.Fatal(err)
	}

	// 4. Moved parent directory after Renameat fails Step 6 verification with Renamed=true.
	if err := os.WriteFile(target, []byte("v2\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	pMoveAfter, err := rs.CreateRestorePreview(CreateRestorePreviewInput{
		RootID: cfg.ID, FileID: "agents/nested/rule.md", SourceStore: SourceStorePrivateConfigsGit, SnapshotID: snapID,
	})
	if err != nil {
		t.Fatal(err)
	}
	movedAfter := filepath.Join(base, "moved-after")
	rs.afterRenameHook = func() error {
		return os.Rename(subDir, movedAfter)
	}
	resMoveAfter, err := rs.ExecuteRestore(ExecuteRestoreInput{PreviewID: pMoveAfter.PreviewID, ConfirmTargetAgentStopped: true})
	rs.afterRenameHook = nil
	if !errors.Is(err, ErrPostWriteVerificationFailed) || !resMoveAfter.Renamed || resMoveAfter.PostWriteVerified {
		t.Fatalf("expected ErrPostWriteVerificationFailed with Renamed=true on parent move after rename, got err=%v res=%+v", err, resMoveAfter)
	}
}
