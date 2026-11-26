package gitops

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func runGitEnv(t *testing.T, dir string, extraEnv []string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = append(append(os.Environ(),
		"GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_AUTHOR_NAME=Test",
		"GIT_AUTHOR_EMAIL=test@example.com",
		"GIT_COMMITTER_NAME=Test",
		"GIT_COMMITTER_EMAIL=test@example.com",
	), extraEnv...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v in %s failed: %v\n%s", args, dir, err, string(out))
	}
	return string(out)
}

func initDeterministicRepo(t *testing.T, dir string) string {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	fixedEnv := []string{
		"GIT_AUTHOR_NAME=Test",
		"GIT_AUTHOR_EMAIL=test@example.com",
		"GIT_AUTHOR_DATE=2026-01-01T00:00:00Z",
		"GIT_COMMITTER_NAME=Test",
		"GIT_COMMITTER_EMAIL=test@example.com",
		"GIT_COMMITTER_DATE=2026-01-01T00:00:00Z",
	}
	runGitEnv(t, dir, fixedEnv, "init", "-b", "main")
	if err := os.WriteFile(filepath.Join(dir, "tracked.txt"), []byte("v1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGitEnv(t, dir, fixedEnv, "add", "tracked.txt")
	runGitEnv(t, dir, fixedEnv, "commit", "-m", "initial")

	resolved, err := filepath.EvalSymlinks(dir)
	if err != nil {
		t.Fatal(err)
	}
	return resolved
}

func TestComputeFingerprintV1GoldenVector(t *testing.T) {
	// Golden vector with sorted NUL-delimited records and non-UTF-8 path bytes.
	nonUTF8Path := []byte{'f', 'i', 'l', 'e', '_', 0xff, 0xfe, '.', 't', 'x', 't'}
	got := ComputeFingerprintV1(
		"0123456789abcdef0123456789abcdef01234567",
		[]IndexEntry{
			{Mode: "100644", OID: "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391", Stage: "0", Path: []byte("b.txt")},
			{Mode: "100644", OID: "d00491fd7e5bb6fa28c517a0bb32b8b506539d4d", Stage: "0", Path: nonUTF8Path},
		},
		[]WorkingTreeEntry{
			{Kind: "F", Mode: "0644", DigestHex: "2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e7ae", Path: []byte("b.txt")},
			{Kind: "L", DigestHex: "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9", Path: []byte("sym")},
		},
		[][]byte{[]byte("untracked.log")},
	)

	const wantGolden = "sha256:5bb7db2c70e8aae3799cab003283c4ce399f59df1dac94f819e33d3570303fd0"
	if got != wantGolden {
		t.Fatalf("golden fingerprint = %s, want %s", got, wantGolden)
	}

	// Verify SafeJSONPath handles non-UTF-8 bytes without panic or loss of hex.
	disp, rawHex := SafeJSONPath(nonUTF8Path)
	if !strings.Contains(disp, "\ufffd") || rawHex != hex.EncodeToString(nonUTF8Path) {
		t.Fatalf("SafeJSONPath = (%q, %q)", disp, rawHex)
	}
}

func TestInspectDirtyRepoZeroMutationsAndUntrackedInventory(t *testing.T) {
	base := t.TempDir()
	repo := initDeterministicRepo(t, filepath.Join(base, "dirty"))

	// Make repo dirty: staged change, unstaged modification, symlink, untracked file.
	if err := os.WriteFile(filepath.Join(repo, "staged.txt"), []byte("staged\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGitEnv(t, repo, nil, "add", "staged.txt")
	if err := os.WriteFile(filepath.Join(repo, "tracked.txt"), []byte("v2-modified\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("target-one", filepath.Join(repo, "link-file")); err != nil {
		t.Fatal(err)
	}
	untrackedPath := filepath.Join(repo, "notes.tmp")
	if err := os.WriteFile(untrackedPath, []byte("secret-untracked-content-1"), 0o644); err != nil {
		t.Fatal(err)
	}

	indexBefore, err := os.ReadFile(filepath.Join(repo, ".git", "index"))
	if err != nil {
		t.Fatal(err)
	}
	indexHashBefore := sha256.Sum256(indexBefore)

	res1, err := Inspect(context.Background(), repo, DefaultLimits())
	if err != nil {
		t.Fatalf("Inspect 1: %v", err)
	}
	if !res1.CaptureComplete || res1.ChangedDuringCapture || res1.WorktreeFingerprint == "" {
		t.Fatalf("unexpected inspect result: %+v", res1)
	}
	if res1.GitState.StagedCount != 1 || res1.GitState.UnstagedCount != 1 || res1.GitState.UntrackedCount != 2 {
		t.Fatalf("unexpected counts: %+v", res1.GitState)
	}

	// Verify .git/index was not mutated.
	indexAfter, err := os.ReadFile(filepath.Join(repo, ".git", "index"))
	if err != nil {
		t.Fatal(err)
	}
	if sha256.Sum256(indexAfter) != indexHashBefore {
		t.Fatalf(".git/index was mutated during Inspect")
	}

	// Changing untracked file contents must NOT change fingerprint.
	if err := os.WriteFile(untrackedPath, []byte("completely-different-content-2"), 0o644); err != nil {
		t.Fatal(err)
	}
	res2, err := Inspect(context.Background(), repo, DefaultLimits())
	if err != nil {
		t.Fatalf("Inspect 2: %v", err)
	}
	if res2.WorktreeFingerprint != res1.WorktreeFingerprint {
		t.Fatalf("untracked content change altered fingerprint: %s != %s", res2.WorktreeFingerprint, res1.WorktreeFingerprint)
	}

	// Renaming untracked file MUST change fingerprint.
	if err := os.Rename(untrackedPath, filepath.Join(repo, "notes-renamed.tmp")); err != nil {
		t.Fatal(err)
	}
	res3, err := Inspect(context.Background(), repo, DefaultLimits())
	if err != nil {
		t.Fatalf("Inspect 3: %v", err)
	}
	if res3.WorktreeFingerprint == res1.WorktreeFingerprint {
		t.Fatalf("untracked filename change did not alter fingerprint")
	}
}

func TestSymlinksHashedAsLinksAndDangling(t *testing.T) {
	base := t.TempDir()
	repo := initDeterministicRepo(t, filepath.Join(base, "sym-repo"))

	targetFile := filepath.Join(base, "outside-target.txt")
	if err := os.WriteFile(targetFile, []byte("outside-v1"), 0o644); err != nil {
		t.Fatal(err)
	}
	symPath := filepath.Join(repo, "ext-link")
	if err := os.Symlink(targetFile, symPath); err != nil {
		t.Fatal(err)
	}
	runGitEnv(t, repo, nil, "add", "ext-link")
	runGitEnv(t, repo, nil, "commit", "-m", "add symlink")

	// Modify symlink to point to a dangling target (working-tree modification).
	if err := os.Remove(symPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/nonexistent/dangling-target-a", symPath); err != nil {
		t.Fatal(err)
	}
	res1, err := Inspect(context.Background(), repo, DefaultLimits())
	if err != nil {
		t.Fatalf("Inspect dangling symlink 1: %v", err)
	}

	// Change dangling target string -> fingerprint must change.
	if err := os.Remove(symPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/nonexistent/dangling-target-b", symPath); err != nil {
		t.Fatal(err)
	}
	res2, err := Inspect(context.Background(), repo, DefaultLimits())
	if err != nil {
		t.Fatalf("Inspect dangling symlink 2: %v", err)
	}
	if res1.WorktreeFingerprint == res2.WorktreeFingerprint {
		t.Fatalf("symlink target change did not alter fingerprint")
	}
}

func TestUnbornDetachedAndConflictStages(t *testing.T) {
	base := t.TempDir()

	// 1. Unborn HEAD.
	unbornRepo := filepath.Join(base, "unborn")
	if err := os.MkdirAll(unbornRepo, 0o755); err != nil {
		t.Fatal(err)
	}
	runGitEnv(t, unbornRepo, nil, "init", "-b", "main")
	resUnborn, err := Inspect(context.Background(), unbornRepo, DefaultLimits())
	if err != nil {
		t.Fatalf("Inspect unborn: %v", err)
	}
	if !resUnborn.CaptureComplete || resUnborn.GitState.HeadState != "unborn" || resUnborn.GitState.Head != "unborn" {
		t.Fatalf("unexpected unborn state: %+v", resUnborn.GitState)
	}

	// 2. Detached HEAD.
	repo := initDeterministicRepo(t, filepath.Join(base, "detached"))
	runGitEnv(t, repo, nil, "checkout", "--detach", "HEAD")
	resDetached, err := Inspect(context.Background(), repo, DefaultLimits())
	if err != nil {
		t.Fatalf("Inspect detached: %v", err)
	}
	if !resDetached.CaptureComplete || resDetached.GitState.HeadState != "detached" {
		t.Fatalf("unexpected detached state: %+v", resDetached.GitState)
	}

	// 3. Merge conflict stages (1/2/3).
	conflictRepo := initDeterministicRepo(t, filepath.Join(base, "conflict"))
	fixedEnv := []string{
		"GIT_AUTHOR_NAME=Test",
		"GIT_AUTHOR_EMAIL=test@example.com",
		"GIT_COMMITTER_NAME=Test",
		"GIT_COMMITTER_EMAIL=test@example.com",
	}
	runGitEnv(t, conflictRepo, fixedEnv, "checkout", "-b", "side")
	if err := os.WriteFile(filepath.Join(conflictRepo, "tracked.txt"), []byte("side\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGitEnv(t, conflictRepo, fixedEnv, "commit", "-am", "side")
	runGitEnv(t, conflictRepo, fixedEnv, "checkout", "main")
	if err := os.WriteFile(filepath.Join(conflictRepo, "tracked.txt"), []byte("main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGitEnv(t, conflictRepo, fixedEnv, "commit", "-am", "main")

	mergeCmd := exec.Command("git", "merge", "side")
	mergeCmd.Dir = conflictRepo
	mergeCmd.Env = append(append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1"), fixedEnv...)
	_ = mergeCmd.Run() // Expected conflict exit 1.

	resConflict, err := Inspect(context.Background(), conflictRepo, DefaultLimits())
	if err != nil {
		t.Fatalf("Inspect conflict: %v", err)
	}
	if !resConflict.CaptureComplete || resConflict.GitState.UnmergedCount != 1 {
		t.Fatalf("expected UnmergedCount=1, got %+v", resConflict.GitState)
	}
}

func TestBoundsAndIncompleteCaptureFailClosed(t *testing.T) {
	base := t.TempDir()
	repo := initDeterministicRepo(t, filepath.Join(base, "bounds"))
	if err := os.WriteFile(filepath.Join(repo, "tracked.txt"), []byte(strings.Repeat("x", 1024)), 0o644); err != nil {
		t.Fatal(err)
	}

	// 1. MaxFileReadBytes exceeded.
	lim := DefaultLimits()
	lim.MaxFileReadBytes = 100
	res, err := Inspect(context.Background(), repo, lim)
	if !errors.Is(err, ErrLimitExceeded) || res.CaptureComplete || res.WorktreeFingerprint != "" {
		t.Fatalf("MaxFileReadBytes: err=%v res=%+v", err, res)
	}

	// 2. MaxChildProcs exceeded.
	lim = DefaultLimits()
	lim.MaxChildProcs = 2
	res, err = Inspect(context.Background(), repo, lim)
	if !errors.Is(err, ErrLimitExceeded) || res.CaptureComplete || res.WorktreeFingerprint != "" {
		t.Fatalf("MaxChildProcs: err=%v res=%+v", err, res)
	}

	// 3. MaxCommandOutputBytes exceeded.
	lim = DefaultLimits()
	lim.MaxCommandOutputBytes = 10
	res, err = Inspect(context.Background(), repo, lim)
	if !errors.Is(err, ErrLimitExceeded) || res.CaptureComplete || res.WorktreeFingerprint != "" {
		t.Fatalf("MaxCommandOutputBytes: err=%v res=%+v", err, res)
	}

	// 4. Cancelled/expired context.
	ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel()
	res, err = Inspect(ctx, repo, DefaultLimits())
	if !errors.Is(err, ErrLimitExceeded) || res.CaptureComplete || res.WorktreeFingerprint != "" {
		t.Fatalf("expired ctx: err=%v res=%+v", err, res)
	}

	// 5. MaxTotalReadBytes exceeded across first pass (2 files * 1024 bytes > 1500).
	if err := os.WriteFile(filepath.Join(repo, "second.txt"), []byte(strings.Repeat("y", 1024)), 0o644); err != nil {
		t.Fatal(err)
	}
	runGitEnv(t, repo, nil, "add", "second.txt")
	if err := os.WriteFile(filepath.Join(repo, "second.txt"), []byte(strings.Repeat("z", 1024)), 0o644); err != nil {
		t.Fatal(err)
	}
	res, err = Inspect(context.Background(), repo, Limits{MaxTotalReadBytes: 1500})
	if !errors.Is(err, ErrLimitExceeded) || res.CaptureComplete || res.WorktreeFingerprint != "" {
		t.Fatalf("MaxTotalReadBytes first pass: err=%v res=%+v", err, res)
	}

	// 5b. Shared total byte budget across first + second verification pass (2048 * 2 = 4096 bytes).
	res, err = Inspect(context.Background(), repo, Limits{MaxFileReadBytes: 4096, MaxTotalReadBytes: 3000})
	if !errors.Is(err, ErrLimitExceeded) || res.CaptureComplete || res.WorktreeFingerprint != "" {
		t.Fatalf("MaxTotalReadBytes second verification pass: err=%v res=%+v", err, res)
	}
	resOK, errOK := Inspect(context.Background(), repo, Limits{MaxFileReadBytes: 4096, MaxTotalReadBytes: 4096})
	if errOK != nil || !resOK.CaptureComplete || resOK.BytesRead != 4096 {
		t.Fatalf("shared byte budget exact pass: err=%v res=%+v", errOK, resOK)
	}

	// 6. MaxTrackedFiles exceeded.
	res, err = Inspect(context.Background(), repo, Limits{MaxTrackedFiles: 1})
	if !errors.Is(err, ErrLimitExceeded) || res.CaptureComplete || res.WorktreeFingerprint != "" {
		t.Fatalf("MaxTrackedFiles: err=%v res=%+v", err, res)
	}
}

func TestIntermediateDirReplacementAndEnvNeutralization(t *testing.T) {
	base := t.TempDir()
	repo := initDeterministicRepo(t, filepath.Join(base, "dir-replace"))

	// Create tracked subdir/file.txt and commit it.
	subDir := filepath.Join(repo, "sub")
	if err := os.MkdirAll(subDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(subDir, "file.txt"), []byte("hello"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGitEnv(t, repo, nil, "add", "sub/file.txt")
	runGitEnv(t, repo, nil, "commit", "-m", "add subdir")

	// Replace tracked directory `sub` with a regular file -> ENOTDIR must be treated as deleted, not ErrIncompleteCapture.
	if err := os.RemoveAll(subDir); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(subDir, []byte("regular-file-replacing-dir"), 0o644); err != nil {
		t.Fatal(err)
	}
	resFile, err := Inspect(context.Background(), repo, DefaultLimits())
	if err != nil || !resFile.CaptureComplete {
		t.Fatalf("Inspect with dir->file replacement: err=%v res=%+v", err, resFile)
	}

	// Replace `sub` with a symlink to another dir containing `file.txt` -> must NOT follow intermediate symlink.
	otherDir := filepath.Join(repo, "other")
	if err := os.MkdirAll(otherDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(otherDir, "file.txt"), []byte("trap"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(subDir); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("other", subDir); err != nil {
		t.Fatal(err)
	}
	resSym, err := Inspect(context.Background(), repo, DefaultLimits())
	if err != nil || !resSym.CaptureComplete {
		t.Fatalf("Inspect with dir->symlink replacement: err=%v res=%+v", err, resSym)
	}

	// Poisoned repo config helpers & parent GIT_* env vars must be neutralized.
	marker := filepath.Join(base, "helper-ran")
	runGitEnv(t, repo, nil, "config", "core.fsmonitor", "touch "+marker)
	runGitEnv(t, repo, nil, "config", "diff.external", "touch "+marker)
	t.Setenv("GIT_DIR", filepath.Join(base, "wrong.git"))
	t.Setenv("GIT_WORK_TREE", base)
	t.Setenv("GIT_INDEX_FILE", filepath.Join(base, "wrong.idx"))

	resEnv, err := Inspect(context.Background(), repo, DefaultLimits())
	if err != nil || !resEnv.CaptureComplete {
		t.Fatalf("Inspect with poisoned env/config: err=%v res=%+v", err, resEnv)
	}
	if _, statErr := os.Stat(marker); !os.IsNotExist(statErr) {
		t.Fatalf("configured git helper executed during Inspect")
	}
}

func TestIncompleteUpstreamTraversalFailsClosed(t *testing.T) {
	base := t.TempDir()
	remote := filepath.Join(base, "remote.git")
	if err := os.MkdirAll(remote, 0o755); err != nil {
		t.Fatal(err)
	}
	runGitEnv(t, remote, nil, "init", "--bare")

	repo := initDeterministicRepo(t, filepath.Join(base, "local"))
	runGitEnv(t, repo, nil, "remote", "add", "origin", remote)
	runGitEnv(t, repo, nil, "push", "-u", "origin", "main")

	// Corrupt the upstream ref to point to a missing object OID so rev-list fails.
	upRef := filepath.Join(repo, ".git", "refs", "remotes", "origin", "main")
	if err := os.WriteFile(upRef, []byte("ffffffffffffffffffffffffffffffffffffffff\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	res, err := Inspect(context.Background(), repo, DefaultLimits())
	if !errors.Is(err, ErrIncompleteCapture) || res.CaptureComplete || res.WorktreeFingerprint != "" {
		t.Fatalf("corrupt upstream ref: err=%v res=%+v", err, res)
	}
}

func TestProvenanceIdentityDriftCustomFilterAndFIFO(t *testing.T) {
	base := t.TempDir()
	repo := initDeterministicRepo(t, filepath.Join(base, "hardened"))

	// 1. Completed capture populates CaptureFinishedAt and ChildProcsUsed.
	okRes, err := Inspect(context.Background(), repo, DefaultLimits())
	if err != nil {
		t.Fatalf("Inspect: %v", err)
	}
	if okRes.CaptureFinishedAt.IsZero() || okRes.ChildProcsUsed <= 0 {
		t.Fatalf("missing provenance on completed capture: %+v", okRes)
	}

	// 2. Identity drift fails BEFORE reading HEAD/status/files.
	driftRes, driftErr := InspectWithOptions(context.Background(), repo, DefaultLimits(), InspectOptions{
		ExpectedRepoPath:     repo,
		ExpectedGitCommonDir: filepath.Join(base, "other-common.git"),
	})
	if !errors.Is(driftErr, ErrIdentityDrift) || driftRes.CaptureComplete || driftRes.GitState.Head != "" || driftRes.GitState.Branch != "" {
		t.Fatalf("expected ErrIdentityDrift with empty GitState, got err=%v res=%+v", driftErr, driftRes)
	}
	if driftRes.CaptureFinishedAt.IsZero() || driftRes.ChildProcsUsed <= 0 {
		t.Fatalf("missing provenance on drift error: %+v", driftRes)
	}

	// 3. Custom local clean filter + .gitattributes must NOT execute during Inspect.
	marker := filepath.Join(base, "evil-filter-ran")
	runGitEnv(t, repo, nil, "config", "filter.evil.clean", "touch "+marker)
	if err := os.WriteFile(filepath.Join(repo, ".gitattributes"), []byte("* filter=evil\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "tracked.txt"), []byte("dirty-with-evil-filter\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	filterRes, filterErr := Inspect(context.Background(), repo, DefaultLimits())
	if filterErr != nil || !filterRes.CaptureComplete {
		t.Fatalf("Inspect with custom filter failed: err=%v res=%+v", filterErr, filterRes)
	}
	if _, statErr := os.Stat(marker); !os.IsNotExist(statErr) {
		t.Fatalf("custom clean filter executed during Inspect")
	}

	// 4. Tracked file replaced by a FIFO must fail immediately without blocking.
	tracked := filepath.Join(repo, "tracked.txt")
	if err := os.Remove(tracked); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(tracked, 0o600); err != nil {
		t.Fatalf("mkfifo: %v", err)
	}
	fifoRes, fifoErr := Inspect(context.Background(), repo, Limits{MaxElapsed: 2 * time.Second})
	if !errors.Is(fifoErr, ErrIncompleteCapture) || fifoRes.CaptureComplete {
		t.Fatalf("expected immediate ErrIncompleteCapture for FIFO, got err=%v res=%+v", fifoErr, fifoRes)
	}
}

func TestEffectiveHelperDiscoveryAndSymlinkRevalidation(t *testing.T) {
	base := t.TempDir()
	repo := initDeterministicRepo(t, filepath.Join(base, "effective-cfg"))

	// 1. Included config file with dotted driver name.
	incMarker := filepath.Join(base, "inc-filter-ran")
	incCfg := filepath.Join(repo, ".git", "extra.gitconfig")
	if err := os.WriteFile(incCfg, []byte("[filter \"inc.dotted.drv\"]\n\tclean = touch "+incMarker+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGitEnv(t, repo, nil, "config", "include.path", "extra.gitconfig")
	if err := os.WriteFile(filepath.Join(repo, ".gitattributes"), []byte("* filter=inc.dotted.drv\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "tracked.txt"), []byte("dirty-included\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	resInc, errInc := Inspect(context.Background(), repo, DefaultLimits())
	if errInc != nil || !resInc.CaptureComplete {
		t.Fatalf("Inspect with included dotted filter failed: err=%v res=%+v", errInc, resInc)
	}
	if _, err := os.Stat(incMarker); !os.IsNotExist(err) {
		t.Fatalf("included dotted clean filter executed during Inspect")
	}

	// 2. Worktree-specific config with dotted driver name.
	wtDir := filepath.Join(base, "wt-cfg")
	runGitEnv(t, repo, nil, "worktree", "add", "-b", "wt-branch", wtDir)
	runGitEnv(t, repo, nil, "config", "extensions.worktreeConfig", "true")
	wtMarker := filepath.Join(base, "wt-filter-ran")
	runGitEnv(t, wtDir, nil, "config", "--worktree", "filter.wt.dotted.drv.clean", "touch "+wtMarker)
	if err := os.WriteFile(filepath.Join(wtDir, ".gitattributes"), []byte("* filter=wt.dotted.drv\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wtDir, "tracked.txt"), []byte("dirty-wt\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	resWt, errWt := Inspect(context.Background(), wtDir, DefaultLimits())
	if errWt != nil || !resWt.CaptureComplete {
		t.Fatalf("Inspect with worktree dotted filter failed: err=%v res=%+v", errWt, resWt)
	}
	if _, err := os.Stat(wtMarker); !os.IsNotExist(err) {
		t.Fatalf("worktree dotted clean filter executed during Inspect")
	}

	// 3. Symlink post-capture revalidation catches target change and type replacement.
	symName := "sym-recheck"
	symPath := filepath.Join(repo, symName)
	if err := os.Symlink("target-1", symPath); err != nil {
		t.Fatal(err)
	}
	var sharedRead int64
	_, metas, err := hashWorkingTreeEntries(context.Background(), repo, [][]byte{[]byte(symName)}, DefaultLimits(), &sharedRead)
	if err != nil || len(metas) != 1 || metas[0].kind != "L" {
		t.Fatalf("hashWorkingTreeEntries symlink: err=%v metas=%+v", err, metas)
	}
	if err := os.Remove(symPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("target-2", symPath); err != nil {
		t.Fatal(err)
	}
	if err := verifyHashedEntriesUnchanged(context.Background(), repo, metas, DefaultLimits(), &sharedRead); !errors.Is(err, ErrChangedDuringCapture) {
		t.Fatalf("expected ErrChangedDuringCapture on symlink retarget, got %v", err)
	}
	if err := os.Remove(symPath); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(symPath, []byte("now-regular"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := verifyHashedEntriesUnchanged(context.Background(), repo, metas, DefaultLimits(), &sharedRead); !errors.Is(err, ErrChangedDuringCapture) {
		t.Fatalf("expected ErrChangedDuringCapture on symlink->file replacement, got %v", err)
	}

	// 4. Malformed config causes discoverHelperOverrides to fail closed (ErrIncompleteCapture).
	if err := os.WriteFile(incCfg, []byte("[broken\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	discRunner := &runner{repoDir: repo, limits: DefaultLimits()}
	if discErr := discRunner.discoverHelperOverrides(context.Background()); !errors.Is(discErr, ErrIncompleteCapture) {
		t.Fatalf("expected ErrIncompleteCapture on malformed config in discoverHelperOverrides, got %v", discErr)
	}
}

func TestSymlinkByteBudgetExactAndBelowLimit(t *testing.T) {
	base := t.TempDir()
	repo := initDeterministicRepo(t, filepath.Join(base, "sym-budget"))

	symPath := filepath.Join(repo, "tracked-link")
	if err := os.Symlink("initial-target", symPath); err != nil {
		t.Fatal(err)
	}
	runGitEnv(t, repo, nil, "add", "tracked-link")
	runGitEnv(t, repo, nil, "commit", "-m", "add tracked symlink")

	// Modify symlink to an exact 14-byte target ("target-14bytes").
	if err := os.Remove(symPath); err != nil {
		t.Fatal(err)
	}
	const target14 = "target-14bytes"
	if len(target14) != 14 {
		t.Fatalf("expected 14-byte target")
	}
	if err := os.Symlink(target14, symPath); err != nil {
		t.Fatal(err)
	}

	// 1. 1-byte total budget must fail on first pass.
	res1, err1 := Inspect(context.Background(), repo, Limits{MaxTotalReadBytes: 1})
	if !errors.Is(err1, ErrLimitExceeded) || res1.CaptureComplete || res1.WorktreeFingerprint != "" {
		t.Fatalf("1-byte budget: err=%v res=%+v", err1, res1)
	}

	// 2. 27-byte total budget (1 byte below two-pass 28-byte total) must fail on verification pass.
	res27, err27 := Inspect(context.Background(), repo, Limits{MaxTotalReadBytes: 27})
	if !errors.Is(err27, ErrLimitExceeded) || res27.CaptureComplete || res27.WorktreeFingerprint != "" {
		t.Fatalf("27-byte budget: err=%v res=%+v", err27, res27)
	}

	// 3. Exact 28-byte total budget succeeds with BytesRead == 28.
	res28, err28 := Inspect(context.Background(), repo, Limits{MaxTotalReadBytes: 28})
	if err28 != nil || !res28.CaptureComplete || res28.BytesRead != 28 || res28.WorktreeFingerprint == "" {
		t.Fatalf("28-byte exact budget: err=%v res=%+v", err28, res28)
	}

	// 4. Symlink target >256 bytes (300 bytes): single readlinkat per pass (exact 600 vs 599).
	if err := os.Remove(symPath); err != nil {
		t.Fatal(err)
	}
	target300 := strings.Repeat("a", 300)
	if err := os.Symlink(target300, symPath); err != nil {
		t.Fatal(err)
	}
	res599, err599 := Inspect(context.Background(), repo, Limits{MaxTotalReadBytes: 599})
	if !errors.Is(err599, ErrLimitExceeded) || res599.CaptureComplete || res599.WorktreeFingerprint != "" {
		t.Fatalf("599-byte budget for 300B target: err=%v res=%+v", err599, res599)
	}
	res600, err600 := Inspect(context.Background(), repo, Limits{MaxTotalReadBytes: 600})
	if err600 != nil || !res600.CaptureComplete || res600.BytesRead != 600 || res600.WorktreeFingerprint == "" {
		t.Fatalf("600-byte exact budget for 300B target: err=%v res=%+v", err600, res600)
	}
}

func TestChangedFilesCapKeepsFullTotalOnUnbornHead(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "unborn")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	runGitEnv(t, dir, nil, "init", "-b", "main")
	for i := 0; i < 201; i++ {
		name := filepath.Join(dir, "f"+strings.Repeat("0", 3-len(itoa(i)))+itoa(i)+".txt")
		if err := os.WriteFile(name, []byte("x\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	runGitEnv(t, dir, nil, "add", ".")
	res, err := Inspect(context.Background(), dir, DefaultLimits())
	if err != nil {
		t.Fatalf("Inspect: %v", err)
	}
	if len(res.ChangedFiles) != 200 || res.ChangedFilesTotal != 201 || !res.ChangedFilesTruncated {
		t.Fatalf("changed files len=%d total=%d truncated=%v", len(res.ChangedFiles), res.ChangedFilesTotal, res.ChangedFilesTruncated)
	}
	if res.DiffStat != "201 file(s) changed (unborn HEAD)" {
		t.Fatalf("DiffStat = %q", res.DiffStat)
	}
	found := false
	for _, w := range res.Warnings {
		if strings.Contains(w, "truncated to 200 of 201") {
			found = true
		}
	}
	if !found {
		t.Fatalf("missing truncation warning: %v", res.Warnings)
	}
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	var b []byte
	for i > 0 {
		b = append([]byte{byte('0' + i%10)}, b...)
		i /= 10
	}
	return string(b)
}
