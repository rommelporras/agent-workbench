package configstudio

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/agent-workbench/agent-workbench/internal/project"
)

func TestExecuteRestoreAbortsWhenRootRemovedBeforeRename(t *testing.T) {
	base, store, _, _, rs := setupRestoreTest(t)
	repo := filepath.Join(base, "repo")
	if err := os.MkdirAll(filepath.Join(repo, "agents"), 0o755); err != nil {
		t.Fatal(err)
	}
	runGitTest(t, repo, "init", "-b", "main")
	runGitTest(t, repo, "config", "user.email", "test@example.com")
	runGitTest(t, repo, "config", "user.name", "Test")
	targetFile := filepath.Join(repo, "agents", "rule.md")
	if err := os.WriteFile(targetFile, []byte("v1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGitTest(t, repo, "add", ".")
	runGitTest(t, repo, "commit", "-m", "v1")
	if err := os.WriteFile(targetFile, []byte("v2\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	root, err := store.AddConfigRoot(project.AddConfigRootInput{
		Scope:        project.ScopePersonal,
		Tool:         "codex-cli",
		Surface:      project.SurfaceWSLCLI,
		Path:         repo,
		IncludeGlobs: []string{"agents/**"},
	})
	if err != nil {
		t.Fatal(err)
	}

	preview, err := rs.CreateRestorePreview(CreateRestorePreviewInput{
		RootID:      root.ID,
		FileID:      "agents/rule.md",
		SourceStore: SourceStoreNativeRepoGit,
		CommitSHA:   "HEAD",
	})
	if err != nil {
		t.Fatal(err)
	}

	// Simulate concurrent config root removal winning the race right before Renameat.
	rs.beforeRenameHook = func() error {
		_, rerr := store.RemoveConfigRoot(root.ID)
		return rerr
	}

	res, err := rs.ExecuteRestore(ExecuteRestoreInput{
		PreviewID:                 preview.PreviewID,
		ConfirmTargetAgentStopped: true,
	})
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound when root removed before rename, got %v", err)
	}
	if res.Renamed {
		t.Fatal("expected Renamed=false when root removal won race before rename")
	}
	got, rerr := os.ReadFile(targetFile)
	if rerr != nil || string(got) != "v2\n" {
		t.Fatalf("expected target file to remain v2, got %q (%v)", string(got), rerr)
	}

	// CreateRestorePreview also fails closed after root removal.
	if _, err := rs.CreateRestorePreview(CreateRestorePreviewInput{
		RootID:      root.ID,
		FileID:      "agents/rule.md",
		SourceStore: SourceStoreNativeRepoGit,
		CommitSHA:   "HEAD",
	}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound from CreateRestorePreview after removal, got %v", err)
	}
}

func TestExecuteRestoreDetectsConcurrentEditWhileWaitingForScopeLock(t *testing.T) {
	base, store, _, _, rs := setupRestoreTest(t)
	repo := filepath.Join(base, "repo")
	if err := os.MkdirAll(filepath.Join(repo, "agents"), 0o755); err != nil {
		t.Fatal(err)
	}
	runGitTest(t, repo, "init", "-b", "main")
	runGitTest(t, repo, "config", "user.email", "test@example.com")
	runGitTest(t, repo, "config", "user.name", "Test")
	targetFile := filepath.Join(repo, "agents", "rule.md")
	if err := os.WriteFile(targetFile, []byte("v1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGitTest(t, repo, "add", ".")
	runGitTest(t, repo, "commit", "-m", "v1")
	if err := os.WriteFile(targetFile, []byte("v2\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	root, err := store.AddConfigRoot(project.AddConfigRootInput{
		Scope:        project.ScopePersonal,
		Tool:         "codex-cli",
		Surface:      project.SurfaceWSLCLI,
		Path:         repo,
		IncludeGlobs: []string{"agents/**"},
	})
	if err != nil {
		t.Fatal(err)
	}

	preview, err := rs.CreateRestorePreview(CreateRestorePreviewInput{
		RootID:      root.ID,
		FileID:      "agents/rule.md",
		SourceStore: SourceStoreNativeRepoGit,
		CommitSHA:   "HEAD",
	})
	if err != nil {
		t.Fatal(err)
	}

	scopeReadLockRequested := make(chan struct{})
	writerDone := make(chan error, 1)
	rs.beforeRenameHook = func() error {
		locked := make(chan struct{})
		go func() {
			writerDone <- store.WithScopeWriteLock(project.ScopePersonal, func(_ *os.File) error {
				close(locked)
				select {
				case <-scopeReadLockRequested:
					return os.WriteFile(targetFile, []byte("concurrent-edit\n"), 0o600)
				case <-time.After(5 * time.Second):
					return errors.New("restore did not reach the final scope read lock")
				}
			})
		}()
		select {
		case <-locked:
			return nil
		case <-time.After(5 * time.Second):
			return errors.New("timed out waiting for scope write lock")
		}
	}
	rs.lockScopeForRename = func(scope project.Scope, rename func(*os.File, bool) error) error {
		close(scopeReadLockRequested)
		return store.WithScopeReadLock(scope, rename)
	}

	res, err := rs.ExecuteRestore(ExecuteRestoreInput{
		PreviewID:                 preview.PreviewID,
		ConfirmTargetAgentStopped: true,
	})
	if !errors.Is(err, ErrConflict) {
		t.Fatalf("expected ErrConflict when target edited while waiting for scope lock, got %v", err)
	}
	if res.Renamed {
		t.Fatal("expected Renamed=false on concurrent edit")
	}
	if werr := <-writerDone; werr != nil {
		t.Fatalf("writer failed: %v", werr)
	}
	got, rerr := os.ReadFile(targetFile)
	if rerr != nil || string(got) != "concurrent-edit\n" {
		t.Fatalf("expected concurrent-edit to be preserved, got %q (%v)", string(got), rerr)
	}
}
