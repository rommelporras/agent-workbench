package project

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestRemoveProjectAndReRegisterAllocatesFreshID(t *testing.T) {
	tmp := t.TempDir()
	store, err := NewStore(filepath.Join(tmp, "state"))
	if err != nil {
		t.Fatal(err)
	}
	repo := initGitRepo(t, filepath.Join(tmp, "repo"))
	proj, err := store.AddProject(AddProjectInput{
		Scope:         ScopePersonal,
		Name:          "demo",
		RepoPath:      repo,
		AllowedAgents: []string{"codex-cli"},
	})
	if err != nil {
		t.Fatal(err)
	}

	// Create a synthetic checkpoint artifact to confirm historical files remain on disk.
	histFile := filepath.Join(store.StateDir(), string(ScopePersonal), "checkpoints", proj.ID, "tsk_1234", "chk_1234567890abcdef.json")
	if err := os.MkdirAll(filepath.Dir(histFile), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(histFile, []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}

	removed, err := store.RemoveProject(proj.ID)
	if err != nil {
		t.Fatalf("RemoveProject: %v", err)
	}
	if removed.ID != proj.ID {
		t.Fatalf("removed ID = %s, want %s", removed.ID, proj.ID)
	}
	if _, err := os.Stat(histFile); err != nil {
		t.Fatalf("historical checkpoint should remain on disk: %v", err)
	}
	if _, err := store.GetProject(proj.ID, ScopePersonal); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound after removal, got %v", err)
	}
	if _, err := store.RemoveProject(proj.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound on second removal, got %v", err)
	}

	reAdded, err := store.AddProject(AddProjectInput{
		Scope:         ScopePersonal,
		Name:          "demo",
		RepoPath:      repo,
		AllowedAgents: []string{"codex-cli"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if reAdded.ID == proj.ID {
		t.Fatalf("re-registration reused old ID %s", proj.ID)
	}
}

func TestRemoveConfigRootPrunesOnlyLinkedProjectsAndRetriesDurableSync(t *testing.T) {
	tmp := t.TempDir()
	store, err := NewStore(filepath.Join(tmp, "state"))
	if err != nil {
		t.Fatal(err)
	}
	t0 := time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC)
	store.now = func() time.Time { return t0 }

	cfgDir := filepath.Join(tmp, "cfg")
	if err := os.MkdirAll(cfgDir, 0o755); err != nil {
		t.Fatal(err)
	}
	root, err := store.AddConfigRoot(AddConfigRootInput{
		Scope:        ScopePersonal,
		Tool:         "codex-cli",
		Surface:      SurfaceWSLCLI,
		Path:         cfgDir,
		IncludeGlobs: []string{"**"},
	})
	if err != nil {
		t.Fatal(err)
	}

	linkedRepo := initGitRepo(t, filepath.Join(tmp, "linked"))
	unlinkedRepo := initGitRepo(t, filepath.Join(tmp, "unlinked"))
	linked, err := store.AddProject(AddProjectInput{
		Scope:         ScopePersonal,
		Name:          "linked",
		RepoPath:      linkedRepo,
		AllowedAgents: []string{"codex-cli"},
		ConfigRootIDs: []string{root.ID},
	})
	if err != nil {
		t.Fatal(err)
	}
	unlinked, err := store.AddProject(AddProjectInput{
		Scope:         ScopePersonal,
		Name:          "unlinked",
		RepoPath:      unlinkedRepo,
		AllowedAgents: []string{"codex-cli"},
	})
	if err != nil {
		t.Fatal(err)
	}

	// Simulate projects.json prune rename succeeding while its regDir.Sync() fails before deleting config-roots.json.
	t1 := t0.Add(5 * time.Minute)
	store.now = func() time.Time { return t1 }
	syncErr := errors.New("injected prune dir sync failure")
	origWriteJSON := store.writeJSONFn
	store.writeJSONFn = func(regDir *os.File, fileName string, value any) error {
		if fileName == projectsFileName {
			payload, merr := json.MarshalIndent(value, "", "  ")
			if merr != nil {
				return merr
			}
			payload = append(payload, '\n')
			tmpName := fmt.Sprintf(".%s.tmp.inject", fileName)
			fd, oerr := syscall.Openat(int(regDir.Fd()), tmpName, syscall.O_WRONLY|syscall.O_CREAT|syscall.O_EXCL|syscall.O_CLOEXEC, 0o600)
			if oerr != nil {
				return oerr
			}
			tmpF := os.NewFile(uintptr(fd), tmpName)
			if _, werr := tmpF.Write(payload); werr != nil {
				_ = tmpF.Close()
				return werr
			}
			if serr := tmpF.Sync(); serr != nil {
				_ = tmpF.Close()
				return serr
			}
			if cerr := tmpF.Close(); cerr != nil {
				return cerr
			}
			if rerr := syscall.Renameat(int(regDir.Fd()), tmpName, int(regDir.Fd()), fileName); rerr != nil {
				return rerr
			}
			// Return ErrDurabilityUncertain without syncing regDir.
			return fmt.Errorf("%w: %s renamed, dir sync failed: %v", ErrDurabilityUncertain, fileName, syncErr)
		}
		return origWriteJSON(regDir, fileName, value)
	}

	if _, err := store.RemoveConfigRoot(root.ID); !errors.Is(err, ErrDurabilityUncertain) {
		t.Fatalf("expected ErrDurabilityUncertain on prune sync failure, got %v", err)
	}
	store.writeJSONFn = origWriteJSON

	// Root must still exist, linked project must be pruned & bumped, unlinked project untouched.
	if _, err := store.ListConfigRoots(ScopePersonal); err != nil {
		t.Fatal(err)
	}
	rootsAfterFail, err := store.ListConfigRoots(ScopePersonal)
	if err != nil || len(rootsAfterFail) != 1 {
		t.Fatalf("expected config root to remain until prune sync succeeds, got %d (%v)", len(rootsAfterFail), err)
	}
	linkedAfterFail, err := store.GetProject(linked.ID, ScopePersonal)
	if err != nil {
		t.Fatal(err)
	}
	if len(linkedAfterFail.ConfigRootIDs) != 0 || linkedAfterFail.RegistrationRevision != linked.RegistrationRevision+1 || !linkedAfterFail.UpdatedAt.Equal(t1) {
		t.Fatalf("unexpected linked project state after prune: %+v", linkedAfterFail)
	}
	unlinkedAfterFail, err := store.GetProject(unlinked.ID, ScopePersonal)
	if err != nil {
		t.Fatal(err)
	}
	if unlinkedAfterFail.RegistrationRevision != unlinked.RegistrationRevision || !unlinkedAfterFail.UpdatedAt.Equal(t0) {
		t.Fatalf("unlinked project must not be bumped: %+v", unlinkedAfterFail)
	}

	// Retry at t2 with healthy sync: even though 0 links remain, sync barrier runs and preserves t1/rev.
	t2 := t1.Add(5 * time.Minute)
	store.now = func() time.Time { return t2 }
	syncCalled := 0
	store.syncDirFn = func(d *os.File) error {
		syncCalled++
		return d.Sync()
	}
	res, err := store.RemoveConfigRoot(root.ID)
	if err != nil {
		t.Fatalf("retry RemoveConfigRoot: %v", err)
	}
	if syncCalled == 0 {
		t.Fatal("expected regDir.Sync() durability barrier to run on retry")
	}
	if res.Root.ID != root.ID {
		t.Fatalf("removed root = %s, want %s", res.Root.ID, root.ID)
	}
	linkedAfterRetry, err := store.GetProject(linked.ID, ScopePersonal)
	if err != nil {
		t.Fatal(err)
	}
	if linkedAfterRetry.RegistrationRevision != linkedAfterFail.RegistrationRevision || !linkedAfterRetry.UpdatedAt.Equal(t1) {
		t.Fatalf("retry must preserve prior prune revision/timestamp: %+v", linkedAfterRetry)
	}
	rootsAfterRetry, err := store.ListConfigRoots(ScopePersonal)
	if err != nil || len(rootsAfterRetry) != 0 {
		t.Fatalf("expected 0 config roots after retry, got %d (%v)", len(rootsAfterRetry), err)
	}
}

func TestRemoveConfigRootReportsPartialCompletionOnStep2Failure(t *testing.T) {
	tmp := t.TempDir()
	store, err := NewStore(filepath.Join(tmp, "state"))
	if err != nil {
		t.Fatal(err)
	}
	t0 := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	store.now = func() time.Time { return t0 }

	cfgDir := filepath.Join(tmp, "cfg")
	if err := os.MkdirAll(filepath.Join(cfgDir, "agents"), 0o755); err != nil {
		t.Fatal(err)
	}
	root, err := store.AddConfigRoot(AddConfigRootInput{
		Scope:        ScopePersonal,
		Tool:         "codex-cli",
		Surface:      SurfaceWSLCLI,
		Path:         cfgDir,
		IncludeGlobs: []string{"agents/**"},
	})
	if err != nil {
		t.Fatal(err)
	}
	linkedRepo := initGitRepo(t, filepath.Join(tmp, "linked"))
	linked, err := store.AddProject(AddProjectInput{
		Scope:         ScopePersonal,
		Name:          "linked",
		RepoPath:      linkedRepo,
		AllowedAgents: []string{"codex-cli"},
		ConfigRootIDs: []string{root.ID},
	})
	if err != nil {
		t.Fatal(err)
	}

	t1 := t0.Add(5 * time.Minute)
	store.now = func() time.Time { return t1 }
	origWriteJSON := store.writeJSONFn
	store.writeJSONFn = func(regDir *os.File, fileName string, value any) error {
		if fileName == configRootsFileName {
			return errors.New("injected config-roots write failure")
		}
		return origWriteJSON(regDir, fileName, value)
	}

	partialRes, err := store.RemoveConfigRoot(root.ID)
	if !errors.Is(err, ErrPartialCompletion) {
		t.Fatalf("expected ErrPartialCompletion on step-2 failure, got %v", err)
	}
	msg := err.Error()
	if !strings.Contains(msg, "pruned 1 project link") || !strings.Contains(msg, "remains registered") || !strings.Contains(msg, "retry is safe") {
		t.Fatalf("expected explicit partial-completion guidance, got %q", msg)
	}
	if len(partialRes.PrunedProjectIDs) != 1 || partialRes.PrunedProjectIDs[0] != linked.ID {
		t.Fatalf("expected pruned project id %s in partial result, got %+v", linked.ID, partialRes)
	}

	// Retry at t2 succeeds and preserves revision/timestamp from t1.
	t2 := t1.Add(5 * time.Minute)
	store.now = func() time.Time { return t2 }
	store.writeJSONFn = origWriteJSON
	retryRes, err := store.RemoveConfigRoot(root.ID)
	if err != nil {
		t.Fatalf("retry RemoveConfigRoot: %v", err)
	}
	if retryRes.Root.ID != root.ID {
		t.Fatalf("removed root = %s, want %s", retryRes.Root.ID, root.ID)
	}
	linkedAfterRetry, err := store.GetProject(linked.ID, ScopePersonal)
	if err != nil {
		t.Fatal(err)
	}
	if linkedAfterRetry.RegistrationRevision != linked.RegistrationRevision+1 || !linkedAfterRetry.UpdatedAt.Equal(t1) {
		t.Fatalf("retry must preserve t1 revision/timestamp: %+v", linkedAfterRetry)
	}
}
