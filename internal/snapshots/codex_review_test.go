package snapshots

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/agent-workbench/agent-workbench/internal/configstudio"
	"github.com/agent-workbench/agent-workbench/internal/project"
)

func TestWriteLooseGitObjectRejectsTrailingBytesAfterZlibStream(t *testing.T) {
	gitDir := t.TempDir()
	if err := os.Chmod(gitDir, 0o700); err != nil {
		t.Fatal(err)
	}
	gitDirF, err := os.Open(gitDir)
	if err != nil {
		t.Fatal(err)
	}
	defer gitDirF.Close()

	payload := []byte("clean loose object payload\n")
	sha, err := writeGitBlobFromBytes(gitDirF, payload)
	if err != nil {
		t.Fatalf("initial writeGitBlobFromBytes: %v", err)
	}

	// Append a single trailing byte after the valid zlib stream.
	objPath := filepath.Join(gitDir, "objects", sha[:2], sha[2:])
	orig, err := os.ReadFile(objPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(objPath, append(orig, 0x00), 0o600); err != nil {
		t.Fatal(err)
	}

	if _, err := writeGitBlobFromBytes(gitDirF, payload); !errors.Is(err, ErrConflict) {
		t.Fatalf("expected ErrConflict for loose object with trailing bytes after zlib stream, got %v", err)
	}
}

func TestCommitCandidatesRejectsRemovedConfigRootBeforeMutatingSnapshots(t *testing.T) {
	base, store, _, svc := setupSnapshotTest(t, "ext4")
	rootDir := filepath.Join(base, "kiro")
	if err := os.MkdirAll(filepath.Join(rootDir, "agents"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rootDir, "agents", "clean.md"), []byte("# clean\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	root, err := store.AddConfigRoot(project.AddConfigRootInput{
		Scope:        project.ScopePersonal,
		Tool:         "kiro-cli",
		Surface:      project.SurfaceWSLCLI,
		Path:         rootDir,
		IncludeGlobs: []string{"agents/**"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.RemoveConfigRoot(root.ID); err != nil {
		t.Fatal(err)
	}

	clean := []configstudio.SnapshotCandidate{{
		RelativePath: "agents/clean.md",
		Mode:         0o600,
		Bytes:        []byte("# clean\n"),
	}}
	if _, err := svc.commitCandidates(root, clean, "race-test", true, nil); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound for removed config root, got %v", err)
	}
	snapshotsDir := filepath.Join(base, "state", string(project.ScopePersonal), "snapshots")
	if _, statErr := os.Stat(snapshotsDir); !os.IsNotExist(statErr) {
		t.Fatalf("expected zero snapshot directories created for removed root, stat err=%v", statErr)
	}
}
