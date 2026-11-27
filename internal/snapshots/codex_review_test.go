package snapshots

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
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
