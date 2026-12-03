package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/agent-workbench/agent-workbench/internal/gc"
)

func TestCLIGCCommand(t *testing.T) {
	base := t.TempDir()
	stateDir := filepath.Join(base, "state")
	t.Setenv("AGW_STATE_DIR", stateDir)

	repo := initCLITestRepo(t, filepath.Join(base, "gc-repo"))
	code, _, errOut := runCLI("project", "add", "--scope", "personal", "--name", "gc-demo", "--path", repo, "--agent", "claude-code", "--json")
	if code != 0 {
		t.Fatalf("project add failed (%d): %s", code, errOut)
	}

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

	// Default dry-run.
	code, out, errOut := runCLI("gc", "--scope", "personal", "--json")
	if code != 0 {
		t.Fatalf("gc dry-run failed (%d): %s", code, errOut)
	}
	var dryRep gc.Report
	if err := json.Unmarshal([]byte(out), &dryRep); err != nil {
		t.Fatal(err)
	}
	if !dryRep.DryRun || dryRep.DeletedCount != 0 || len(dryRep.Candidates) != 1 {
		t.Fatalf("unexpected dry-run report: %+v", dryRep)
	}

	// Apply removes expired preview.
	code, out, errOut = runCLI("gc", "--scope", "personal", "--apply")
	if code != 0 {
		t.Fatalf("gc apply failed (%d): %s", code, errOut)
	}
	if !strings.Contains(out, "gc (applied)") || !strings.Contains(out, "deleted=1") {
		t.Fatalf("unexpected gc apply output:\n%s", out)
	}
	if _, err := os.Stat(expiredPath); !os.IsNotExist(err) {
		t.Fatalf("expected expired preview deleted, got %v", err)
	}

	// Missing --scope exits 2.
	if code, _, _ := runCLI("gc"); code != 2 {
		t.Fatalf("expected exit 2 when --scope omitted, got %d", code)
	}
}
