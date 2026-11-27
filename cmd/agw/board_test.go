package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/agent-workbench/agent-workbench/internal/board"
	"github.com/agent-workbench/agent-workbench/internal/project"
)

func TestCLIBoardCommand(t *testing.T) {
	base := t.TempDir()
	stateDir := filepath.Join(base, "state")
	t.Setenv("AGW_STATE_DIR", stateDir)

	repo := initCLITestRepo(t, filepath.Join(base, "board-repo"))
	if err := os.WriteFile(filepath.Join(repo, "TODO.md"), []byte("# Board\n- [ ] First task `TODO.md`\n- [x] Done task\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	code, out, errOut := runCLI(
		"project", "add",
		"--scope", "personal",
		"--name", "board-demo",
		"--path", repo,
		"--agent", "claude-code",
		"--json",
	)
	if code != 0 {
		t.Fatalf("project add failed (%d): %s", code, errOut)
	}
	var proj project.Project
	if err := json.Unmarshal([]byte(out), &proj); err != nil {
		t.Fatal(err)
	}

	code, out, errOut = runCLI("board", "--scope", "personal", "--project", proj.ID, "--json")
	if code != 0 {
		t.Fatalf("board --json failed (%d): %s", code, errOut)
	}
	var b board.Board
	if err := json.Unmarshal([]byte(out), &b); err != nil {
		t.Fatalf("unmarshal board: %v (%s)", err, out)
	}
	if b.Summary.ProjectCount != 1 || b.Summary.ChecklistOpen != 1 || b.Summary.ChecklistDone != 1 {
		t.Fatalf("unexpected board summary: %+v", b.Summary)
	}

	// Human-readable output includes project name and checklist counts.
	code, out, errOut = runCLI("board", "--scope", "personal")
	if code != 0 {
		t.Fatalf("board text failed (%d): %s", code, errOut)
	}
	if !strings.Contains(out, "board-demo") || !strings.Contains(out, "TODO.md open=1 done=1 total=2") {
		t.Fatalf("unexpected board text output:\n%s", out)
	}

	if code, out, _ := runCLI("board", "--drift"); code != 0 || !strings.Contains(out, "drift scan: complete") || !strings.Contains(out, `TODO.md:2 changed "TODO.md"`) {
		t.Fatalf("unexpected drift output (%d): %s", code, out)
	}
	// Invalid scope exits 2.
	if code, _, _ := runCLI("board", "--scope", "invalid"); code != 2 {
		t.Fatalf("expected exit 2 for invalid scope, got %d", code)
	}
}
