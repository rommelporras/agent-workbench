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

func TestCLIPhase5ProjectConfigRemoveAndBoardGit(t *testing.T) {
	base := t.TempDir()
	t.Setenv("AGW_STATE_DIR", filepath.Join(base, "state"))

	repo := initCLITestRepo(t, filepath.Join(base, "repo"))
	cfgDir := filepath.Join(base, "cfg")
	if err := os.MkdirAll(filepath.Join(cfgDir, "agents"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(repo, "docs"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "docs", "cli-spec.md"), []byte("# CLI Spec\n> **Status:** Active\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	code, out, errOut := runCLI("config", "add", "--scope", "personal", "--tool", "codex-cli", "--surface", "wsl_cli", "--path", cfgDir, "--include-glob", "agents/**", "--json")
	if code != 0 {
		t.Fatalf("config add failed (%d): %s", code, errOut)
	}
	var cfg project.ConfigRoot
	if err := json.Unmarshal([]byte(out), &cfg); err != nil {
		t.Fatal(err)
	}

	code, out, errOut = runCLI("project", "add", "--scope", "personal", "--name", "cli-demo", "--path", repo, "--agent", "codex-cli", "--config-root", cfg.ID, "--json")
	if code != 0 {
		t.Fatalf("project add failed (%d): %s", code, errOut)
	}
	var proj project.Project
	if err := json.Unmarshal([]byte(out), &proj); err != nil {
		t.Fatal(err)
	}

	code, out, errOut = runCLI("board", "--scope", "personal", "--project", proj.ID, "--git", "--json")
	if code != 0 {
		t.Fatalf("board --git failed (%d): %s", code, errOut)
	}
	var b board.Board
	if err := json.Unmarshal([]byte(out), &b); err != nil {
		t.Fatal(err)
	}
	if len(b.Projects) != 1 || b.Projects[0].GitSummary == nil || b.Projects[0].GitSummary.Status != "complete" || len(b.Projects[0].SpecDocs) != 1 {
		t.Fatalf("unexpected board --git output: %+v", b.Projects)
	}

	code, out, errOut = runCLI("config", "remove", "--id", cfg.ID, "--json")
	if code != 0 {
		t.Fatalf("config remove failed (%d): %s", code, errOut)
	}
	var remCfg project.RemoveConfigRootResult
	if err := json.Unmarshal([]byte(out), &remCfg); err != nil {
		t.Fatal(err)
	}
	if remCfg.Root.ID != cfg.ID || len(remCfg.PrunedProjectIDs) != 1 || remCfg.PrunedProjectIDs[0] != proj.ID {
		t.Fatalf("unexpected config remove result: %+v", remCfg)
	}

	code, out, errOut = runCLI("project", "remove", "--id", proj.ID, "--json")
	if code != 0 {
		t.Fatalf("project remove failed (%d): %s", code, errOut)
	}
	if !strings.Contains(out, proj.ID) {
		t.Fatalf("expected project id %s in remove output, got %s", proj.ID, out)
	}
}
