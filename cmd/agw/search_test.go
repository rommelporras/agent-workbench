package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/agent-workbench/agent-workbench/internal/search"
)

func TestCLISearchCommand(t *testing.T) {
	base := t.TempDir()
	stateDir := filepath.Join(base, "state")
	t.Setenv("AGW_STATE_DIR", stateDir)

	repo := initCLITestRepo(t, filepath.Join(base, "search-repo"))
	if err := os.WriteFile(filepath.Join(repo, "TODO.md"), []byte("# Phase 3\n- [ ] Build disposable search cache\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	code, _, errOut := runCLI(
		"project", "add",
		"--scope", "personal",
		"--name", "search-demo",
		"--path", repo,
		"--agent", "claude-code",
		"--json",
	)
	if code != 0 {
		t.Fatalf("project add failed (%d): %s", code, errOut)
	}

	// Positional query before flags works and writes disposable cache.
	code, out, errOut := runCLI("search", "disposable", "--scope", "personal", "--kind", "checklist", "--limit", "10", "--json")
	if code != 0 {
		t.Fatalf("search --json failed (%d): %s", code, errOut)
	}
	var resp search.Response
	if err := json.Unmarshal([]byte(out), &resp); err != nil {
		t.Fatalf("unmarshal search response: %v (%s)", err, out)
	}
	if resp.TotalMatches != 1 || len(resp.Hits) != 1 || resp.Hits[0].Kind != search.KindChecklist {
		t.Fatalf("unexpected search response: %+v", resp)
	}
	if _, err := os.Stat(filepath.Join(stateDir, "personal", "cache", "search-index.json")); err != nil {
		t.Fatalf("expected disposable cache file to be created: %v", err)
	}

	// Human-readable output with --rebuild.
	code, out, errOut = runCLI("search", "--scope", "personal", "--rebuild", "search-demo")
	if code != 0 {
		t.Fatalf("search text failed (%d): %s", code, errOut)
	}
	if !strings.Contains(out, "search-demo") || !strings.Contains(out, "project/exact") {
		t.Fatalf("unexpected search text output:\n%s", out)
	}

	// End-of-flags "--" preserves leading dash in query.
	if code, _, errOut := runCLI("search", "--scope", "personal", "--", "-dash-query"); code != 0 {
		t.Fatalf("expected exit 0 for -- -dash-query, got %d (%s)", code, errOut)
	}

	// Missing query exits 2.
	if code, _, _ := runCLI("search", "--scope", "personal"); code != 2 {
		t.Fatalf("expected exit 2 for missing query, got %d", code)
	}
	// Invalid kind exits 2.
	if code, _, _ := runCLI("search", "--kind", "invalid", "demo"); code != 2 {
		t.Fatalf("expected exit 2 for invalid kind, got %d", code)
	}
}
