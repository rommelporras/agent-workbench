package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/agent-workbench/agent-workbench/internal/analytics"
)

func TestCLIStatsWorkflow(t *testing.T) {
	base := t.TempDir()
	stateDir := filepath.Join(base, "state")
	t.Setenv("AGW_STATE_DIR", stateDir)

	logDir := filepath.Join(base, "claude-logs")
	if err := os.MkdirAll(logDir, 0o755); err != nil {
		t.Fatal(err)
	}
	today := time.Now().UTC().Format("2006-01-02")
	line := `{"timestamp":"` + today + `T10:00:00Z","session_id":"s1","model":"claude-sonnet-4","usage":{"input_tokens":120,"output_tokens":30}}` + "\n"
	if err := os.WriteFile(filepath.Join(logDir, "run.jsonl"), []byte(line), 0o644); err != nil {
		t.Fatal(err)
	}

	code, out, errOut := runCLI("stats", "add-root", "--scope", "personal", "--tool", "claude-code", "--path", logDir, "--label", "local", "--json")
	if code != 0 {
		t.Fatalf("stats add-root failed (%d): %s", code, errOut)
	}
	var root analytics.UsageRoot
	if err := json.Unmarshal([]byte(out), &root); err != nil {
		t.Fatal(err)
	}

	code, out, errOut = runCLI("stats", "list-roots", "--scope", "personal")
	if code != 0 || !strings.Contains(out, root.ID) {
		t.Fatalf("stats list-roots failed (%d): out=%s err=%s", code, out, errOut)
	}

	code, out, errOut = runCLI("stats", "--scope", "personal", "--days", "7", "--json")
	if code != 0 {
		t.Fatalf("stats --json failed (%d): %s", code, errOut)
	}
	var rep analytics.Report
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatal(err)
	}
	if rep.Summary.Requests != 1 || rep.Summary.InputTokens != 120 || rep.Summary.OutputTokens != 30 {
		t.Fatalf("unexpected stats report: %+v", rep.Summary)
	}

	code, out, errOut = runCLI("stats", "disable-root", "--id", root.ID, "--json")
	if code != 0 {
		t.Fatalf("stats disable-root failed (%d): %s", code, errOut)
	}
	if !strings.Contains(out, `"disabled":true`) {
		t.Fatalf("expected disabled:true in %s", out)
	}

	if code, _, _ := runCLI("stats", "--days", "0"); code != 2 {
		t.Fatalf("expected exit 2 for --days 0, got %d", code)
	}
}
