package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/agent-workbench/agent-workbench/internal/mcp"
	"github.com/agent-workbench/agent-workbench/internal/project"
)

func TestCLIMCPServeFlagsAndStdioFlow(t *testing.T) {
	if code, _, _ := runCLI("mcp"); code != 2 {
		t.Fatalf("expected exit 2 for missing subcommand, got %d", code)
	}
	if code, _, _ := runCLI("mcp", "serve"); code != 2 {
		t.Fatalf("expected exit 2 for missing --scope, got %d", code)
	}
	if code, _, _ := runCLI("mcp", "serve", "--scope", "invalid"); code != 2 {
		t.Fatalf("expected exit 2 for invalid --scope, got %d", code)
	}

	base := t.TempDir()
	stateDir := filepath.Join(base, "state")
	t.Setenv("AGW_STATE_DIR", stateDir)

	repo := initCLITestRepo(t, filepath.Join(base, "mcp-repo"))
	if err := os.WriteFile(filepath.Join(repo, "TODO.md"), []byte("- [ ] MCP CLI item\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	code, _, errOut := runCLI("project", "add", "--scope", "personal", "--name", "cli-mcp-proj", "--path", repo, "--agent", "claude-code", "--json")
	if code != 0 {
		t.Fatalf("project add failed (%d): %s", code, errOut)
	}

	store, err := project.NewStore(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	srv, err := mcp.NewServer(project.ScopePersonal, version, store)
	if err != nil {
		t.Fatal(err)
	}

	reqs := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"list_projects","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"get_board","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"get_stats","arguments":{"days":7}}}`,
	}, "\n") + "\n"
	var out bytes.Buffer
	if err := srv.Serve(context.Background(), strings.NewReader(reqs), &out); err != nil {
		t.Fatal(err)
	}

	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 5 {
		t.Fatalf("expected 5 JSON-RPC responses, got %d:\n%s", len(lines), out.String())
	}
	for i, line := range lines {
		var resp mcp.Response
		if err := json.Unmarshal([]byte(line), &resp); err != nil {
			t.Fatalf("line %d invalid json: %v (%s)", i+1, err, line)
		}
		if resp.Error != nil {
			t.Fatalf("line %d unexpected rpc error: %+v", i+1, resp.Error)
		}
	}
	if !strings.Contains(lines[2], "cli-mcp-proj") || !strings.Contains(lines[3], "MCP CLI item") {
		t.Fatalf("expected project and board item in responses:\n%s", out.String())
	}
}
