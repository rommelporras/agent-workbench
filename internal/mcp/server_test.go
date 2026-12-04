package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/agent-workbench/agent-workbench/internal/handoff"
	"github.com/agent-workbench/agent-workbench/internal/project"
)

func initTestRepo(t *testing.T, dir string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	runGit := func(args ...string) {
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		cmd.Env = []string{
			"PATH=" + os.Getenv("PATH"),
			"HOME=/nonexistent",
			"GIT_CONFIG_GLOBAL=/dev/null",
			"GIT_CONFIG_NOSYSTEM=1",
			"LC_ALL=C",
		}
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	runGit("init", "-b", "main")
	runGit("config", "user.name", "MCP Test")
	runGit("config", "user.email", "mcp-test@example.invalid")
	if err := os.WriteFile(filepath.Join(dir, "TODO.md"), []byte("- [ ] MCP task\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit("add", "TODO.md")
	runGit("commit", "-m", "init")
}

func TestMCPServer_ScopePinningSanitizedHandoffAndZeroDiskWrites(t *testing.T) {
	base := t.TempDir()
	stateDir := filepath.Join(base, "state")
	pRepo := filepath.Join(base, "p-repo")
	wRepo := filepath.Join(base, "w-repo")
	initTestRepo(t, pRepo)
	initTestRepo(t, wRepo)

	store, err := project.NewStore(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	pProj, err := store.AddProject(project.AddProjectInput{
		Scope:                 project.ScopePersonal,
		Name:                  "p-mcp",
		RepoPath:              pRepo,
		DefaultClassification: "personal",
		AllowedAgents:         []string{"claude-code"},
	})
	if err != nil {
		t.Fatal(err)
	}
	wProj, err := store.AddProject(project.AddProjectInput{
		Scope:                 project.ScopeWork,
		Name:                  "w-mcp-secret",
		RepoPath:              wRepo,
		DefaultClassification: "sensitive",
		AllowedAgents:         []string{"kiro-cli", "claude-code"},
	})
	if err != nil {
		t.Fatal(err)
	}

	hSvc, err := handoff.NewService(store)
	if err != nil {
		t.Fatal(err)
	}

	// Clean personal handoff.
	cleanNotes := handoff.UnknownAdvisoryNotes()
	cleanNotes.Objective = "Clean personal objective"
	if _, err := hSvc.CreateCheckpoint(context.Background(), handoff.CreateCheckpointInput{
		ProjectID:     pProj.ID,
		TaskRef:       "MCP-1",
		AdvisoryNotes: &cleanNotes,
	}, project.ScopePersonal); err != nil {
		t.Fatal(err)
	}
	cleanHof, err := hSvc.GenerateHandoffPreview(context.Background(), handoff.HandoffPreviewInput{
		ProjectID:   pProj.ID,
		TaskRef:     "MCP-1",
		SourceAgent: "claude-code",
		TargetAgent: "claude-code",
	}, project.ScopePersonal)
	if err != nil {
		t.Fatal(err)
	}

	// Secret-bearing personal handoff (synthetic key constructed by concatenation).
	secretCanary := "AKIA" + "IOSFODNN7EXAMPLE"
	badNotes := handoff.UnknownAdvisoryNotes()
	badNotes.Objective = "Do not leak " + secretCanary
	if _, err := hSvc.CreateCheckpoint(context.Background(), handoff.CreateCheckpointInput{
		ProjectID:     pProj.ID,
		TaskRef:       "MCP-2",
		AdvisoryNotes: &badNotes,
	}, project.ScopePersonal); err != nil {
		t.Fatal(err)
	}
	badHof, err := hSvc.GenerateHandoffPreview(context.Background(), handoff.HandoffPreviewInput{
		ProjectID:   pProj.ID,
		TaskRef:     "MCP-2",
		SourceAgent: "claude-code",
		TargetAgent: "claude-code",
	}, project.ScopePersonal)
	if err != nil {
		t.Fatal(err)
	}

	// Sensitive work handoff.
	if _, err := hSvc.CreateCheckpoint(context.Background(), handoff.CreateCheckpointInput{
		ProjectID: wProj.ID,
		TaskRef:   "W-1",
	}, project.ScopeWork); err != nil {
		t.Fatal(err)
	}
	workHof, err := hSvc.GenerateHandoffPreview(context.Background(), handoff.HandoffPreviewInput{
		ProjectID:   wProj.ID,
		TaskRef:     "W-1",
		SourceAgent: "kiro-cli",
		TargetAgent: "kiro-cli",
	}, project.ScopeWork)
	if err != nil {
		t.Fatal(err)
	}

	// Invalid scope rejected.
	if _, err := NewServer(project.Scope("other"), "test", store); err == nil {
		t.Fatal("expected error for invalid scope")
	}

	srv, err := NewServer(project.ScopePersonal, "0.3.0", store)
	if err != nil {
		t.Fatal(err)
	}

	requests := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"list_projects","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"get_board","arguments":{"project_id":"` + wProj.ID + `"}}}`,
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"get_sanitized_handoff","arguments":{"handoff_id":"` + cleanHof.ID + `","target_agent":"claude-code"}}}`,
		`{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"get_sanitized_handoff","arguments":{"handoff_id":"` + badHof.ID + `","target_agent":"claude-code"}}}`,
		`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"get_sanitized_handoff","arguments":{"handoff_id":"` + workHof.ID + `","target_agent":"kiro-cli"}}}`,
		`{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"write_file","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":9,"method":"unknown/method"}`,
		`{"jsonrpc":"2.0","id":10,"method":"ping","params":"` + strings.Repeat("x", MaxRequestBytes+10) + `"}`,
	}, "\n") + "\n"

	var out bytes.Buffer
	if err := srv.Serve(context.Background(), strings.NewReader(requests), &out); err != nil {
		t.Fatalf("Serve failed: %v", err)
	}

	outStr := out.String()
	if strings.Contains(outStr, secretCanary) || strings.Contains(outStr, "w-mcp-secret") {
		t.Fatalf("MCP output leaked secret or work project:\n%s", outStr)
	}

	// Verify zero redaction report files were written on disk.
	redactionsDir := filepath.Join(stateDir, "personal", "redactions")
	if _, err := os.Stat(redactionsDir); !os.IsNotExist(err) {
		t.Fatalf("expected no redactions directory created by read-only MCP, stat err=%v", err)
	}

	lines := strings.Split(strings.TrimSpace(outStr), "\n")
	if len(lines) != 10 {
		t.Fatalf("expected 10 responses (notification omitted), got %d:\n%s", len(lines), outStr)
	}

	var r3, r4, r5, r6, r7, r8, r9, r10 Response
	_ = json.Unmarshal([]byte(lines[2]), &r3)
	_ = json.Unmarshal([]byte(lines[3]), &r4)
	_ = json.Unmarshal([]byte(lines[4]), &r5)
	_ = json.Unmarshal([]byte(lines[5]), &r6)
	_ = json.Unmarshal([]byte(lines[6]), &r7)
	_ = json.Unmarshal([]byte(lines[7]), &r8)
	_ = json.Unmarshal([]byte(lines[8]), &r9)
	_ = json.Unmarshal([]byte(lines[9]), &r10)

	if r3.Error != nil || !strings.Contains(lines[2], "p-mcp") {
		t.Fatalf("id=3 list_projects unexpected: %s", lines[2])
	}
	if !strings.Contains(lines[3], `"isError":true`) {
		t.Fatalf("id=4 cross-scope board must return tool error: %s", lines[3])
	}
	if !strings.Contains(lines[4], "Clean personal objective") || strings.Contains(lines[4], `"isError":true`) {
		t.Fatalf("id=5 clean handoff unexpected: %s", lines[4])
	}
	if !strings.Contains(lines[5], `"isError":true`) {
		t.Fatalf("id=6 secret-bearing handoff must fail closed: %s", lines[5])
	}
	if !strings.Contains(lines[6], `"isError":true`) {
		t.Fatalf("id=7 cross-scope handoff must fail closed: %s", lines[6])
	}
	if r8.Error == nil || r8.Error.Code != -32602 {
		t.Fatalf("id=8 unknown tool expected -32602, got %s", lines[7])
	}
	if r9.Error == nil || r9.Error.Code != -32601 {
		t.Fatalf("id=9 unknown method expected -32601, got %s", lines[8])
	}
	if r10.Error == nil || r10.Error.Code != -32600 {
		t.Fatalf("id=10 oversized frame expected -32600, got %s", lines[9])
	}

	// Sensitive work handoff denied for claude-code, allowed for kiro-cli.
	workSrv, err := NewServer(project.ScopeWork, "0.3.0", store)
	if err != nil {
		t.Fatal(err)
	}
	workReqs := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_sanitized_handoff","arguments":{"handoff_id":"` + workHof.ID + `","target_agent":"claude-code"}}}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"get_sanitized_handoff","arguments":{"handoff_id":"` + workHof.ID + `","target_agent":"kiro-cli"}}}`,
	}, "\n") + "\n"
	var workOut bytes.Buffer
	if err := workSrv.Serve(context.Background(), strings.NewReader(workReqs), &workOut); err != nil {
		t.Fatal(err)
	}
	wLines := strings.Split(strings.TrimSpace(workOut.String()), "\n")
	if len(wLines) != 2 || !strings.Contains(wLines[0], `"isError":true`) || strings.Contains(wLines[1], `"isError":true`) {
		t.Fatalf("unexpected sensitive work policy enforcement:\n%s", workOut.String())
	}

	// Trailing JSON, invalid id types, and get_stats days:0 must fail closed.
	badFrames := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"ping"}{"junk":1}`,
		`{"jsonrpc":"2.0","id":null,"method":"ping"}`,
		`{"jsonrpc":"2.0","id":true,"method":"ping"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"get_stats","arguments":{"days":0}}}`,
	}, "\n") + "\n"
	var badOut bytes.Buffer
	if err := srv.Serve(context.Background(), strings.NewReader(badFrames), &badOut); err != nil {
		t.Fatal(err)
	}
	bLines := strings.Split(strings.TrimSpace(badOut.String()), "\n")
	if len(bLines) != 4 {
		t.Fatalf("expected 4 responses, got %d:\n%s", len(bLines), badOut.String())
	}
	var b0, b1, b2 Response
	_ = json.Unmarshal([]byte(bLines[0]), &b0)
	_ = json.Unmarshal([]byte(bLines[1]), &b1)
	_ = json.Unmarshal([]byte(bLines[2]), &b2)
	if b0.Error == nil || b0.Error.Code != -32700 {
		t.Fatalf("expected -32700 for trailing json, got %s", bLines[0])
	}
	if b1.Error == nil || b1.Error.Code != -32600 || b2.Error == nil || b2.Error.Code != -32600 {
		t.Fatalf("expected -32600 for invalid id, got %s and %s", bLines[1], bLines[2])
	}
	if !strings.Contains(bLines[3], `"isError":true`) {
		t.Fatalf("expected tool error for days:0, got %s", bLines[3])
	}

	// Raised project default_classification to sensitive must still allow ReadSanitizedHandoff for kiro-cli.
	raisedRepo := filepath.Join(base, "raised-repo")
	initTestRepo(t, raisedRepo)
	rProj, err := store.AddProject(project.AddProjectInput{
		Scope:                 project.ScopeWork,
		Name:                  "raised-proj",
		RepoPath:              raisedRepo,
		DefaultClassification: "internal",
		AllowedAgents:         []string{"kiro-cli"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := hSvc.CreateCheckpoint(context.Background(), handoff.CreateCheckpointInput{
		ProjectID: rProj.ID, TaskRef: "R-1",
	}, project.ScopeWork); err != nil {
		t.Fatal(err)
	}
	rHof, err := hSvc.GenerateHandoffPreview(context.Background(), handoff.HandoffPreviewInput{
		ProjectID: rProj.ID, TaskRef: "R-1", SourceAgent: "kiro-cli", TargetAgent: "kiro-cli",
	}, project.ScopeWork)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.WithScopeWriteLock(project.ScopeWork, func(scopeDir *os.File) error {
		regDir, _, err := project.OpenDirAtReadOnly(int(scopeDir.Fd()), "registry")
		if err != nil {
			return err
		}
		defer regDir.Close()
		ps, err := project.ReadJSONFileAt(regDir, "projects.json", project.ProjectStore{}, nil)
		if err != nil {
			return err
		}
		for i := range ps.Projects {
			if ps.Projects[i].ID == rProj.ID {
				ps.Projects[i].DefaultClassification = "sensitive"
			}
		}
		return project.WriteJSONAtomicAt(regDir, "projects.json", ps)
	}); err != nil {
		t.Fatal(err)
	}
	sanitized, err := srv.redactions.ReadSanitizedHandoff(rHof.ID, "kiro-cli", project.ScopeWork)
	if err != nil || sanitized.EffectiveClassification != "sensitive" {
		t.Fatalf("expected ReadSanitizedHandoff to raise floor to sensitive, got class=%q err=%v", sanitized.EffectiveClassification, err)
	}
}

func TestMCPServer_SearchWorkbenchTool(t *testing.T) {
	base := t.TempDir()
	stateDir := filepath.Join(base, "state")
	pRepo := filepath.Join(base, "p-repo")
	wRepo := filepath.Join(base, "w-repo")
	initTestRepo(t, pRepo)
	initTestRepo(t, wRepo)
	if err := os.WriteFile(filepath.Join(pRepo, "TODO.md"), []byte("# Personal\n- [ ] Personal search target\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wRepo, "TODO.md"), []byte("# Work\n- [ ] Work secret target\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	store, err := project.NewStore(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.AddProject(project.AddProjectInput{
		Scope: project.ScopePersonal, Name: "p-proj", RepoPath: pRepo, AllowedAgents: []string{"codex-cli"},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.AddProject(project.AddProjectInput{
		Scope: project.ScopeWork, Name: "w-proj", RepoPath: wRepo, AllowedAgents: []string{"kiro-cli"},
	}); err != nil {
		t.Fatal(err)
	}

	srv, err := NewServer(project.ScopePersonal, "test", store)
	if err != nil {
		t.Fatal(err)
	}

	reqs := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"search_workbench","arguments":{"q":"target","kind":"checklist","limit":10}}}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"search_workbench","arguments":{"q":"Work secret target"}}}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"search_workbench","arguments":{"q":"target","extra":1}}}`,
	}, "\n") + "\n"

	var out bytes.Buffer
	if err := srv.Serve(context.Background(), strings.NewReader(reqs), &out); err != nil {
		t.Fatalf("Serve: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 4 {
		t.Fatalf("expected 4 responses, got %d:\n%s", len(lines), out.String())
	}
	if !strings.Contains(lines[0], `"search_workbench"`) {
		t.Fatalf("tools/list missing search_workbench: %s", lines[0])
	}
	if !strings.Contains(lines[1], `Personal search target`) || strings.Contains(lines[1], `Work secret target`) {
		t.Fatalf("search_workbench violated scope pinning: %s", lines[1])
	}
	if !strings.Contains(lines[2], `\"total_matches\":0`) || !strings.Contains(lines[2], `\"hits\":[]`) {
		t.Fatalf("work item leaked into personal search_workbench: %s", lines[2])
	}
	if !strings.Contains(lines[3], `"isError":true`) {
		t.Fatalf("expected tool error for unknown argument, got %s", lines[3])
	}
	if _, err := os.Stat(filepath.Join(stateDir, "personal", "cache")); !os.IsNotExist(err) {
		t.Fatalf("MCP search_workbench must not create cache/, got %v", err)
	}
}

func TestMCPServer_FramingOversizedTerminatedAndFallbackAndEnvelope(t *testing.T) {
	base := t.TempDir()
	store, err := project.NewStore(filepath.Join(base, "state"))
	if err != nil {
		t.Fatal(err)
	}
	srv, err := NewServer(project.ScopePersonal, "test", store)
	if err != nil {
		t.Fatal(err)
	}

	// #9: Just-over-limit terminated line followed by valid ping must still process the ping.
	oversizedTerminated := `{"jsonrpc":"2.0","id":1,"method":"ping","pad":"` + strings.Repeat("a", MaxRequestBytes+10) + `"}` + "\n"
	validPing := `{"jsonrpc":"2.0","id":2,"method":"ping"}` + "\n"
	// #16: {} and wrong-type method return -32600 instead of silent drop or -32700; valid notification produces no response.
	emptyObj := `{}` + "\n"
	badMethodType := `{"jsonrpc":"2.0","id":3,"method":123}` + "\n"
	validNotif := `{"jsonrpc":"2.0","method":"notifications/initialized"}` + "\n"
	scalarReq := `42` + "\n"
	overflowScalar := `1e309` + "\n"
	overflowObj := `{"jsonrpc":"2.0","id":1e309,"method":"ping"}` + "\n"
	malformed := `{bad` + "\n"

	var out bytes.Buffer
	if err := srv.Serve(context.Background(), strings.NewReader(oversizedTerminated+validPing+emptyObj+badMethodType+validNotif+scalarReq+overflowScalar+overflowObj+malformed), &out); err != nil {
		t.Fatalf("Serve: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 8 {
		t.Fatalf("expected 8 responses (valid notification suppressed), got %d:\n%s", len(lines), out.String())
	}
	if !strings.Contains(lines[0], `-32600`) {
		t.Fatalf("expected -32600 for oversized frame, got %s", lines[0])
	}
	if !strings.Contains(lines[1], `"id":2`) || !strings.Contains(lines[1], `"result":{}`) {
		t.Fatalf("expected valid ping response after oversized terminated line, got %s", lines[1])
	}
	if !strings.Contains(lines[2], `-32600`) {
		t.Fatalf("expected -32600 for {}, got %s", lines[2])
	}
	if !strings.Contains(lines[3], `-32600`) || !strings.Contains(lines[3], `"id":3`) {
		t.Fatalf("expected -32600 with id:3 for wrong-type method, got %s", lines[3])
	}
	if !strings.Contains(lines[4], `-32600`) {
		t.Fatalf("expected -32600 for JSON scalar 42, got %s", lines[4])
	}
	if !strings.Contains(lines[5], `-32600`) {
		t.Fatalf("expected -32600 for out-of-range scalar 1e309, got %s", lines[5])
	}
	if !strings.Contains(lines[6], `-32600`) {
		t.Fatalf("expected -32600 for out-of-range object id 1e309, got %s", lines[6])
	}
	if !strings.Contains(lines[7], `-32700`) {
		t.Fatalf("expected -32700 for malformed JSON, got %s", lines[7])
	}

	// #10: writeResponse bounds fallback even when string ID escapes/expands past MaxResponseBytes.
	hugeEscapedID, _ := json.Marshal(strings.Repeat("\x01", 100*1024)) // \u0001 expands 6x -> 600 KiB > 512 KiB
	var fallbackBuf bytes.Buffer
	if err := writeResponse(&fallbackBuf, Response{
		JSONRPC: "2.0",
		ID:      hugeEscapedID,
		Result:  strings.Repeat("x", MaxResponseBytes),
	}); err != nil {
		t.Fatalf("writeResponse: %v", err)
	}
	if fallbackBuf.Len() > MaxResponseBytes+1 {
		t.Fatalf("fallback response exceeded MaxResponseBytes: %d", fallbackBuf.Len())
	}
}
