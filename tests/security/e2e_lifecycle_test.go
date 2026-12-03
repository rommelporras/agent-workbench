package security_test

import (
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestEndToEndPhase1HandoffRedactionAndScopeIsolation(t *testing.T) {
	base := t.TempDir()
	stateDir := filepath.Join(base, "state")

	// 1. Uninitialized doctor exits 0 and performs zero filesystem creation.
	code, docOut, docErr := runAGW(t, stateDir, "doctor")
	if code != 0 || !strings.Contains(docOut, "v0.2") || !strings.Contains(docOut, "uninitialized") {
		t.Fatalf("unexpected initial doctor: code=%d out=%q err=%q", code, docOut, docErr)
	}
	if _, err := os.Stat(stateDir); !os.IsNotExist(err) {
		t.Fatalf("uninitialized doctor created stateDir: %v", err)
	}

	// 2. Register work (sensitive) and personal projects via CLI.
	workRepo := initGitRepo(t, filepath.Join(base, "work-repo"))
	personalRepo := initGitRepo(t, filepath.Join(base, "personal-repo"))

	var workProj struct {
		ID string `json:"id"`
	}
	mustUnmarshalJSON(t, runAGWMust(t, stateDir,
		"project", "add",
		"--scope", "work",
		"--name", "secret-work-app",
		"--path", workRepo,
		"--agent", "codex-cli,kiro-cli",
		"--classification", "sensitive",
		"--json",
	), &workProj)

	var personalProj struct {
		ID string `json:"id"`
	}
	mustUnmarshalJSON(t, runAGWMust(t, stateDir,
		"project", "add",
		"--scope", "personal",
		"--name", "personal-demo",
		"--path", personalRepo,
		"--agent", "codex-cli,claude-code",
		"--json",
	), &personalProj)

	// 3. Default zero-login HTTP server enforces M0 ceiling, host/origin/preflight, and CLI-only boundaries.
	defaultURL, defaultHost := startAGWServer(t, stateDir)
	status, hdr, body := doHTTPReq(t, http.MethodGet, defaultURL+"/healthz", defaultHost, nil, "")
	if status != http.StatusOK || !strings.Contains(string(body), `"status":"ok"`) {
		t.Fatalf("GET /healthz failed: status=%d body=%s", status, body)
	}
	if cc := hdr.Get("Cache-Control"); !strings.Contains(cc, "no-store") {
		t.Fatalf("/healthz missing Cache-Control: no-store (%q)", cc)
	}

	status, _, _ = doHTTPReq(t, http.MethodGet, defaultURL+"/healthz", "evil.example:47821", nil, "")
	if status != http.StatusForbidden {
		t.Fatalf("wrong Host expected 403, got %d", status)
	}

	status, _, body = doHTTPReq(t, http.MethodGet, defaultURL+"/api/v1/health", defaultHost, sameOriginHeaders(defaultHost, false), "")
	if status != http.StatusOK || !strings.Contains(string(body), `"zero-login-m0"`) {
		t.Fatalf("GET /api/v1/health failed: status=%d body=%s", status, body)
	}

	for _, ep := range []string{"/api/v1/board", "/api/v1/search?q=test", "/api/v1/stats", "/api/v1/projects", "/api/v1/handoffs", "/api/v1/config-roots"} {
		st, _, _ := doHTTPReq(t, http.MethodGet, defaultURL+ep, defaultHost, sameOriginHeaders(defaultHost, false), "")
		if st != http.StatusForbidden {
			t.Fatalf("default zero-login GET %s expected 403, got %d", ep, st)
		}
	}

	st, preHdr, _ := doHTTPReq(t, http.MethodOptions, defaultURL+"/api/v1/projects", defaultHost, map[string]string{
		"Origin":                         "http://evil.example:9999",
		"Access-Control-Request-Method":  "GET",
		"Access-Control-Request-Headers": "X-AGW-Request",
	}, "")
	if st != http.StatusForbidden {
		t.Fatalf("OPTIONS /api/v1/projects expected 403, got %d", st)
	}
	for k := range preHdr {
		if strings.HasPrefix(strings.ToLower(k), "access-control-allow-") {
			t.Fatalf("unexpected CORS header %q on OPTIONS", k)
		}
	}

	for _, call := range []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodPost, "/api/v1/projects", `{}`},
		{http.MethodPost, "/api/v1/handoffs/export", `{}`},
		{http.MethodPost, "/api/v1/config-roots/cfg_0011223344556677/restore", `{}`},
	} {
		st, _, _ := doHTTPReq(t, call.method, defaultURL+call.path, defaultHost, sameOriginHeaders(defaultHost, true), call.body)
		if st == http.StatusOK || st == http.StatusCreated || st == http.StatusAccepted {
			t.Fatalf("forbidden route %s %s unexpectedly succeeded (%d)", call.method, call.path, st)
		}
	}

	// 4. Opt-in personal reads never disclose work scope data.
	personalURL, personalHost := startAGWServer(t, stateDir, "--enable-personal-reads")
	st, _, body = doHTTPReq(t, http.MethodGet, personalURL+"/api/v1/health", personalHost, sameOriginHeaders(personalHost, false), "")
	if st != http.StatusOK || !strings.Contains(string(body), `"gated-v0.2"`) || !strings.Contains(string(body), `"v0.2"`) {
		t.Fatalf("opt-in /api/v1/health unexpected: status=%d body=%s", st, body)
	}
	st, _, body = doHTTPReq(t, http.MethodGet, personalURL+"/api/v1/projects", personalHost, sameOriginHeaders(personalHost, false), "")
	if st != http.StatusOK || !strings.Contains(string(body), "personal-demo") || strings.Contains(string(body), "secret-work-app") {
		t.Fatalf("personal projects listing leaked work or omitted personal: status=%d body=%s", st, body)
	}
	st, _, _ = doHTTPReq(t, http.MethodGet, personalURL+"/api/v1/projects?scope=work", personalHost, sameOriginHeaders(personalHost, false), "")
	if st != http.StatusForbidden {
		t.Fatalf("?scope=work under personal-only reads expected 403, got %d", st)
	}

	// 5. Dirty work repo remains completely unmutated across agw project inspect.
	if err := os.WriteFile(filepath.Join(workRepo, "staged.txt"), []byte("staged change\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	addCmd := exec.Command("git", "add", "staged.txt")
	addCmd.Dir = workRepo
	if out, err := addCmd.CombinedOutput(); err != nil {
		t.Fatalf("git add staged.txt: %v\n%s", err, out)
	}
	if err := os.WriteFile(filepath.Join(workRepo, "README.md"), []byte("# Unstaged edit\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(workRepo, "untracked.txt"), []byte("untracked\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	preStatusOut, err := exec.Command("git", "-C", workRepo, "status", "--porcelain=v2").Output()
	if err != nil {
		t.Fatal(err)
	}
	preIndexBytes, err := os.ReadFile(filepath.Join(workRepo, ".git", "index"))
	if err != nil {
		t.Fatal(err)
	}
	preIndexSum := sha256.Sum256(preIndexBytes)

	var inspRes struct {
		CaptureComplete bool `json:"capture_complete"`
		GitState        struct {
			StagedCount    int `json:"staged_count"`
			UnstagedCount  int `json:"unstaged_count"`
			UntrackedCount int `json:"untracked_count"`
		} `json:"git_state"`
	}
	mustUnmarshalJSON(t, runAGWMust(t, stateDir, "project", "inspect", "--id", workProj.ID, "--json"), &inspRes)
	if !inspRes.CaptureComplete || inspRes.GitState.StagedCount != 1 || inspRes.GitState.UnstagedCount != 1 || inspRes.GitState.UntrackedCount != 1 {
		t.Fatalf("unexpected inspect counts: %+v", inspRes)
	}
	postStatusOut, err := exec.Command("git", "-C", workRepo, "status", "--porcelain=v2").Output()
	if err != nil {
		t.Fatal(err)
	}
	postIndexBytes, err := os.ReadFile(filepath.Join(workRepo, ".git", "index"))
	if err != nil {
		t.Fatal(err)
	}
	if string(postStatusOut) != string(preStatusOut) || sha256.Sum256(postIndexBytes) != preIndexSum {
		t.Fatalf("project inspect mutated dirty git repository")
	}

	// 6. Recovery handoff before any checkpoint marks unknown reasoning and preserves sensitive class.
	var recHof struct {
		ID                 string `json:"id"`
		HandoffKind        string `json:"handoff_kind"`
		Classification     string `json:"classification"`
		AdvisoryAgentNotes struct {
			Objective string `json:"objective"`
		} `json:"advisory_agent_notes"`
	}
	mustUnmarshalJSON(t, runAGWMust(t, stateDir,
		"handoff", "recover",
		"--project", workProj.ID,
		"--task", "E2E-SEC-1",
		"--source-agent", "codex-cli",
		"--target-agent", "kiro-cli",
		"--json",
	), &recHof)
	if recHof.HandoffKind != "recovery" || recHof.Classification != "sensitive" || recHof.AdvisoryAgentNotes.Objective != "unknown" {
		t.Fatalf("unexpected recovery handoff: %+v", recHof)
	}

	// 7. Create checkpoint, reject classification downgrade, block secret export, block sensitive clipboard, succeed file export under opaque task_id, and invalidate stale report on notes edit.
	var chk struct {
		ID            string `json:"id"`
		TaskID        string `json:"task_id"`
		ObservedTests []any  `json:"observed_tests"`
	}
	mustUnmarshalJSON(t, runAGWMust(t, stateDir, "checkpoint", "create", "--project", workProj.ID, "--task", "E2E-SEC-1", "--json"), &chk)
	if len(chk.ObservedTests) != 0 {
		t.Fatalf("expected empty observed_tests when no test ran, got %v", chk.ObservedTests)
	}

	secretNotes := `{"objective":"Leaked key ` + syntheticAWSAccessKey() + `","requirements":{"list_state":"confirmed_empty"},"acceptance_criteria":{"list_state":"confirmed_empty"},"constraints":{"list_state":"confirmed_empty"}}`
	runAGWMust(t, stateDir, "checkpoint", "notes", "--id", chk.ID, "--expected-revision", "0", "--notes-json", secretNotes, "--json")

	code, _, errOut := runAGW(t, stateDir,
		"handoff", "preview",
		"--project", workProj.ID,
		"--task", "E2E-SEC-1",
		"--checkpoint", chk.ID,
		"--source-agent", "codex-cli",
		"--target-agent", "kiro-cli",
		"--classification", "internal",
	)
	if code == 0 {
		t.Fatalf("expected sensitive classification downgrade to fail, got code 0 (stderr=%s)", errOut)
	}

	var dirtyHof struct {
		ID string `json:"id"`
	}
	mustUnmarshalJSON(t, runAGWMust(t, stateDir,
		"handoff", "preview",
		"--project", workProj.ID,
		"--task", "E2E-SEC-1",
		"--checkpoint", chk.ID,
		"--source-agent", "codex-cli",
		"--target-agent", "kiro-cli",
		"--mode", "quick",
		"--json",
	), &dirtyHof)

	code, _, _ = runAGW(t, stateDir, "handoff", "export", "--handoff", dirtyHof.ID, "--channel", "file", "--approve")
	if code == 0 {
		t.Fatalf("expected export containing synthetic AWS secret to fail redaction scan")
	}

	cleanNotes := `{"objective":"Clean work transfer","requirements":{"list_state":"provided","items":[{"text":"Preserve invariants","provenance":"user"}]},"acceptance_criteria":{"list_state":"confirmed_empty"},"constraints":{"list_state":"confirmed_empty"}}`
	runAGWMust(t, stateDir, "checkpoint", "notes", "--id", chk.ID, "--expected-revision", "1", "--notes-json", cleanNotes, "--json")

	var cleanHof struct {
		ID string `json:"id"`
	}
	mustUnmarshalJSON(t, runAGWMust(t, stateDir,
		"handoff", "preview",
		"--project", workProj.ID,
		"--task", "E2E-SEC-1",
		"--checkpoint", chk.ID,
		"--source-agent", "codex-cli",
		"--target-agent", "kiro-cli",
		"--mode", "quick",
		"--json",
	), &cleanHof)

	code, _, _ = runAGW(t, stateDir, "handoff", "export", "--handoff", cleanHof.ID, "--channel", "clipboard", "--approve")
	if code == 0 {
		t.Fatalf("expected sensitive clipboard export to be blocked")
	}

	var expRes struct {
		ExportID   string `json:"export_id"`
		ReportID   string `json:"report_id"`
		ExportPath string `json:"export_path"`
	}
	mustUnmarshalJSON(t, runAGWMust(t, stateDir, "handoff", "export", "--handoff", cleanHof.ID, "--channel", "file", "--approve", "--json"), &expRes)
	wantPrefix := filepath.Join(stateDir, "work", "exports", workProj.ID, chk.TaskID) + string(filepath.Separator)
	if !strings.HasPrefix(expRes.ExportPath, wantPrefix) {
		t.Fatalf("export path %q not under opaque state export dir %q", expRes.ExportPath, wantPrefix)
	}
	if _, err := os.Stat(filepath.Join(workRepo, filepath.Base(expRes.ExportPath))); !os.IsNotExist(err) {
		t.Fatalf("export must never be written inside git repository")
	}

	// Updating notes after export/approval invalidates stale ReportID.
	cleanNotes2 := `{"objective":"Updated after export","requirements":{"list_state":"provided","items":[{"text":"New rev","provenance":"user"}]},"acceptance_criteria":{"list_state":"confirmed_empty"},"constraints":{"list_state":"confirmed_empty"}}`
	runAGWMust(t, stateDir, "checkpoint", "notes", "--id", chk.ID, "--expected-revision", "2", "--notes-json", cleanNotes2, "--json")
	code, _, _ = runAGW(t, stateDir, "handoff", "export", "--handoff", cleanHof.ID, "--report", expRes.ReportID, "--channel", "file", "--approve")
	if code == 0 {
		t.Fatalf("expected stale report_id %s to be rejected after checkpoint notes update", expRes.ReportID)
	}

	assertPrivateTreeModes(t, stateDir)
	assertNoTempFiles(t, stateDir)
	if code, _, errOut := runAGW(t, stateDir, "doctor"); code != 0 {
		t.Fatalf("final doctor failed (%d): %s", code, errOut)
	}
}

func TestEndToEndPhase1ConfigStudioSnapshotAndRestore(t *testing.T) {
	base := t.TempDir()
	stateDir := filepath.Join(base, "state")
	cfgDir := filepath.Join(base, "kiro-cfg")
	for _, sub := range []string{"agents", "sessions", "logs"} {
		if err := os.MkdirAll(filepath.Join(cfgDir, sub), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	rulePath := filepath.Join(cfgDir, "agents", "rule.md")
	const origRule = "# Rule\nSafe prompt instructions.\n"
	if err := os.WriteFile(rulePath, []byte(origRule), 0o640); err != nil {
		t.Fatal(err)
	}
	secretNotePath := filepath.Join(cfgDir, "agents", "secret-note.md")
	secretTok := syntheticAWSAccessKey()
	if err := os.WriteFile(secretNotePath, []byte("aws="+secretTok+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, excluded := range []string{".env", "sessions/s1.json", "logs/run.log", "conversation_summaries.db"} {
		if err := os.WriteFile(filepath.Join(cfgDir, excluded), []byte("RUNTIME_OR_SECRET=1\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	var cfgRoot struct {
		ID string `json:"id"`
	}
	mustUnmarshalJSON(t, runAGWMust(t, stateDir,
		"config", "add",
		"--scope", "personal",
		"--tool", "kiro-cli",
		"--surface", "wsl_cli",
		"--path", cfgDir,
		"--include-glob", "**",
		"--json",
	), &cfgRoot)

	// Mandatory exclusions must fail on CLI read and diff even with --include-glob "**".
	for _, blocked := range []string{".env", "sessions/s1.json", "logs/run.log", "conversation_summaries.db"} {
		if code, _, _ := runAGW(t, stateDir, "config", "inspect", "--id", cfgRoot.ID, "--file", blocked); code == 0 {
			t.Fatalf("expected mandatory exclusion %q read to fail", blocked)
		}
		if code, _, _ := runAGW(t, stateDir, "config", "inspect", "--id", cfgRoot.ID, "--file", blocked, "--diff"); code == 0 {
			t.Fatalf("expected mandatory exclusion %q diff to fail", blocked)
		}
	}

	// Create allowlisted snapshot: clean rule captured, secret-note excluded without leaking secret.
	var snap struct {
		ID                 string   `json:"id"`
		ImmutableCommitSHA string   `json:"immutable_commit_sha"`
		CaptureWarnings    []string `json:"capture_warnings"`
		FileManifest       []struct {
			RelativePath string `json:"relative_path"`
		} `json:"file_manifest"`
	}
	mustUnmarshalJSON(t, runAGWMust(t, stateDir, "config", "snapshot", "--id", cfgRoot.ID, "--reason", "e2e-baseline", "--json"), &snap)
	if len(snap.FileManifest) != 1 || snap.FileManifest[0].RelativePath != "agents/rule.md" {
		t.Fatalf("unexpected snapshot manifest: %+v", snap.FileManifest)
	}
	joinedWarnings := strings.Join(snap.CaptureWarnings, "\n")
	if strings.Contains(joinedWarnings, secretTok) {
		t.Fatalf("snapshot capture_warnings leaked raw secret token")
	}

	gitDir := filepath.Join(stateDir, "personal", "snapshots", "configs.git")
	runGitFsckStrict(t, gitDir)
	assertPrivateTreeModes(t, stateDir)

	// Mutate agents/rule.md preserving 0640 mode, create RestorePreview via opt-in HTTP API, require confirmation, and restore via CLI.
	if err := os.WriteFile(rulePath, []byte("# Rule\nTemporarily edited.\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(rulePath, 0o640); err != nil {
		t.Fatal(err)
	}

	srvURL, srvHost := startAGWServer(t, stateDir, "--enable-personal-reads")
	prevReqBody, _ := json.Marshal(map[string]string{
		"file_id":      "agents/rule.md",
		"source_store": "private_configs_git",
		"snapshot_id":  snap.ID,
	})
	st, _, body := doHTTPReq(t, http.MethodPost, srvURL+"/api/v1/config-roots/"+cfgRoot.ID+"/restore-preview", srvHost, sameOriginHeaders(srvHost, true), string(prevReqBody))
	if st != http.StatusCreated {
		t.Fatalf("HTTP restore-preview failed: status=%d body=%s", st, body)
	}
	var prevWrap struct {
		RestorePreview struct {
			PreviewID string `json:"preview_id"`
		} `json:"restore_preview"`
	}
	mustUnmarshalJSON(t, string(body), &prevWrap)
	prev := prevWrap.RestorePreview

	// Executing without --confirm-agent-stopped must fail.
	if code, _, _ := runAGW(t, stateDir, "config", "restore", "--execute", "--preview-id", prev.PreviewID); code == 0 {
		t.Fatalf("restore executed without --confirm-agent-stopped")
	}

	// Execute with explicit confirmation.
	var res struct {
		BackupSnapshotID  string `json:"backup_snapshot_id"`
		Renamed           bool   `json:"renamed"`
		PostWriteVerified bool   `json:"post_write_verified"`
	}
	mustUnmarshalJSON(t, runAGWMust(t, stateDir, "config", "restore", "--execute", "--preview-id", prev.PreviewID, "--confirm-agent-stopped", "--json"), &res)
	if !res.Renamed || !res.PostWriteVerified || res.BackupSnapshotID == "" {
		t.Fatalf("unexpected restore result: %+v", res)
	}

	restoredBytes, err := os.ReadFile(rulePath)
	if err != nil {
		t.Fatal(err)
	}
	if string(restoredBytes) != origRule {
		t.Fatalf("restored bytes = %q, want %q", restoredBytes, origRule)
	}
	info, err := os.Stat(rulePath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o640 {
		t.Fatalf("restored file mode = %04o, want 0640", info.Mode().Perm())
	}

	// Replaying consumed preview must fail.
	if code, _, _ := runAGW(t, stateDir, "config", "restore", "--execute", "--preview-id", prev.PreviewID, "--confirm-agent-stopped"); code == 0 {
		t.Fatalf("replaying consumed restore preview unexpectedly succeeded")
	}

	runGitFsckStrict(t, gitDir)
	assertPrivateTreeModes(t, stateDir)
	assertNoTempFiles(t, stateDir)
	if code, _, errOut := runAGW(t, stateDir, "doctor"); code != 0 {
		t.Fatalf("doctor after restore failed (%d): %s", code, errOut)
	}
}
