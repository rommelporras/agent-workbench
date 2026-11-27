package main

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/agent-workbench/agent-workbench/internal/gitops"
	"github.com/agent-workbench/agent-workbench/internal/handoff"
	"github.com/agent-workbench/agent-workbench/internal/project"
)

func initCLITestRepo(t *testing.T, dir string) string {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", dir, err)
	}
	for _, args := range [][]string{
		{"init"},
		{"config", "user.name", "Test"},
		{"config", "user.email", "test@example.com"},
	} {
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "README.md"), []byte("# test\n"), 0o644); err != nil {
		t.Fatalf("write README: %v", err)
	}
	for _, args := range [][]string{
		{"add", "README.md"},
		{"commit", "-m", "init"},
	} {
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	resolved, err := filepath.EvalSymlinks(dir)
	if err != nil {
		t.Fatalf("eval symlinks: %v", err)
	}
	return resolved
}

func runCLI(args ...string) (int, string, string) {
	var out, errBuf bytes.Buffer
	code := run(args, &out, &errBuf)
	return code, out.String(), errBuf.String()
}

func TestCLIProjectConfigAndDoctorWorkflow(t *testing.T) {
	base := t.TempDir()
	stateDir := filepath.Join(base, "state")
	t.Setenv("AGW_STATE_DIR", stateDir)

	// Doctor on uninitialized state dir must not create files and must exit 0.
	code, out, errOut := runCLI("doctor")
	if code != 0 || !strings.Contains(out, "uninitialized") {
		t.Fatalf("doctor uninitialized failed (%d): out=%q err=%q", code, out, errOut)
	}
	if _, err := os.Stat(stateDir); !os.IsNotExist(err) {
		t.Fatalf("doctor mutated stateDir on uninitialized run")
	}

	repo1 := initCLITestRepo(t, filepath.Join(base, "repo1"))
	repo2 := initCLITestRepo(t, filepath.Join(base, "repo2"))
	cfgDir := filepath.Join(base, "codex-cfg")
	if err := os.MkdirAll(cfgDir, 0o755); err != nil {
		t.Fatal(err)
	}

	// 1. Add config root via CLI.
	code, out, errOut = runCLI("config", "add", "--scope", "personal", "--tool", "codex-cli", "--surface", "wsl_cli", "--path", cfgDir, "--json")
	if code != 0 {
		t.Fatalf("config add failed (%d): %s", code, errOut)
	}
	var cfg project.ConfigRoot
	if err := json.Unmarshal([]byte(out), &cfg); err != nil {
		t.Fatalf("unmarshal config root: %v (%s)", err, out)
	}
	if !project.IsValidConfigRootID(cfg.ID) {
		t.Fatalf("unexpected config root id: %s", cfg.ID)
	}

	// 2. List config roots.
	code, out, errOut = runCLI("config", "list", "--scope", "personal")
	if code != 0 || !strings.Contains(out, cfg.ID) {
		t.Fatalf("config list failed (%d): out=%q err=%q", code, out, errOut)
	}

	// 3. Add project via CLI.
	code, out, errOut = runCLI(
		"project", "add",
		"--scope", "personal",
		"--name", "cli-proj",
		"--path", repo1,
		"--agent", "codex-cli",
		"--config-root", cfg.ID,
		"--json",
	)
	if code != 0 {
		t.Fatalf("project add failed (%d): %s", code, errOut)
	}
	var proj project.Project
	if err := json.Unmarshal([]byte(out), &proj); err != nil {
		t.Fatalf("unmarshal project: %v (%s)", err, out)
	}
	if proj.RegistrationRevision != 1 || proj.RepoPath != repo1 {
		t.Fatalf("unexpected project: %+v", proj)
	}

	// 4. Stale rebind fails with exit code 1.
	code, _, errOut = runCLI("project", "rebind", "--id", proj.ID, "--path", repo2, "--expected-revision", "99")
	if code != 1 || !strings.Contains(errOut, "conflict") {
		t.Fatalf("expected conflict on stale rebind, got code=%d err=%q", code, errOut)
	}

	// 5. Valid rebind succeeds.
	code, out, errOut = runCLI("project", "rebind", "--id", proj.ID, "--path", repo2, "--expected-revision", "1", "--json")
	if code != 0 {
		t.Fatalf("project rebind failed (%d): %s", code, errOut)
	}
	var rebound project.Project
	if err := json.Unmarshal([]byte(out), &rebound); err != nil {
		t.Fatalf("unmarshal rebound: %v", err)
	}
	if rebound.RegistrationRevision != 2 || rebound.RepoPath != repo2 {
		t.Fatalf("unexpected rebound project: %+v", rebound)
	}

	// 6. List projects, inspect registered project, & doctor summary.
	code, out, errOut = runCLI("project", "list", "--scope", "personal")
	if code != 0 || !strings.Contains(out, proj.ID) {
		t.Fatalf("project list failed (%d): out=%q err=%q", code, out, errOut)
	}

	code, out, errOut = runCLI("project", "inspect", "--id", proj.ID, "--json")
	if code != 0 {
		t.Fatalf("project inspect failed (%d): out=%q err=%q", code, out, errOut)
	}
	var inspRes gitops.InspectionResult
	if err := json.Unmarshal([]byte(out), &inspRes); err != nil {
		t.Fatalf("unmarshal inspect result: %v (%s)", err, out)
	}
	if !inspRes.CaptureComplete || !strings.HasPrefix(inspRes.WorktreeFingerprint, "sha256:") {
		t.Fatalf("unexpected inspect result: %+v", inspRes)
	}
	if inspRes.CaptureFinishedAt.IsZero() || inspRes.ChildProcsUsed <= 0 {
		t.Fatalf("expected non-zero provenance on inspect result, got %+v", inspRes)
	}

	// Human-readable output & invalid ID rejection.
	code, out, errOut = runCLI("project", "inspect", "--id", proj.ID)
	if code != 0 || !strings.Contains(out, "fingerprint=sha256:") {
		t.Fatalf("project inspect human output failed (%d): out=%q err=%q", code, out, errOut)
	}
	code, _, _ = runCLI("project", "inspect", "--id", "bad-id")
	if code != 1 {
		t.Fatalf("expected exit 1 on invalid project id, got %d", code)
	}

	code, out, errOut = runCLI("doctor")
	if code != 0 || !strings.Contains(out, "personal=1 projects/1 configs/0 tasks") {
		t.Fatalf("doctor failed (%d): out=%q err=%q", code, out, errOut)
	}

	// Replacement repo (linked worktree with different git_common_dir) at same path must fail identity drift BEFORE reading HEAD.
	if err := os.RemoveAll(repo2); err != nil {
		t.Fatal(err)
	}
	wtCmd := exec.Command("git", "worktree", "add", "-b", "alt-branch", repo2)
	wtCmd.Dir = repo1
	if wtOut, wtErr := wtCmd.CombinedOutput(); wtErr != nil {
		t.Fatalf("git worktree add: %v\n%s", wtErr, wtOut)
	}
	code, out, _ = runCLI("project", "inspect", "--id", proj.ID, "--json")
	if code != 1 {
		t.Fatalf("expected exit 1 on replacement repo identity drift, got %d", code)
	}
	var driftRes gitops.InspectionResult
	if err := json.Unmarshal([]byte(out), &driftRes); err != nil {
		t.Fatalf("unmarshal drift result: %v (%s)", err, out)
	}
	if driftRes.CaptureComplete || driftRes.GitState.Head != "" {
		t.Fatalf("expected empty GitState on identity drift, got %+v", driftRes)
	}

	// 7. Missing/moved registered checkout causes doctor to exit 1.
	if err := os.RemoveAll(repo2); err != nil {
		t.Fatal(err)
	}
	code, out, _ = runCLI("doctor")
	if code != 1 || !strings.Contains(out, "unhealthy") {
		t.Fatalf("expected doctor exit 1 on missing checkout, got code=%d out=%q", code, out)
	}

	// 8. Permissive (0755) or non-0700 (0500) stateDir causes doctor to exit 1.
	for _, badMode := range []os.FileMode{0o755, 0o500} {
		if err := os.Chmod(stateDir, badMode); err != nil {
			t.Fatal(err)
		}
		code, _, _ = runCLI("doctor")
		if code != 1 {
			t.Fatalf("expected doctor exit 1 on %04o stateDir, got %d", badMode, code)
		}
	}

	// 9. Corrupt schema_version causes doctor to exit 1.
	if err := os.Chmod(stateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stateDir, "personal", "registry", "projects.json"), []byte(`{"schema_version":99,"projects":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	code, _, _ = runCLI("doctor")
	if code != 1 {
		t.Fatalf("expected doctor exit 1 on corrupt schema, got %d", code)
	}
}

func TestCLICheckpointAndHandoffWorkflow(t *testing.T) {
	base := t.TempDir()
	stateDir := filepath.Join(base, "state")
	t.Setenv("AGW_STATE_DIR", stateDir)

	repo := initCLITestRepo(t, filepath.Join(base, "handoff-repo"))
	code, out, errOut := runCLI(
		"project", "add",
		"--scope", "work",
		"--name", "hof-proj",
		"--path", repo,
		"--agent", "codex-cli,kiro-cli",
		"--classification", "sensitive",
		"--json",
	)
	if code != 0 {
		t.Fatalf("project add failed (%d): %s", code, errOut)
	}
	var proj project.Project
	if err := json.Unmarshal([]byte(out), &proj); err != nil {
		t.Fatal(err)
	}

	// 1. Recovery BEFORE any checkpoint exists.
	code, out, errOut = runCLI(
		"handoff", "recover",
		"--project", proj.ID,
		"--task", "M3-TASK-1",
		"--source-agent", "codex-cli",
		"--target-agent", "kiro-cli",
		"--json",
	)
	if code != 0 {
		t.Fatalf("handoff recover failed (%d): out=%s err=%s", code, out, errOut)
	}
	var recHof handoff.Handoff
	if err := json.Unmarshal([]byte(out), &recHof); err != nil {
		t.Fatal(err)
	}
	if recHof.HandoffKind != handoff.HandoffKindRecovery || recHof.Classification != "sensitive" {
		t.Fatalf("unexpected recovery handoff: %+v", recHof)
	}

	// 2. Create checkpoint and update notes.
	code, out, errOut = runCLI("checkpoint", "create", "--project", proj.ID, "--task", "M3-TASK-1", "--json")
	if code != 0 {
		t.Fatalf("checkpoint create failed (%d): %s", code, errOut)
	}
	var chk handoff.Checkpoint
	if err := json.Unmarshal([]byte(out), &chk); err != nil {
		t.Fatal(err)
	}

	notesJSON := `{"objective":"Ship M3","requirements":{"list_state":"provided","items":[{"text":"Test CLI","provenance":"user"}]},"acceptance_criteria":{"list_state":"confirmed_empty"},"constraints":{"list_state":"unknown"}}`
	code, out, errOut = runCLI(
		"checkpoint", "notes",
		"--id", chk.ID,
		"--expected-revision", "0",
		"--notes-json", notesJSON,
		"--json",
	)
	if code != 0 {
		t.Fatalf("checkpoint notes failed (%d): %s", code, errOut)
	}
	var updated handoff.Checkpoint
	if err := json.Unmarshal([]byte(out), &updated); err != nil {
		t.Fatal(err)
	}
	if updated.Notes == nil || updated.Notes.NotesRevision != 1 {
		t.Fatalf("unexpected notes revision: %+v", updated.Notes)
	}

	// 3. Normal handoff preview succeeds; classification downgrade rejected.
	code, _, _ = runCLI(
		"handoff", "preview",
		"--project", proj.ID,
		"--task", "M3-TASK-1",
		"--checkpoint", chk.ID,
		"--source-agent", "codex-cli",
		"--target-agent", "kiro-cli",
		"--classification", "internal",
	)
	if code != 1 {
		t.Fatalf("expected exit 1 on sensitive downgrade, got %d", code)
	}

	code, out, errOut = runCLI(
		"handoff", "preview",
		"--project", proj.ID,
		"--task", "M3-TASK-1",
		"--checkpoint", chk.ID,
		"--source-agent", "codex-cli",
		"--target-agent", "kiro-cli",
		"--mode", "quick",
		"--json",
	)
	if code != 0 {
		t.Fatalf("handoff preview failed (%d): %s", code, errOut)
	}
	var normHof handoff.Handoff
	if err := json.Unmarshal([]byte(out), &normHof); err != nil {
		t.Fatal(err)
	}
	if normHof.HandoffKind != handoff.HandoffKindNormal || normHof.SourceNotesRevision != 1 {
		t.Fatalf("unexpected normal handoff: %+v", normHof)
	}
}

func TestNotesInputSizeLimitRejectsBeforeDecoding(t *testing.T) {
	valid := `{"objective":"x","requirements":{"list_state":"unknown","items":[]},"acceptance_criteria":{"list_state":"unknown","items":[]},"constraints":{"list_state":"unknown","items":[]}}`
	padded := valid + strings.Repeat(" ", maxNotesInputBytes-len(valid)) + `{"x":1}`
	if _, err := loadAdvisoryNotesFlagWithStdin("", "-", strings.NewReader(padded)); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("oversized stdin err = %v, want size-limit error", err)
	}
	if _, err := loadAdvisoryNotesFlagWithStdin("", "-", strings.NewReader(valid+` {"x":1}`)); err == nil || !strings.Contains(err.Error(), "trailing") {
		t.Fatalf("trailing data err = %v, want trailing-data error", err)
	}
	if _, err := loadAdvisoryNotesFlagWithStdin("", "-", strings.NewReader(valid)); err != nil {
		t.Fatalf("valid stdin rejected: %v", err)
	}
}

func TestCLIHandoffExportWorkflow(t *testing.T) {
	base := t.TempDir()
	stateDir := filepath.Join(base, "state")
	t.Setenv("AGW_STATE_DIR", stateDir)
	repoDir := initCLITestRepo(t, filepath.Join(base, "repo-export"))

	var out, errBuf bytes.Buffer
	if code := run([]string{
		"project", "add", "--scope", "work", "--name", "exp", "--path", repoDir,
		"--classification", "sensitive", "--agent", "kiro-cli", "--agent", "codex-cli", "--json",
	}, &out, &errBuf); code != 0 {
		t.Fatalf("project add failed (%d): %s", code, errBuf.String())
	}
	var proj project.Project
	if err := json.Unmarshal(out.Bytes(), &proj); err != nil {
		t.Fatal(err)
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{
		"checkpoint", "create", "--project", proj.ID, "--task", "EXP-1",
		"--notes-json", `{"objective":"Export clean handoff","requirements":{"list_state":"confirmed_empty"},"acceptance_criteria":{"list_state":"confirmed_empty"},"constraints":{"list_state":"unknown"}}`,
		"--json",
	}, &out, &errBuf); code != 0 {
		t.Fatalf("checkpoint create failed (%d): %s", code, errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{
		"handoff", "preview", "--project", proj.ID, "--task", "EXP-1",
		"--source-agent", "codex-cli", "--target-agent", "kiro-cli", "--json",
	}, &out, &errBuf); code != 0 {
		t.Fatalf("handoff preview failed (%d): %s", code, errBuf.String())
	}
	var hof handoff.Handoff
	if err := json.Unmarshal(out.Bytes(), &hof); err != nil {
		t.Fatal(err)
	}

	// Sensitive task to clipboard must fail.
	out.Reset()
	errBuf.Reset()
	if code := run([]string{
		"handoff", "export", "--handoff", hof.ID, "--channel", "clipboard", "--approve",
	}, &out, &errBuf); code == 0 {
		t.Fatalf("expected sensitive clipboard export to fail")
	}

	// Unapproved export fails.
	out.Reset()
	errBuf.Reset()
	if code := run([]string{
		"handoff", "export", "--handoff", hof.ID, "--channel", "file",
	}, &out, &errBuf); code == 0 {
		t.Fatalf("expected unapproved export to fail")
	}

	// Approved file export to kiro-cli succeeds with 0600 output.
	out.Reset()
	errBuf.Reset()
	if code := run([]string{
		"handoff", "export", "--handoff", hof.ID, "--channel", "file", "--approve", "--json",
	}, &out, &errBuf); code != 0 {
		t.Fatalf("handoff export failed (%d): %s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), `"export_id":`) || !strings.Contains(out.String(), filepath.Join("work", "exports", proj.ID, hof.TaskID)) {
		t.Fatalf("unexpected export output: %s", out.String())
	}
}

func TestClipboardHelperFailureDiscardsOutput(t *testing.T) {
	binDir := t.TempDir()
	helper := filepath.Join(binDir, "clip.exe")
	sentinel := "SECRET_HANDOFF_PAYLOAD_ECHO"
	script := "#!/bin/sh\necho " + sentinel + "\necho " + sentinel + " >&2\nexit 1\n"
	if err := os.WriteFile(helper, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir)

	err := defaultClipboardWriter("sensitive-content")
	if err == nil {
		t.Fatalf("expected error from failing clipboard helper")
	}
	if !strings.Contains(err.Error(), "clip.exe failed") {
		t.Fatalf("expected helper name in error, got %v", err)
	}
	if strings.Contains(err.Error(), sentinel) {
		t.Fatalf("clipboard error leaked helper stdout/stderr: %v", err)
	}
}

func TestCLIConfigInspectWorkflow(t *testing.T) {
	base := t.TempDir()
	t.Setenv("AGW_STATE_DIR", filepath.Join(base, "state"))
	cfgDir := filepath.Join(base, "cfg-cli")
	if err := os.MkdirAll(filepath.Join(cfgDir, "agents"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cfgDir, "agents", "rule.md"), []byte("# rule\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	var out, errBuf bytes.Buffer
	if code := run([]string{
		"config", "add", "--scope", "personal", "--tool", "kiro-cli", "--path", cfgDir, "--include-glob", "**", "--json",
	}, &out, &errBuf); code != 0 {
		t.Fatalf("config add failed (%d): %s", code, errBuf.String())
	}
	var cfg project.ConfigRoot
	if err := json.Unmarshal(out.Bytes(), &cfg); err != nil {
		t.Fatal(err)
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"config", "inspect", "--id", cfg.ID, "--json"}, &out, &errBuf); code != 0 {
		t.Fatalf("config inspect failed (%d): %s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), `"agents/rule.md"`) {
		t.Fatalf("unexpected config inspect output: %s", out.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"config", "inspect", "--id", cfg.ID, "--file", "agents/rule.md", "--json"}, &out, &errBuf); code != 0 {
		t.Fatalf("config inspect --file failed (%d): %s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), `"# rule\n"`) {
		t.Fatalf("unexpected config inspect --file output: %s", out.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"config", "snapshot", "--id", cfg.ID, "--reason", "cli-test", "--json"}, &out, &errBuf); code != 0 {
		t.Fatalf("config snapshot failed (%d): %s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), `"snap_`) || !strings.Contains(out.String(), `"agents/rule.md"`) {
		t.Fatalf("unexpected config snapshot output: %s", out.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"config", "snapshot", "--id", cfg.ID, "--list", "--json"}, &out, &errBuf); code != 0 {
		t.Fatalf("config snapshot --list failed (%d): %s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), `"cli-test"`) {
		t.Fatalf("unexpected config snapshot --list output: %s", out.String())
	}

	var listResp struct {
		Snapshots []struct {
			ID string `json:"id"`
		} `json:"snapshots"`
	}
	if err := json.Unmarshal(out.Bytes(), &listResp); err != nil || len(listResp.Snapshots) == 0 {
		t.Fatalf("parse snapshots: %v %+v", err, listResp)
	}
	snapID := listResp.Snapshots[0].ID

	// Modify file, create restore preview, and execute restore via CLI.
	if err := os.WriteFile(filepath.Join(cfgDir, "agents", "rule.md"), []byte("# modified\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"config", "restore", "--preview", "--id", cfg.ID, "--file", "agents/rule.md", "--source", "private_configs_git", "--snapshot", snapID, "--json"}, &out, &errBuf); code != 0 {
		t.Fatalf("config restore --preview failed (%d): %s", code, errBuf.String())
	}
	var prevResp struct {
		PreviewID string `json:"preview_id"`
	}
	if err := json.Unmarshal(out.Bytes(), &prevResp); err != nil || !strings.HasPrefix(prevResp.PreviewID, "rst_") {
		t.Fatalf("unexpected restore preview output: %v %s", err, out.String())
	}

	// Also verify default (non-JSON) --preview output includes required inspection metadata.
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"config", "restore", "--preview", "--id", cfg.ID, "--file", "agents/rule.md", "--source", "private_configs_git", "--snapshot", snapID}, &out, &errBuf); code != 0 {
		t.Fatalf("non-JSON config restore --preview failed (%d): %s", code, errBuf.String())
	}
	for _, wantField := range []string{"tool=", "surface=", "logical_path=", "ownership=", "source_repo_or_root_id="} {
		if !strings.Contains(out.String(), wantField) {
			t.Fatalf("non-JSON --preview missing %q in output:\n%s", wantField, out.String())
		}
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"config", "restore", "--execute", "--preview-id", prevResp.PreviewID, "--confirm-agent-stopped", "--json"}, &out, &errBuf); code != 0 {
		t.Fatalf("config restore --execute failed (%d): %s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), `"post_write_verified":true`) {
		t.Fatalf("unexpected restore execute output: %s", out.String())
	}
	restoredBytes, err := os.ReadFile(filepath.Join(cfgDir, "agents", "rule.md"))
	if err != nil {
		t.Fatal(err)
	}
	if string(restoredBytes) != "# rule\n" {
		t.Fatalf("restored bytes = %q, want # rule", restoredBytes)
	}
}

func TestCLIValidatorWorkflow(t *testing.T) {
	base := t.TempDir()
	stateDir := filepath.Join(base, "state")
	t.Setenv("AGW_STATE_DIR", stateDir)

	repoDir := initCLITestRepo(t, filepath.Join(base, "repo"))

	// Compile a tiny Go binary outside repoDir (/bin/sh is policy-denied).
	srcDir := filepath.Join(base, "helper-src")
	if err := os.MkdirAll(srcDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "go.mod"), []byte("module helper\n\ngo 1.24\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "main.go"), []byte("package main\nimport \"fmt\"\nfunc main(){ fmt.Println(\"cli validator ok\") }\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	exePath := filepath.Join(base, "cli-validator-bin")
	buildCmd := exec.Command("go", "build", "-o", exePath, ".")
	buildCmd.Dir = srcDir
	if buildOut, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("build validator binary: %v\n%s", err, buildOut)
	}
	if err := os.Chmod(exePath, 0o700); err != nil {
		t.Fatal(err)
	}

	var out, errBuf strings.Builder
	if code := run([]string{"project", "add", "--scope", "work", "--name", "cli-val", "--path", repoDir, "--agent", "kiro-cli", "--json"}, &out, &errBuf); code != 0 {
		t.Fatalf("project add failed (%d): %s", code, errBuf.String())
	}
	var projResp struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal([]byte(out.String()), &projResp); err != nil {
		t.Fatal(err)
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"checkpoint", "create", "--project", projResp.ID, "--task", "VAL-CLI", "--json"}, &out, &errBuf); code != 0 {
		t.Fatalf("checkpoint create failed (%d): %s", code, errBuf.String())
	}
	var chkResp struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal([]byte(out.String()), &chkResp); err != nil {
		t.Fatal(err)
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"validator", "add", "--project", projResp.ID, "--label", "smoke-go", "--exe", exePath, "--json"}, &out, &errBuf); code != 0 {
		t.Fatalf("validator add failed (%d): %s", code, errBuf.String())
	}
	var valResp struct {
		ID                          string `json:"id"`
		CommandRef                  string `json:"command_ref"`
		ProjectRegistrationRevision int    `json:"project_registration_revision"`
		DefinitionRevision          int    `json:"definition_revision"`
	}
	if err := json.Unmarshal([]byte(out.String()), &valResp); err != nil || !strings.HasPrefix(valResp.ID, "val_") {
		t.Fatalf("parse validator add: %v %s", err, out.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"validator", "list", "--project", projResp.ID, "--json"}, &out, &errBuf); code != 0 {
		t.Fatalf("validator list failed (%d): %s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), valResp.ID) {
		t.Fatalf("validator list missing %s: %s", valResp.ID, out.String())
	}

	// Refuses execution without --confirm-exec.
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"validator", "run", "--project", projResp.ID, "--id", valResp.ID, "--expected-project-revision", "1", "--expected-definition-revision", "1"}, &out, &errBuf); code != 1 {
		t.Fatalf("validator run without confirm-exec = %d, want 1", code)
	}

	// Executes and attaches to checkpoint with explicit confirmation + pinned revisions.
	out.Reset()
	errBuf.Reset()
	if code := run([]string{
		"validator", "run",
		"--project", projResp.ID,
		"--id", valResp.ID,
		"--checkpoint", chkResp.ID,
		"--expected-project-revision", "1",
		"--expected-definition-revision", "1",
		"--confirm-exec",
		"--json",
	}, &out, &errBuf); code != 0 {
		t.Fatalf("validator run failed (%d): %s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), `"attached_to_checkpoint":true`) || !strings.Contains(out.String(), `"status":"passed"`) {
		t.Fatalf("unexpected validator run output: %s", out.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"handoff", "preview", "--project", projResp.ID, "--task", "VAL-CLI", "--checkpoint", chkResp.ID, "--source-agent", "kiro-cli", "--target-agent", "kiro-cli", "--json"}, &out, &errBuf); code != 0 {
		t.Fatalf("handoff preview failed (%d): %s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), valResp.CommandRef) {
		t.Fatalf("handoff preview missing validator command_ref %q: %s", valResp.CommandRef, out.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"validator", "disable", "--id", valResp.ID, "--json"}, &out, &errBuf); code != 0 {
		t.Fatalf("validator disable failed (%d): %s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), `"disabled":true`) {
		t.Fatalf("expected disabled=true, got %s", out.String())
	}
}
