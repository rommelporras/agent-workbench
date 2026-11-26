package security_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

type procOutcome struct {
	idx    int
	code   int
	stdout string
	stderr string
}

func runConcurrentAGWRace(t *testing.T, stateDir string, argLists [][]string) []procOutcome {
	t.Helper()
	n := len(argLists)
	outcomes := make([]procOutcome, n)
	ready := make(chan struct{}, n)
	start := make(chan struct{})
	var wg sync.WaitGroup

	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(idx int, args []string) {
			defer wg.Done()
			cmd := exec.Command(agwBinPath, args...)
			cmd.Env = append(os.Environ(), "AGW_STATE_DIR="+stateDir)
			var outBuf, errBuf bytes.Buffer
			cmd.Stdout = &outBuf
			cmd.Stderr = &errBuf
			ready <- struct{}{}
			<-start
			err := cmd.Run()
			code := 0
			if err != nil {
				if exitErr, ok := err.(*exec.ExitError); ok {
					code = exitErr.ExitCode()
				} else {
					code = -1
				}
			}
			outcomes[idx] = procOutcome{
				idx:    idx,
				code:   code,
				stdout: outBuf.String(),
				stderr: errBuf.String(),
			}
		}(i, argLists[i])
	}

	for i := 0; i < n; i++ {
		<-ready
	}
	close(start)
	wg.Wait()
	return outcomes
}

func TestCrossProcessDualScopeProjectRegistrationRace(t *testing.T) {
	runCase := func(t *testing.T, useLinkedWorktree bool) {
		t.Helper()
		base := t.TempDir()
		stateDir := filepath.Join(base, "state")
		repoMain := initGitRepo(t, filepath.Join(base, "repo-main"))
		repoAlt := repoMain
		if useLinkedWorktree {
			wtDir := filepath.Join(base, "repo-wt")
			wtCmd := exec.Command("git", "worktree", "add", "-b", "race-branch", wtDir)
			wtCmd.Dir = repoMain
			if out, err := wtCmd.CombinedOutput(); err != nil {
				t.Fatalf("git worktree add: %v\n%s", err, out)
			}
			resolved, err := filepath.EvalSymlinks(wtDir)
			if err != nil {
				t.Fatal(err)
			}
			repoAlt = resolved
		}

		const workers = 8
		argLists := make([][]string, workers)
		for i := 0; i < workers; i++ {
			scope := "personal"
			repo := repoMain
			if i%2 == 1 {
				scope = "work"
				repo = repoAlt
			}
			argLists[i] = []string{
				"project", "add",
				"--scope", scope,
				"--name", fmt.Sprintf("race-proj-%d", i),
				"--path", repo,
				"--agent", "codex-cli",
				"--json",
			}
		}

		outcomes := runConcurrentAGWRace(t, stateDir, argLists)
		wins := 0
		losses := 0
		for _, o := range outcomes {
			if o.code == 0 {
				wins++
			} else if o.code == 1 {
				losses++
			} else {
				t.Fatalf("unexpected exit code %d from loser: %+v", o.code, o)
			}
		}
		if wins != 1 || losses != workers-1 {
			t.Fatalf("expected 1 winning registration and %d exit-1 losses, got wins=%d outcomes=%+v", workers-1, wins, outcomes)
		}

		var listed struct {
			Projects []json.RawMessage `json:"projects"`
		}
		mustUnmarshalJSON(t, runAGWMust(t, stateDir, "project", "list", "--json"), &listed)
		if len(listed.Projects) != 1 {
			t.Fatalf("expected 1 persisted project, got %d", len(listed.Projects))
		}
		assertPrivateTreeModes(t, stateDir)
		assertNoTempFiles(t, stateDir)
	}

	t.Run("same repo across scopes", func(t *testing.T) { runCase(t, false) })
	t.Run("main repo vs linked worktree sharing git_common_dir", func(t *testing.T) { runCase(t, true) })
}

func TestCrossProcessOverlappingConfigRootRegistrationRace(t *testing.T) {
	base := t.TempDir()
	stateDir := filepath.Join(base, "state")
	parentCfg := filepath.Join(base, "cfg-parent")
	childCfg := filepath.Join(parentCfg, "nested-child")
	if err := os.MkdirAll(childCfg, 0o755); err != nil {
		t.Fatal(err)
	}

	const workers = 8
	argLists := make([][]string, workers)
	for i := 0; i < workers; i++ {
		scope := "personal"
		p := parentCfg
		if i%2 == 1 {
			scope = "work"
			p = childCfg
		}
		argLists[i] = []string{
			"config", "add",
			"--scope", scope,
			"--tool", "kiro-cli",
			"--surface", "wsl_cli",
			"--path", p,
			"--json",
		}
	}

	outcomes := runConcurrentAGWRace(t, stateDir, argLists)
	wins := 0
	losses := 0
	for _, o := range outcomes {
		if o.code == 0 {
			wins++
		} else if o.code == 1 {
			losses++
		} else {
			t.Fatalf("unexpected exit code %d from config race loser: %+v", o.code, o)
		}
	}
	if wins != 1 || losses != workers-1 {
		t.Fatalf("expected 1 winning overlapping config root and %d exit-1 losses, got wins=%d outcomes=%+v", workers-1, wins, outcomes)
	}
	var listedCfg struct {
		ConfigRoots []json.RawMessage `json:"config_roots"`
	}
	mustUnmarshalJSON(t, runAGWMust(t, stateDir, "config", "list", "--json"), &listedCfg)
	if len(listedCfg.ConfigRoots) != 1 {
		t.Fatalf("expected 1 persisted config root, got %d", len(listedCfg.ConfigRoots))
	}
	assertPrivateTreeModes(t, stateDir)
	assertNoTempFiles(t, stateDir)
}

func TestCrossProcessCheckpointNotesRevisionRace(t *testing.T) {
	base := t.TempDir()
	stateDir := filepath.Join(base, "state")
	repo := initGitRepo(t, filepath.Join(base, "repo"))

	var proj struct {
		ID string `json:"id"`
	}
	mustUnmarshalJSON(t, runAGWMust(t, stateDir, "project", "add", "--scope", "personal", "--name", "notes-race", "--path", repo, "--agent", "codex-cli", "--json"), &proj)
	var chk struct {
		ID string `json:"id"`
	}
	mustUnmarshalJSON(t, runAGWMust(t, stateDir, "checkpoint", "create", "--project", proj.ID, "--task", "RACE-1", "--json"), &chk)

	const workers = 8
	argLists := make([][]string, workers)
	for i := 0; i < workers; i++ {
		notes := fmt.Sprintf(`{"objective":"worker %d","requirements":{"list_state":"confirmed_empty"},"acceptance_criteria":{"list_state":"confirmed_empty"},"constraints":{"list_state":"confirmed_empty"}}`, i)
		argLists[i] = []string{
			"checkpoint", "notes",
			"--id", chk.ID,
			"--expected-revision", "0",
			"--notes-json", notes,
			"--json",
		}
	}

	outcomes := runConcurrentAGWRace(t, stateDir, argLists)
	wins := 0
	losses := 0
	for _, o := range outcomes {
		if o.code == 0 {
			wins++
		} else if o.code == 1 {
			losses++
		} else {
			t.Fatalf("unexpected exit code %d from notes race loser: %+v", o.code, o)
		}
	}
	if wins != 1 || losses != workers-1 {
		t.Fatalf("expected 1 notes update winner and %d exit-1 losses, got wins=%d outcomes=%+v", workers-1, wins, outcomes)
	}
	assertPrivateTreeModes(t, stateDir)
	assertNoTempFiles(t, stateDir)
}

func TestCrossProcessExportVsNotesEditRace(t *testing.T) {
	for iter := 0; iter < 5; iter++ {
		base := t.TempDir()
		stateDir := filepath.Join(base, "state")
		repo := initGitRepo(t, filepath.Join(base, "repo"))

		var proj struct {
			ID string `json:"id"`
		}
		mustUnmarshalJSON(t, runAGWMust(t, stateDir, "project", "add", "--scope", "personal", "--name", "exp-race", "--path", repo, "--agent", "codex-cli,claude-code", "--json"), &proj)
		var chk struct {
			ID     string `json:"id"`
			TaskID string `json:"task_id"`
		}
		mustUnmarshalJSON(t, runAGWMust(t, stateDir,
			"checkpoint", "create",
			"--project", proj.ID,
			"--task", fmt.Sprintf("ERACE-%d", iter),
			"--notes-json", `{"objective":"initial-rev-1","requirements":{"list_state":"confirmed_empty"},"acceptance_criteria":{"list_state":"confirmed_empty"},"constraints":{"list_state":"confirmed_empty"}}`,
			"--json",
		), &chk)

		var hof struct {
			ID string `json:"id"`
		}
		mustUnmarshalJSON(t, runAGWMust(t, stateDir,
			"handoff", "preview",
			"--project", proj.ID,
			"--task", fmt.Sprintf("ERACE-%d", iter),
			"--checkpoint", chk.ID,
			"--source-agent", "codex-cli",
			"--target-agent", "claude-code",
			"--mode", "quick",
			"--json",
		), &hof)

		// Generate an unapproved redaction report first (exits 1, writes JSON report to stdout).
		repCode, repOut, repErr := runAGW(t, stateDir, "handoff", "export", "--handoff", hof.ID, "--channel", "file", "--json")
		if repCode == 0 {
			t.Fatalf("iter %d: expected unapproved preview without --approve to exit 1", iter)
		}
		var preRep struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal([]byte(repOut), &preRep); err != nil || !strings.HasPrefix(preRep.ID, "red_") {
			t.Fatalf("iter %d: failed to parse unapproved report JSON (%v): out=%q err=%q", iter, err, repOut, repErr)
		}

		// Race a concurrent notes revision bump against CLI export using that report ID.
		argLists := [][]string{
			{"checkpoint", "notes", "--id", chk.ID, "--expected-revision", "1", "--notes-json", `{"objective":"mutated-rev-2","requirements":{"list_state":"confirmed_empty"},"acceptance_criteria":{"list_state":"confirmed_empty"},"constraints":{"list_state":"confirmed_empty"}}`, "--json"},
			{"handoff", "export", "--handoff", hof.ID, "--report", preRep.ID, "--channel", "file", "--approve", "--json"},
		}
		outcomes := runConcurrentAGWRace(t, stateDir, argLists)
		if outcomes[0].code != 0 {
			t.Fatalf("iter %d: checkpoint notes update unexpectedly failed: %+v", iter, outcomes[0])
		}
		if outcomes[1].code == 0 {
			var exp struct {
				ExportPath string `json:"export_path"`
			}
			mustUnmarshalJSON(t, outcomes[1].stdout, &exp)
			data, err := os.ReadFile(exp.ExportPath)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(string(data), "initial-rev-1") {
				t.Fatalf("iter %d: exported artifact inconsistent: %s", iter, data)
			}
		} else {
			// Export lost the race to notes edit: verify stale notes_revision blocked any export file creation.
			exportsDir := filepath.Join(stateDir, "personal", "exports", proj.ID, chk.TaskID)
			if ents, err := os.ReadDir(exportsDir); err == nil && len(ents) > 0 {
				t.Fatalf("iter %d: rejected stale export left files in %s: %+v", iter, exportsDir, ents)
			}
		}
		assertPrivateTreeModes(t, stateDir)
		assertNoTempFiles(t, stateDir)
	}
}

func TestCrossProcessSnapshotCreationRace(t *testing.T) {
	base := t.TempDir()
	stateDir := filepath.Join(base, "state")
	cfgDir := filepath.Join(base, "cfg")
	if err := os.MkdirAll(filepath.Join(cfgDir, "agents"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cfgDir, "agents", "rule.md"), []byte("# Rule\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	var cfgRoot struct {
		ID string `json:"id"`
	}
	mustUnmarshalJSON(t, runAGWMust(t, stateDir, "config", "add", "--scope", "personal", "--tool", "kiro-cli", "--path", cfgDir, "--include-glob", "**", "--json"), &cfgRoot)

	const workers = 6
	argLists := make([][]string, workers)
	for i := 0; i < workers; i++ {
		argLists[i] = []string{"config", "snapshot", "--id", cfgRoot.ID, "--reason", fmt.Sprintf("race-%d", i), "--json"}
	}
	outcomes := runConcurrentAGWRace(t, stateDir, argLists)
	for _, o := range outcomes {
		if o.code != 0 {
			t.Fatalf("concurrent snapshot worker %d failed (%d): %s", o.idx, o.code, o.stderr)
		}
	}

	var listed struct {
		Snapshots []json.RawMessage `json:"snapshots"`
	}
	mustUnmarshalJSON(t, runAGWMust(t, stateDir, "config", "snapshot", "--id", cfgRoot.ID, "--list", "--json"), &listed)
	if len(listed.Snapshots) != workers {
		t.Fatalf("expected %d serialized snapshots, got %d", workers, len(listed.Snapshots))
	}

	runGitFsckStrict(t, filepath.Join(stateDir, "personal", "snapshots", "configs.git"))
	assertPrivateTreeModes(t, stateDir)
	assertNoTempFiles(t, stateDir)
}

func TestCrossProcessRestoreExecutionRace(t *testing.T) {
	base := t.TempDir()
	stateDir := filepath.Join(base, "state")
	cfgDir := filepath.Join(base, "cfg")
	if err := os.MkdirAll(filepath.Join(cfgDir, "agents"), 0o755); err != nil {
		t.Fatal(err)
	}
	rulePath := filepath.Join(cfgDir, "agents", "rule.md")
	const orig = "# Original Clean Rule\n"
	if err := os.WriteFile(rulePath, []byte(orig), 0o600); err != nil {
		t.Fatal(err)
	}

	var cfgRoot struct {
		ID string `json:"id"`
	}
	mustUnmarshalJSON(t, runAGWMust(t, stateDir, "config", "add", "--scope", "personal", "--tool", "kiro-cli", "--path", cfgDir, "--include-glob", "**", "--json"), &cfgRoot)
	var snap struct {
		ID string `json:"id"`
	}
	mustUnmarshalJSON(t, runAGWMust(t, stateDir, "config", "snapshot", "--id", cfgRoot.ID, "--json"), &snap)

	if err := os.WriteFile(rulePath, []byte("# Drifted Content\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var prev struct {
		PreviewID string `json:"preview_id"`
	}
	mustUnmarshalJSON(t, runAGWMust(t, stateDir, "config", "restore", "--preview", "--id", cfgRoot.ID, "--file", "agents/rule.md", "--source", "private_configs_git", "--snapshot", snap.ID, "--json"), &prev)

	const workers = 6
	argLists := make([][]string, workers)
	for i := 0; i < workers; i++ {
		argLists[i] = []string{"config", "restore", "--execute", "--preview-id", prev.PreviewID, "--confirm-agent-stopped", "--json"}
	}
	outcomes := runConcurrentAGWRace(t, stateDir, argLists)
	wins := 0
	losses := 0
	for _, o := range outcomes {
		if o.code == 0 {
			wins++
		} else if o.code == 1 {
			losses++
		} else {
			t.Fatalf("unexpected exit code %d from restore race loser: %+v", o.code, o)
		}
	}
	if wins != 1 || losses != workers-1 {
		t.Fatalf("expected 1 restore execution winner and %d exit-1 losses, got wins=%d outcomes=%+v", workers-1, wins, outcomes)
	}

	got, err := os.ReadFile(rulePath)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != orig {
		t.Fatalf("target content after restore = %q, want %q", got, orig)
	}

	var listed struct {
		Snapshots []json.RawMessage `json:"snapshots"`
	}
	mustUnmarshalJSON(t, runAGWMust(t, stateDir, "config", "snapshot", "--id", cfgRoot.ID, "--list", "--json"), &listed)
	if len(listed.Snapshots) != 2 {
		t.Fatalf("expected 2 snapshots (baseline + 1 pre-restore backup), got %d", len(listed.Snapshots))
	}

	runGitFsckStrict(t, filepath.Join(stateDir, "personal", "snapshots", "configs.git"))
	assertPrivateTreeModes(t, stateDir)
	assertNoTempFiles(t, cfgDir)
	assertNoTempFiles(t, stateDir)
}
