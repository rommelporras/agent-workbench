package security_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestConfigStudioSymlinkAndSpecialFileEscapeRejection(t *testing.T) {
	base := t.TempDir()
	stateDir := filepath.Join(base, "state")
	cfgDir := filepath.Join(base, "cfg")
	outsideDir := filepath.Join(base, "outside")
	for _, d := range []string{filepath.Join(cfgDir, "agents"), outsideDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	outsideSecret := filepath.Join(outsideDir, "host-secret.txt")
	if err := os.WriteFile(outsideSecret, []byte("OUTSIDE_SECRET_DO_NOT_READ\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cfgDir, "agents", "clean.md"), []byte("# Clean Rule\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideSecret, filepath.Join(cfgDir, "agents", "escape-leaf.md")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideDir, filepath.Join(cfgDir, "agents", "escape-dir")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("loop-b", filepath.Join(cfgDir, "agents", "loop-a")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("loop-a", filepath.Join(cfgDir, "agents", "loop-b")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(base, "does-not-exist"), filepath.Join(cfgDir, "agents", "dangling.md")); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(filepath.Join(cfgDir, "agents", "pipe.fifo"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Hard-linked regular file (nlink == 2) must be rejected by restore-preview.
	hardlinkOrigin := filepath.Join(outsideDir, "shared-origin.txt")
	if err := os.WriteFile(hardlinkOrigin, []byte("# shared inode\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(hardlinkOrigin, filepath.Join(cfgDir, "agents", "hardlink.md")); err != nil {
		t.Fatal(err)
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

	// Baseline snapshot must capture only agents/clean.md and agents/hardlink.md while rejecting escapes/cycles/dangling/fifo.
	var snap struct {
		ID              string   `json:"id"`
		CaptureWarnings []string `json:"capture_warnings"`
		FileManifest    []struct {
			RelativePath string `json:"relative_path"`
		} `json:"file_manifest"`
	}
	mustUnmarshalJSON(t, runAGWMust(t, stateDir, "config", "snapshot", "--id", cfgRoot.ID, "--json"), &snap)
	if len(snap.FileManifest) != 2 {
		t.Fatalf("expected 2 clean manifest entries, got %d: %+v", len(snap.FileManifest), snap.FileManifest)
	}
	for _, entry := range snap.FileManifest {
		if entry.RelativePath != "agents/clean.md" && entry.RelativePath != "agents/hardlink.md" {
			t.Fatalf("unexpected entry captured in snapshot manifest: %q", entry.RelativePath)
		}
	}
	if strings.Contains(strings.Join(snap.CaptureWarnings, "\n"), "OUTSIDE_SECRET_DO_NOT_READ") {
		t.Fatalf("snapshot warnings leaked outside secret")
	}

	rejectedPaths := []string{
		"agents/escape-leaf.md",
		"agents/escape-dir/host-secret.txt",
		"agents/loop-a",
		"agents/dangling.md",
		"agents/pipe.fifo",
		"../outside/host-secret.txt",
		outsideSecret,
	}

	srvURL, srvHost := startAGWServer(t, stateDir, "--enable-personal-reads")
	for _, rel := range rejectedPaths {
		if code, out, _ := runAGW(t, stateDir, "config", "inspect", "--id", cfgRoot.ID, "--file", rel); code == 0 || strings.Contains(out, "OUTSIDE_SECRET") {
			t.Fatalf("CLI read %q unexpectedly succeeded or leaked: code=%d out=%q", rel, code, out)
		}
		if code, _, _ := runAGW(t, stateDir, "config", "inspect", "--id", cfgRoot.ID, "--file", rel, "--diff"); code == 0 {
			t.Fatalf("CLI diff %q unexpectedly succeeded", rel)
		}
		if code, _, _ := runAGW(t, stateDir, "config", "restore", "--preview", "--id", cfgRoot.ID, "--file", rel, "--source", "private_configs_git", "--snapshot", snap.ID); code == 0 {
			t.Fatalf("CLI restore preview %q unexpectedly succeeded", rel)
		}

		st, _, body := doHTTPReq(t, http.MethodGet, srvURL+"/api/v1/config-roots/"+cfgRoot.ID+"/files?file_id="+rel, srvHost, sameOriginHeaders(srvHost, false), "")
		if st < http.StatusBadRequest || st >= http.StatusInternalServerError || strings.Contains(string(body), "OUTSIDE_SECRET") {
			t.Fatalf("HTTP read %q expected 4xx rejection without leak: status=%d body=%s", rel, st, body)
		}
		prevBody, _ := json.Marshal(map[string]string{
			"file_id":      rel,
			"source_store": "private_configs_git",
			"snapshot_id":  snap.ID,
		})
		st, _, _ = doHTTPReq(t, http.MethodPost, srvURL+"/api/v1/config-roots/"+cfgRoot.ID+"/restore-preview", srvHost, sameOriginHeaders(srvHost, true), string(prevBody))
		if st < http.StatusBadRequest || st >= http.StatusInternalServerError {
			t.Fatalf("HTTP restore-preview %q expected 4xx rejection, got %d", rel, st)
		}
	}

	// Encoded traversal over HTTP must be denied with 4xx.
	for _, enc := range []string{"..%2foutside%2fhost-secret.txt", "%2e%2e/outside/host-secret.txt"} {
		st, _, body := doHTTPReq(t, http.MethodGet, srvURL+"/api/v1/config-roots/"+cfgRoot.ID+"/files?file_id="+enc, srvHost, sameOriginHeaders(srvHost, false), "")
		if st < http.StatusBadRequest || st >= http.StatusInternalServerError || strings.Contains(string(body), "OUTSIDE_SECRET") {
			t.Fatalf("HTTP encoded traversal %q expected 4xx without leak: %d", enc, st)
		}
	}

	// Hardlinked file (nlink == 2) must fail restore-preview over both CLI and HTTP with 4xx.
	if code, _, _ := runAGW(t, stateDir, "config", "restore", "--preview", "--id", cfgRoot.ID, "--file", "agents/hardlink.md", "--source", "private_configs_git", "--snapshot", snap.ID); code == 0 {
		t.Fatalf("CLI restore preview on hard-linked file unexpectedly succeeded")
	}
	hlBody, _ := json.Marshal(map[string]string{
		"file_id":      "agents/hardlink.md",
		"source_store": "private_configs_git",
		"snapshot_id":  snap.ID,
	})
	if st, _, body := doHTTPReq(t, http.MethodPost, srvURL+"/api/v1/config-roots/"+cfgRoot.ID+"/restore-preview", srvHost, sameOriginHeaders(srvHost, true), string(hlBody)); st < http.StatusBadRequest || st >= http.StatusInternalServerError {
		t.Fatalf("HTTP restore preview on hard-linked file expected 4xx, got %d (%s)", st, body)
	}
	if _, err := os.Stat(filepath.Join(stateDir, "personal", "restores", "previews")); !os.IsNotExist(err) {
		t.Fatalf("rejected restore-preview attempts must persist zero preview files, stat err=%v", err)
	}
}

func TestConfigRootSwapToSymlinkRejected(t *testing.T) {
	base := t.TempDir()
	stateDir := filepath.Join(base, "state")
	cfgDir := filepath.Join(base, "cfg-real")
	movedDir := filepath.Join(base, "cfg-moved")
	if err := os.MkdirAll(filepath.Join(cfgDir, "agents"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cfgDir, "agents", "rule.md"), []byte("# rule\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	var cfgRoot struct {
		ID string `json:"id"`
	}
	mustUnmarshalJSON(t, runAGWMust(t, stateDir, "config", "add", "--scope", "personal", "--tool", "kiro-cli", "--path", cfgDir, "--include-glob", "**", "--json"), &cfgRoot)

	if err := os.Rename(cfgDir, movedDir); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(movedDir, cfgDir); err != nil {
		t.Fatal(err)
	}

	if code, _, _ := runAGW(t, stateDir, "config", "inspect", "--id", cfgRoot.ID); code == 0 {
		t.Fatalf("config inspect must fail on root swapped to symlink")
	}
	if code, _, _ := runAGW(t, stateDir, "config", "snapshot", "--id", cfgRoot.ID); code == 0 {
		t.Fatalf("config snapshot must fail on root swapped to symlink")
	}
	if code, out, _ := runAGW(t, stateDir, "doctor"); code == 0 || !strings.Contains(out, "unhealthy") {
		t.Fatalf("doctor must report unhealthy drifted root, got code=%d out=%q", code, out)
	}
}

func TestStateStoreSymlinkTamperingFailsClosed(t *testing.T) {
	t.Run("symlinked stateDir", func(t *testing.T) {
		base := t.TempDir()
		realState := filepath.Join(base, "real-state")
		symState := filepath.Join(base, "sym-state")
		if err := os.MkdirAll(realState, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(realState, symState); err != nil {
			t.Fatal(err)
		}
		repo := initGitRepo(t, filepath.Join(base, "repo"))
		if code, _, _ := runAGW(t, symState, "project", "add", "--scope", "personal", "--name", "sym", "--path", repo, "--agent", "codex-cli"); code == 0 {
			t.Fatalf("expected symlinked stateDir registration to fail closed")
		}
		if code, _, _ := runAGW(t, symState, "doctor"); code == 0 {
			t.Fatalf("expected doctor on symlinked stateDir to fail closed")
		}
	})

	t.Run("symlinked scope, lock, and registry file", func(t *testing.T) {
		base := t.TempDir()
		stateDir := filepath.Join(base, "state")
		repo := initGitRepo(t, filepath.Join(base, "repo"))
		runAGWMust(t, stateDir, "project", "add", "--scope", "personal", "--name", "valid", "--path", repo, "--agent", "codex-cli", "--json")

		// 1. Symlinked registry projects.json
		regFile := filepath.Join(stateDir, "personal", "registry", "projects.json")
		movedReg := filepath.Join(base, "projects-elsewhere.json")
		if err := os.Rename(regFile, movedReg); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(movedReg, regFile); err != nil {
			t.Fatal(err)
		}
		if code, _, _ := runAGW(t, stateDir, "project", "list"); code == 0 {
			t.Fatalf("expected symlinked projects.json to fail closed")
		}
		_ = os.Remove(regFile)
		if err := os.Rename(movedReg, regFile); err != nil {
			t.Fatal(err)
		}

		// 2. Symlinked .lock file
		lockPath := filepath.Join(stateDir, "personal", ".lock")
		movedLock := filepath.Join(base, "lock-elsewhere")
		if err := os.Rename(lockPath, movedLock); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(movedLock, lockPath); err != nil {
			t.Fatal(err)
		}
		if code, _, _ := runAGW(t, stateDir, "project", "list"); code == 0 {
			t.Fatalf("expected symlinked .lock to fail closed")
		}
		_ = os.Remove(lockPath)
		if err := os.Rename(movedLock, lockPath); err != nil {
			t.Fatal(err)
		}

		// 3. Symlinked scope dir
		scopeDir := filepath.Join(stateDir, "personal")
		movedScope := filepath.Join(base, "scope-elsewhere")
		if err := os.Rename(scopeDir, movedScope); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(movedScope, scopeDir); err != nil {
			t.Fatal(err)
		}
		if code, _, _ := runAGW(t, stateDir, "project", "list"); code == 0 {
			t.Fatalf("expected symlinked scope directory to fail closed")
		}
		if code, _, _ := runAGW(t, stateDir, "doctor"); code == 0 {
			t.Fatalf("expected doctor on symlinked scope directory to fail closed")
		}
	})
}

func TestStateStoreFIFOTamperingFailsFastWithoutBlocking(t *testing.T) {
	runBoundedCLI := func(t *testing.T, stateDir string, args ...string) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, agwBinPath, args...)
		cmd.Env = append(os.Environ(), "AGW_STATE_DIR="+stateDir)
		err := cmd.Run()
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			t.Fatalf("agw %v blocked on FIFO without writer", args)
		}
		if err == nil {
			t.Fatalf("agw %v succeeded despite FIFO tampering", args)
		}
	}

	for _, kind := range []string{"projects.json", ".lock"} {
		t.Run("FIFO "+kind, func(t *testing.T) {
			base := t.TempDir()
			stateDir := filepath.Join(base, "state")
			repo := initGitRepo(t, filepath.Join(base, "repo"))
			runAGWMust(t, stateDir, "project", "add", "--scope", "personal", "--name", "fifo", "--path", repo, "--agent", "codex-cli", "--json")

			target := filepath.Join(stateDir, "personal", ".lock")
			if kind == "projects.json" {
				target = filepath.Join(stateDir, "personal", "registry", "projects.json")
			}
			if err := os.Remove(target); err != nil {
				t.Fatal(err)
			}
			if err := syscall.Mkfifo(target, 0o600); err != nil {
				t.Fatal(err)
			}

			runBoundedCLI(t, stateDir, "project", "list", "--scope", "personal")
			runBoundedCLI(t, stateDir, "doctor")
		})
	}
}
