package security_test

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func runAGWWithFSizeLimit(t *testing.T, stateDir string, blocks512 int, args ...string) (int, string, string) {
	t.Helper()
	shArgs := []string{
		"-c",
		`trap "" XFSZ; ulimit -f "$1"; shift; exec "$@"`,
		"agw-rlimit",
		fmt.Sprintf("%d", blocks512),
		agwBinPath,
	}
	shArgs = append(shArgs, args...)
	cmd := exec.Command("/bin/sh", shArgs...)
	cmd.Env = append(os.Environ(), "AGW_STATE_DIR="+stateDir)
	var outBuf, errBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &errBuf
	err := cmd.Run()
	code := 0
	if err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok {
			code = exitErr.ExitCode()
		} else {
			t.Fatalf("exec bounded agw %v: %v", args, err)
		}
	}
	return code, outBuf.String(), errBuf.String()
}

func randomHexPayload(t *testing.T, sizeBytes int) []byte {
	t.Helper()
	raw := make([]byte, (sizeBytes+1)/2)
	if _, err := rand.Read(raw); err != nil {
		t.Fatal(err)
	}
	enc := []byte(hex.EncodeToString(raw))
	if len(enc) > sizeBytes {
		enc = enc[:sizeBytes]
	}
	return enc
}

func TestDiskFullCheckpointNotesPreservesExistingState(t *testing.T) {
	base := t.TempDir()
	stateDir := filepath.Join(base, "state")
	repo := initGitRepo(t, filepath.Join(base, "repo"))

	var proj struct {
		ID string `json:"id"`
	}
	mustUnmarshalJSON(t, runAGWMust(t, stateDir, "project", "add", "--scope", "personal", "--name", "diskfull-chk", "--path", repo, "--agent", "codex-cli", "--json"), &proj)
	var chk struct {
		ID     string `json:"id"`
		TaskID string `json:"task_id"`
	}
	mustUnmarshalJSON(t, runAGWMust(t, stateDir,
		"checkpoint", "create",
		"--project", proj.ID,
		"--task", "DF-1",
		"--notes-json", `{"objective":"good-rev-1","requirements":{"list_state":"confirmed_empty"},"acceptance_criteria":{"list_state":"confirmed_empty"},"constraints":{"list_state":"confirmed_empty"}}`,
		"--json",
	), &chk)

	chkFile := filepath.Join(stateDir, "personal", "checkpoints", proj.ID, chk.TaskID, chk.ID+".json")
	beforeBytes, err := os.ReadFile(chkFile)
	if err != nil {
		t.Fatal(err)
	}

	largeObj := strings.Repeat("a", 4096)
	largeNotes := fmt.Sprintf(`{"objective":%q,"requirements":{"list_state":"confirmed_empty"},"acceptance_criteria":{"list_state":"confirmed_empty"},"constraints":{"list_state":"confirmed_empty"}}`, largeObj)
	code, _, errOut := runAGWWithFSizeLimit(t, stateDir, 1,
		"checkpoint", "notes",
		"--id", chk.ID,
		"--expected-revision", "1",
		"--notes-json", largeNotes,
	)
	if code == 0 {
		t.Fatalf("expected ulimit -f write failure on large checkpoint notes update")
	}
	_ = errOut

	afterBytes, err := os.ReadFile(chkFile)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(beforeBytes, afterBytes) {
		t.Fatalf("disk-full checkpoint notes failure corrupted persisted checkpoint")
	}
	assertNoTempFiles(t, stateDir)
	assertPrivateTreeModes(t, stateDir)
}

func TestDiskFullSnapshotPreservesExistingStore(t *testing.T) {
	base := t.TempDir()
	stateDir := filepath.Join(base, "state")
	cfgDir := filepath.Join(base, "cfg")
	if err := os.MkdirAll(filepath.Join(cfgDir, "agents"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cfgDir, "agents", "small.md"), []byte("# small\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	var cfgRoot struct {
		ID string `json:"id"`
	}
	mustUnmarshalJSON(t, runAGWMust(t, stateDir, "config", "add", "--scope", "personal", "--tool", "kiro-cli", "--path", cfgDir, "--include-glob", "**", "--json"), &cfgRoot)
	var snap1 struct {
		ID string `json:"id"`
	}
	mustUnmarshalJSON(t, runAGWMust(t, stateDir, "config", "snapshot", "--id", cfgRoot.ID, "--json"), &snap1)

	// Add 16 KiB incompressible data so loose zlib blob exceeds 1024 B (2 * 512 B blocks).
	if err := os.WriteFile(filepath.Join(cfgDir, "agents", "blob.txt"), randomHexPayload(t, 16*1024), 0o600); err != nil {
		t.Fatal(err)
	}
	code, _, _ := runAGWWithFSizeLimit(t, stateDir, 2, "config", "snapshot", "--id", cfgRoot.ID)
	if code == 0 {
		t.Fatalf("expected ulimit -f failure when writing large snapshot blob")
	}

	var listed struct {
		Snapshots []struct {
			ID string `json:"id"`
		} `json:"snapshots"`
	}
	mustUnmarshalJSON(t, runAGWMust(t, stateDir, "config", "snapshot", "--id", cfgRoot.ID, "--list", "--json"), &listed)
	if len(listed.Snapshots) != 1 || listed.Snapshots[0].ID != snap1.ID {
		t.Fatalf("existing snapshot lost or corrupted after disk-full failure: %+v", listed.Snapshots)
	}

	runGitFsckStrict(t, filepath.Join(stateDir, "personal", "snapshots", "configs.git"))
	assertNoTempFiles(t, stateDir)
	assertPrivateTreeModes(t, stateDir)

	// Recovery with normal space succeeds cleanly.
	runAGWMust(t, stateDir, "config", "snapshot", "--id", cfgRoot.ID, "--json")
	runGitFsckStrict(t, filepath.Join(stateDir, "personal", "snapshots", "configs.git"))
}

func TestDiskFullRestorePreservesTargetFile(t *testing.T) {
	base := t.TempDir()
	stateDir := filepath.Join(base, "state")
	cfgDir := filepath.Join(base, "cfg")
	if err := os.MkdirAll(filepath.Join(cfgDir, "agents"), 0o755); err != nil {
		t.Fatal(err)
	}
	targetPath := filepath.Join(cfgDir, "agents", "large.txt")
	if err := os.WriteFile(targetPath, randomHexPayload(t, 16*1024), 0o600); err != nil {
		t.Fatal(err)
	}

	var cfgRoot struct {
		ID string `json:"id"`
	}
	mustUnmarshalJSON(t, runAGWMust(t, stateDir, "config", "add", "--scope", "personal", "--tool", "kiro-cli", "--path", cfgDir, "--include-glob", "**", "--json"), &cfgRoot)
	var snap1 struct {
		ID string `json:"id"`
	}
	mustUnmarshalJSON(t, runAGWMust(t, stateDir, "config", "snapshot", "--id", cfgRoot.ID, "--json"), &snap1)

	const mutated = "small\n"
	if err := os.WriteFile(targetPath, []byte(mutated), 0o600); err != nil {
		t.Fatal(err)
	}
	var prev struct {
		PreviewID string `json:"preview_id"`
	}
	mustUnmarshalJSON(t, runAGWMust(t, stateDir, "config", "restore", "--preview", "--id", cfgRoot.ID, "--file", "agents/large.txt", "--source", "private_configs_git", "--snapshot", snap1.ID, "--json"), &prev)

	code, _, _ := runAGWWithFSizeLimit(t, stateDir, 2, "config", "restore", "--execute", "--preview-id", prev.PreviewID, "--confirm-agent-stopped")
	if code == 0 {
		t.Fatalf("expected ulimit -f failure while writing sibling restore temp file")
	}

	got, err := os.ReadFile(targetPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != mutated {
		t.Fatalf("target file changed despite disk-full failure: got len=%d", len(got))
	}
	assertNoTempFiles(t, cfgDir)
	assertNoTempFiles(t, stateDir)
	runGitFsckStrict(t, filepath.Join(stateDir, "personal", "snapshots", "configs.git"))
}

func TestInterruptedSnapshotCrashRecoveryAndStrictModes(t *testing.T) {
	base := t.TempDir()
	stateDir := filepath.Join(base, "state")
	cfgDir := filepath.Join(base, "cfg")
	if err := os.MkdirAll(filepath.Join(cfgDir, "agents"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cfgDir, "agents", "rule.md"), []byte("# Base rule\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	var cfgRoot struct {
		ID string `json:"id"`
	}
	mustUnmarshalJSON(t, runAGWMust(t, stateDir, "config", "add", "--scope", "personal", "--tool", "kiro-cli", "--path", cfgDir, "--include-glob", "**", "--json"), &cfgRoot)
	var snap1 struct {
		ID                 string `json:"id"`
		ImmutableCommitSHA string `json:"immutable_commit_sha"`
	}
	mustUnmarshalJSON(t, runAGWMust(t, stateDir, "config", "snapshot", "--id", cfgRoot.ID, "--json"), &snap1)

	manifestDir := filepath.Join(stateDir, "personal", "snapshots", "manifests", cfgRoot.ID)
	gitDir := filepath.Join(stateDir, "personal", "snapshots", "configs.git")

	// 1. Orphan pending manifest (no published ref) is cleaned up on next snapshot.
	orphanPath := filepath.Join(manifestDir, ".pending-snap_deadbeef00000001.json")
	orphanBody, _ := json.Marshal(map[string]any{
		"schema_version":       1,
		"id":                   "snap_deadbeef00000001",
		"scope":                "personal",
		"root_id":              cfgRoot.ID,
		"immutable_commit_sha": snap1.ImmutableCommitSHA,
		"created_at":           time.Now().UTC(),
		"file_manifest":        []any{},
	})
	if err := os.WriteFile(orphanPath, orphanBody, 0o600); err != nil {
		t.Fatal(err)
	}
	runAGWMust(t, stateDir, "config", "snapshot", "--id", cfgRoot.ID, "--json")
	if _, err := os.Lstat(orphanPath); !os.IsNotExist(err) {
		t.Fatalf("orphan pending manifest should have been removed during reconciliation")
	}

	// 2. Published manifest moved back to .pending (interrupted after git update-ref) stays surfaced read-only by --list, then promoted by next snapshot.
	var snap2 struct {
		ID string `json:"id"`
	}
	var listedBefore struct {
		Snapshots []struct {
			ID string `json:"id"`
		} `json:"snapshots"`
	}
	mustUnmarshalJSON(t, runAGWMust(t, stateDir, "config", "snapshot", "--id", cfgRoot.ID, "--list", "--json"), &listedBefore)
	for _, s := range listedBefore.Snapshots {
		if s.ID != snap1.ID {
			snap2.ID = s.ID
		}
	}
	finalPath2 := filepath.Join(manifestDir, snap2.ID+".json")
	pendingPath2 := filepath.Join(manifestDir, ".pending-"+snap2.ID+".json")
	if err := os.Rename(finalPath2, pendingPath2); err != nil {
		t.Fatal(err)
	}
	var listedDuring struct {
		Snapshots []struct {
			ID string `json:"id"`
		} `json:"snapshots"`
	}
	mustUnmarshalJSON(t, runAGWMust(t, stateDir, "config", "snapshot", "--id", cfgRoot.ID, "--list", "--json"), &listedDuring)
	if len(listedDuring.Snapshots) != 2 {
		t.Fatalf("read-only --list must surface pending committed snapshot, got %d", len(listedDuring.Snapshots))
	}
	if _, err := os.Lstat(pendingPath2); err != nil {
		t.Fatalf("read-only --list must not mutate pending manifest: %v", err)
	}
	runAGWMust(t, stateDir, "config", "snapshot", "--id", cfgRoot.ID, "--json")
	if _, err := os.Lstat(finalPath2); err != nil {
		t.Fatalf("expected committed pending snapshot %s to be promoted to %s: %v", snap2.ID, finalPath2, err)
	}
	if _, err := os.Lstat(pendingPath2); !os.IsNotExist(err) {
		t.Fatalf("pending manifest %s should be removed after promotion", pendingPath2)
	}

	// 3. Abrupt SIGKILL under permissive umask 0022 leaves zero non-0700 dirs or non-0600 files inside configs.git.
	oldMask := syscall.Umask(0o022)
	defer syscall.Umask(oldMask)
	for delay := time.Millisecond; delay <= 30*time.Millisecond; delay += 10 * time.Millisecond {
		if err := os.WriteFile(filepath.Join(cfgDir, "agents", "rule.md"), randomHexPayload(t, 4096), 0o600); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(agwBinPath, "config", "snapshot", "--id", cfgRoot.ID, "--json")
		cmd.Env = append(os.Environ(), "AGW_STATE_DIR="+stateDir)
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		time.Sleep(delay)
		if cmd.Process != nil {
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		}
		_ = cmd.Wait()
		assertPrivateTreeModes(t, gitDir)
	}

	// Subsequent snapshot reconciles any leftover lock/pending state and keeps fsck clean.
	runAGWMust(t, stateDir, "config", "snapshot", "--id", cfgRoot.ID, "--json")
	runGitFsckStrict(t, gitDir)

	// 4. Missing configs.git/HEAD fails closed with conflict and preserves existing manifests.
	headPath := filepath.Join(gitDir, "HEAD")
	headBytes, err := os.ReadFile(headPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(headPath); err != nil {
		t.Fatal(err)
	}
	if code, _, _ := runAGW(t, stateDir, "config", "snapshot", "--id", cfgRoot.ID); code == 0 {
		t.Fatalf("expected missing HEAD to fail closed")
	}
	if _, err := os.Stat(finalPath2); err != nil {
		t.Fatalf("missing HEAD caused existing manifest deletion: %v", err)
	}
	if err := os.WriteFile(headPath, headBytes, 0o600); err != nil {
		t.Fatal(err)
	}
}
