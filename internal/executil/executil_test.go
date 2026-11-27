package executil

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestSanitizedGitEnvScrubsHostileVars(t *testing.T) {
	t.Setenv("GIT_DIR", "/tmp/evil-git-dir")
	t.Setenv("GIT_WORK_TREE", "/tmp/evil-worktree")
	t.Setenv("GIT_INDEX_FILE", "/tmp/evil-index")
	t.Setenv("GIT_CONFIG_PARAMETERS", "'core.sshCommand=touch /tmp/pwned'")
	t.Setenv("GIT_EXTERNAL_DIFF", "/tmp/evil-diff")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "super-secret")
	t.Setenv("LC_ALL", "en_US.UTF-8")

	env := SanitizedGitEnv("GIT_LITERAL_PATHSPECS=1")
	kv := make(map[string]string, len(env))
	for _, entry := range env {
		parts := strings.SplitN(entry, "=", 2)
		if len(parts) == 2 {
			kv[parts[0]] = parts[1]
		}
	}

	for _, forbidden := range []string{"GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_CONFIG_PARAMETERS", "GIT_EXTERNAL_DIFF", "AWS_SECRET_ACCESS_KEY"} {
		if _, ok := kv[forbidden]; ok {
			t.Fatalf("forbidden env %s leaked into SanitizedGitEnv", forbidden)
		}
	}
	want := map[string]string{
		"HOME":                  "/nonexistent",
		"LC_ALL":                "C",
		"GIT_CONFIG_NOSYSTEM":   "1",
		"GIT_CONFIG_GLOBAL":     "/dev/null",
		"GIT_ATTR_NOSYSTEM":     "1",
		"GIT_TERMINAL_PROMPT":   "0",
		"GIT_NO_LAZY_FETCH":     "1",
		"GIT_ALLOW_PROTOCOL":    "",
		"GIT_LITERAL_PATHSPECS": "1",
	}
	for k, w := range want {
		if got, ok := kv[k]; !ok || got != w {
			t.Fatalf("env[%s] = %q (present=%t), want %q", k, got, ok, w)
		}
	}
}

func TestBoundedBufferExactAndOverflowCancellation(t *testing.T) {
	var calls atomic.Int32
	buf := &BoundedBuffer{
		Limit:      5,
		OnTruncate: func() { calls.Add(1) },
	}
	if _, err := buf.Write([]byte("abcde")); err != nil {
		t.Fatal(err)
	}
	if buf.Truncated() || calls.Load() != 0 || buf.String() != "abcde" {
		t.Fatalf("exact limit should not truncate: truncated=%t calls=%d val=%q", buf.Truncated(), calls.Load(), buf.String())
	}

	if _, err := buf.Write([]byte("f")); err != nil {
		t.Fatal(err)
	}
	if _, err := buf.Write([]byte("gh")); err != nil {
		t.Fatal(err)
	}
	if !buf.Truncated() || calls.Load() != 1 || string(buf.Bytes()) != "abcde" {
		t.Fatalf("overflow should truncate and fire callback once: truncated=%t calls=%d val=%q", buf.Truncated(), calls.Load(), buf.String())
	}
}

func TestConfigureProcessGroupKillsDescendantAndPreservesIO(t *testing.T) {
	// 1. Stdin and ExtraFiles survive ConfigureProcessGroup.
	rPipe, wPipe, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer rPipe.Close()
	if _, err := wPipe.WriteString("from-fd3"); err != nil {
		t.Fatal(err)
	}
	_ = wPipe.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/bin/sh", "-c", "cat; cat <&3")
	cmd.Stdin = strings.NewReader("from-stdin:")
	cmd.ExtraFiles = []*os.File{rPipe}
	ConfigureProcessGroup(cmd, 0)
	out := &BoundedBuffer{Limit: 1024, OnTruncate: cancel}
	cmd.Stdout = out
	if err := cmd.Run(); err != nil {
		t.Fatalf("stdin/fd3 command failed: %v", err)
	}
	if out.String() != "from-stdin:from-fd3" {
		t.Fatalf("got %q, want from-stdin:from-fd3", out.String())
	}

	// 2. Output truncation cancels the child process group promptly even when a grandchild sleeps.
	dir := t.TempDir()
	marker := filepath.Join(dir, "done")
	tCtx, tCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer tCancel()
	flood := exec.CommandContext(tCtx, "/bin/sh", "-c", "sleep 30 & while true; do printf '0123456789abcdef'; done; touch "+marker)
	ConfigureProcessGroup(flood, 200*time.Millisecond)
	capped := &BoundedBuffer{Limit: 64, OnTruncate: tCancel}
	flood.Stdout = capped
	start := time.Now()
	_ = flood.Run()
	elapsed := time.Since(start)
	if !capped.Truncated() {
		t.Fatalf("expected stdout truncation")
	}
	if elapsed > 2*time.Second {
		t.Fatalf("expected process-group cancellation to return quickly, took %v", elapsed)
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatalf("marker %s should not exist after truncation kill", marker)
	}
	var unused bytes.Buffer
	_ = unused
}

func TestSanitizedValidatorEnvExcludesHostSecrets(t *testing.T) {
	t.Setenv("AWS_ACCESS_KEY_ID", "AKIA"+"IOSFODNN7EXAMPLE")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "secret-val")
	t.Setenv("SSH_AUTH_SOCK", "/tmp/ssh-agent.sock")
	t.Setenv("LD_PRELOAD", "/tmp/evil.so")
	t.Setenv("NPM_TOKEN", "npm-secret")
	t.Setenv("GIT_SSH_COMMAND", "ssh -i /tmp/key")

	tmpDir := t.TempDir()
	env := SanitizedValidatorEnv(tmpDir)
	joined := "\n" + strings.Join(env, "\n") + "\n"
	for _, forbidden := range []string{"AWS_ACCESS_KEY_ID=", "AWS_SECRET_ACCESS_KEY=", "SSH_AUTH_SOCK=", "LD_PRELOAD=", "NPM_TOKEN=", "GIT_SSH_COMMAND="} {
		if strings.Contains(joined, "\n"+forbidden) {
			t.Fatalf("validator env leaked %q: %v", forbidden, env)
		}
	}
	for _, want := range []string{"HOME=/nonexistent", "TMPDIR=" + tmpDir, "LC_ALL=C", "NO_COLOR=1", "GIT_CONFIG_GLOBAL=/dev/null"} {
		if !strings.Contains(joined, "\n"+want+"\n") {
			t.Fatalf("validator env missing %q: %v", want, env)
		}
	}
}
