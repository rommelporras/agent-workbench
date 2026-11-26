package security_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

var agwBinPath string

func TestMain(m *testing.M) {
	tmpDir, err := os.MkdirTemp("", "agw-sec-bin-")
	if err != nil {
		fmt.Fprintf(os.Stderr, "mkdtemp: %v\n", err)
		os.Exit(2)
	}
	binPath := filepath.Join(tmpDir, "agw")

	goExe, err := exec.LookPath("go")
	if err != nil {
		goExe = "/usr/bin/go"
	}
	cmd := exec.Command(goExe, "build", "-o", binPath, "../../cmd/agw")
	if out, err := cmd.CombinedOutput(); err != nil {
		fmt.Fprintf(os.Stderr, "build agw binary failed: %v\n%s\n", err, out)
		_ = os.RemoveAll(tmpDir)
		os.Exit(2)
	}
	agwBinPath = binPath

	code := m.Run()
	_ = os.RemoveAll(tmpDir)
	os.Exit(code)
}

func runAGW(t *testing.T, stateDir string, args ...string) (int, string, string) {
	t.Helper()
	cmd := exec.Command(agwBinPath, args...)
	cmd.Env = append(os.Environ(), "AGW_STATE_DIR="+stateDir)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	code := 0
	if err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok {
			code = exitErr.ExitCode()
		} else {
			t.Fatalf("exec agw %v: %v", args, err)
		}
	}
	return code, stdout.String(), stderr.String()
}

func runAGWMust(t *testing.T, stateDir string, args ...string) string {
	t.Helper()
	code, out, errOut := runAGW(t, stateDir, args...)
	if code != 0 {
		t.Fatalf("agw %v exited %d\nstdout:\n%s\nstderr:\n%s", args, code, out, errOut)
	}
	return out
}

func mustUnmarshalJSON(t *testing.T, raw string, dst any) {
	t.Helper()
	if err := json.Unmarshal([]byte(raw), dst); err != nil {
		t.Fatalf("unmarshal JSON: %v\nraw:\n%s", err, raw)
	}
}

func initGitRepo(t *testing.T, dir string) string {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", dir, err)
	}
	gitEnv := append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1")
	for _, args := range [][]string{
		{"init", "-b", "main"},
		{"config", "user.name", "Test User"},
		{"config", "user.email", "test@example.com"},
	} {
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		cmd.Env = gitEnv
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "README.md"), []byte("# Security Suite Repo\n"), 0o644); err != nil {
		t.Fatalf("write README: %v", err)
	}
	for _, args := range [][]string{
		{"add", "README.md"},
		{"commit", "-m", "initial commit"},
	} {
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		cmd.Env = gitEnv
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	resolved, err := filepath.EvalSymlinks(dir)
	if err != nil {
		t.Fatalf("eval symlinks %s: %v", dir, err)
	}
	return resolved
}

type trackedServer struct {
	cmd     *exec.Cmd
	done    chan struct{}
	waitErr error
	outBuf  safeBuffer
	errBuf  safeBuffer
}

func launchTrackedAGW(stateDir string, args ...string) (*trackedServer, error) {
	cmd := exec.Command(agwBinPath, args...)
	cmd.Env = append(os.Environ(), "AGW_STATE_DIR="+stateDir)
	ts := &trackedServer{
		cmd:  cmd,
		done: make(chan struct{}),
	}
	cmd.Stdout = &ts.outBuf
	cmd.Stderr = &ts.errBuf
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	go func() {
		ts.waitErr = cmd.Wait()
		close(ts.done)
	}()
	return ts, nil
}

func (ts *trackedServer) shutdown() {
	select {
	case <-ts.done:
		return
	default:
	}
	if ts.cmd.Process != nil {
		_ = ts.cmd.Process.Signal(syscall.SIGTERM)
	}
	select {
	case <-ts.done:
	case <-time.After(3 * time.Second):
		if ts.cmd.Process != nil {
			_ = ts.cmd.Process.Kill()
		}
		<-ts.done
	}
}

func startAGWServer(t *testing.T, stateDir string, extraArgs ...string) (baseURL string, expectedHost string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("allocate port: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()

	args := append([]string{"serve", "--port", fmt.Sprintf("%d", port)}, extraArgs...)
	ts, err := launchTrackedAGW(stateDir, args...)
	if err != nil {
		t.Fatalf("start agw serve: %v", err)
	}
	t.Cleanup(ts.shutdown)

	expectedHost = fmt.Sprintf("localhost:%d", port)
	baseURL = fmt.Sprintf("http://127.0.0.1:%d", port)
	client := &http.Client{Timeout: time.Second}
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case <-ts.done:
			t.Fatalf("agw serve exited prematurely (%v)\nstdout:\n%s\nstderr:\n%s", ts.waitErr, ts.outBuf.String(), ts.errBuf.String())
		default:
		}
		req, err := http.NewRequest(http.MethodGet, baseURL+"/healthz", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Host = expectedHost
		resp, err := client.Do(req)
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return baseURL, expectedHost
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("agw serve did not become ready on %s\nstdout:\n%s\nstderr:\n%s", baseURL, ts.outBuf.String(), ts.errBuf.String())
	return "", ""
}

func TestServerStartupFailureDoesNotDeadlockCleanup(t *testing.T) {
	stateDir := filepath.Join(t.TempDir(), "state")
	// Port 0 fails validation immediately so readiness observes early exit before cleanup runs.
	ts, err := launchTrackedAGW(stateDir, "serve", "--port", "0")
	if err != nil {
		t.Fatalf("launchTrackedAGW: %v", err)
	}

	select {
	case <-ts.done:
		if ts.waitErr == nil {
			t.Fatalf("expected non-zero exit for invalid port 0")
		}
	case <-time.After(3 * time.Second):
		ts.shutdown()
		t.Fatalf("timed out waiting for early exit")
	}

	cleanupDone := make(chan struct{})
	go func() {
		ts.shutdown()
		close(cleanupDone)
	}()
	select {
	case <-cleanupDone:
	case <-time.After(2 * time.Second):
		t.Fatalf("server cleanup deadlocked after readiness observed process exit")
	}
}

type safeBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *safeBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *safeBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func doHTTPReq(t *testing.T, method, rawURL, host string, headers map[string]string, body string) (int, http.Header, []byte) {
	t.Helper()
	var bodyReader io.Reader
	if body != "" {
		bodyReader = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, rawURL, bodyReader)
	if err != nil {
		t.Fatalf("new request %s %s: %v", method, rawURL, err)
	}
	if host != "" {
		req.Host = host
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("do request %s %s: %v", method, rawURL, err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		t.Fatalf("read response %s %s: %v", method, rawURL, err)
	}
	return resp.StatusCode, resp.Header, data
}

func sameOriginHeaders(expectedHost string, withBody bool) map[string]string {
	hdrs := map[string]string{
		"Sec-Fetch-Site": "same-origin",
		"X-AGW-Request":  "1",
	}
	if withBody {
		hdrs["Origin"] = "http://" + expectedHost
		hdrs["Content-Type"] = "application/json"
	}
	return hdrs
}

func assertPrivateTreeModes(t *testing.T, root string) {
	t.Helper()
	err := filepath.WalkDir(root, func(p string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		info, err := os.Lstat(p)
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("unexpected symlink inside private tree: %s", p)
		}
		if info.IsDir() {
			if perm := info.Mode().Perm(); perm != 0o700 {
				return fmt.Errorf("directory %s has mode %04o, want 0700", p, perm)
			}
			return nil
		}
		if info.Mode().IsRegular() {
			if perm := info.Mode().Perm(); perm != 0o600 {
				return fmt.Errorf("file %s has mode %04o, want 0600", p, perm)
			}
			return nil
		}
		return fmt.Errorf("unexpected non-regular entry %s (%s)", p, info.Mode())
	})
	if err != nil {
		t.Fatalf("assertPrivateTreeModes(%s): %v", root, err)
	}
}

func assertNoTempFiles(t *testing.T, root string) {
	t.Helper()
	err := filepath.WalkDir(root, func(p string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		base := d.Name()
		if strings.HasPrefix(base, ".tmp-") || strings.HasPrefix(base, ".agw-restore-") {
			return fmt.Errorf("leftover temp file %s", p)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("assertNoTempFiles(%s): %v", root, err)
	}
}

func runGitFsckStrict(t *testing.T, gitDir string) {
	t.Helper()
	cmd := exec.Command("git", "--git-dir", gitDir, "fsck", "--strict")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git fsck --strict on %s failed: %v\n%s", gitDir, err, out)
	}
}

func syntheticAWSAccessKey() string {
	return "AKIA" + "IOSFODNN7EXAMPLE"
}
