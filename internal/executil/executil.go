package executil

import (
	"bytes"
	"os"
	"os/exec"
	"strings"
	"sync"
	"syscall"
	"time"
)

const defaultWaitDelay = 500 * time.Millisecond

// SanitizedGitEnv returns a fresh, allowlisted environment for bounded Git subprocesses,
// neutralizing host HOME, global/system Git config, lazy fetching, and network protocols.
func SanitizedGitEnv(extra ...string) []string {
	hasLCAll := false
	for _, entry := range extra {
		if strings.HasPrefix(entry, "LC_ALL=") {
			hasLCAll = true
			break
		}
	}

	env := make([]string, 0, 12+len(extra))
	for _, key := range []string{"PATH", "LANG", "TMPDIR"} {
		if val, ok := os.LookupEnv(key); ok {
			env = append(env, key+"="+val)
		}
	}
	if !hasLCAll {
		env = append(env, "LC_ALL=C")
	}
	env = append(env,
		"HOME=/nonexistent",
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_ATTR_NOSYSTEM=1",
		"GIT_TERMINAL_PROMPT=0",
		"GIT_NO_LAZY_FETCH=1",
		"GIT_ALLOW_PROTOCOL=",
	)
	env = append(env, extra...)
	return env
}

// SanitizedValidatorEnv returns a minimal allowlisted environment for pre-registered
// CLI validators, stripping ambient credentials, tokens, dynamic-linker hooks, and host HOME/Git configs.
func SanitizedValidatorEnv(tmpDir string, extra ...string) []string {
	env := make([]string, 0, 12+len(extra))
	env = append(env,
		"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
		"HOME=/nonexistent",
		"LC_ALL=C",
		"LANG=C",
		"NO_COLOR=1",
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_TERMINAL_PROMPT=0",
		"GIT_NO_LAZY_FETCH=1",
		"GIT_ALLOW_PROTOCOL=",
	)
	if strings.TrimSpace(tmpDir) != "" {
		env = append(env, "TMPDIR="+tmpDir)
	}
	env = append(env, extra...)
	return env
}

// BoundedBuffer is an io.Writer that retains up to Limit bytes, signals Truncated when
// additional bytes arrive, and invokes OnTruncate once on overflow.
type BoundedBuffer struct {
	Limit      int
	OnTruncate func()

	mu        sync.Mutex
	buf       bytes.Buffer
	truncated bool
	fired     bool
}

// Write retains up to Limit bytes and triggers OnTruncate once if input exceeds Limit.
func (b *BoundedBuffer) Write(p []byte) (int, error) {
	limit := b.Limit
	if limit < 0 {
		limit = 0
	}

	var cb func()
	b.mu.Lock()
	rem := limit - b.buf.Len()
	if rem > 0 {
		if len(p) > rem {
			b.buf.Write(p[:rem])
			b.truncated = true
		} else {
			b.buf.Write(p)
		}
	} else if len(p) > 0 {
		b.truncated = true
	}
	if b.truncated && !b.fired && b.OnTruncate != nil {
		b.fired = true
		cb = b.OnTruncate
	}
	b.mu.Unlock()

	if cb != nil {
		cb()
	}
	return len(p), nil
}

// Truncated reports whether any written bytes exceeded Limit.
func (b *BoundedBuffer) Truncated() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.truncated
}

// Bytes returns a copy of the buffered bytes.
func (b *BoundedBuffer) Bytes() []byte {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make([]byte, b.buf.Len())
	copy(out, b.buf.Bytes())
	return out
}

// String returns the buffered bytes as a string.
func (b *BoundedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// ConfigureProcessGroup isolates cmd in its own process group and configures SIGKILL
// cancellation across the full group with a bounded WaitDelay.
func ConfigureProcessGroup(cmd *exec.Cmd, waitDelay time.Duration) {
	if cmd == nil {
		return
	}
	if waitDelay <= 0 {
		waitDelay = defaultWaitDelay
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if cmd.Process != nil {
			return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		}
		return nil
	}
	cmd.WaitDelay = waitDelay
}
