package gitops

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"
)

var allowedGitSubcommands = map[string]bool{
	"rev-parse":    true,
	"symbolic-ref": true,
	"rev-list":     true,
	"status":       true,
	"ls-files":     true,
	"config":       true,
	"diff":         true,
}

type boundedBuffer struct {
	buf        bytes.Buffer
	limit      int
	truncated  bool
	onTruncate context.CancelFunc
}

func (b *boundedBuffer) Write(p []byte) (int, error) {
	rem := b.limit - b.buf.Len()
	if rem > 0 {
		if len(p) > rem {
			b.buf.Write(p[:rem])
			b.truncated = true
			if b.onTruncate != nil {
				b.onTruncate()
			}
		} else {
			b.buf.Write(p)
		}
	} else if len(p) > 0 {
		b.truncated = true
		if b.onTruncate != nil {
			b.onTruncate()
		}
	}
	return len(p), nil
}

type runner struct {
	repoDir         string
	limits          Limits
	procsUsed       int
	helperOverrides []string
}

func (r *runner) discoverHelperOverrides(ctx context.Context) error {
	out, stderr, err := r.runRaw(ctx, nil, "config", "--includes", "--null", "--name-only", "--get-regexp", `^(filter\.|diff\.)`)
	if err != nil {
		if errors.Is(err, ErrLimitExceeded) || errors.Is(err, ErrIncompleteCapture) {
			return err
		}
		var exitErr *exec.ExitError
		// git config --get-regexp exits 1 with empty output/stderr when no keys match.
		if errors.As(err, &exitErr) && exitErr.ExitCode() == 1 && len(out) == 0 && len(stderr) == 0 {
			return nil
		}
		msg := strings.TrimSpace(string(stderr))
		if msg == "" {
			msg = err.Error()
		}
		return fmt.Errorf("%w: git config helper discovery failed: %s", ErrIncompleteCapture, msg)
	}
	seenFilter := make(map[string]bool)
	seenDiff := make(map[string]bool)
	for _, tok := range bytes.Split(out, []byte{0}) {
		if len(tok) == 0 {
			continue
		}
		key := string(tok)
		firstDot := strings.IndexByte(key, '.')
		lastDot := strings.LastIndexByte(key, '.')
		if firstDot <= 0 || lastDot <= firstDot+1 {
			continue
		}
		drv := key[firstDot+1 : lastDot]
		if strings.HasPrefix(key, "filter.") {
			if !seenFilter[drv] {
				seenFilter[drv] = true
				r.helperOverrides = append(r.helperOverrides,
					"-c", "filter."+drv+".clean=",
					"-c", "filter."+drv+".process=",
					"-c", "filter."+drv+".smudge=",
					"-c", "filter."+drv+".required=false",
				)
			}
		} else if strings.HasPrefix(key, "diff.") {
			if !seenDiff[drv] {
				seenDiff[drv] = true
				r.helperOverrides = append(r.helperOverrides,
					"-c", "diff."+drv+".textconv=",
					"-c", "diff."+drv+".command=",
					"-c", "diff."+drv+".external=",
				)
			}
		}
	}
	return nil
}

func (r *runner) run(ctx context.Context, subcommand string, args ...string) ([]byte, []byte, error) {
	return r.runRaw(ctx, r.helperOverrides, subcommand, args...)
}

func (r *runner) runRaw(ctx context.Context, extraOverrides []string, subcommand string, args ...string) ([]byte, []byte, error) {
	if !allowedGitSubcommands[subcommand] {
		return nil, nil, fmt.Errorf("%w: disallowed git subcommand %q", ErrInvalidRepo, subcommand)
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, fmt.Errorf("%w: %v", ErrLimitExceeded, err)
	}
	if r.procsUsed >= r.limits.MaxChildProcs {
		return nil, nil, fmt.Errorf("%w: max child processes (%d) exceeded", ErrLimitExceeded, r.limits.MaxChildProcs)
	}
	r.procsUsed++

	fullArgs := make([]string, 0, 20+len(extraOverrides)+len(args))
	fullArgs = append(fullArgs,
		"--no-optional-locks",
		"-c", "core.fsmonitor=false",
		"-c", "core.hooksPath=/dev/null",
		"-c", "core.quotePath=false",
		"-c", "core.attributesFile=/dev/null",
		"-c", "core.sshCommand=/bin/false",
		"-c", "credential.helper=",
		"-c", "diff.external=",
		"-c", "filter.lfs.process=",
		"-c", "filter.lfs.clean=",
		"-c", "filter.lfs.smudge=",
	)
	fullArgs = append(fullArgs, extraOverrides...)
	fullArgs = append(fullArgs, subcommand)
	fullArgs = append(fullArgs, args...)

	cmdCtx, cmdCancel := context.WithCancel(ctx)
	defer cmdCancel()

	cmd := exec.CommandContext(cmdCtx, "git", fullArgs...)
	cmd.Dir = r.repoDir
	cmd.Env = sanitizedGitEnv()
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if cmd.Process != nil {
			return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		}
		return nil
	}
	cmd.WaitDelay = 500 * time.Millisecond

	stdout := &boundedBuffer{limit: r.limits.MaxCommandOutputBytes, onTruncate: cmdCancel}
	stderr := &boundedBuffer{limit: 64 << 10, onTruncate: cmdCancel}
	cmd.Stdout = stdout
	cmd.Stderr = stderr

	err := cmd.Run()
	if stdout.truncated {
		return nil, stderr.buf.Bytes(), fmt.Errorf("%w: git %s stdout exceeded %d bytes", ErrLimitExceeded, subcommand, r.limits.MaxCommandOutputBytes)
	}
	if stderr.truncated {
		return nil, stderr.buf.Bytes(), fmt.Errorf("%w: git %s stderr exceeded 64 KiB", ErrLimitExceeded, subcommand)
	}
	if err != nil {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) || errors.Is(ctx.Err(), context.Canceled) {
			return stdout.buf.Bytes(), stderr.buf.Bytes(), fmt.Errorf("%w: %v", ErrLimitExceeded, ctx.Err())
		}
		if isIncompleteGitError(stderr.buf.String()) {
			return stdout.buf.Bytes(), stderr.buf.Bytes(), fmt.Errorf("%w: %s", ErrIncompleteCapture, strings.TrimSpace(stderr.buf.String()))
		}
		return stdout.buf.Bytes(), stderr.buf.Bytes(), err
	}
	return stdout.buf.Bytes(), stderr.buf.Bytes(), nil
}

func isIncompleteGitError(stderr string) bool {
	errLower := strings.ToLower(stderr)
	for _, needle := range []string{
		"promisor",
		"lazy fetching",
		"lazy-fetch",
		"transport",
		"not allowed",
		"unable to read",
		"could not read",
		"failed to read",
		"failed to unpack",
		"failed to traverse",
		"bad object",
		"missing object",
		"invalid object",
	} {
		if strings.Contains(errLower, needle) {
			return true
		}
	}
	return false
}

func sanitizedGitEnv() []string {
	var env []string
	for _, key := range []string{"PATH", "LANG", "LC_ALL", "TMPDIR"} {
		if val, ok := os.LookupEnv(key); ok {
			env = append(env, key+"="+val)
		}
	}
	env = append(env,
		"HOME=/nonexistent",
		"GIT_TERMINAL_PROMPT=0",
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_ATTR_NOSYSTEM=1",
		"GIT_NO_LAZY_FETCH=1",
		"GIT_ALLOW_PROTOCOL=",
	)
	return env
}
