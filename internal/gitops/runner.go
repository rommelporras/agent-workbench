package gitops

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
)

var allowedGitSubcommands = map[string]bool{
	"rev-parse":    true,
	"symbolic-ref": true,
	"rev-list":     true,
	"status":       true,
	"ls-files":     true,
}

type boundedBuffer struct {
	buf       bytes.Buffer
	limit     int
	truncated bool
}

func (b *boundedBuffer) Write(p []byte) (int, error) {
	rem := b.limit - b.buf.Len()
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
	return len(p), nil
}

type runner struct {
	repoDir   string
	limits    Limits
	procsUsed int
}

func (r *runner) run(ctx context.Context, subcommand string, args ...string) ([]byte, []byte, error) {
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

	fullArgs := make([]string, 0, 14+len(args))
	fullArgs = append(fullArgs,
		"--no-optional-locks",
		"-c", "core.fsmonitor=false",
		"-c", "core.hooksPath=/dev/null",
		"-c", "core.quotePath=false",
		"-c", "core.attributesFile=/dev/null",
		"-c", "diff.external=",
		"-c", "filter.lfs.process=",
		"-c", "filter.lfs.clean=",
		"-c", "filter.lfs.smudge=",
		subcommand,
	)
	fullArgs = append(fullArgs, args...)

	cmd := exec.CommandContext(ctx, "git", fullArgs...)
	cmd.Dir = r.repoDir
	cmd.Env = sanitizedGitEnv()

	stdout := &boundedBuffer{limit: r.limits.MaxCommandOutputBytes}
	stderr := &boundedBuffer{limit: 64 << 10}
	cmd.Stdout = stdout
	cmd.Stderr = stderr

	err := cmd.Run()
	if stdout.truncated {
		return nil, stderr.buf.Bytes(), fmt.Errorf("%w: git %s stdout exceeded %d bytes", ErrLimitExceeded, subcommand, r.limits.MaxCommandOutputBytes)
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
