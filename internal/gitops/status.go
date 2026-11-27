package gitops

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
)

// ChangedPaths reads status from a pinned working directory. The caller keeps its
// directory FD open throughout the call. Names are raw repository-relative paths.
func ChangedPaths(ctx context.Context, dir string, opts InspectOptions) (map[string]bool, bool, error) {
	r := runner{repoDir: dir, limits: DefaultLimits()}
	out, _, err := r.run(ctx, "rev-parse", "--path-format=absolute", "--show-toplevel", "--git-common-dir")
	if err != nil {
		return nil, false, err
	}
	lines := strings.Split(strings.TrimSuffix(string(out), "\n"), "\n")
	if len(lines) != 2 || lines[0] != opts.ExpectedRepoPath {
		return nil, false, ErrIdentityDrift
	}
	common, err := filepath.EvalSymlinks(lines[1])
	if err != nil || common != opts.ExpectedGitCommonDir {
		return nil, false, ErrIdentityDrift
	}
	if err := r.discoverHelperOverrides(ctx); err != nil {
		return nil, false, err
	}
	// Report both sides of a move. Inspect only the registered worktree.
	out, warnings, err := r.run(ctx, "status", "--porcelain=v1", "-z", "--no-renames", "--untracked-files=all", "--ignore-submodules=all")
	if err != nil {
		return nil, false, err
	}
	status, err := parseStatusPorcelainZ(out)
	if err != nil {
		return nil, false, fmt.Errorf("parse drift status: %w", err)
	}
	paths := make(map[string]bool, len(status.changedFiles))
	for _, f := range status.changedFiles {
		if f.PathHex == "" {
			paths[f.Path] = true
		}
	}
	return paths, len(warnings) == 0 && len(status.changedFiles) == status.totalChanged, nil
}
