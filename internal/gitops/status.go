package gitops

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"unicode/utf8"
)

const maxBoardCommitSubjectBytes = 160

// BoardGitOptions configures bounded read-only Git inspection for Task Board queries.
type BoardGitOptions struct {
	InspectOptions
	WantDrift   bool
	WantSummary bool
}

// BoardGitSummary holds bounded live repository status for a ProjectBoard.
type BoardGitSummary struct {
	HeadState         string `json:"head_state,omitempty"`
	Branch            string `json:"branch,omitempty"`
	HeadShortSHA      string `json:"head_short_sha,omitempty"`
	LastCommitSubject string `json:"last_commit_subject,omitempty"`
	DirtyCount        *int   `json:"dirty_count,omitempty"`
	Status            string `json:"status"`
}

// BoardGitResult holds the combined drift paths and optional summary from one Git scan.
type BoardGitResult struct {
	ChangedPaths  map[string]bool
	DriftComplete bool
	Summary       *BoardGitSummary
}

// InspectBoardGit reads repository identity, optional HEAD/commit summary, and status once
// from a pinned working directory. The caller keeps its directory FD open throughout the call.
func InspectBoardGit(ctx context.Context, dir string, opts BoardGitOptions) (BoardGitResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	var res BoardGitResult
	if !opts.WantDrift && !opts.WantSummary {
		return res, nil
	}
	if opts.WantSummary {
		res.Summary = &BoardGitSummary{Status: "incomplete"}
	}

	r := runner{repoDir: dir, limits: DefaultLimits()}
	out, _, err := r.run(ctx, "rev-parse", "--path-format=absolute", "--show-toplevel", "--git-common-dir")
	if err != nil {
		return res, err
	}
	lines := strings.Split(strings.TrimSuffix(string(out), "\n"), "\n")
	if len(lines) != 2 || lines[0] != opts.ExpectedRepoPath {
		return res, ErrIdentityDrift
	}
	common, err := filepath.EvalSymlinks(lines[1])
	if err != nil || common != opts.ExpectedGitCommonDir {
		return res, ErrIdentityDrift
	}
	if err := r.discoverHelperOverrides(ctx); err != nil {
		return res, err
	}

	headComplete := true
	if opts.WantSummary {
		headOID, branch, headState, headErr := r.inspectHead(ctx)
		if headErr != nil {
			headComplete = false
		} else {
			res.Summary.HeadState = headState
			if headState == "branch" {
				res.Summary.Branch = branch
			}
			if headState != "unborn" && headOID != "" {
				if len(headOID) > 12 {
					res.Summary.HeadShortSHA = headOID[:12]
				} else {
					res.Summary.HeadShortSHA = headOID
				}
				subjOut, _, logErr := r.run(ctx, "log", "-1", "--no-show-signature", "--format=%s", headOID, "--")
				if logErr != nil {
					headComplete = false
				} else {
					res.Summary.LastCommitSubject = truncateUTF8String(strings.TrimSpace(string(subjOut)), maxBoardCommitSubjectBytes)
				}
			}
		}
	}

	// Single porcelain status scan shared by both drift detection and dirty_count.
	statusOut, warnings, statusErr := r.run(ctx, "status", "--porcelain=v1", "-z", "--no-renames", "--untracked-files=all", "--ignore-submodules=all")
	if statusErr != nil {
		return res, statusErr
	}
	status, parseErr := parseStatusPorcelainZ(statusOut)
	if parseErr != nil {
		return res, fmt.Errorf("parse drift status: %w", parseErr)
	}

	paths := make(map[string]bool, len(status.changedFiles))
	for _, f := range status.changedFiles {
		if f.PathHex == "" {
			paths[f.Path] = true
		}
	}
	res.ChangedPaths = paths
	res.DriftComplete = len(warnings) == 0 && len(status.changedFiles) == status.totalChanged

	if opts.WantSummary {
		if len(warnings) == 0 {
			dirty := status.totalChanged
			res.Summary.DirtyCount = &dirty
			if headComplete {
				res.Summary.Status = "complete"
			}
		}
	}
	return res, nil
}

// ChangedPaths reads status from a pinned working directory. The caller keeps its
// directory FD open throughout the call. Names are raw repository-relative paths.
func ChangedPaths(ctx context.Context, dir string, opts InspectOptions) (map[string]bool, bool, error) {
	res, err := InspectBoardGit(ctx, dir, BoardGitOptions{
		InspectOptions: opts,
		WantDrift:      true,
	})
	if err != nil {
		return nil, false, err
	}
	return res.ChangedPaths, res.DriftComplete, nil
}

func truncateUTF8String(s string, maxBytes int) string {
	s = strings.ToValidUTF8(strings.Join(strings.Fields(s), " "), "\uFFFD")
	if len(s) <= maxBytes {
		return s
	}
	b := []byte(s)[:maxBytes]
	for len(b) > 0 && !utf8.Valid(b) {
		b = b[:len(b)-1]
	}
	return string(b)
}
