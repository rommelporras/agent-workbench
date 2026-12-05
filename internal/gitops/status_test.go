package gitops

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestInspectBoardGitPinsSubjectAndDisablesSignatureVerification(t *testing.T) {
	tmp := t.TempDir()
	repo := initDeterministicRepo(t, filepath.Join(tmp, "repo"))
	headOID := strings.TrimSpace(runGitEnv(t, repo, nil, "rev-parse", "HEAD"))
	runGitEnv(t, repo, nil, "config", "log.showSignature", "true")

	realGit, err := exec.LookPath("git")
	if err != nil {
		t.Fatal(err)
	}
	binDir := filepath.Join(tmp, "bin")
	if err := os.Mkdir(binDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(realGit, filepath.Join(tmp, "git")); err != nil {
		t.Fatal(err)
	}
	// Check the actual command boundary. An unsigned fixture cannot detect signature verification by side effect.
	const wrapper = `#!/bin/sh
is_log=false
has_guard=false
for arg do
    case "$arg" in
        log) is_log=true ;;
        --no-show-signature) has_guard=true ;;
    esac
done
if "$is_log"; then
    printf '%s\n' "$@" > "${0%/*}/log-args" || exit 1
    "$has_guard" || exit 1
fi
exec "${0%/*}/../git" "$@"
`
	if err := os.WriteFile(filepath.Join(binDir, "git"), []byte(wrapper), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	result, err := InspectBoardGit(context.Background(), repo, BoardGitOptions{
		InspectOptions: InspectOptions{
			ExpectedRepoPath:     repo,
			ExpectedGitCommonDir: filepath.Join(repo, ".git"),
		},
		WantSummary: true,
	})
	if err != nil {
		t.Fatalf("InspectBoardGit: %v", err)
	}
	rawArgs, err := os.ReadFile(filepath.Join(binDir, "log-args"))
	if err != nil {
		t.Fatal(err)
	}
	args := strings.Split(strings.TrimSuffix(string(rawArgs), "\n"), "\n")
	logIndex := slices.Index(args, "log")
	wantLog := []string{"log", "-1", "--no-show-signature", "--format=%s", headOID, "--"}
	if logIndex < 0 || !slices.Equal(args[logIndex:], wantLog) {
		t.Fatalf("expected subject lookup on the captured commit with signatures disabled, got %q", args)
	}
	for _, override := range []string{"log.showSignature=false", "gpg.program=/bin/false"} {
		index := slices.Index(args[:logIndex], override)
		if index < 1 || args[index-1] != "-c" {
			t.Fatalf("missing signature override %q in %q", override, args[:logIndex])
		}
	}
	if result.Summary == nil || result.Summary.Status != "complete" || result.Summary.LastCommitSubject != "initial" {
		t.Fatalf("unexpected summary: %+v", result.Summary)
	}
}
