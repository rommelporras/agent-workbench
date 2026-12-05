package gitops

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestInspectBoardGitDisablesSignatureVerifier(t *testing.T) {
	tmp := t.TempDir()
	repo := filepath.Join(tmp, "repo")
	initDeterministicRepo(t, repo)

	sentinel := filepath.Join(tmp, "gpg-ran")
	gpgScript := filepath.Join(tmp, "fake-gpg.sh")
	scriptBody := "#!/bin/sh\ntouch '" + sentinel + "'\nexit 1\n"
	if err := os.WriteFile(gpgScript, []byte(scriptBody), 0o755); err != nil {
		t.Fatal(err)
	}

	runGitEnv(t, repo, nil, "config", "log.showSignature", "true")
	runGitEnv(t, repo, nil, "config", "gpg.program", gpgScript)

	resolvedRepo, err := filepath.EvalSymlinks(repo)
	if err != nil {
		t.Fatal(err)
	}
	res, err := InspectBoardGit(context.Background(), resolvedRepo, BoardGitOptions{
		InspectOptions: InspectOptions{
			ExpectedRepoPath:     resolvedRepo,
			ExpectedGitCommonDir: filepath.Join(resolvedRepo, ".git"),
		},
		WantSummary: true,
	})
	if err != nil {
		t.Fatalf("InspectBoardGit: %v", err)
	}
	if res.Summary == nil || res.Summary.Status != "complete" || res.Summary.LastCommitSubject != "initial" {
		t.Fatalf("unexpected summary: %+v", res.Summary)
	}
	if _, statErr := os.Stat(sentinel); !os.IsNotExist(statErr) {
		t.Fatalf("gpg.program was invoked despite signature verification disablement (stat=%v)", statErr)
	}
}
