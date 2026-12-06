package server_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/agent-workbench/agent-workbench/internal/board"
	"github.com/agent-workbench/agent-workbench/internal/handoff"
	"github.com/agent-workbench/agent-workbench/internal/project"
	"github.com/agent-workbench/agent-workbench/internal/security"
	"github.com/agent-workbench/agent-workbench/internal/server"
)

func runGitCmd(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
}

func servePhase5Read(handler http.Handler, auth security.Authority, path string) *http.Response {
	req := httptest.NewRequest(http.MethodGet, auth.CanonicalOrigin+path, nil)
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.Header.Set(security.RequestHeader, security.RequestHeaderValue)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, req)
	return response.Result()
}

func TestHTTPBoardGitSummaryMalformedRejectedAndRemovedHandoffsExcluded(t *testing.T) {
	tmp := t.TempDir()
	store, err := project.NewStore(filepath.Join(tmp, "state"))
	if err != nil {
		t.Fatal(err)
	}
	repo := filepath.Join(tmp, "repo")
	if err := os.MkdirAll(filepath.Join(repo, "docs"), 0o755); err != nil {
		t.Fatal(err)
	}
	runGitCmd(t, repo, "init", "-b", "main")
	runGitCmd(t, repo, "config", "user.name", "Server Test")
	runGitCmd(t, repo, "config", "user.email", "server@example.invalid")
	if err := os.WriteFile(filepath.Join(repo, "docs", "alpha-spec.md"), []byte("# Alpha Spec\nStatus: Active\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGitCmd(t, repo, "add", ".")
	runGitCmd(t, repo, "commit", "-m", "initial commit")

	proj, err := store.AddProject(project.AddProjectInput{
		Scope:         project.ScopePersonal,
		Name:          "srv-demo",
		RepoPath:      repo,
		AllowedAgents: []string{"codex-cli", "agy-cli"},
	})
	if err != nil {
		t.Fatal(err)
	}
	hSvc, err := handoff.NewService(store)
	if err != nil {
		t.Fatal(err)
	}
	chk, err := hSvc.CreateCheckpoint(context.Background(), handoff.CreateCheckpointInput{
		ProjectID: proj.ID,
		TaskRef:   "SRV-1",
	}, project.ScopePersonal)
	if err != nil {
		t.Fatal(err)
	}
	hof, err := hSvc.GenerateHandoffPreview(context.Background(), handoff.HandoffPreviewInput{
		ProjectID:          proj.ID,
		TaskRef:            "SRV-1",
		SourceCheckpointID: chk.ID,
		SourceAgent:        "codex-cli",
		TargetAgent:        "agy-cli",
	}, project.ScopePersonal)
	if err != nil {
		t.Fatal(err)
	}

	auth, err := security.Config{Port: security.DefaultPort}.Validate()
	if err != nil {
		t.Fatal(err)
	}
	srv, err := server.NewWithOptions(auth, "0.3.0", testStaticFS(), nil, server.Options{
		Store:               store,
		EnablePersonalReads: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	doGET := func(path string) *http.Response {
		return servePhase5Read(srv.Handler(), auth, path)
	}

	// Malformed git param returns 400.
	badResp := doGET("/api/v1/board?git=2")
	_ = badResp.Body.Close()
	if badResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for ?git=2, got %d", badResp.StatusCode)
	}

	// Denied scope returns 403.
	deniedResp := doGET("/api/v1/board?scope=work&git=1")
	_ = deniedResp.Body.Close()
	if deniedResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for disabled work scope, got %d", deniedResp.StatusCode)
	}

	// Ordinary board omits git_summary but includes spec_docs.
	plainResp := doGET("/api/v1/board")
	defer plainResp.Body.Close()
	var plainPayload struct {
		Projects []struct {
			SpecDocs []struct {
				RelPath string `json:"rel_path"`
			} `json:"spec_docs"`
			GitSummary *struct {
				Status string `json:"status"`
			} `json:"git_summary"`
		} `json:"projects"`
	}
	if err := json.NewDecoder(plainResp.Body).Decode(&plainPayload); err != nil {
		t.Fatal(err)
	}
	if len(plainPayload.Projects) != 1 || len(plainPayload.Projects[0].SpecDocs) != 1 || plainPayload.Projects[0].GitSummary != nil {
		t.Fatalf("unexpected ordinary board payload: %+v", plainPayload)
	}

	// ?git=1 returns branch, short sha, subject, and dirty_count=0.
	gitResp := doGET("/api/v1/board?git=1")
	defer gitResp.Body.Close()
	if gitResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/v1/board?git=1 status = %d, want 200", gitResp.StatusCode)
	}
	var gitPayload struct {
		Projects []struct {
			GitSummary *struct {
				HeadState         string `json:"head_state"`
				Branch            string `json:"branch"`
				LastCommitSubject string `json:"last_commit_subject"`
				DirtyCount        *int   `json:"dirty_count"`
				Status            string `json:"status"`
			} `json:"git_summary"`
		} `json:"projects"`
	}
	if err := json.NewDecoder(gitResp.Body).Decode(&gitPayload); err != nil {
		t.Fatal(err)
	}
	gs := gitPayload.Projects[0].GitSummary
	if gs == nil || gs.Status != "complete" || gs.HeadState != "branch" || gs.Branch != "main" || gs.LastCommitSubject != "initial commit" || gs.DirtyCount == nil || *gs.DirtyCount != 0 {
		t.Fatalf("unexpected ?git=1 payload: %+v", gs)
	}

	liveRepo := filepath.Join(tmp, "live-repo")
	initBoardTestRepo(t, liveRepo)
	liveProject, err := store.AddProject(project.AddProjectInput{
		Scope:         project.ScopePersonal,
		Name:          "Live Project",
		RepoPath:      liveRepo,
		AllowedAgents: []string{"codex-cli", "agy-cli"},
	})
	if err != nil {
		t.Fatal(err)
	}
	liveCheckpoint, err := hSvc.CreateCheckpoint(context.Background(), handoff.CreateCheckpointInput{
		ProjectID: liveProject.ID,
		TaskRef:   "LIVE-1",
	}, project.ScopePersonal)
	if err != nil {
		t.Fatal(err)
	}
	liveHandoff, err := hSvc.GenerateHandoffPreview(context.Background(), handoff.HandoffPreviewInput{
		ProjectID:          liveProject.ID,
		TaskRef:            liveCheckpoint.TaskRef,
		SourceCheckpointID: liveCheckpoint.ID,
		SourceAgent:        "codex-cli",
		TargetAgent:        "agy-cli",
	}, project.ScopePersonal)
	if err != nil {
		t.Fatal(err)
	}

	// Retain malformed artifacts from the removed project while exercising live artifact readers.
	if _, err := store.RemoveProject(proj.ID); err != nil {
		t.Fatal(err)
	}
	hofDir := filepath.Join(store.StateDir(), string(project.ScopePersonal), "handoffs", proj.ID, hof.TaskID)
	if err := os.WriteFile(filepath.Join(hofDir, hof.ID+".json"), []byte("{malformed"), 0o600); err != nil {
		t.Fatal(err)
	}
	chkDir := filepath.Join(store.StateDir(), string(project.ScopePersonal), "checkpoints", proj.ID, hof.TaskID)
	if err := os.WriteFile(filepath.Join(chkDir, chk.ID+".json"), []byte("{malformed"), 0o600); err != nil {
		t.Fatal(err)
	}
	hofResp := doGET("/api/v1/handoffs")
	defer hofResp.Body.Close()
	if hofResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/v1/handoffs status = %d, want 200", hofResp.StatusCode)
	}
	var hofPayload struct {
		Handoffs []handoff.Handoff `json:"handoffs"`
	}
	if err := json.NewDecoder(hofResp.Body).Decode(&hofPayload); err != nil {
		t.Fatal(err)
	}
	if len(hofPayload.Handoffs) != 1 || hofPayload.Handoffs[0].ID != liveHandoff.ID {
		t.Fatalf("expected only the live project's handoff, got %+v", hofPayload.Handoffs)
	}
	boardAfterRemoveResp := doGET("/api/v1/board")
	defer boardAfterRemoveResp.Body.Close()
	if boardAfterRemoveResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/v1/board after removal status = %d, want 200", boardAfterRemoveResp.StatusCode)
	}
	var remainingBoard board.Board
	if err := json.NewDecoder(boardAfterRemoveResp.Body).Decode(&remainingBoard); err != nil {
		t.Fatal(err)
	}
	if len(remainingBoard.Projects) != 1 || remainingBoard.Projects[0].ProjectID != liveProject.ID {
		t.Fatalf("expected only the live project on the board, got %+v", remainingBoard.Projects)
	}
	liveTasks := remainingBoard.Projects[0].TrackedTasks
	if len(liveTasks) != 1 || liveTasks[0].LatestCheckpoint == nil || liveTasks[0].LatestCheckpoint.ID != liveCheckpoint.ID ||
		liveTasks[0].LatestHandoff == nil || liveTasks[0].LatestHandoff.ID != liveHandoff.ID {
		t.Fatalf("expected the live project's checkpoint and handoff, got %+v", liveTasks)
	}
}

func TestHTTPBoardZeroGitSubprocessOnOrdinaryDeniedAndMalformed(t *testing.T) {
	tmp := t.TempDir()
	store, err := project.NewStore(filepath.Join(tmp, "state"))
	if err != nil {
		t.Fatal(err)
	}
	repo := filepath.Join(tmp, "repo")
	if err := os.MkdirAll(filepath.Join(repo, "docs"), 0o755); err != nil {
		t.Fatal(err)
	}
	runGitCmd(t, repo, "init", "-b", "main")
	runGitCmd(t, repo, "config", "user.name", "Server Test")
	runGitCmd(t, repo, "config", "user.email", "server@example.invalid")
	if err := os.WriteFile(filepath.Join(repo, "docs", "zero-spec.md"), []byte("# Zero Spec\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGitCmd(t, repo, "add", ".")
	runGitCmd(t, repo, "commit", "-m", "init")

	if _, err := store.AddProject(project.AddProjectInput{
		Scope:         project.ScopePersonal,
		Name:          "zero-git",
		RepoPath:      repo,
		AllowedAgents: []string{"codex-cli"},
	}); err != nil {
		t.Fatal(err)
	}

	// Place a failing/counting git wrapper first on PATH after registration.
	binDir := filepath.Join(tmp, "fakebin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	gitLog := filepath.Join(tmp, "git-calls.log")
	wrapper := "#!/bin/sh\necho \"$@\" >> " + gitLog + "\nexit 99\n"
	if err := os.WriteFile(filepath.Join(binDir, "git"), []byte(wrapper), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	auth, err := security.Config{Port: security.DefaultPort}.Validate()
	if err != nil {
		t.Fatal(err)
	}
	srv, err := server.NewWithOptions(auth, "0.3.0", testStaticFS(), nil, server.Options{
		Store:               store,
		EnablePersonalReads: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		path   string
		status int
	}{
		{"/api/v1/board", http.StatusOK},
		{"/api/v1/board?git=2", http.StatusBadRequest},
		{"/api/v1/board?scope=work&git=1", http.StatusForbidden},
	} {
		resp := servePhase5Read(srv.Handler(), auth, tc.path)
		_ = resp.Body.Close()
		if resp.StatusCode != tc.status {
			t.Fatalf("%s: got %d, want %d", tc.path, resp.StatusCode, tc.status)
		}
	}

	if data, err := os.ReadFile(gitLog); err == nil && len(data) > 0 {
		t.Fatalf("expected 0 git subprocesses, got:\n%s", string(data))
	}
}
