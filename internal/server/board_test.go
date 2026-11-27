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

func initBoardTestRepo(t *testing.T, dir string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	runGit := func(args ...string) {
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		cmd.Env = []string{
			"PATH=" + os.Getenv("PATH"),
			"HOME=/nonexistent",
			"GIT_CONFIG_GLOBAL=/dev/null",
			"GIT_CONFIG_NOSYSTEM=1",
			"LC_ALL=C",
		}
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	runGit("init", "-b", "main")
	runGit("config", "user.name", "Server Board Test")
	runGit("config", "user.email", "server-board@example.invalid")
	if err := os.WriteFile(filepath.Join(dir, "TODO.md"), []byte("# Tasks\n- [ ] Open item\n- [x] Done item\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit("add", "TODO.md")
	runGit("commit", "-m", "init")
}

func TestBoardEndpoint_ScopeGatesAndMethodCeiling(t *testing.T) {
	base := t.TempDir()
	stateDir := filepath.Join(base, "state")
	pRepo := filepath.Join(base, "p-repo")
	wRepo := filepath.Join(base, "w-repo")
	initBoardTestRepo(t, pRepo)
	initBoardTestRepo(t, wRepo)

	store, err := project.NewStore(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	pProj, err := store.AddProject(project.AddProjectInput{
		Scope:                 project.ScopePersonal,
		Name:                  "personal-repo",
		RepoPath:              pRepo,
		DefaultClassification: "personal",
		AllowedAgents:         []string{"claude-code"},
	})
	if err != nil {
		t.Fatal(err)
	}
	wProj, err := store.AddProject(project.AddProjectInput{
		Scope:                 project.ScopeWork,
		Name:                  "work-repo",
		RepoPath:              wRepo,
		DefaultClassification: "internal",
		AllowedAgents:         []string{"kiro-cli"},
	})
	if err != nil {
		t.Fatal(err)
	}
	hSvc, err := handoff.NewService(store)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := hSvc.CreateCheckpoint(context.Background(), handoff.CreateCheckpointInput{
		ProjectID: pProj.ID,
		TaskRef:   "P-1",
	}, project.ScopePersonal); err != nil {
		t.Fatal(err)
	}

	auth, _ := (security.Config{Port: 47821}).Validate()

	// 1. Default zero-login server (both scopes disabled) returns 403.
	srvDisabled, err := server.NewWithOptions(auth, "test", testStaticFS(), nil, server.Options{Store: store})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "http://localhost:47821/api/v1/board", nil)
	req.Host = auth.ExpectedHost
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.Header.Set("X-AGW-Request", "1")
	rec := httptest.NewRecorder()
	srvDisabled.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 when reads disabled, got %d (%s)", rec.Code, rec.Body.String())
	}

	// 2. Personal-only enabled server returns personal projects only.
	srvPersonal, err := server.NewWithOptions(auth, "test", testStaticFS(), nil, server.Options{
		Store:               store,
		EnablePersonalReads: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	doBoardReq := func(method, target string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, target, nil)
		r.Host = auth.ExpectedHost
		r.Header.Set("Sec-Fetch-Site", "same-origin")
		r.Header.Set("X-AGW-Request", "1")
		if method != http.MethodGet && method != http.MethodHead && method != http.MethodOptions {
			r.Header.Set("Origin", auth.CanonicalOrigin)
			r.Header.Set("Content-Type", "application/json")
		}
		w := httptest.NewRecorder()
		srvPersonal.Handler().ServeHTTP(w, r)
		return w
	}

	w := doBoardReq(http.MethodGet, "http://localhost:47821/api/v1/board")
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d (%s)", w.Code, w.Body.String())
	}
	if w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("expected Cache-Control: no-store, got %q", w.Header().Get("Cache-Control"))
	}
	var b board.Board
	if err := json.Unmarshal(w.Body.Bytes(), &b); err != nil {
		t.Fatal(err)
	}
	if len(b.Projects) != 1 || b.Projects[0].ProjectID != pProj.ID || b.Summary.ChecklistOpen != 1 || b.Summary.ChecklistDone != 1 {
		t.Fatalf("unexpected personal board payload: %+v", b)
	}

	const boardURL = "http://localhost:47821/api/v1/board"
	scan := doBoardReq(http.MethodGet, boardURL+"?drift=1")
	var result board.Board
	if scan.Code != http.StatusOK || json.Unmarshal(scan.Body.Bytes(), &result) != nil || len(result.Projects) != 1 || result.Projects[0].DriftStatus != "complete" || result.Projects[0].ProjectID != pProj.ID {
		t.Fatalf("unexpected scoped drift response: %d %s", scan.Code, scan.Body)
	}
	for _, q := range []string{"drift=", "drift=yes", "drift=1&drift=1"} {
		if w := doBoardReq(http.MethodGet, boardURL+"?"+q); w.Code != http.StatusBadRequest {
			t.Fatalf("%s: %d", q, w.Code)
		}
	}
	// HEAD succeeds with empty body.
	wHead := doBoardReq(http.MethodHead, "http://localhost:47821/api/v1/board")
	if wHead.Code != http.StatusOK || wHead.Body.Len() != 0 {
		t.Fatalf("expected HEAD 200 empty body, got %d len=%d", wHead.Code, wHead.Body.Len())
	}

	// Requesting disabled work scope -> 403.
	if wWork := doBoardReq(http.MethodGet, "http://localhost:47821/api/v1/board?scope=work"); wWork.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for disabled work scope, got %d", wWork.Code)
	}

	// Requesting work project_id -> 404 (no cross-scope leak).
	if wCross := doBoardReq(http.MethodGet, "http://localhost:47821/api/v1/board?project_id="+wProj.ID); wCross.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for cross-scope project_id, got %d", wCross.Code)
	}

	// Invalid project_id -> 400.
	if wBad := doBoardReq(http.MethodGet, "http://localhost:47821/api/v1/board?project_id=not-a-proj"); wBad.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid project_id, got %d", wBad.Code)
	}

	// POST -> 405 without Allow header.
	wPost := doBoardReq(http.MethodPost, "http://localhost:47821/api/v1/board")
	if wPost.Code != http.StatusMethodNotAllowed || wPost.Header().Get("Allow") != "" {
		t.Fatalf("expected 405 without Allow, got %d Allow=%q", wPost.Code, wPost.Header().Get("Allow"))
	}

	// OPTIONS -> 403 without CORS.
	wOpt := doBoardReq(http.MethodOptions, "http://localhost:47821/api/v1/board")
	if wOpt.Code != http.StatusForbidden || wOpt.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Fatalf("expected OPTIONS 403 without CORS, got %d", wOpt.Code)
	}
}
