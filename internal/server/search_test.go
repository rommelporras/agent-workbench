package server_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/agent-workbench/agent-workbench/internal/project"
	"github.com/agent-workbench/agent-workbench/internal/search"
	"github.com/agent-workbench/agent-workbench/internal/security"
	"github.com/agent-workbench/agent-workbench/internal/server"
)

func TestSearchEndpoint_ScopeGatesReadOnlyAndMethodCeiling(t *testing.T) {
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
	if _, err := store.AddProject(project.AddProjectInput{
		Scope:                 project.ScopePersonal,
		Name:                  "personal-search",
		RepoPath:              pRepo,
		DefaultClassification: "personal",
		AllowedAgents:         []string{"claude-code"},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.AddProject(project.AddProjectInput{
		Scope:                 project.ScopeWork,
		Name:                  "work-search",
		RepoPath:              wRepo,
		DefaultClassification: "internal",
		AllowedAgents:         []string{"kiro-cli"},
	}); err != nil {
		t.Fatal(err)
	}

	auth, _ := (security.Config{Port: 47821}).Validate()
	staticFS := testStaticFS()

	// 1. Default-deny M0 mode returns 403.
	m0Srv, err := server.NewWithOptions(auth, "test", staticFS, nil, server.Options{Store: store})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "/api/v1/search?q=Open", nil)
	req.Host = auth.ExpectedHost
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.Header.Set("X-AGW-Request", "1")
	rec := httptest.NewRecorder()
	m0Srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("M0 /api/v1/search status = %d, want 403", rec.Code)
	}

	// 2. Personal-only mode allows personal search, rejects ?scope=work, and never writes cache/.
	pSrv, err := server.NewWithOptions(auth, "test", staticFS, nil, server.Options{Store: store, EnablePersonalReads: true})
	if err != nil {
		t.Fatal(err)
	}
	req = httptest.NewRequest(http.MethodGet, "/api/v1/search?q=Open&kind=checklist&limit=10", nil)
	req.Host = auth.ExpectedHost
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.Header.Set("X-AGW-Request", "1")
	rec = httptest.NewRecorder()
	pSrv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("personal /api/v1/search status = %d, want 200 (%s)", rec.Code, rec.Body.String())
	}
	if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("expected Cache-Control: no-store, got %q", cc)
	}
	var resp search.Response
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if len(resp.Hits) != 1 || resp.Hits[0].Scope != project.ScopePersonal {
		t.Fatalf("expected 1 personal hit, got %+v", resp.Hits)
	}
	if _, err := os.Stat(filepath.Join(stateDir, "personal", "cache")); !os.IsNotExist(err) {
		t.Fatalf("HTTP GET /api/v1/search must not write cache/ dir, got %v", err)
	}

	// Cross-scope query fails closed with 403.
	req = httptest.NewRequest(http.MethodGet, "/api/v1/search?q=Open&scope=work", nil)
	req.Host = auth.ExpectedHost
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.Header.Set("X-AGW-Request", "1")
	rec = httptest.NewRecorder()
	pSrv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("cross-scope /api/v1/search status = %d, want 403", rec.Code)
	}

	// Invalid query / kind / limit return 400.
	for _, badURL := range []string{
		"/api/v1/search",
		"/api/v1/search?q=" + strings.Repeat("a", search.MaxQueryBytes+1),
		"/api/v1/search?q=Open&kind=handoff",
		"/api/v1/search?q=Open&limit=101",
	} {
		req = httptest.NewRequest(http.MethodGet, badURL, nil)
		req.Host = auth.ExpectedHost
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set("X-AGW-Request", "1")
		rec = httptest.NewRecorder()
		pSrv.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("%s status = %d, want 400", badURL, rec.Code)
		}
	}

	// POST -> 405 without Allow, OPTIONS -> 403 without CORS.
	req = httptest.NewRequest(http.MethodPost, "/api/v1/search?q=Open", nil)
	req.Host = auth.ExpectedHost
	req.Header.Set("Origin", "http://localhost:47821")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-AGW-Request", "1")
	rec = httptest.NewRecorder()
	pSrv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusMethodNotAllowed || rec.Header().Get("Allow") != "" {
		t.Fatalf("POST /api/v1/search status=%d Allow=%q, want 405 without Allow", rec.Code, rec.Header().Get("Allow"))
	}

	req = httptest.NewRequest(http.MethodOptions, "/api/v1/search?q=Open", nil)
	req.Host = auth.ExpectedHost
	rec = httptest.NewRecorder()
	pSrv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden || rec.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Fatalf("OPTIONS /api/v1/search status=%d ACAO=%q, want 403 without CORS", rec.Code, rec.Header().Get("Access-Control-Allow-Origin"))
	}
}
