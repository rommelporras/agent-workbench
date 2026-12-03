package server_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/agent-workbench/agent-workbench/internal/analytics"
	"github.com/agent-workbench/agent-workbench/internal/project"
	"github.com/agent-workbench/agent-workbench/internal/security"
	"github.com/agent-workbench/agent-workbench/internal/server"
)

func TestStatsEndpoint_ScopeGatesAndValidation(t *testing.T) {
	base := t.TempDir()
	stateDir := filepath.Join(base, "state")
	pLogs := filepath.Join(base, "p-logs")
	wLogs := filepath.Join(base, "w-logs")
	for _, d := range []string{pLogs, wLogs} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	today := time.Now().UTC().Format("2006-01-02")
	if err := os.WriteFile(filepath.Join(pLogs, "u.jsonl"), []byte(`{"timestamp":"`+today+`T09:00:00Z","model":"claude-sonnet-4","usage":{"input_tokens":50,"output_tokens":20}}`+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wLogs, "w.jsonl"), []byte(`{"timestamp":"`+today+`T09:00:00Z","model":"gpt-5","usage":{"input_tokens":900,"output_tokens":100}}`+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	store, err := project.NewStore(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	aSvc, err := analytics.NewService(store)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := aSvc.AddRoot(analytics.AddRootInput{Scope: project.ScopePersonal, Tool: "claude-code", Path: pLogs}); err != nil {
		t.Fatal(err)
	}
	if _, err := aSvc.AddRoot(analytics.AddRootInput{Scope: project.ScopeWork, Tool: "codex-cli", Path: wLogs}); err != nil {
		t.Fatal(err)
	}

	auth, _ := (security.Config{Port: 47821}).Validate()

	srvDisabled, err := server.NewWithOptions(auth, "test", testStaticFS(), nil, server.Options{Store: store})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "http://localhost:47821/api/v1/stats", nil)
	req.Host = auth.ExpectedHost
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.Header.Set("X-AGW-Request", "1")
	rec := httptest.NewRecorder()
	srvDisabled.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 when disabled, got %d", rec.Code)
	}

	srvPersonal, err := server.NewWithOptions(auth, "test", testStaticFS(), nil, server.Options{
		Store:               store,
		EnablePersonalReads: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	doStatsReq := func(method, target string) *httptest.ResponseRecorder {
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

	w := doStatsReq(http.MethodGet, "http://localhost:47821/api/v1/stats?days=7")
	if w.Code != http.StatusOK || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("expected 200 no-store, got %d (%s)", w.Code, w.Body.String())
	}
	var rep analytics.Report
	if err := json.Unmarshal(w.Body.Bytes(), &rep); err != nil {
		t.Fatal(err)
	}
	if rep.Summary.InputTokens != 50 || rep.Summary.OutputTokens != 20 || rep.Summary.RootCount != 1 {
		t.Fatalf("unexpected personal stats: %+v", rep.Summary)
	}

	if wHead := doStatsReq(http.MethodHead, "http://localhost:47821/api/v1/stats"); wHead.Code != http.StatusOK || wHead.Body.Len() != 0 {
		t.Fatalf("expected HEAD 200 empty, got %d len=%d", wHead.Code, wHead.Body.Len())
	}
	if wWork := doStatsReq(http.MethodGet, "http://localhost:47821/api/v1/stats?scope=work"); wWork.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for disabled work scope, got %d", wWork.Code)
	}
	for _, bad := range []string{"days=0", "days=999", "days=abc"} {
		if wBad := doStatsReq(http.MethodGet, "http://localhost:47821/api/v1/stats?"+bad); wBad.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 for %s, got %d", bad, wBad.Code)
		}
	}
	if wPost := doStatsReq(http.MethodPost, "http://localhost:47821/api/v1/stats"); wPost.Code != http.StatusMethodNotAllowed || wPost.Header().Get("Allow") != "" {
		t.Fatalf("expected 405 without Allow, got %d", wPost.Code)
	}
	if wOpt := doStatsReq(http.MethodOptions, "http://localhost:47821/api/v1/stats"); wOpt.Code != http.StatusForbidden {
		t.Fatalf("expected OPTIONS 403, got %d", wOpt.Code)
	}
}
