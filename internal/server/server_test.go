package server_test

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"github.com/agent-workbench/agent-workbench/internal/handoff"
	"github.com/agent-workbench/agent-workbench/internal/project"
	"github.com/agent-workbench/agent-workbench/internal/security"
	"github.com/agent-workbench/agent-workbench/internal/server"
)

func testStaticFS() fstest.MapFS {
	return fstest.MapFS{
		"index.html":        {Data: []byte("<!doctype html><html><body>agw-shell</body></html>")},
		"assets/app-123.js": {Data: []byte("console.log('agw');")},
		"assets/.gitkeep":   {Data: []byte("")},
		".gitkeep":          {Data: []byte("")},
	}
}

func TestServerTimeoutsAndLimits(t *testing.T) {
	auth, err := (security.Config{Port: 47821}).Validate()
	if err != nil {
		t.Fatal(err)
	}
	srv, err := server.New(auth, "test", testStaticFS(), nil)
	if err != nil {
		t.Fatal(err)
	}
	httpSrv := srv.NewHTTPServer()
	if !httpSrv.DisableGeneralOptionsHandler {
		t.Fatal("expected DisableGeneralOptionsHandler to be true")
	}
	if httpSrv.ReadHeaderTimeout == 0 || httpSrv.ReadTimeout == 0 || httpSrv.WriteTimeout == 0 || httpSrv.IdleTimeout == 0 || httpSrv.MaxHeaderBytes == 0 {
		t.Fatalf("expected all HTTP server timeouts and header caps to be non-zero: %+v", httpSrv)
	}
}

func TestGeneralOptionsStarOverRealListener(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	port := ln.Addr().(*net.TCPAddr).Port
	auth, err := (security.Config{Port: port}).Validate()
	if err != nil {
		t.Fatal(err)
	}
	srv, err := server.New(auth, "test", testStaticFS(), nil)
	if err != nil {
		t.Fatal(err)
	}
	httpSrv := srv.NewHTTPServer()
	go func() { _ = httpSrv.Serve(ln) }()
	defer httpSrv.Close()

	for _, host := range []string{auth.ExpectedHost, "evil.test:" + fmt.Sprintf("%d", port)} {
		conn, err := net.DialTimeout("tcp", ln.Addr().String(), 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		_, err = fmt.Fprintf(conn, "OPTIONS * HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", host)
		if err != nil {
			_ = conn.Close()
			t.Fatal(err)
		}
		resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodOptions})
		_ = conn.Close()
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()

		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("OPTIONS * (host=%q): expected 403, got %d", host, resp.StatusCode)
		}
		for k := range resp.Header {
			if strings.HasPrefix(strings.ToLower(k), "access-control-allow-") {
				t.Fatalf("OPTIONS * (host=%q): unexpected CORS header %q in %+v", host, k, resp.Header)
			}
		}
	}
}

func TestMissingIndexFailsStartup(t *testing.T) {
	auth, _ := (security.Config{Port: 47821}).Validate()
	_, err := server.New(auth, "test", fstest.MapFS{".gitkeep": {Data: []byte("")}}, nil)
	if err == nil {
		t.Fatal("expected error when embedded index.html is missing")
	}
}

func TestHealthzHeadAndBody(t *testing.T) {
	auth, _ := (security.Config{Port: 47821}).Validate()
	srv, err := server.New(auth, "test", testStaticFS(), nil)
	if err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest(http.MethodGet, "http://localhost:47821/healthz", nil)
	req.Host = auth.ExpectedHost
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || strings.TrimSpace(rec.Body.String()) != `{"status":"ok"}` {
		t.Fatalf("unexpected /healthz: code=%d body=%q", rec.Code, rec.Body.String())
	}

	headReq := httptest.NewRequest(http.MethodHead, "http://localhost:47821/api/v1/health", nil)
	headReq.Host = auth.ExpectedHost
	headReq.Header.Set("Sec-Fetch-Site", "same-origin")
	headReq.Header.Set("X-AGW-Request", "1")
	headRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(headRec, headReq)
	if headRec.Code != http.StatusOK || headRec.Body.Len() != 0 {
		t.Fatalf("unexpected HEAD /api/v1/health: code=%d bodyLen=%d", headRec.Code, headRec.Body.Len())
	}
}

func TestSmokeValidationBodyLimitAndLogHygiene(t *testing.T) {
	auth, err := (security.Config{Port: 47821}).Validate()
	if err != nil {
		t.Fatal(err)
	}

	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelInfo}))
	srv, err := server.New(auth, "test", testStaticFS(), logger)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Valid smoke request with charset in Content-Type and canary strings.
	const bodyCanary = "CANARY_BODY_SECRET_999"
	const hdrCanary = "CANARY_HDR_SECRET_888"
	const queryCanary = "CANARY_QUERY_SECRET_777"
	req := httptest.NewRequest(http.MethodPost, "http://localhost:47821/api/v1/smoke?token="+queryCanary, strings.NewReader(`{"message":"`+bodyCanary+`"}`))
	req.Host = auth.ExpectedHost
	req.Header.Set("Origin", auth.CanonicalOrigin)
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.Header.Set("Content-Type", "application/json; charset=utf-8")
	req.Header.Set("X-AGW-Request", "1")
	req.Header.Set("Authorization", hdrCanary)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}

	var resp map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp["echo"] != bodyCanary || srv.SmokeCount() != 1 {
		t.Fatalf("unexpected smoke response: %+v", resp)
	}

	// 2. Malformed, unknown-field, trailing-JSON, >256B, and >4KiB bodies all rejected with smokeCount == 1.
	badBodies := []struct {
		name string
		body string
		code int
	}{
		{name: "malformed json", body: `{`, code: http.StatusBadRequest},
		{name: "unknown field", body: `{"message":"ok","extra":1}`, code: http.StatusBadRequest},
		{name: "trailing json", body: `{"message":"ok"}{"x":1}`, code: http.StatusBadRequest},
		{name: "exceeds 256 bytes", body: `{"message":"` + strings.Repeat("b", 257) + `"}`, code: http.StatusBadRequest},
		{name: "exceeds 4KiB limit", body: `{"message":"` + strings.Repeat("a", 5000) + `"}`, code: http.StatusRequestEntityTooLarge},
	}
	for _, tc := range badBodies {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodPost, "http://localhost:47821/api/v1/smoke", strings.NewReader(tc.body))
			r.Host = auth.ExpectedHost
			r.Header.Set("Origin", auth.CanonicalOrigin)
			r.Header.Set("Sec-Fetch-Site", "same-origin")
			r.Header.Set("Content-Type", "application/json")
			r.Header.Set("X-AGW-Request", "1")
			w := httptest.NewRecorder()
			srv.Handler().ServeHTTP(w, r)
			if w.Code != tc.code {
				t.Fatalf("expected %d, got %d (%s)", tc.code, w.Code, w.Body.String())
			}
		})
	}
	if srv.SmokeCount() != 1 {
		t.Fatalf("invalid requests incremented smokeCount to %d", srv.SmokeCount())
	}

	// 3. Send caller-controlled text in unknown path, asset suffix, and unknown method.
	const pathCanary = "CANARY_UNKNOWN_PATH_111"
	const assetCanary = "CANARY_ASSET_SUFFIX_222"
	const methodCanary = "CANARY_METHOD_333"

	for _, probe := range []struct {
		method string
		target string
	}{
		{method: http.MethodGet, target: "http://localhost:47821/" + pathCanary},
		{method: http.MethodGet, target: "http://localhost:47821/assets/" + assetCanary + ".js"},
		{method: methodCanary, target: "http://localhost:47821/healthz"},
	} {
		pr := httptest.NewRequest(probe.method, probe.target, nil)
		pr.Host = auth.ExpectedHost
		pw := httptest.NewRecorder()
		srv.Handler().ServeHTTP(pw, pr)
	}

	// 4. Logs must never contain request bodies, query strings, headers, or caller-controlled paths/methods.
	logs := logBuf.String()
	for _, secret := range []string{bodyCanary, hdrCanary, queryCanary, pathCanary, assetCanary, methodCanary} {
		if strings.Contains(logs, secret) {
			t.Fatalf("sensitive canary %q leaked into logs: %s", secret, logs)
		}
	}
}

func TestConcurrentSmokeRequests(t *testing.T) {
	auth, _ := (security.Config{Port: 47821}).Validate()
	srv, err := server.New(auth, "test", testStaticFS(), nil)
	if err != nil {
		t.Fatal(err)
	}

	const n = 10
	var wg sync.WaitGroup
	wg.Add(n)
	for range n {
		go func() {
			defer wg.Done()
			r := httptest.NewRequest(http.MethodPost, "http://localhost:47821/api/v1/smoke", strings.NewReader(`{"message":"race"}`))
			r.Host = auth.ExpectedHost
			r.Header.Set("Origin", auth.CanonicalOrigin)
			r.Header.Set("Sec-Fetch-Site", "same-origin")
			r.Header.Set("Content-Type", "application/json")
			r.Header.Set("X-AGW-Request", "1")
			w := httptest.NewRecorder()
			srv.Handler().ServeHTTP(w, r)
			if w.Code != http.StatusOK {
				t.Errorf("expected 200, got %d", w.Code)
			}
		}()
	}
	wg.Wait()
	if srv.SmokeCount() != n {
		t.Fatalf("expected smokeCount=%d, got %d", n, srv.SmokeCount())
	}
}

func TestStaticServingBlocksDotfilesAndUnknowns(t *testing.T) {
	auth, _ := (security.Config{Port: 47821}).Validate()
	srv, err := server.New(auth, "test", testStaticFS(), nil)
	if err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest(http.MethodGet, "http://localhost:47821/assets/.gitkeep", nil)
	req.Host = auth.ExpectedHost
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404, got %d", rec.Code)
	}

	okReq := httptest.NewRequest(http.MethodGet, "http://localhost:47821/assets/app-123.js", nil)
	okReq.Host = auth.ExpectedHost
	okRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(okRec, okReq)
	if okRec.Code != http.StatusOK || !strings.Contains(okRec.Body.String(), "agw") {
		t.Fatalf("expected 200 JS asset, got %d", okRec.Code)
	}
}

func TestBindConflictDetected(t *testing.T) {
	occupied, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer occupied.Close()

	_, err = net.Listen("tcp", occupied.Addr().String())
	if err == nil {
		t.Fatal("expected bind conflict error on occupied loopback port")
	}
}

func initTestRepoForServer(t *testing.T, dir string) string {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", dir, err)
	}
	for _, args := range [][]string{
		{"init"},
		{"config", "user.name", "Test"},
		{"config", "user.email", "test@example.com"},
	} {
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "README.md"), []byte("# test\n"), 0o644); err != nil {
		t.Fatalf("write README: %v", err)
	}
	for _, args := range [][]string{
		{"add", "README.md"},
		{"commit", "-m", "init"},
	} {
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	return dir
}

func TestGatedRegistryReadAPIs(t *testing.T) {
	base := t.TempDir()
	store, err := project.NewStore(filepath.Join(base, "state"))
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	pRepo := initTestRepoForServer(t, filepath.Join(base, "p-repo"))
	wRepo := initTestRepoForServer(t, filepath.Join(base, "w-repo"))
	pCfgDir := filepath.Join(base, "p-cfg")
	wCfgDir := filepath.Join(base, "w-cfg")
	if err := os.MkdirAll(pCfgDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(wCfgDir, 0o755); err != nil {
		t.Fatal(err)
	}

	pCfg, err := store.AddConfigRoot(project.AddConfigRootInput{
		Scope:   project.ScopePersonal,
		Tool:    "codex-cli",
		Surface: project.SurfaceWSLCLI,
		Path:    pCfgDir,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.AddConfigRoot(project.AddConfigRootInput{
		Scope:   project.ScopeWork,
		Tool:    "codex-cli",
		Surface: project.SurfaceWSLCLI,
		Path:    wCfgDir,
	}); err != nil {
		t.Fatal(err)
	}
	pProj, err := store.AddProject(project.AddProjectInput{
		Scope:         project.ScopePersonal,
		Name:          "personal-app",
		RepoPath:      pRepo,
		AllowedAgents: []string{"codex-cli"},
		ConfigRootIDs: []string{pCfg.ID},
	})
	if err != nil {
		t.Fatal(err)
	}
	wProj, err := store.AddProject(project.AddProjectInput{
		Scope:         project.ScopeWork,
		Name:          "work-app",
		RepoPath:      wRepo,
		AllowedAgents: []string{"codex-cli"},
	})
	if err != nil {
		t.Fatal(err)
	}

	auth, _ := (security.Config{Port: 47821}).Validate()
	doReq := func(srv *server.Server, method, target string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, "http://"+auth.ExpectedHost+target, nil)
		r.Host = auth.ExpectedHost
		r.Header.Set("Sec-Fetch-Site", "same-origin")
		r.Header.Set("X-AGW-Request", "1")
		if method == http.MethodPost {
			r.Header.Set("Origin", auth.CanonicalOrigin)
			r.Header.Set("Content-Type", "application/json")
		}
		w := httptest.NewRecorder()
		srv.Handler().ServeHTTP(w, r)
		return w
	}

	// 1. Default server denies all private reads with 403.
	defaultSrv, err := server.New(auth, "test", testStaticFS(), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/api/v1/projects", "/api/v1/projects/" + pProj.ID, "/api/v1/config-roots"} {
		if w := doReq(defaultSrv, http.MethodGet, path); w.Code != http.StatusForbidden {
			t.Fatalf("default GET %s = %d, want 403", path, w.Code)
		}
	}

	// 2. Personal-only server filters out work scope and masks project IDs in logs.
	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, nil))
	personalSrv, err := server.NewWithOptions(auth, "test", testStaticFS(), logger, server.Options{
		Store:               store,
		EnablePersonalReads: true,
		EnableWorkReads:     false,
	})
	if err != nil {
		t.Fatal(err)
	}

	w := doReq(personalSrv, http.MethodGet, "/api/v1/projects")
	if w.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/projects = %d: %s", w.Code, w.Body.String())
	}
	var listResp struct {
		Projects []project.Project `json:"projects"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &listResp); err != nil {
		t.Fatal(err)
	}
	if len(listResp.Projects) != 1 || listResp.Projects[0].ID != pProj.ID {
		t.Fatalf("expected only personal project, got %+v", listResp.Projects)
	}

	if w := doReq(personalSrv, http.MethodGet, "/api/v1/projects?scope=work"); w.Code != http.StatusForbidden {
		t.Fatalf("GET /api/v1/projects?scope=work = %d, want 403", w.Code)
	}
	if w := doReq(personalSrv, http.MethodGet, "/api/v1/projects?scope=personal&scope=work"); w.Code != http.StatusBadRequest {
		t.Fatalf("GET /api/v1/projects multi-scope = %d, want 400", w.Code)
	}
	if w := doReq(personalSrv, http.MethodGet, "/api/v1/projects/"+pProj.ID); w.Code != http.StatusOK {
		t.Fatalf("GET personal project by ID = %d", w.Code)
	}
	if w := doReq(personalSrv, http.MethodGet, "/api/v1/projects/"+wProj.ID); w.Code != http.StatusNotFound {
		t.Fatalf("GET work project by ID when disabled = %d, want 404", w.Code)
	}

	cfgW := doReq(personalSrv, http.MethodGet, "/api/v1/config-roots")
	if cfgW.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/config-roots = %d", cfgW.Code)
	}
	var cfgResp struct {
		ConfigRoots []project.ConfigRoot `json:"config_roots"`
	}
	if err := json.Unmarshal(cfgW.Body.Bytes(), &cfgResp); err != nil {
		t.Fatal(err)
	}
	if len(cfgResp.ConfigRoots) != 1 || cfgResp.ConfigRoots[0].ID != pCfg.ID {
		t.Fatalf("expected only personal config root, got %+v", cfgResp.ConfigRoots)
	}

	// POST registration routes remain disallowed (405).
	if w := doReq(personalSrv, http.MethodPost, "/api/v1/projects"); w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST /api/v1/projects = %d, want 405", w.Code)
	}
	if w := doReq(personalSrv, http.MethodPost, "/api/v1/config-roots"); w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST /api/v1/config-roots = %d, want 405", w.Code)
	}

	// Logs must use fixed route template and never leak the project ID.
	logs := logBuf.String()
	if !strings.Contains(logs, `"/api/v1/projects/{id}"`) {
		t.Fatalf("expected fixed-cardinality route in logs, got %s", logs)
	}
	if strings.Contains(logs, pProj.ID) || strings.Contains(logs, wProj.ID) {
		t.Fatalf("project ID leaked into logs: %s", logs)
	}

	// Health reports enabled_read_scopes.
	hw := doReq(personalSrv, http.MethodGet, "/api/v1/health")
	if hw.Code != http.StatusOK || !strings.Contains(hw.Body.String(), `"enabled_read_scopes":["personal"]`) {
		t.Fatalf("expected enabled_read_scopes in /api/v1/health, got %d %s", hw.Code, hw.Body.String())
	}

	// Opted-in reads on fresh non-existent stateDir must not create directories/locks.
	freshState := filepath.Join(base, "fresh-http-state")
	freshStore, err := project.NewStore(freshState)
	if err != nil {
		t.Fatal(err)
	}
	freshSrv, err := server.NewWithOptions(auth, "test", testStaticFS(), nil, server.Options{
		Store:               freshStore,
		EnablePersonalReads: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	fw := doReq(freshSrv, http.MethodGet, "/api/v1/projects")
	if fw.Code != http.StatusOK || !strings.Contains(fw.Body.String(), `"projects":[]`) {
		t.Fatalf("fresh GET /api/v1/projects = %d %s", fw.Code, fw.Body.String())
	}
	if _, err := os.Stat(freshState); !os.IsNotExist(err) {
		t.Fatalf("HTTP GET created stateDir on disk: stat err=%v", err)
	}

	// Misplaced work record in personal store returns 500 rather than leaking via personal-only HTTP.
	if err := os.WriteFile(
		filepath.Join(base, "state", "personal", "registry", "projects.json"),
		[]byte(`{"schema_version":1,"projects":[{"schema_version":1,"id":"proj_0123456789abcdef","scope":"work"}]}`),
		0o600,
	); err != nil {
		t.Fatal(err)
	}
	mw := doReq(personalSrv, http.MethodGet, "/api/v1/projects")
	if mw.Code != http.StatusInternalServerError {
		t.Fatalf("misplaced work record GET = %d, want 500", mw.Code)
	}
}

func TestGatedHandoffAndCheckpointHTTPFlow(t *testing.T) {
	base := t.TempDir()
	store, err := project.NewStore(filepath.Join(base, "state"))
	if err != nil {
		t.Fatal(err)
	}
	wRepo := initTestRepoForServer(t, filepath.Join(base, "w-repo"))
	pRepo := initTestRepoForServer(t, filepath.Join(base, "p-repo"))

	pProj, err := store.AddProject(project.AddProjectInput{
		Scope:         project.ScopePersonal,
		Name:          "p-app",
		RepoPath:      pRepo,
		AllowedAgents: []string{"codex-cli", "kiro-cli"},
	})
	if err != nil {
		t.Fatal(err)
	}
	wProj, err := store.AddProject(project.AddProjectInput{
		Scope:                 project.ScopeWork,
		Name:                  "w-app",
		RepoPath:              wRepo,
		AllowedAgents:         []string{"codex-cli", "kiro-cli"},
		DefaultClassification: "sensitive",
	})
	if err != nil {
		t.Fatal(err)
	}

	auth, _ := (security.Config{Port: 47821}).Validate()
	sendJSON := func(srv *server.Server, method, target, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, "http://"+auth.ExpectedHost+target, strings.NewReader(body))
		r.Host = auth.ExpectedHost
		r.Header.Set("Sec-Fetch-Site", "same-origin")
		r.Header.Set("X-AGW-Request", "1")
		if method == http.MethodPost || method == http.MethodPut {
			r.Header.Set("Origin", auth.CanonicalOrigin)
			r.Header.Set("Content-Type", "application/json")
		}
		w := httptest.NewRecorder()
		srv.Handler().ServeHTTP(w, r)
		return w
	}

	// 1. Default zero-login server rejects M3 endpoints with 403.
	defSrv, err := server.New(auth, "test", testStaticFS(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if w := sendJSON(defSrv, http.MethodGet, "/api/v1/handoffs", ""); w.Code != http.StatusForbidden {
		t.Fatalf("default GET /api/v1/handoffs = %d, want 403", w.Code)
	}
	if w := sendJSON(defSrv, http.MethodPost, "/api/v1/checkpoints", `{"project_id":"`+wProj.ID+`","task_ref":"T-1"}`); w.Code != http.StatusForbidden {
		t.Fatalf("default POST /api/v1/checkpoints = %d, want 403", w.Code)
	}

	// 2. Personal-only server blocks operations targeting work projects.
	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, nil))
	pSrv, err := server.NewWithOptions(auth, "test", testStaticFS(), logger, server.Options{
		Store:               store,
		EnablePersonalReads: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if w := sendJSON(pSrv, http.MethodPost, "/api/v1/checkpoints", `{"project_id":"`+wProj.ID+`","task_ref":"T-1"}`); w.Code != http.StatusNotFound {
		t.Fatalf("personal-only POST checkpoint for work project = %d, want 404", w.Code)
	}

	// 3. Personal checkpoint -> notes update (with 409 on stale) -> preview -> recover -> list handoffs.
	cw := sendJSON(pSrv, http.MethodPost, "/api/v1/checkpoints", `{"project_id":"`+pProj.ID+`","task_ref":"T-HTTP"}`)
	if cw.Code != http.StatusCreated {
		t.Fatalf("POST /api/v1/checkpoints = %d: %s", cw.Code, cw.Body.String())
	}
	var chkResp struct {
		Checkpoint handoff.Checkpoint `json:"checkpoint"`
	}
	if err := json.Unmarshal(cw.Body.Bytes(), &chkResp); err != nil {
		t.Fatal(err)
	}

	notesBody := `{"expected_notes_revision":0,"advisory_notes":{"objective":"HTTP notes","requirements":{"list_state":"confirmed_empty"},"acceptance_criteria":{"list_state":"confirmed_empty"},"constraints":{"list_state":"unknown"}}}`
	nw := sendJSON(pSrv, http.MethodPut, "/api/v1/checkpoints/"+chkResp.Checkpoint.ID+"/notes", notesBody)
	if nw.Code != http.StatusOK {
		t.Fatalf("PUT notes = %d: %s", nw.Code, nw.Body.String())
	}
	if staleW := sendJSON(pSrv, http.MethodPut, "/api/v1/checkpoints/"+chkResp.Checkpoint.ID+"/notes", notesBody); staleW.Code != http.StatusConflict {
		t.Fatalf("stale PUT notes = %d, want 409", staleW.Code)
	}

	pw := sendJSON(pSrv, http.MethodPost, "/api/v1/handoffs/preview", `{"project_id":"`+pProj.ID+`","task_ref":"T-HTTP","source_agent":"codex-cli","target_agent":"kiro-cli"}`)
	if pw.Code != http.StatusCreated {
		t.Fatalf("POST preview = %d: %s", pw.Code, pw.Body.String())
	}
	var prevResp struct {
		Handoff         handoff.Handoff `json:"handoff"`
		RedactionReport struct {
			ID          string `json:"id"`
			ScanOutcome string `json:"scan_outcome"`
		} `json:"redaction_report"`
	}
	if err := json.Unmarshal(pw.Body.Bytes(), &prevResp); err != nil {
		t.Fatal(err)
	}
	if prevResp.RedactionReport.ID == "" || prevResp.RedactionReport.ScanOutcome != "passed" {
		t.Fatalf("expected redaction_report from preview, got %+v", prevResp.RedactionReport)
	}
	if expW := sendJSON(pSrv, http.MethodPost, "/api/v1/handoffs/export", `{}`); expW.Code != http.StatusNotFound {
		t.Fatalf("POST /api/v1/handoffs/export = %d, want 404 (CLI-only)", expW.Code)
	}
	rw := sendJSON(pSrv, http.MethodPost, "/api/v1/handoffs/recover", `{"project_id":"`+pProj.ID+`","task_ref":"T-REC","source_agent":"codex-cli","target_agent":"kiro-cli"}`)
	if rw.Code != http.StatusCreated {
		t.Fatalf("POST recover = %d: %s", rw.Code, rw.Body.String())
	}

	lw := sendJSON(pSrv, http.MethodGet, "/api/v1/handoffs?project_id="+pProj.ID, "")
	if lw.Code != http.StatusOK {
		t.Fatalf("GET handoffs = %d", lw.Code)
	}
	var listResp struct {
		Handoffs []handoff.Handoff `json:"handoffs"`
	}
	if err := json.Unmarshal(lw.Body.Bytes(), &listResp); err != nil {
		t.Fatal(err)
	}
	if len(listResp.Handoffs) != 2 {
		t.Fatalf("expected 2 handoffs, got %d", len(listResp.Handoffs))
	}

	logs := logBuf.String()
	if !strings.Contains(logs, `"/api/v1/checkpoints/{id}/notes"`) || strings.Contains(logs, chkResp.Checkpoint.ID) {
		t.Fatalf("unsafe log output: %s", logs)
	}
}

func TestGatedConfigStudioReadAndExclusionAPIs(t *testing.T) {
	base := t.TempDir()
	store, err := project.NewStore(filepath.Join(base, "state"))
	if err != nil {
		t.Fatal(err)
	}
	cfgDir := filepath.Join(base, "cfg-root")
	if err := os.MkdirAll(filepath.Join(cfgDir, "agents"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cfgDir, "agents", "ok.md"), []byte("hello config\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cfgDir, ".env"), []byte("SECRET=1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := store.AddConfigRoot(project.AddConfigRootInput{
		Scope:        project.ScopePersonal,
		Tool:         "kiro-cli",
		Surface:      project.SurfaceWSLCLI,
		Path:         cfgDir,
		IncludeGlobs: []string{"**"},
	})
	if err != nil {
		t.Fatal(err)
	}

	auth, _ := (security.Config{Port: 47821}).Validate()
	srv, err := server.NewWithOptions(auth, "test", testStaticFS(), nil, server.Options{
		Store:               store,
		EnablePersonalReads: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	get := func(target string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodGet, "http://"+auth.ExpectedHost+target, nil)
		r.Host = auth.ExpectedHost
		r.Header.Set("Sec-Fetch-Site", "same-origin")
		r.Header.Set(security.RequestHeader, security.RequestHeaderValue)
		w := httptest.NewRecorder()
		srv.Handler().ServeHTTP(w, r)
		return w
	}

	if w := get("/api/v1/config-roots/" + cfg.ID + "/files"); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "agents/ok.md") {
		t.Fatalf("GET files = %d: %s", w.Code, w.Body.String())
	}
	if w := get("/api/v1/config-roots/" + cfg.ID + "/files?file_id=agents/ok.md"); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "hello config") {
		t.Fatalf("GET file = %d: %s", w.Code, w.Body.String())
	}
	if w := get("/api/v1/config-roots/" + cfg.ID + "/files?file_id=.env"); w.Code != http.StatusForbidden {
		t.Fatalf("GET excluded .env = %d, want 403", w.Code)
	}
	if w := get("/api/v1/config-roots/" + cfg.ID + "/files?file_id=../secret"); w.Code != http.StatusForbidden {
		t.Fatalf("GET traversal = %d, want 403", w.Code)
	}
	if w := get("/api/v1/config-roots/" + cfg.ID + "/diff?file_id=agents/ok.md"); w.Code != http.StatusOK {
		t.Fatalf("GET diff = %d: %s", w.Code, w.Body.String())
	}
}

func TestConfigStudioServerGatesErrorsAndLogHygiene(t *testing.T) {
	base := t.TempDir()
	store, err := project.NewStore(filepath.Join(base, "state"))
	if err != nil {
		t.Fatal(err)
	}
	wDir := filepath.Join(base, "work-cfg")
	if err := os.MkdirAll(wDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wDir, "big.md"), []byte(strings.Repeat("x", 256<<10+1)), 0o644); err != nil {
		t.Fatal(err)
	}
	wCfg, err := store.AddConfigRoot(project.AddConfigRootInput{
		Scope: project.ScopeWork, Tool: "kiro-cli", Surface: project.SurfaceWSLCLI,
		Path: wDir, IncludeGlobs: []string{"*.md"},
	})
	if err != nil {
		t.Fatal(err)
	}

	auth, _ := (security.Config{Port: 47821}).Validate()
	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, nil))

	// Default server disables both scopes -> 403.
	defSrv, _ := server.NewWithOptions(auth, "test", testStaticFS(), logger, server.Options{Store: store})
	// Personal-only server returns 404 for work config root.
	pSrv, _ := server.NewWithOptions(auth, "test", testStaticFS(), logger, server.Options{Store: store, EnablePersonalReads: true})
	// Work-enabled server covers 400/413/409/log-masking.
	wSrv, _ := server.NewWithOptions(auth, "test", testStaticFS(), logger, server.Options{Store: store, EnableWorkReads: true})

	call := func(s *server.Server, target string) int {
		r := httptest.NewRequest(http.MethodGet, "http://"+auth.ExpectedHost+target, nil)
		r.Host = auth.ExpectedHost
		r.Header.Set("Sec-Fetch-Site", "same-origin")
		r.Header.Set(security.RequestHeader, security.RequestHeaderValue)
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, r)
		return w.Code
	}

	if code := call(defSrv, "/api/v1/config-roots/"+wCfg.ID+"/files"); code != http.StatusForbidden {
		t.Fatalf("default server files = %d, want 403", code)
	}
	if code := call(pSrv, "/api/v1/config-roots/"+wCfg.ID+"/files"); code != http.StatusNotFound {
		t.Fatalf("personal server work cfg = %d, want 404", code)
	}
	if code := call(wSrv, "/api/v1/config-roots/"+wCfg.ID+"/files?file_id="); code != http.StatusBadRequest {
		t.Fatalf("empty file_id = %d, want 400", code)
	}
	if code := call(wSrv, "/api/v1/config-roots/"+wCfg.ID+"/files?file_id=a&file_id=b"); code != http.StatusBadRequest {
		t.Fatalf("duplicate file_id = %d, want 400", code)
	}
	if code := call(wSrv, "/api/v1/config-roots/"+wCfg.ID+"/diff"); code != http.StatusBadRequest {
		t.Fatalf("missing diff file_id = %d, want 400", code)
	}
	if code := call(wSrv, "/api/v1/config-roots/"+wCfg.ID+"/files?file_id=big.md"); code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversize file = %d, want 413", code)
	}

	logs := logBuf.String()
	if strings.Contains(logs, wCfg.ID) || strings.Contains(logs, "big.md") || !strings.Contains(logs, "/api/v1/config-roots/{id}/files") {
		t.Fatalf("unsafe config-studio log output: %s", logs)
	}
}

func TestConfigStudioMalformedQueryRejected(t *testing.T) {
	base := t.TempDir()
	store, err := project.NewStore(filepath.Join(base, "state"))
	if err != nil {
		t.Fatal(err)
	}
	cfgDir := filepath.Join(base, "mal-cfg")
	if err := os.MkdirAll(cfgDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cfgDir, "ok.md"), []byte("ok\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err := store.AddConfigRoot(project.AddConfigRootInput{
		Scope: project.ScopePersonal, Tool: "kiro-cli", Surface: project.SurfaceWSLCLI,
		Path: cfgDir, IncludeGlobs: []string{"*.md"},
	})
	if err != nil {
		t.Fatal(err)
	}
	auth, _ := (security.Config{Port: 47821}).Validate()
	srv, err := server.NewWithOptions(auth, "test", testStaticFS(), nil, server.Options{
		Store: store, EnablePersonalReads: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	for _, target := range []string{
		"/api/v1/config-roots/" + cfg.ID + "/files?file_id=%ZZ",
		"/api/v1/config-roots/" + cfg.ID + "/files?file_id=ok.md&bad=%ZZ",
		"/api/v1/config-roots/" + cfg.ID + "/diff?file_id=%ZZ",
	} {
		r := httptest.NewRequest(http.MethodGet, "http://"+auth.ExpectedHost+target, nil)
		r.Host = auth.ExpectedHost
		r.Header.Set("Sec-Fetch-Site", "same-origin")
		r.Header.Set(security.RequestHeader, security.RequestHeaderValue)
		w := httptest.NewRecorder()
		srv.Handler().ServeHTTP(w, r)
		if w.Code != http.StatusBadRequest {
			t.Fatalf("GET %s = %d, want 400", target, w.Code)
		}
	}
}

func TestConfigStudioSnapshotsHTTPFlow(t *testing.T) {
	base := t.TempDir()
	store, err := project.NewStore(filepath.Join(base, "state"))
	if err != nil {
		t.Fatal(err)
	}
	rootDir := filepath.Join(base, "kiro")
	if err := os.MkdirAll(filepath.Join(rootDir, "agents"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rootDir, "agents", "rule.md"), []byte("# rule\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err := store.AddConfigRoot(project.AddConfigRootInput{
		Scope:        project.ScopePersonal,
		Tool:         "kiro-cli",
		Surface:      project.SurfaceWSLCLI,
		Path:         rootDir,
		IncludeGlobs: []string{"agents/**"},
	})
	if err != nil {
		t.Fatal(err)
	}

	auth, _ := (security.Config{Port: 47821}).Validate()
	// Default server with reads disabled denies snapshot access.
	closedSrv, err := server.NewWithOptions(auth, "test", nil, nil, server.Options{Store: store})
	if err != nil {
		t.Fatal(err)
	}
	rClosed := httptest.NewRequest(http.MethodGet, "http://"+auth.ExpectedHost+"/api/v1/config-roots/"+cfg.ID+"/snapshots", nil)
	rClosed.Host = auth.ExpectedHost
	rClosed.Header.Set("Sec-Fetch-Site", "same-origin")
	rClosed.Header.Set(security.RequestHeader, security.RequestHeaderValue)
	wClosed := httptest.NewRecorder()
	closedSrv.Handler().ServeHTTP(wClosed, rClosed)
	if wClosed.Code != http.StatusForbidden {
		t.Fatalf("expected 403 when personal reads disabled, got %d", wClosed.Code)
	}

	srv, err := server.NewWithOptions(auth, "test", nil, nil, server.Options{Store: store, EnablePersonalReads: true})
	if err != nil {
		t.Fatal(err)
	}

	// Unknown JSON field rejected strictly.
	rBad := httptest.NewRequest(http.MethodPost, "http://"+auth.ExpectedHost+"/api/v1/config-roots/"+cfg.ID+"/snapshots", strings.NewReader(`{"reason":"ok","extra":1}`))
	rBad.Host = auth.ExpectedHost
	rBad.Header.Set("Origin", auth.CanonicalOrigin)
	rBad.Header.Set("Sec-Fetch-Site", "same-origin")
	rBad.Header.Set("Content-Type", "application/json")
	rBad.Header.Set(security.RequestHeader, security.RequestHeaderValue)
	wBad := httptest.NewRecorder()
	srv.Handler().ServeHTTP(wBad, rBad)
	if wBad.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for unknown field, got %d", wBad.Code)
	}

	rPost := httptest.NewRequest(http.MethodPost, "http://"+auth.ExpectedHost+"/api/v1/config-roots/"+cfg.ID+"/snapshots", strings.NewReader(`{"reason":"http-snap"}`))
	rPost.Host = auth.ExpectedHost
	rPost.Header.Set("Origin", auth.CanonicalOrigin)
	rPost.Header.Set("Sec-Fetch-Site", "same-origin")
	rPost.Header.Set("Content-Type", "application/json")
	rPost.Header.Set(security.RequestHeader, security.RequestHeaderValue)
	wPost := httptest.NewRecorder()
	srv.Handler().ServeHTTP(wPost, rPost)
	if wPost.Code != http.StatusCreated {
		t.Fatalf("expected 201 for snapshot create, got %d (%s)", wPost.Code, wPost.Body.String())
	}

	rGet := httptest.NewRequest(http.MethodGet, "http://"+auth.ExpectedHost+"/api/v1/config-roots/"+cfg.ID+"/snapshots", nil)
	rGet.Host = auth.ExpectedHost
	rGet.Header.Set("Sec-Fetch-Site", "same-origin")
	rGet.Header.Set(security.RequestHeader, security.RequestHeaderValue)
	wGet := httptest.NewRecorder()
	srv.Handler().ServeHTTP(wGet, rGet)
	if wGet.Code != http.StatusOK || !strings.Contains(wGet.Body.String(), `"http-snap"`) {
		t.Fatalf("expected 200 with http-snap, got %d (%s)", wGet.Code, wGet.Body.String())
	}
}

func TestConfigStudioRestorePreviewHTTPFlowAndNoDirectRestoreRoute(t *testing.T) {
	base := t.TempDir()
	store, err := project.NewStore(filepath.Join(base, "state"))
	if err != nil {
		t.Fatal(err)
	}
	rootDir := filepath.Join(base, "kiro")
	if err := os.MkdirAll(filepath.Join(rootDir, "agents"), 0o755); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(rootDir, "agents", "rule.md")
	if err := os.WriteFile(target, []byte("v1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err := store.AddConfigRoot(project.AddConfigRootInput{
		Scope:        project.ScopePersonal,
		Tool:         "kiro-cli",
		Surface:      project.SurfaceWSLCLI,
		Path:         rootDir,
		IncludeGlobs: []string{"agents/**"},
	})
	if err != nil {
		t.Fatal(err)
	}

	auth, _ := (security.Config{Port: 47821}).Validate()
	srv, err := server.NewWithOptions(auth, "test", nil, nil, server.Options{Store: store, EnablePersonalReads: true})
	if err != nil {
		t.Fatal(err)
	}

	// Create snapshot v1 first.
	rSnap := httptest.NewRequest(http.MethodPost, "http://"+auth.ExpectedHost+"/api/v1/config-roots/"+cfg.ID+"/snapshots", strings.NewReader(`{"reason":"v1"}`))
	rSnap.Host = auth.ExpectedHost
	rSnap.Header.Set("Origin", auth.CanonicalOrigin)
	rSnap.Header.Set("Sec-Fetch-Site", "same-origin")
	rSnap.Header.Set("Content-Type", "application/json")
	rSnap.Header.Set(security.RequestHeader, security.RequestHeaderValue)
	wSnap := httptest.NewRecorder()
	srv.Handler().ServeHTTP(wSnap, rSnap)
	if wSnap.Code != http.StatusCreated {
		t.Fatalf("snapshot create = %d (%s)", wSnap.Code, wSnap.Body.String())
	}
	var snapResp struct {
		Snapshot struct {
			ID string `json:"id"`
		} `json:"snapshot"`
	}
	if err := json.Unmarshal(wSnap.Body.Bytes(), &snapResp); err != nil {
		t.Fatal(err)
	}

	// Modify file to v2, then request restore-preview over HTTP.
	if err := os.WriteFile(target, []byte("v2\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	rPrev := httptest.NewRequest(http.MethodPost, "http://"+auth.ExpectedHost+"/api/v1/config-roots/"+cfg.ID+"/restore-preview",
		strings.NewReader(`{"file_id":"agents/rule.md","source_store":"private_configs_git","snapshot_id":"`+snapResp.Snapshot.ID+`"}`))
	rPrev.Host = auth.ExpectedHost
	rPrev.Header.Set("Origin", auth.CanonicalOrigin)
	rPrev.Header.Set("Sec-Fetch-Site", "same-origin")
	rPrev.Header.Set("Content-Type", "application/json")
	rPrev.Header.Set(security.RequestHeader, security.RequestHeaderValue)
	wPrev := httptest.NewRecorder()
	srv.Handler().ServeHTTP(wPrev, rPrev)
	if wPrev.Code != http.StatusCreated || !strings.Contains(wPrev.Body.String(), `"rst_`) {
		t.Fatalf("restore-preview = %d (%s)", wPrev.Code, wPrev.Body.String())
	}

	// Direct /restore HTTP endpoint must not exist (CLI-only).
	rExec := httptest.NewRequest(http.MethodPost, "http://"+auth.ExpectedHost+"/api/v1/config-roots/"+cfg.ID+"/restore", strings.NewReader(`{}`))
	rExec.Host = auth.ExpectedHost
	rExec.Header.Set("Origin", auth.CanonicalOrigin)
	rExec.Header.Set("Sec-Fetch-Site", "same-origin")
	rExec.Header.Set("Content-Type", "application/json")
	rExec.Header.Set(security.RequestHeader, security.RequestHeaderValue)
	wExec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(wExec, rExec)
	if wExec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 on direct HTTP restore, got %d", wExec.Code)
	}
}

func TestConfigStudioRestorePreviewHTTPErrorMapping(t *testing.T) {
	base := t.TempDir()
	store, err := project.NewStore(filepath.Join(base, "state"))
	if err != nil {
		t.Fatal(err)
	}
	rootDir := filepath.Join(base, "kiro")
	if err := os.MkdirAll(filepath.Join(rootDir, "agents"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rootDir, "agents", "rule.md"), []byte("v1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err := store.AddConfigRoot(project.AddConfigRootInput{
		Scope:        project.ScopePersonal,
		Tool:         "kiro-cli",
		Surface:      project.SurfaceWSLCLI,
		Path:         rootDir,
		IncludeGlobs: []string{"agents/**"},
	})
	if err != nil {
		t.Fatal(err)
	}
	auth, _ := (security.Config{Port: 47821}).Validate()
	srv, err := server.NewWithOptions(auth, "test", nil, nil, server.Options{Store: store, EnablePersonalReads: true})
	if err != nil {
		t.Fatal(err)
	}
	send := func(method, body string) int {
		r := httptest.NewRequest(method, "http://"+auth.ExpectedHost+"/api/v1/config-roots/"+cfg.ID+"/restore-preview", strings.NewReader(body))
		r.Host = auth.ExpectedHost
		r.Header.Set("Origin", auth.CanonicalOrigin)
		r.Header.Set("Sec-Fetch-Site", "same-origin")
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set(security.RequestHeader, security.RequestHeaderValue)
		w := httptest.NewRecorder()
		srv.Handler().ServeHTTP(w, r)
		return w.Code
	}
	if code := send(http.MethodGet, ""); code != http.StatusMethodNotAllowed {
		t.Fatalf("GET restore-preview = %d, want 405", code)
	}
	if code := send(http.MethodPost, `{"file_id":"agents/rule.md","source_store":"private_configs_git","snapshot_id":"bad"}`); code != http.StatusBadRequest {
		t.Fatalf("invalid snapshot_id = %d, want 400", code)
	}
	if code := send(http.MethodPost, `{"file_id":"agents/rule.md","source_store":"private_configs_git","snapshot_id":"snap_0123456789abcdef"}`); code != http.StatusNotFound {
		t.Fatalf("unknown snapshot_id = %d, want 404", code)
	}

	closedSrv, err := server.NewWithOptions(auth, "test", nil, nil, server.Options{Store: store})
	if err != nil {
		t.Fatal(err)
	}
	rClosed := httptest.NewRequest(http.MethodPost, "http://"+auth.ExpectedHost+"/api/v1/config-roots/"+cfg.ID+"/restore-preview",
		strings.NewReader(`{"file_id":"agents/rule.md","source_store":"private_configs_git","snapshot_id":"snap_0123456789abcdef"}`))
	rClosed.Host = auth.ExpectedHost
	rClosed.Header.Set("Origin", auth.CanonicalOrigin)
	rClosed.Header.Set("Sec-Fetch-Site", "same-origin")
	rClosed.Header.Set("Content-Type", "application/json")
	rClosed.Header.Set(security.RequestHeader, security.RequestHeaderValue)
	wClosed := httptest.NewRecorder()
	closedSrv.Handler().ServeHTTP(wClosed, rClosed)
	if wClosed.Code != http.StatusForbidden {
		t.Fatalf("disabled personal reads = %d, want 403", wClosed.Code)
	}
}

func TestSingleRouteTableParityAndSafeLogging(t *testing.T) {
	base := t.TempDir()
	store, err := project.NewStore(filepath.Join(base, "state"))
	if err != nil {
		t.Fatal(err)
	}
	cfgDir := filepath.Join(base, "cfg")
	if err := os.MkdirAll(filepath.Join(cfgDir, "agents"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cfgDir, "agents", "rule.md"), []byte("hello\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err := store.AddConfigRoot(project.AddConfigRootInput{
		Scope: project.ScopePersonal, Tool: "kiro-cli", Surface: project.SurfaceWSLCLI,
		Path: cfgDir, IncludeGlobs: []string{"agents/**"},
	})
	if err != nil {
		t.Fatal(err)
	}

	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, nil))
	auth, _ := (security.Config{Port: 47821}).Validate()
	srv, err := server.NewWithOptions(auth, "test", testStaticFS(), logger, server.Options{
		Store:               store,
		EnablePersonalReads: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	reqWith := func(method, target string, secHeaders bool) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, "http://"+auth.ExpectedHost+target, nil)
		r.Host = auth.ExpectedHost
		if secHeaders {
			r.Header.Set("Sec-Fetch-Site", "same-origin")
			r.Header.Set(security.RequestHeader, security.RequestHeaderValue)
		}
		w := httptest.NewRecorder()
		srv.Handler().ServeHTTP(w, r)
		return w
	}

	// HEAD on allowlisted read routes succeeds without body.
	for _, target := range []string{"/api/v1/health", "/api/v1/projects", "/api/v1/config-roots", "/api/v1/config-roots/" + cfg.ID + "/files", "/api/v1/handoffs"} {
		w := reqWith(http.MethodHead, target, true)
		if w.Code != http.StatusOK || w.Body.Len() != 0 {
			t.Fatalf("HEAD %s = (%d, %d bytes), want (200, 0 bytes)", target, w.Code, w.Body.Len())
		}
	}

	// OPTIONS preflight is 403 with zero CORS headers.
	wOpt := reqWith(http.MethodOptions, "/api/v1/config-roots/"+cfg.ID+"/files", false)
	if wOpt.Code != http.StatusForbidden || wOpt.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Fatalf("OPTIONS status=%d allow=%q, want 403 & empty CORS", wOpt.Code, wOpt.Header().Get("Access-Control-Allow-Origin"))
	}

	// 405 sets no Allow header; 404 rejects invalid IDs and unlisted/non-canonical paths with no 301 redirect.
	w405 := reqWith(http.MethodPost, "/api/v1/projects", true)
	if w405.Code != http.StatusMethodNotAllowed || w405.Header().Get("Allow") != "" {
		t.Fatalf("POST /api/v1/projects = (%d, Allow=%q), want (405, empty)", w405.Code, w405.Header().Get("Allow"))
	}
	for _, bad := range []string{
		"/api/v1/projects/bad-id",
		"/api/v1/projects/",
		"/api/v1//projects",
		"/api/v1/config-roots/bad-cfg/files",
		"/api/v1/config-roots/" + cfg.ID + "/unknown",
		"/api/v1/validators",
		"/api/v1/validators/run",
	} {
		w404 := reqWith(http.MethodGet, bad, true)
		if w404.Code != http.StatusNotFound {
			t.Fatalf("GET %s = %d, want 404 (must not 301 redirect)", bad, w404.Code)
		}
	}
	w404Post := reqWith(http.MethodPost, "/api/v1/validators/run", true)
	if w404Post.Code != http.StatusNotFound {
		t.Fatalf("POST /api/v1/validators/run = %d, want 404 (CLI-only)", w404Post.Code)
	}

	logs := logBuf.String()
	if !strings.Contains(logs, `"/api/v1/config-roots/{id}/files"`) || strings.Contains(logs, cfg.ID) || strings.Contains(logs, "bad-cfg") {
		t.Fatalf("unsafe log label output: %s", logs)
	}
}
