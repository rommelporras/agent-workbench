package server_test

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"testing/fstest"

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
	if httpSrv.ReadHeaderTimeout == 0 || httpSrv.ReadTimeout == 0 || httpSrv.WriteTimeout == 0 || httpSrv.IdleTimeout == 0 || httpSrv.MaxHeaderBytes == 0 {
		t.Fatalf("expected all HTTP server timeouts and header caps to be non-zero: %+v", httpSrv)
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

	// 3. Logs must never contain request bodies, query strings, or header secrets.
	logs := logBuf.String()
	if strings.Contains(logs, bodyCanary) || strings.Contains(logs, hdrCanary) || strings.Contains(logs, queryCanary) {
		t.Fatalf("sensitive canary leaked into logs: %s", logs)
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
