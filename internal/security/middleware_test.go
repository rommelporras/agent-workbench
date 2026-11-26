package security_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/agent-workbench/agent-workbench/internal/handoff"
	"github.com/agent-workbench/agent-workbench/internal/project"
	"github.com/agent-workbench/agent-workbench/internal/security"
)

func TestConfigValidate(t *testing.T) {
	tests := []struct {
		name       string
		port       int
		wantErr    bool
		wantListen string
		wantHost   string
		wantOrigin string
	}{
		{name: "zero port", port: 0, wantErr: true},
		{name: "negative port", port: -1, wantErr: true},
		{name: "too large port", port: 65536, wantErr: true},
		{name: "port 80 unsupported", port: 80, wantErr: true},
		{
			name:       "default port",
			port:       security.DefaultPort,
			wantListen: "127.0.0.1:47821",
			wantHost:   "localhost:47821",
			wantOrigin: "http://localhost:47821",
		},
		{
			name:       "custom port",
			port:       51234,
			wantListen: "127.0.0.1:51234",
			wantHost:   "localhost:51234",
			wantOrigin: "http://localhost:51234",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			auth, err := (security.Config{Port: tc.port}).Validate()
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error for port %d, got nil", tc.port)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if auth.ListenAddr != tc.wantListen || auth.ExpectedHost != tc.wantHost || auth.CanonicalOrigin != tc.wantOrigin {
				t.Fatalf("unexpected derived authority: got %+v, want listen=%q host=%q origin=%q",
					auth, tc.wantListen, tc.wantHost, tc.wantOrigin)
			}
		})
	}
}

func TestWrapBrowserIsolationMatrix(t *testing.T) {
	auth, err := (security.Config{Port: security.DefaultPort}).Validate()
	if err != nil {
		t.Fatal(err)
	}

	var mutations atomic.Int64
	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/smoke" && r.Method == http.MethodPost {
			mutations.Add(1)
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})

	apiRoutes := []security.RouteSpec{
		{Template: "/api/v1/health", Methods: []string{http.MethodGet, http.MethodHead}},
		{Template: "/api/v1/smoke", Methods: []string{http.MethodPost}},
	}
	handler := security.Wrap(auth, apiRoutes, inner)

	t.Run("shell headers and CSP", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "http://localhost:47821/", nil)
		req.Host = auth.ExpectedHost
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d", rec.Code)
		}
		csp := rec.Header().Get("Content-Security-Policy")
		if !strings.Contains(csp, "frame-ancestors 'none'") || !strings.Contains(csp, "default-src 'self'") {
			t.Fatalf("unexpected CSP: %q", csp)
		}
		if rec.Header().Get("X-Frame-Options") != "DENY" {
			t.Fatalf("expected X-Frame-Options DENY, got %q", rec.Header().Get("X-Frame-Options"))
		}
		if rec.Header().Get("Access-Control-Allow-Origin") != "" {
			t.Fatalf("expected zero CORS headers")
		}
	})

	t.Run("valid API read and mutation", func(t *testing.T) {
		getReq := httptest.NewRequest(http.MethodGet, "http://localhost:47821/api/v1/health", nil)
		getReq.Host = auth.ExpectedHost
		getReq.Header.Set("Sec-Fetch-Site", "same-origin")
		getReq.Header.Set(security.RequestHeader, security.RequestHeaderValue)
		getRec := httptest.NewRecorder()
		handler.ServeHTTP(getRec, getReq)
		if getRec.Code != http.StatusOK || getRec.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("unexpected GET response: code=%d cache=%q", getRec.Code, getRec.Header().Get("Cache-Control"))
		}

		postReq := httptest.NewRequest(http.MethodPost, "http://localhost:47821/api/v1/smoke", strings.NewReader(`{"message":"hi"}`))
		postReq.Host = auth.ExpectedHost
		postReq.Header.Set("Origin", auth.CanonicalOrigin)
		postReq.Header.Set("Sec-Fetch-Site", "same-origin")
		postReq.Header.Set("Content-Type", "application/json")
		postReq.Header.Set(security.RequestHeader, security.RequestHeaderValue)
		postRec := httptest.NewRecorder()
		handler.ServeHTTP(postRec, postReq)
		if postRec.Code != http.StatusOK || mutations.Load() != 1 {
			t.Fatalf("unexpected POST response: code=%d mutations=%d", postRec.Code, mutations.Load())
		}
	})

	// All denial cases below must NOT increment mutations.
	beforeDenials := mutations.Load()
	denials := []struct {
		name       string
		method     string
		target     string
		host       string
		headers    map[string][]string
		wantStatus int
	}{
		{
			name:       "wrong host DNS rebinding on root",
			method:     http.MethodGet,
			target:     "/",
			host:       "evil.test:47821",
			wantStatus: http.StatusForbidden,
		},
		{
			name:       "wrong port Host on healthz",
			method:     http.MethodGet,
			target:     "/healthz",
			host:       "localhost:9999",
			wantStatus: http.StatusForbidden,
		},
		{
			name:       "IP literal Host rejected",
			method:     http.MethodGet,
			target:     "/api/v1/health",
			host:       "127.0.0.1:47821",
			headers:    map[string][]string{"Sec-Fetch-Site": {"same-origin"}, "X-AGW-Request": {"1"}},
			wantStatus: http.StatusForbidden,
		},
		{
			name:   "forwarded host ignored when Host wrong",
			method: http.MethodGet,
			target: "/api/v1/health",
			host:   "evil.test:47821",
			headers: map[string][]string{
				"X-Forwarded-Host": {auth.ExpectedHost},
				"Forwarded":        {"host=" + auth.ExpectedHost},
				"Sec-Fetch-Site":   {"same-origin"},
				"X-AGW-Request":    {"1"},
			},
			wantStatus: http.StatusForbidden,
		},
		{
			name:       "OPTIONS preflight on API path rejected",
			method:     http.MethodOptions,
			target:     "/api/v1/smoke",
			host:       auth.ExpectedHost,
			headers:    map[string][]string{"Origin": {auth.CanonicalOrigin}},
			wantStatus: http.StatusForbidden,
		},
		{
			name:       "same-site different port Sec-Fetch-Site rejected on GET",
			method:     http.MethodGet,
			target:     "/api/v1/health",
			host:       auth.ExpectedHost,
			headers:    map[string][]string{"Sec-Fetch-Site": {"same-site"}, "X-AGW-Request": {"1"}},
			wantStatus: http.StatusForbidden,
		},
		{
			name:       "cross-site Sec-Fetch-Site rejected on GET",
			method:     http.MethodGet,
			target:     "/api/v1/health",
			host:       auth.ExpectedHost,
			headers:    map[string][]string{"Sec-Fetch-Site": {"cross-site"}, "X-AGW-Request": {"1"}},
			wantStatus: http.StatusForbidden,
		},
		{
			name:       "none Sec-Fetch-Site rejected on GET",
			method:     http.MethodGet,
			target:     "/api/v1/health",
			host:       auth.ExpectedHost,
			headers:    map[string][]string{"Sec-Fetch-Site": {"none"}, "X-AGW-Request": {"1"}},
			wantStatus: http.StatusForbidden,
		},
		{
			name:       "missing X-AGW-Request rejected on GET",
			method:     http.MethodGet,
			target:     "/api/v1/health",
			host:       auth.ExpectedHost,
			headers:    map[string][]string{"Sec-Fetch-Site": {"same-origin"}},
			wantStatus: http.StatusForbidden,
		},
		{
			name:       "duplicate X-AGW-Request rejected on GET",
			method:     http.MethodGet,
			target:     "/api/v1/health",
			host:       auth.ExpectedHost,
			headers:    map[string][]string{"Sec-Fetch-Site": {"same-origin"}, "X-AGW-Request": {"1", "1"}},
			wantStatus: http.StatusForbidden,
		},
		{
			name:       "ambiguous duplicate Sec-Fetch-Site rejected",
			method:     http.MethodGet,
			target:     "/api/v1/health",
			host:       auth.ExpectedHost,
			headers:    map[string][]string{"Sec-Fetch-Site": {"same-origin", "cross-site"}, "X-AGW-Request": {"1"}},
			wantStatus: http.StatusForbidden,
		},
		{
			name:   "missing Origin rejected on POST",
			method: http.MethodPost,
			target: "/api/v1/smoke",
			host:   auth.ExpectedHost,
			headers: map[string][]string{
				"Sec-Fetch-Site": {"same-origin"},
				"X-AGW-Request":  {"1"},
				"Content-Type":   {"application/json"},
			},
			wantStatus: http.StatusForbidden,
		},
		{
			name:   "duplicate Origin rejected on POST",
			method: http.MethodPost,
			target: "/api/v1/smoke",
			host:   auth.ExpectedHost,
			headers: map[string][]string{
				"Origin":         {auth.CanonicalOrigin, auth.CanonicalOrigin},
				"Sec-Fetch-Site": {"same-origin"},
				"X-AGW-Request":  {"1"},
				"Content-Type":   {"application/json"},
			},
			wantStatus: http.StatusForbidden,
		},
		{
			name:   "null Origin rejected on POST",
			method: http.MethodPost,
			target: "/api/v1/smoke",
			host:   auth.ExpectedHost,
			headers: map[string][]string{
				"Origin":         {"null"},
				"Sec-Fetch-Site": {"same-origin"},
				"X-AGW-Request":  {"1"},
				"Content-Type":   {"application/json"},
			},
			wantStatus: http.StatusForbidden,
		},
		{
			name:   "foreign port Origin rejected on POST",
			method: http.MethodPost,
			target: "/api/v1/smoke",
			host:   auth.ExpectedHost,
			headers: map[string][]string{
				"Origin":         {"http://localhost:9999"},
				"Sec-Fetch-Site": {"same-origin"},
				"X-AGW-Request":  {"1"},
				"Content-Type":   {"application/json"},
			},
			wantStatus: http.StatusForbidden,
		},
		{
			name:   "non-JSON Content-Type rejected on POST",
			method: http.MethodPost,
			target: "/api/v1/smoke",
			host:   auth.ExpectedHost,
			headers: map[string][]string{
				"Origin":         {auth.CanonicalOrigin},
				"Sec-Fetch-Site": {"same-origin"},
				"X-AGW-Request":  {"1"},
				"Content-Type":   {"text/plain"},
			},
			wantStatus: http.StatusUnsupportedMediaType,
		},
		{
			name:   "duplicate Content-Type rejected on POST",
			method: http.MethodPost,
			target: "/api/v1/smoke",
			host:   auth.ExpectedHost,
			headers: map[string][]string{
				"Origin":         {auth.CanonicalOrigin},
				"Sec-Fetch-Site": {"same-origin"},
				"X-AGW-Request":  {"1"},
				"Content-Type":   {"application/json", "application/json"},
			},
			wantStatus: http.StatusUnsupportedMediaType,
		},
		{
			name:       "non-canonical /assets/../api/v1/health rejected with 404 (no 307 redirect)",
			method:     http.MethodGet,
			target:     "/assets/../api/v1/health",
			host:       auth.ExpectedHost,
			headers:    map[string][]string{"Sec-Fetch-Site": {"same-origin"}, "X-AGW-Request": {"1"}},
			wantStatus: http.StatusNotFound,
		},
		{
			name:       "dotfile /assets/.gitkeep rejected with 404",
			method:     http.MethodGet,
			target:     "/assets/.gitkeep",
			host:       auth.ExpectedHost,
			wantStatus: http.StatusNotFound,
		},
		{
			name:       "index.html alias rejected with 404",
			method:     http.MethodGet,
			target:     "/index.html",
			host:       auth.ExpectedHost,
			wantStatus: http.StatusNotFound,
		},
		{
			name:       "escaped percent-encoded path rejected with 404",
			method:     http.MethodGet,
			target:     "/%68ealthz",
			host:       auth.ExpectedHost,
			wantStatus: http.StatusNotFound,
		},
		{
			name:       "unlisted API route returns 404",
			method:     http.MethodGet,
			target:     "/api/v1/projects",
			host:       auth.ExpectedHost,
			headers:    map[string][]string{"Sec-Fetch-Site": {"same-origin"}, "X-AGW-Request": {"1"}},
			wantStatus: http.StatusNotFound,
		},
		{
			name:       "unlisted shell route returns 404",
			method:     http.MethodGet,
			target:     "/arbitrary/path",
			host:       auth.ExpectedHost,
			wantStatus: http.StatusNotFound,
		},
		{
			name:       "wrong method on healthz returns 405",
			method:     http.MethodPost,
			target:     "/healthz",
			host:       auth.ExpectedHost,
			wantStatus: http.StatusMethodNotAllowed,
		},
		{
			name:       "wrong method on smoke returns 405",
			method:     http.MethodGet,
			target:     "/api/v1/smoke",
			host:       auth.ExpectedHost,
			headers:    map[string][]string{"Sec-Fetch-Site": {"same-origin"}, "X-AGW-Request": {"1"}},
			wantStatus: http.StatusMethodNotAllowed,
		},
	}

	for _, tc := range denials {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(tc.method, "http://"+auth.ExpectedHost+tc.target, nil)
			req.Host = tc.host
			for k, vals := range tc.headers {
				for _, v := range vals {
					req.Header.Add(k, v)
				}
			}
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)

			if rec.Code != tc.wantStatus {
				t.Fatalf("expected status %d, got %d (body=%s)", tc.wantStatus, rec.Code, rec.Body.String())
			}
			if rec.Header().Get("Access-Control-Allow-Origin") != "" {
				t.Fatalf("expected zero CORS headers on rejection")
			}
			if rec.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("expected Cache-Control: no-store on rejection, got %q", rec.Header().Get("Cache-Control"))
			}
		})
	}

	if mutations.Load() != beforeDenials {
		t.Fatalf("rejected requests mutated state: before=%d after=%d", beforeDenials, mutations.Load())
	}
}

func TestProjectRouteMatchingAndMethodEnforcement(t *testing.T) {
	auth, err := security.Config{Port: security.DefaultPort}.Validate()
	if err != nil {
		t.Fatalf("Validate: %v", err)
	}
	routes := []security.RouteSpec{
		{Template: "/api/v1/projects", Methods: []string{http.MethodGet, http.MethodHead}},
		{Template: "/api/v1/projects/{id}", Methods: []string{http.MethodGet, http.MethodHead}, ParamValidator: project.IsValidProjectID},
		{Template: "/api/v1/config-roots", Methods: []string{http.MethodGet, http.MethodHead}},
		{Template: "/api/v1/checkpoints/{id}/notes", Methods: []string{http.MethodPut}, ParamValidator: handoff.IsValidCheckpointID},
		{Template: "/api/v1/config-roots/{id}/files", Methods: []string{http.MethodGet, http.MethodHead}, ParamValidator: project.IsValidConfigRootID},
		{Template: "/api/v1/config-roots/{id}/diff", Methods: []string{http.MethodGet, http.MethodHead}, ParamValidator: project.IsValidConfigRootID},
		{Template: "/api/v1/config-roots/{id}/snapshots", Methods: []string{http.MethodGet, http.MethodHead, http.MethodPost}, ParamValidator: project.IsValidConfigRootID},
		{Template: "/api/v1/config-roots/{id}/restore-preview", Methods: []string{http.MethodPost}, ParamValidator: project.IsValidConfigRootID},
	}
	handler := security.Wrap(auth, routes, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	cases := []struct {
		name       string
		method     string
		target     string
		wantStatus int
	}{
		{"valid project id", http.MethodGet, "/api/v1/projects/proj_0123456789abcdef", http.StatusOK},
		{"literal template {id} rejected", http.MethodGet, "/api/v1/projects/{id}", http.StatusNotFound},
		{"invalid project id", http.MethodGet, "/api/v1/projects/bad-id", http.StatusNotFound},
		{"nested path under project id", http.MethodGet, "/api/v1/projects/proj_0123456789abcdef/extra", http.StatusNotFound},
		{"valid checkpoint notes id", http.MethodPut, "/api/v1/checkpoints/chk_0123456789abcdef/notes", http.StatusOK},
		{"literal template checkpoint {id} rejected", http.MethodPut, "/api/v1/checkpoints/{id}/notes", http.StatusNotFound},
		{"invalid checkpoint id rejected", http.MethodPut, "/api/v1/checkpoints/bad-chk/notes", http.StatusNotFound},
		{"valid config-root files id", http.MethodGet, "/api/v1/config-roots/cfg_0123456789abcdef/files", http.StatusOK},
		{"valid config-root diff id", http.MethodGet, "/api/v1/config-roots/cfg_0123456789abcdef/diff", http.StatusOK},
		{"valid config-root snapshots get", http.MethodGet, "/api/v1/config-roots/cfg_0123456789abcdef/snapshots", http.StatusOK},
		{"valid config-root snapshots post", http.MethodPost, "/api/v1/config-roots/cfg_0123456789abcdef/snapshots", http.StatusOK},
		{"invalid config-root snapshots id", http.MethodPost, "/api/v1/config-roots/bad-cfg/snapshots", http.StatusNotFound},
		{"valid config-root restore-preview post", http.MethodPost, "/api/v1/config-roots/cfg_0123456789abcdef/restore-preview", http.StatusOK},
		{"config-root direct restore stays 404", http.MethodPost, "/api/v1/config-roots/cfg_0123456789abcdef/restore", http.StatusNotFound},
		{"literal template config-root {id} rejected", http.MethodGet, "/api/v1/config-roots/{id}/files", http.StatusNotFound},
		{"invalid config-root id rejected", http.MethodGet, "/api/v1/config-roots/bad-cfg/files", http.StatusNotFound},
		{"POST projects disallowed", http.MethodPost, "/api/v1/projects", http.StatusMethodNotAllowed},
		{"POST config-roots disallowed", http.MethodPost, "/api/v1/config-roots", http.StatusMethodNotAllowed},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(tc.method, "http://"+auth.ExpectedHost+tc.target, nil)
			req.Host = auth.ExpectedHost
			req.Header.Set("Sec-Fetch-Site", "same-origin")
			req.Header.Set(security.RequestHeader, security.RequestHeaderValue)
			if tc.method == http.MethodPost || tc.method == http.MethodPut {
				req.Header.Set("Origin", auth.CanonicalOrigin)
				req.Header.Set("Content-Type", "application/json")
			}
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			if rec.Code != tc.wantStatus {
				t.Fatalf("status = %d, want %d (body=%s)", rec.Code, tc.wantStatus, rec.Body.String())
			}
		})
	}
}
