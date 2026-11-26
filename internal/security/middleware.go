package security

import (
	"fmt"
	"mime"
	"net/http"
	"path"
	"strings"

	"github.com/agent-workbench/agent-workbench/internal/handoff"
	"github.com/agent-workbench/agent-workbench/internal/project"
)

const (
	// DefaultPort is the default localhost port for agw serve.
	DefaultPort = 47821

	// RequestHeader is the required custom header for all /api/v1/ requests.
	RequestHeader = "X-AGW-Request"
	// RequestHeaderValue is the expected single value for RequestHeader.
	RequestHeaderValue = "1"

	// ShellCSP is the restrictive Content-Security-Policy applied to the SPA shell.
	ShellCSP = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; frame-ancestors 'none'; object-src 'none'; base-uri 'none'; form-action 'self'"
)

// Config holds the user-configured listener settings.
type Config struct {
	Port int
}

// Authority holds the validated loopback bind address and expected HTTP authorities
// derived from a single configured port.
type Authority struct {
	Port            int
	ListenAddr      string
	ExpectedHost    string
	CanonicalOrigin string
}

// Validate checks the port range and derives ListenAddr, ExpectedHost, and CanonicalOrigin.
func (c Config) Validate() (Authority, error) {
	if c.Port < 1 || c.Port > 65535 {
		return Authority{}, fmt.Errorf("invalid port %d: must be between 1 and 65535", c.Port)
	}
	if c.Port == 80 {
		return Authority{}, fmt.Errorf("port 80 is unsupported because browsers omit :80 from Host/Origin; use an explicit port such as %d", DefaultPort)
	}
	return Authority{
		Port:            c.Port,
		ListenAddr:      fmt.Sprintf("127.0.0.1:%d", c.Port),
		ExpectedHost:    fmt.Sprintf("localhost:%d", c.Port),
		CanonicalOrigin: fmt.Sprintf("http://localhost:%d", c.Port),
	}, nil
}

func singleHeader(h http.Header, key string) (string, bool) {
	vals := h.Values(key)
	if len(vals) != 1 {
		return "", false
	}
	v := strings.TrimSpace(vals[0])
	if v == "" {
		return "", false
	}
	return v, true
}

func isMutationMethod(method string) bool {
	switch method {
	case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		return true
	default:
		return false
	}
}

func isCanonicalPath(reqPath string) bool {
	if reqPath == "" || !strings.HasPrefix(reqPath, "/") {
		return false
	}
	if strings.Contains(reqPath, "//") || strings.Contains(reqPath, "\\") {
		return false
	}
	cleaned := path.Clean(reqPath)
	// path.Clean strips trailing slashes on non-root paths; allow "/" only as trailing slash.
	if reqPath != "/" && strings.HasSuffix(reqPath, "/") {
		return false
	}
	if cleaned != reqPath {
		return false
	}
	for _, seg := range strings.Split(strings.TrimPrefix(reqPath, "/"), "/") {
		if seg == ".." || seg == "." || strings.HasPrefix(seg, ".") {
			return false
		}
	}
	return true
}

func isAllowedShellPath(reqPath string) bool {
	return reqPath == "/" || strings.HasPrefix(reqPath, "/assets/")
}

func setNoStore(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
}

func setCommonSecurityHeaders(w http.ResponseWriter) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
}

func setShellSecurityHeaders(w http.ResponseWriter) {
	h := w.Header()
	h.Set("Content-Security-Policy", ShellCSP)
	h.Set("X-Frame-Options", "DENY")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
}

func writeJSONError(w http.ResponseWriter, status int, msg string) {
	setNoStore(w)
	setCommonSecurityHeaders(w)
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_, _ = fmt.Fprintf(w, `{"error":%q}`, msg)
}

// Wrap applies strict Milestone 0 localhost browser-isolation rules around next.
// All unlisted or non-canonical routes fail closed, forwarded authority headers are ignored,
// and GET/HEAD handlers remain side-effect-free.
func Wrap(auth Authority, apiRoutes map[string][]string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Ignore any X-Forwarded-* or Forwarded headers; validate exact Host only.
		if !strings.EqualFold(r.Host, auth.ExpectedHost) {
			writeJSONError(w, http.StatusForbidden, "forbidden host")
			return
		}

		// Reject all OPTIONS preflight requests with 403 and zero CORS allow headers.
		if r.Method == http.MethodOptions {
			writeJSONError(w, http.StatusForbidden, "preflight rejected")
			return
		}

		// Reject alternate escaped wire spellings so routing and middleware agree.
		if r.URL.RawPath != "" {
			writeJSONError(w, http.StatusNotFound, "not found")
			return
		}

		reqPath := r.URL.Path
		if !isCanonicalPath(reqPath) {
			writeJSONError(w, http.StatusNotFound, "not found")
			return
		}

		// 1. Minimal unauthenticated liveness endpoint.
		if reqPath == "/healthz" {
			if r.Method != http.MethodGet && r.Method != http.MethodHead {
				writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
				return
			}
			setNoStore(w)
			setCommonSecurityHeaders(w)
			next.ServeHTTP(w, r)
			return
		}

		// 2. Private / API routes under /api/v1/.
		if strings.HasPrefix(reqPath, "/api/v1/") {
			allowedMethods, exists := lookupAPIRoute(apiRoutes, reqPath)
			if !exists {
				writeJSONError(w, http.StatusNotFound, "not found")
				return
			}
			methodAllowed := false
			for _, m := range allowedMethods {
				if r.Method == m {
					methodAllowed = true
					break
				}
			}
			if !methodAllowed {
				writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
				return
			}

			sfs, ok := singleHeader(r.Header, "Sec-Fetch-Site")
			if !ok || sfs != "same-origin" {
				writeJSONError(w, http.StatusForbidden, "forbidden fetch site")
				return
			}

			reqHdr, ok := singleHeader(r.Header, RequestHeader)
			if !ok || reqHdr != RequestHeaderValue {
				writeJSONError(w, http.StatusForbidden, "missing or invalid request header")
				return
			}

			if isMutationMethod(r.Method) {
				origin, ok := singleHeader(r.Header, "Origin")
				if !ok || origin != auth.CanonicalOrigin {
					writeJSONError(w, http.StatusForbidden, "forbidden origin")
					return
				}
				ct, ok := singleHeader(r.Header, "Content-Type")
				if !ok {
					writeJSONError(w, http.StatusUnsupportedMediaType, "missing content-type")
					return
				}
				mediaType, _, err := mime.ParseMediaType(ct)
				if err != nil || mediaType != "application/json" {
					writeJSONError(w, http.StatusUnsupportedMediaType, "content-type must be application/json")
					return
				}
			}

			setNoStore(w)
			setCommonSecurityHeaders(w)
			next.ServeHTTP(w, r)
			return
		}

		// 3. Bundled SPA shell and static assets.
		if isAllowedShellPath(reqPath) {
			if r.Method != http.MethodGet && r.Method != http.MethodHead {
				writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
				return
			}
			setShellSecurityHeaders(w)
			next.ServeHTTP(w, r)
			return
		}

		// 4. All other paths fail closed.
		writeJSONError(w, http.StatusNotFound, "not found")
	})
}

func lookupAPIRoute(apiRoutes map[string][]string, reqPath string) ([]string, bool) {
	if !strings.Contains(reqPath, "{") {
		if methods, ok := apiRoutes[reqPath]; ok {
			return methods, true
		}
	}
	const projPrefix = "/api/v1/projects/"
	if strings.HasPrefix(reqPath, projPrefix) {
		id := strings.TrimPrefix(reqPath, projPrefix)
		if !strings.Contains(id, "/") && project.IsValidProjectID(id) {
			methods, ok := apiRoutes["/api/v1/projects/{id}"]
			return methods, ok
		}
	}
	const chkPrefix = "/api/v1/checkpoints/"
	const notesSuffix = "/notes"
	if strings.HasPrefix(reqPath, chkPrefix) && strings.HasSuffix(reqPath, notesSuffix) {
		id := strings.TrimSuffix(strings.TrimPrefix(reqPath, chkPrefix), notesSuffix)
		if !strings.Contains(id, "/") && handoff.IsValidCheckpointID(id) {
			methods, ok := apiRoutes["/api/v1/checkpoints/{id}/notes"]
			return methods, ok
		}
	}
	const cfgPrefix = "/api/v1/config-roots/"
	for _, suffix := range []string{"/files", "/diff", "/snapshots", "/restore-preview"} {
		if strings.HasPrefix(reqPath, cfgPrefix) && strings.HasSuffix(reqPath, suffix) {
			id := strings.TrimSuffix(strings.TrimPrefix(reqPath, cfgPrefix), suffix)
			if !strings.Contains(id, "/") && project.IsValidConfigRootID(id) {
				methods, ok := apiRoutes["/api/v1/config-roots/{id}"+suffix]
				return methods, ok
			}
		}
	}
	return nil, false
}
