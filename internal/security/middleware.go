package security

import (
	"fmt"
	"mime"
	"net/http"
	"path"
	"strings"
)

// RouteSpec describes a single allowlisted API route template, allowed HTTP methods,
// and an optional validator for a single-segment {id} path parameter.
type RouteSpec struct {
	Template       string
	Methods        []string
	ParamValidator func(string) bool
}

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
func Wrap(auth Authority, apiRoutes []RouteSpec, next http.Handler) http.Handler {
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
			spec, exists := MatchAPIRoute(apiRoutes, reqPath)
			if !exists {
				writeJSONError(w, http.StatusNotFound, "not found")
				return
			}
			methodAllowed := false
			for _, m := range spec.Methods {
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

// MatchAPIRoute matches reqPath against an explicit slice of RouteSpec entries without wildcard fallback.
func MatchAPIRoute(routes []RouteSpec, reqPath string) (RouteSpec, bool) {
	if strings.Contains(reqPath, "{") || strings.Contains(reqPath, "}") {
		return RouteSpec{}, false
	}
	for _, spec := range routes {
		prefix, suffix, hasID := strings.Cut(spec.Template, "{id}")
		if !hasID {
			if reqPath == spec.Template {
				return spec, true
			}
			continue
		}
		if len(reqPath) > len(prefix)+len(suffix) && strings.HasPrefix(reqPath, prefix) && strings.HasSuffix(reqPath, suffix) {
			id := reqPath[len(prefix) : len(reqPath)-len(suffix)]
			if id != "" && !strings.Contains(id, "/") && spec.ParamValidator != nil && spec.ParamValidator(id) {
				return spec, true
			}
		}
	}
	return RouteSpec{}, false
}

// SafeRouteLabel maps reqPath to a fixed-cardinality route label for structured logs.
func SafeRouteLabel(routes []RouteSpec, reqPath string) string {
	if reqPath == "/" || reqPath == "/healthz" {
		return reqPath
	}
	if spec, ok := MatchAPIRoute(routes, reqPath); ok {
		return spec.Template
	}
	if strings.HasPrefix(reqPath, "/assets/") {
		return "/assets/*"
	}
	return "/unknown"
}
