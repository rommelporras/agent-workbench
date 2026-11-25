package server

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"path"
	"strings"
	"sync/atomic"
	"time"

	"github.com/agent-workbench/agent-workbench/internal/security"
)

const (
	maxSmokeBodyBytes = 4 << 10 // 4 KiB
	maxSmokeMsgLen    = 256
)

// Server hosts the Milestone 0 embedded SPA and browser-isolated API.
type Server struct {
	auth       security.Authority
	version    string
	instanceID string
	smokeCount atomic.Int64
	staticFS   fs.FS
	logger     *slog.Logger
	handler    http.Handler
}

// New constructs a Server with strict security middleware and finite timeouts.
func New(auth security.Authority, version string, staticFS fs.FS, logger *slog.Logger) (*Server, error) {
	if logger == nil {
		logger = slog.New(slog.NewJSONHandler(io.Discard, nil))
	}
	if staticFS == nil {
		var err error
		staticFS, err = StaticFS()
		if err != nil {
			return nil, err
		}
	}
	if _, err := fs.Stat(staticFS, "index.html"); err != nil {
		return nil, fmt.Errorf("embedded SPA index.html missing (run `make sync-static` or `make build`): %w", err)
	}

	s := &Server{
		auth:       auth,
		version:    version,
		instanceID: newInstanceID(),
		staticFS:   staticFS,
		logger:     logger,
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", s.handleHealthz)
	mux.HandleFunc("/api/v1/health", s.handleAPIHealth)
	mux.HandleFunc("/api/v1/smoke", s.handleSmoke)
	mux.HandleFunc("/", s.handleStatic)

	apiRoutes := map[string][]string{
		"/api/v1/health": {http.MethodGet, http.MethodHead},
		"/api/v1/smoke":  {http.MethodPost},
	}

	secured := security.Wrap(auth, apiRoutes, mux)
	s.handler = s.withSafeLogging(secured)
	return s, nil
}

// Handler returns the root HTTP handler.
func (s *Server) Handler() http.Handler {
	return s.handler
}

// InstanceID returns the random per-process instance identifier.
func (s *Server) InstanceID() string {
	return s.instanceID
}

// SmokeCount returns the in-memory synthetic smoke counter.
func (s *Server) SmokeCount() int64 {
	return s.smokeCount.Load()
}

// NewHTTPServer builds an *http.Server with finite Milestone 0 timeouts and header caps.
func (s *Server) NewHTTPServer() *http.Server {
	return &http.Server{
		Addr:                         s.auth.ListenAddr,
		Handler:                      s.handler,
		DisableGeneralOptionsHandler: true,
		ReadHeaderTimeout:            5 * time.Second,
		ReadTimeout:                  15 * time.Second,
		WriteTimeout:                 30 * time.Second,
		IdleTimeout:                  60 * time.Second,
		MaxHeaderBytes:               16 << 10,
	}
}

func newInstanceID() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "0000000000000000"
	}
	return hex.EncodeToString(b[:])
}

func (s *Server) handleHealthz(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, r, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) handleAPIHealth(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, r, http.StatusOK, map[string]any{
		"status":      "ok",
		"product":     "agent-workbench",
		"version":     s.version,
		"instance_id": s.instanceID,
		"milestone":   "m0",
		"listen_addr": s.auth.ListenAddr,
		"ceiling":     "zero-login-m0",
		"smoke_count": s.smokeCount.Load(),
	})
}

type smokeRequest struct {
	Message string `json:"message"`
}

func (s *Server) handleSmoke(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxSmokeBodyBytes)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()

	var req smokeRequest
	if err := dec.Decode(&req); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeJSON(w, r, http.StatusRequestEntityTooLarge, map[string]string{"error": "request body too large"})
			return
		}
		writeJSON(w, r, http.StatusBadRequest, map[string]string{"error": "invalid json payload"})
		return
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		writeJSON(w, r, http.StatusBadRequest, map[string]string{"error": "unexpected trailing data"})
		return
	}
	if len(req.Message) > maxSmokeMsgLen {
		writeJSON(w, r, http.StatusBadRequest, map[string]string{"error": "message exceeds max length"})
		return
	}

	count := s.smokeCount.Add(1)
	writeJSON(w, r, http.StatusOK, map[string]any{
		"status":      "ok",
		"echo":        req.Message,
		"smoke_count": count,
		"side_effect": "in-memory-synthetic-only",
	})
}

func (s *Server) handleStatic(w http.ResponseWriter, r *http.Request) {
	reqPath := r.URL.Path
	if reqPath == "/" {
		s.serveStaticFile(w, r, "index.html")
		return
	}
	clean := strings.TrimPrefix(path.Clean(reqPath), "/")
	if clean == "" || strings.HasPrefix(clean, "..") {
		http.NotFound(w, r)
		return
	}
	for _, seg := range strings.Split(clean, "/") {
		if strings.HasPrefix(seg, ".") {
			http.NotFound(w, r)
			return
		}
	}
	s.serveStaticFile(w, r, clean)
}

func (s *Server) serveStaticFile(w http.ResponseWriter, r *http.Request, name string) {
	info, err := fs.Stat(s.staticFS, name)
	if err != nil || info.IsDir() {
		http.NotFound(w, r)
		return
	}
	f, err := s.staticFS.Open(name)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	defer f.Close()

	rs, ok := f.(io.ReadSeeker)
	if !ok {
		http.NotFound(w, r)
		return
	}
	http.ServeContent(w, r, name, info.ModTime(), rs)
}

func writeJSON(w http.ResponseWriter, r *http.Request, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	if r.Method == http.MethodHead {
		return
	}
	_ = json.NewEncoder(w).Encode(payload)
}

type statusRecorder struct {
	http.ResponseWriter
	status      int
	wroteHeader bool
}

func (sr *statusRecorder) WriteHeader(code int) {
	if sr.wroteHeader {
		return
	}
	sr.status = code
	sr.wroteHeader = true
	sr.ResponseWriter.WriteHeader(code)
}

func (sr *statusRecorder) Unwrap() http.ResponseWriter {
	return sr.ResponseWriter
}

func safeLogMethod(m string) string {
	switch m {
	case http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut,
		http.MethodPatch, http.MethodDelete, http.MethodOptions:
		return m
	default:
		return "OTHER"
	}
}

func safeLogRoute(p string) string {
	switch {
	case p == "/", p == "/healthz", p == "/api/v1/health", p == "/api/v1/smoke":
		return p
	case strings.HasPrefix(p, "/assets/"):
		return "/assets/*"
	default:
		return "/unknown"
	}
}

func (s *Server) withSafeLogging(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(rec, r)
		// Log only fixed-cardinality method and route labels (never caller-controlled text).
		s.logger.Info("http_request",
			"method", safeLogMethod(r.Method),
			"route", safeLogRoute(r.URL.Path),
			"status", rec.status,
			"duration_ms", time.Since(start).Milliseconds(),
		)
	})
}
