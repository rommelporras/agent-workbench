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
	"net/url"
	"path"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/agent-workbench/agent-workbench/internal/analytics"
	"github.com/agent-workbench/agent-workbench/internal/board"
	"github.com/agent-workbench/agent-workbench/internal/configstudio"
	"github.com/agent-workbench/agent-workbench/internal/handoff"
	"github.com/agent-workbench/agent-workbench/internal/project"
	"github.com/agent-workbench/agent-workbench/internal/redaction"
	"github.com/agent-workbench/agent-workbench/internal/search"
	"github.com/agent-workbench/agent-workbench/internal/security"
	"github.com/agent-workbench/agent-workbench/internal/snapshots"
)

const (
	maxSmokeBodyBytes   = 4 << 10 // 4 KiB
	maxSmokeMsgLen      = 256
	maxHandoffBodyBytes = 128 << 10 // 128 KiB
)

// Options configures optional Milestone 1+ store access and read gates.
type Options struct {
	Store               *project.Store
	EnablePersonalReads bool
	EnableWorkReads     bool
}

// Server hosts the Phase 1 embedded SPA and browser-isolated API.
type Server struct {
	auth         security.Authority
	version      string
	instanceID   string
	smokeCount   atomic.Int64
	staticFS     fs.FS
	logger       *slog.Logger
	opts         Options
	handoffs     *handoff.Service
	board        *board.Service
	search       *search.Service
	analytics    *analytics.Service
	redactions   *redaction.Service
	configStudio *configstudio.Service
	snapshots    *snapshots.Service
	restores     *configstudio.RestoreService
	handler      http.Handler
}

// New constructs a Server with default zero-login Milestone 0 options.
func New(auth security.Authority, version string, staticFS fs.FS, logger *slog.Logger) (*Server, error) {
	return NewWithOptions(auth, version, staticFS, logger, Options{})
}

// NewWithOptions constructs a Server with strict security middleware, finite timeouts, and read gates.
func NewWithOptions(auth security.Authority, version string, staticFS fs.FS, logger *slog.Logger, opts Options) (*Server, error) {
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

	var hSvc *handoff.Service
	var bSvc *board.Service
	var searchSvc *search.Service
	var aSvc *analytics.Service
	var rSvc *redaction.Service
	var csSvc *configstudio.Service
	var snapSvc *snapshots.Service
	var restoreSvc *configstudio.RestoreService
	if opts.Store != nil {
		var err error
		hSvc, err = handoff.NewService(opts.Store)
		if err != nil {
			return nil, err
		}
		bSvc, err = board.NewService(opts.Store, hSvc)
		if err != nil {
			return nil, err
		}
		searchSvc, err = search.NewService(opts.Store, bSvc)
		if err != nil {
			return nil, err
		}
		aSvc, err = analytics.NewService(opts.Store)
		if err != nil {
			return nil, err
		}
		rSvc, err = redaction.NewService(opts.Store, hSvc)
		if err != nil {
			return nil, err
		}
		csSvc, err = configstudio.NewService(opts.Store)
		if err != nil {
			return nil, err
		}
		snapSvc, err = snapshots.NewService(opts.Store, csSvc)
		if err != nil {
			return nil, err
		}
		restoreSvc, err = configstudio.NewRestoreService(opts.Store, csSvc, snapSvc.AsRestoreSnapshotStore())
		if err != nil {
			return nil, err
		}
	}

	s := &Server{
		auth:         auth,
		version:      version,
		instanceID:   newInstanceID(),
		staticFS:     staticFS,
		logger:       logger,
		opts:         opts,
		handoffs:     hSvc,
		board:        bSvc,
		search:       searchSvc,
		analytics:    aSvc,
		redactions:   rSvc,
		configStudio: csSvc,
		snapshots:    snapSvc,
		restores:     restoreSvc,
	}

	type routeBinding struct {
		muxPattern string
		handler    http.HandlerFunc
		spec       security.RouteSpec
	}
	apiRouteTable := []routeBinding{
		{muxPattern: "/api/v1/health", handler: s.handleAPIHealth, spec: security.RouteSpec{Template: "/api/v1/health", Methods: []string{http.MethodGet, http.MethodHead}}},
		{muxPattern: "/api/v1/smoke", handler: s.handleSmoke, spec: security.RouteSpec{Template: "/api/v1/smoke", Methods: []string{http.MethodPost}}},
		{muxPattern: "/api/v1/projects", handler: s.handleProjects, spec: security.RouteSpec{Template: "/api/v1/projects", Methods: []string{http.MethodGet, http.MethodHead}}},
		{muxPattern: "/api/v1/projects/", handler: s.handleProjectByID, spec: security.RouteSpec{Template: "/api/v1/projects/{id}", Methods: []string{http.MethodGet, http.MethodHead}, ParamValidator: project.IsValidProjectID}},
		{muxPattern: "/api/v1/board", handler: s.handleBoard, spec: security.RouteSpec{Template: "/api/v1/board", Methods: []string{http.MethodGet, http.MethodHead}}},
		{muxPattern: "/api/v1/search", handler: s.handleSearch, spec: security.RouteSpec{Template: "/api/v1/search", Methods: []string{http.MethodGet, http.MethodHead}}},
		{muxPattern: "/api/v1/stats", handler: s.handleStats, spec: security.RouteSpec{Template: "/api/v1/stats", Methods: []string{http.MethodGet, http.MethodHead}}},
		{muxPattern: "/api/v1/config-roots", handler: s.handleConfigRoots, spec: security.RouteSpec{Template: "/api/v1/config-roots", Methods: []string{http.MethodGet, http.MethodHead}}},
		{muxPattern: "/api/v1/config-roots/", handler: s.handleConfigRootSubroute, spec: security.RouteSpec{Template: "/api/v1/config-roots/{id}/files", Methods: []string{http.MethodGet, http.MethodHead}, ParamValidator: project.IsValidConfigRootID}},
		{muxPattern: "/api/v1/config-roots/", handler: s.handleConfigRootSubroute, spec: security.RouteSpec{Template: "/api/v1/config-roots/{id}/diff", Methods: []string{http.MethodGet, http.MethodHead}, ParamValidator: project.IsValidConfigRootID}},
		{muxPattern: "/api/v1/config-roots/", handler: s.handleConfigRootSubroute, spec: security.RouteSpec{Template: "/api/v1/config-roots/{id}/snapshots", Methods: []string{http.MethodGet, http.MethodHead, http.MethodPost}, ParamValidator: project.IsValidConfigRootID}},
		{muxPattern: "/api/v1/config-roots/", handler: s.handleConfigRootSubroute, spec: security.RouteSpec{Template: "/api/v1/config-roots/{id}/restore-preview", Methods: []string{http.MethodPost}, ParamValidator: project.IsValidConfigRootID}},
		{muxPattern: "/api/v1/checkpoints", handler: s.handleCheckpoints, spec: security.RouteSpec{Template: "/api/v1/checkpoints", Methods: []string{http.MethodPost}}},
		{muxPattern: "/api/v1/checkpoints/", handler: s.handleCheckpointNotes, spec: security.RouteSpec{Template: "/api/v1/checkpoints/{id}/notes", Methods: []string{http.MethodPut}, ParamValidator: handoff.IsValidCheckpointID}},
		{muxPattern: "/api/v1/handoffs", handler: s.handleHandoffs, spec: security.RouteSpec{Template: "/api/v1/handoffs", Methods: []string{http.MethodGet, http.MethodHead}}},
		{muxPattern: "/api/v1/handoffs/preview", handler: s.handleHandoffPreview, spec: security.RouteSpec{Template: "/api/v1/handoffs/preview", Methods: []string{http.MethodPost}}},
		{muxPattern: "/api/v1/handoffs/recover", handler: s.handleHandoffRecover, spec: security.RouteSpec{Template: "/api/v1/handoffs/recover", Methods: []string{http.MethodPost}}},
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", s.handleHealthz)
	seenMux := make(map[string]bool, len(apiRouteTable))
	apiRoutes := make([]security.RouteSpec, 0, len(apiRouteTable))
	for _, rt := range apiRouteTable {
		if !seenMux[rt.muxPattern] {
			mux.HandleFunc(rt.muxPattern, rt.handler)
			seenMux[rt.muxPattern] = true
		}
		apiRoutes = append(apiRoutes, rt.spec)
	}
	mux.HandleFunc("/", s.handleStatic)

	secured := security.Wrap(auth, apiRoutes, mux)
	s.handler = s.withSafeLogging(apiRoutes, secured)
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
	milestone := "m0"
	ceiling := "zero-login-m0"
	enabledScopes := s.allowedReadScopes()
	if enabledScopes == nil {
		enabledScopes = []project.Scope{}
	}
	if len(enabledScopes) > 0 {
		milestone = "v0.3"
		ceiling = "gated-v0.3"
	}
	writeJSON(w, r, http.StatusOK, map[string]any{
		"status":              "ok",
		"product":             "agent-workbench",
		"version":             s.version,
		"instance_id":         s.instanceID,
		"milestone":           milestone,
		"listen_addr":         s.auth.ListenAddr,
		"ceiling":             ceiling,
		"enabled_read_scopes": enabledScopes,
		"smoke_count":         s.smokeCount.Load(),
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

func (s *Server) allowedReadScopes() []project.Scope {
	var scopes []project.Scope
	if s.opts.EnablePersonalReads {
		scopes = append(scopes, project.ScopePersonal)
	}
	if s.opts.EnableWorkReads {
		scopes = append(scopes, project.ScopeWork)
	}
	return scopes
}

func (s *Server) resolveRequestedScopes(w http.ResponseWriter, r *http.Request) ([]project.Scope, bool) {
	allowed := s.allowedReadScopes()
	if len(allowed) == 0 {
		writeJSON(w, r, http.StatusForbidden, map[string]string{"error": "private registry reads disabled"})
		return nil, false
	}
	if s.opts.Store == nil {
		writeJSON(w, r, http.StatusServiceUnavailable, map[string]string{"error": "registry store not configured"})
		return nil, false
	}
	if scopeVals, hasScope := r.URL.Query()["scope"]; hasScope {
		if len(scopeVals) != 1 || strings.TrimSpace(scopeVals[0]) == "" {
			writeJSON(w, r, http.StatusBadRequest, map[string]string{"error": "invalid scope"})
			return nil, false
		}
		sc := project.Scope(strings.TrimSpace(scopeVals[0]))
		if !project.ValidScope(sc) {
			writeJSON(w, r, http.StatusBadRequest, map[string]string{"error": "invalid scope"})
			return nil, false
		}
		permitted := false
		for _, a := range allowed {
			if a == sc {
				permitted = true
				break
			}
		}
		if !permitted {
			writeJSON(w, r, http.StatusForbidden, map[string]string{"error": "requested scope reads disabled"})
			return nil, false
		}
		return []project.Scope{sc}, true
	}
	return allowed, true
}

func (s *Server) handleProjects(w http.ResponseWriter, r *http.Request) {
	scopes, ok := s.resolveRequestedScopes(w, r)
	if !ok {
		return
	}
	projects, err := s.opts.Store.ListProjects(scopes...)
	if err != nil {
		writeStoreError(w, r, err)
		return
	}
	if projects == nil {
		projects = []project.Project{}
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"projects": projects})
}

func (s *Server) handleProjectByID(w http.ResponseWriter, r *http.Request) {
	scopes, ok := s.resolveRequestedScopes(w, r)
	if !ok {
		return
	}
	id := strings.TrimPrefix(r.URL.Path, "/api/v1/projects/")
	proj, err := s.opts.Store.GetProject(id, scopes...)
	if err != nil {
		writeStoreError(w, r, err)
		return
	}
	chks, err := s.handoffs.ListCheckpoints(proj.ID, proj.Scope)
	if err != nil {
		writeHandoffError(w, r, err)
		return
	}
	if chks == nil {
		chks = []handoff.Checkpoint{}
	}
	writeJSON(w, r, http.StatusOK, map[string]any{
		"project":     proj,
		"checkpoints": chks,
	})
}

func (s *Server) handleBoard(w http.ResponseWriter, r *http.Request) {
	scopes, ok := s.resolveRequestedScopes(w, r)
	if !ok {
		return
	}
	query, qerr := url.ParseQuery(r.URL.RawQuery)
	if qerr != nil {
		writeJSON(w, r, http.StatusBadRequest, map[string]string{"error": "malformed query string"})
		return
	}
	var projID string
	if vals, hasProj := query["project_id"]; hasProj {
		if len(vals) != 1 || strings.TrimSpace(vals[0]) == "" {
			writeJSON(w, r, http.StatusBadRequest, map[string]string{"error": "invalid project_id"})
			return
		}
		projID = strings.TrimSpace(vals[0])
	}
	drift := false
	if vals, ok := query["drift"]; ok {
		if len(vals) != 1 || vals[0] != "1" {
			writeJSON(w, r, http.StatusBadRequest, map[string]string{"error": "invalid drift flag"})
			return
		}
		drift = true
	}
	gitFlag := false
	if vals, ok := query["git"]; ok {
		if len(vals) != 1 || vals[0] != "1" {
			writeJSON(w, r, http.StatusBadRequest, map[string]string{"error": "invalid git flag"})
			return
		}
		gitFlag = true
	}
	b, err := s.board.Build(r.Context(), board.QueryOptions{
		ProjectID:       projID,
		Drift:           drift,
		Git:             gitFlag,
		IncludeSpecDocs: true,
	}, scopes...)
	if err != nil {
		writeStoreError(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, b)
}

func (s *Server) handleSearch(w http.ResponseWriter, r *http.Request) {
	scopes, ok := s.resolveRequestedScopes(w, r)
	if !ok {
		return
	}
	query, qerr := url.ParseQuery(r.URL.RawQuery)
	if qerr != nil {
		writeJSON(w, r, http.StatusBadRequest, map[string]string{"error": "malformed query string"})
		return
	}
	var q string
	if vals, hasQ := query["q"]; hasQ {
		if len(vals) != 1 {
			writeJSON(w, r, http.StatusBadRequest, map[string]string{"error": "invalid q"})
			return
		}
		q = vals[0]
	}
	var kind string
	if vals, hasKind := query["kind"]; hasKind {
		if len(vals) != 1 {
			writeJSON(w, r, http.StatusBadRequest, map[string]string{"error": "invalid kind"})
			return
		}
		kind = vals[0]
	}
	limit := 0
	if vals, hasLimit := query["limit"]; hasLimit {
		if len(vals) != 1 || strings.TrimSpace(vals[0]) == "" {
			writeJSON(w, r, http.StatusBadRequest, map[string]string{"error": "invalid limit"})
			return
		}
		parsed, err := strconv.Atoi(strings.TrimSpace(vals[0]))
		if err != nil || parsed < 1 || parsed > search.MaxLimit {
			writeJSON(w, r, http.StatusBadRequest, map[string]string{"error": "invalid limit"})
			return
		}
		limit = parsed
	}
	resp, err := s.search.Search(r.Context(), search.QueryOptions{
		Query:    q,
		Kind:     kind,
		Limit:    limit,
		ReadOnly: true,
	}, scopes...)
	if err != nil {
		writeStoreError(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, resp)
}

func (s *Server) handleStats(w http.ResponseWriter, r *http.Request) {
	scopes, ok := s.resolveRequestedScopes(w, r)
	if !ok {
		return
	}
	query, qerr := url.ParseQuery(r.URL.RawQuery)
	if qerr != nil {
		writeJSON(w, r, http.StatusBadRequest, map[string]string{"error": "malformed query string"})
		return
	}
	days := analytics.DefaultDays
	if vals, hasDays := query["days"]; hasDays {
		if len(vals) != 1 || strings.TrimSpace(vals[0]) == "" {
			writeJSON(w, r, http.StatusBadRequest, map[string]string{"error": "invalid days"})
			return
		}
		parsed, err := strconv.Atoi(strings.TrimSpace(vals[0]))
		if err != nil || parsed < 1 || parsed > analytics.MaxDays {
			writeJSON(w, r, http.StatusBadRequest, map[string]string{"error": "invalid days"})
			return
		}
		days = parsed
	}
	rep, err := s.analytics.Summarize(analytics.QueryOptions{Days: days}, scopes...)
	if err != nil {
		writeStoreError(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, rep)
}

func (s *Server) handleConfigRoots(w http.ResponseWriter, r *http.Request) {
	scopes, ok := s.resolveRequestedScopes(w, r)
	if !ok {
		return
	}
	roots, err := s.opts.Store.ListConfigRoots(scopes...)
	if err != nil {
		writeStoreError(w, r, err)
		return
	}
	if roots == nil {
		roots = []project.ConfigRoot{}
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"config_roots": roots})
}

func (s *Server) handleConfigRootSubroute(w http.ResponseWriter, r *http.Request) {
	scopes, ok := s.resolveRequestedScopes(w, r)
	if !ok {
		return
	}
	rest := strings.TrimPrefix(r.URL.Path, "/api/v1/config-roots/")
	query, qerr := url.ParseQuery(r.URL.RawQuery)
	if qerr != nil {
		writeJSON(w, r, http.StatusBadRequest, map[string]string{"error": "malformed query string"})
		return
	}
	switch {
	case strings.HasSuffix(rest, "/files"):
		id := strings.TrimSuffix(rest, "/files")
		fileVals, hasFileID := query["file_id"]
		if hasFileID {
			if len(fileVals) != 1 || fileVals[0] == "" {
				writeJSON(w, r, http.StatusBadRequest, map[string]string{"error": "invalid file_id"})
				return
			}
			res, err := s.configStudio.ReadFile(id, fileVals[0], scopes...)
			if err != nil {
				writeConfigStudioError(w, r, err)
				return
			}
			writeJSON(w, r, http.StatusOK, map[string]any{"file": res})
			return
		}
		insp, err := s.configStudio.InspectRoot(id, scopes...)
		if err != nil {
			writeConfigStudioError(w, r, err)
			return
		}
		writeJSON(w, r, http.StatusOK, insp)
	case strings.HasSuffix(rest, "/diff"):
		id := strings.TrimSuffix(rest, "/diff")
		fileVals, hasFileID := query["file_id"]
		if !hasFileID || len(fileVals) != 1 || fileVals[0] == "" {
			writeJSON(w, r, http.StatusBadRequest, map[string]string{"error": "invalid file_id"})
			return
		}
		diff, err := s.configStudio.DiffFile(id, fileVals[0], scopes...)
		if err != nil {
			writeConfigStudioError(w, r, err)
			return
		}
		writeJSON(w, r, http.StatusOK, diff)
	case strings.HasSuffix(rest, "/snapshots"):
		id := strings.TrimSuffix(rest, "/snapshots")
		if r.Method == http.MethodPost {
			var req struct {
				Reason string `json:"reason"`
			}
			if !decodeStrictJSON(w, r, maxSmokeBodyBytes, &req) {
				return
			}
			snap, err := s.snapshots.CreateSnapshot(snapshots.CreateSnapshotInput{
				RootID: id,
				Reason: req.Reason,
			}, scopes...)
			if err != nil {
				writeSnapshotError(w, r, err)
				return
			}
			writeJSON(w, r, http.StatusCreated, map[string]any{"snapshot": snap})
			return
		}
		snaps, err := s.snapshots.ListSnapshots(id, scopes...)
		if err != nil {
			writeSnapshotError(w, r, err)
			return
		}
		writeJSON(w, r, http.StatusOK, map[string]any{"snapshots": snaps})
	case strings.HasSuffix(rest, "/restore-preview"):
		id := strings.TrimSuffix(rest, "/restore-preview")
		var req struct {
			FileID      string `json:"file_id"`
			SourceStore string `json:"source_store"`
			SnapshotID  string `json:"snapshot_id"`
			CommitSHA   string `json:"commit_sha"`
		}
		if !decodeStrictJSON(w, r, maxSmokeBodyBytes, &req) {
			return
		}
		preview, err := s.restores.CreateRestorePreview(configstudio.CreateRestorePreviewInput{
			RootID:      id,
			FileID:      req.FileID,
			SourceStore: req.SourceStore,
			SnapshotID:  req.SnapshotID,
			CommitSHA:   req.CommitSHA,
		}, scopes...)
		if err != nil {
			writeConfigStudioError(w, r, err)
			return
		}
		writeJSON(w, r, http.StatusCreated, map[string]any{"restore_preview": preview})
	default:
		writeJSON(w, r, http.StatusNotFound, map[string]string{"error": "not found"})
	}
}

func writeSnapshotError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, snapshots.ErrInvalidInput):
		writeJSON(w, r, http.StatusBadRequest, map[string]string{"error": "invalid request"})
	case errors.Is(err, snapshots.ErrNotFound):
		writeJSON(w, r, http.StatusNotFound, map[string]string{"error": "not found"})
	case errors.Is(err, snapshots.ErrConflict), errors.Is(err, snapshots.ErrRootDrift):
		writeJSON(w, r, http.StatusConflict, map[string]string{"error": "conflict or config root drifted"})
	case errors.Is(err, snapshots.ErrPolicyDenied), errors.Is(err, snapshots.ErrUnsupportedFS), errors.Is(err, snapshots.ErrNoEligibleFiles):
		writeJSON(w, r, http.StatusForbidden, map[string]string{"error": "snapshot denied by policy"})
	case errors.Is(err, snapshots.ErrUnsupportedSchema):
		writeJSON(w, r, http.StatusInternalServerError, map[string]string{"error": "schema unsupported"})
	case errors.Is(err, project.ErrInsecurePermissions):
		writeJSON(w, r, http.StatusInternalServerError, map[string]string{"error": "registry integrity error"})
	default:
		writeStoreError(w, r, err)
	}
}

func writeConfigStudioError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, configstudio.ErrInvalidInput):
		writeJSON(w, r, http.StatusBadRequest, map[string]string{"error": "invalid request"})
	case errors.Is(err, configstudio.ErrNotFound):
		writeJSON(w, r, http.StatusNotFound, map[string]string{"error": "not found"})
	case errors.Is(err, configstudio.ErrPathEscape), errors.Is(err, configstudio.ErrExcluded),
		errors.Is(err, configstudio.ErrUnsupportedFile), errors.Is(err, configstudio.ErrUnsupportedFS),
		errors.Is(err, configstudio.ErrRestoreIneligible), errors.Is(err, configstudio.ErrPolicyDenied):
		writeJSON(w, r, http.StatusForbidden, map[string]string{"error": "access denied by config policy"})
	case errors.Is(err, configstudio.ErrRootDrift), errors.Is(err, configstudio.ErrConflict),
		errors.Is(err, configstudio.ErrPreviewExpired), errors.Is(err, configstudio.ErrPreviewConsumed):
		writeJSON(w, r, http.StatusConflict, map[string]string{"error": "config root drifted or conflict"})
	case errors.Is(err, configstudio.ErrLimitExceeded):
		writeJSON(w, r, http.StatusRequestEntityTooLarge, map[string]string{"error": "file exceeds size limit"})
	case errors.Is(err, configstudio.ErrUnsupportedSchema):
		writeJSON(w, r, http.StatusInternalServerError, map[string]string{"error": "schema unsupported"})
	default:
		writeStoreError(w, r, err)
	}
}

func (s *Server) handleCheckpoints(w http.ResponseWriter, r *http.Request) {
	scopes, ok := s.resolveRequestedScopes(w, r)
	if !ok {
		return
	}
	var req handoff.CreateCheckpointInput
	if !decodeStrictJSON(w, r, maxHandoffBodyBytes, &req) {
		return
	}
	chk, err := s.handoffs.CreateCheckpoint(r.Context(), req, scopes...)
	if err != nil {
		writeHandoffError(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusCreated, map[string]any{"checkpoint": chk})
}

func (s *Server) handleCheckpointNotes(w http.ResponseWriter, r *http.Request) {
	scopes, ok := s.resolveRequestedScopes(w, r)
	if !ok {
		return
	}
	id := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/api/v1/checkpoints/"), "/notes")
	var req handoff.UpdateNotesInput
	if !decodeStrictJSON(w, r, maxHandoffBodyBytes, &req) {
		return
	}
	req.CheckpointID = id
	chk, err := s.handoffs.UpdateCheckpointNotes(req, scopes...)
	if err != nil {
		writeHandoffError(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"checkpoint": chk})
}

func (s *Server) handleHandoffs(w http.ResponseWriter, r *http.Request) {
	scopes, ok := s.resolveRequestedScopes(w, r)
	if !ok {
		return
	}
	projID := strings.TrimSpace(r.URL.Query().Get("project_id"))
	hofs, err := s.handoffs.ListHandoffs(projID, scopes...)
	if err != nil {
		writeHandoffError(w, r, err)
		return
	}
	if hofs == nil {
		hofs = []handoff.Handoff{}
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"handoffs": hofs})
}

func (s *Server) handleHandoffPreview(w http.ResponseWriter, r *http.Request) {
	scopes, ok := s.resolveRequestedScopes(w, r)
	if !ok {
		return
	}
	var req handoff.HandoffPreviewInput
	if !decodeStrictJSON(w, r, maxHandoffBodyBytes, &req) {
		return
	}
	hof, err := s.handoffs.GenerateHandoffPreview(r.Context(), req, scopes...)
	if err != nil {
		writeHandoffError(w, r, err)
		return
	}
	rep, err := s.redactions.PreviewRedaction(redaction.PreviewInput{
		HandoffID:       hof.ID,
		TargetAgent:     hof.TargetAgent,
		DeliveryChannel: redaction.ChannelFile,
	}, scopes...)
	if err != nil {
		writeRedactionError(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusCreated, map[string]any{
		"handoff":          hof,
		"redaction_report": rep,
	})
}

func (s *Server) handleHandoffRecover(w http.ResponseWriter, r *http.Request) {
	scopes, ok := s.resolveRequestedScopes(w, r)
	if !ok {
		return
	}
	var req handoff.RecoverHandoffInput
	if !decodeStrictJSON(w, r, maxHandoffBodyBytes, &req) {
		return
	}
	hof, err := s.handoffs.RecoverHandoff(r.Context(), req, scopes...)
	if err != nil {
		writeHandoffError(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusCreated, map[string]any{"handoff": hof})
}

func decodeStrictJSON(w http.ResponseWriter, r *http.Request, maxBytes int64, dst any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, maxBytes)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeJSON(w, r, http.StatusRequestEntityTooLarge, map[string]string{"error": "request body too large"})
			return false
		}
		writeJSON(w, r, http.StatusBadRequest, map[string]string{"error": "invalid json payload"})
		return false
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		writeJSON(w, r, http.StatusBadRequest, map[string]string{"error": "unexpected trailing data"})
		return false
	}
	return true
}

func writeHandoffError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, handoff.ErrInvalidInput):
		writeJSON(w, r, http.StatusBadRequest, map[string]string{"error": "invalid request"})
	case errors.Is(err, handoff.ErrNotFound):
		writeJSON(w, r, http.StatusNotFound, map[string]string{"error": "not found"})
	case errors.Is(err, handoff.ErrConflict):
		writeJSON(w, r, http.StatusConflict, map[string]string{"error": "conflict"})
	case errors.Is(err, handoff.ErrPolicyDenied):
		writeJSON(w, r, http.StatusForbidden, map[string]string{"error": "policy denied"})
	case errors.Is(err, handoff.ErrUnsupportedSchema):
		writeJSON(w, r, http.StatusInternalServerError, map[string]string{"error": "schema unsupported"})
	case errors.Is(err, handoff.ErrCrossScopeConflict), errors.Is(err, project.ErrInsecurePermissions):
		writeJSON(w, r, http.StatusInternalServerError, map[string]string{"error": "registry integrity error"})
	default:
		writeJSON(w, r, http.StatusInternalServerError, map[string]string{"error": "internal error"})
	}
}

func writeRedactionError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, redaction.ErrInvalidInput):
		writeJSON(w, r, http.StatusBadRequest, map[string]string{"error": "invalid request"})
	case errors.Is(err, redaction.ErrNotFound):
		writeJSON(w, r, http.StatusNotFound, map[string]string{"error": "not found"})
	case errors.Is(err, redaction.ErrConflict):
		writeJSON(w, r, http.StatusConflict, map[string]string{"error": "conflict"})
	case errors.Is(err, redaction.ErrPolicyDenied):
		writeJSON(w, r, http.StatusForbidden, map[string]string{"error": "policy denied"})
	case errors.Is(err, redaction.ErrUnsupportedSchema):
		writeJSON(w, r, http.StatusInternalServerError, map[string]string{"error": "schema unsupported"})
	case errors.Is(err, redaction.ErrCrossScopeConflict), errors.Is(err, project.ErrInsecurePermissions):
		writeJSON(w, r, http.StatusInternalServerError, map[string]string{"error": "registry integrity error"})
	default:
		writeJSON(w, r, http.StatusInternalServerError, map[string]string{"error": "internal error"})
	}
}

func writeStoreError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, project.ErrNotFound):
		writeJSON(w, r, http.StatusNotFound, map[string]string{"error": "not found"})
	case errors.Is(err, project.ErrInvalidInput):
		writeJSON(w, r, http.StatusBadRequest, map[string]string{"error": "invalid request"})
	case errors.Is(err, project.ErrUnsupportedSchema):
		writeJSON(w, r, http.StatusInternalServerError, map[string]string{"error": "registry schema unsupported"})
	case errors.Is(err, project.ErrCrossScopeConflict), errors.Is(err, project.ErrInsecurePermissions):
		writeJSON(w, r, http.StatusInternalServerError, map[string]string{"error": "registry integrity error"})
	default:
		writeJSON(w, r, http.StatusInternalServerError, map[string]string{"error": "internal error"})
	}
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

func (s *Server) withSafeLogging(apiRoutes []security.RouteSpec, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(rec, r)
		// Log only fixed-cardinality method and route labels (never caller-controlled text).
		s.logger.Info("http_request",
			"method", safeLogMethod(r.Method),
			"route", security.SafeRouteLabel(apiRoutes, r.URL.Path),
			"status", rec.status,
			"duration_ms", time.Since(start).Milliseconds(),
		)
	})
}
