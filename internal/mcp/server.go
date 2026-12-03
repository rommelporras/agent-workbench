package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/agent-workbench/agent-workbench/internal/analytics"
	"github.com/agent-workbench/agent-workbench/internal/board"
	"github.com/agent-workbench/agent-workbench/internal/handoff"
	"github.com/agent-workbench/agent-workbench/internal/project"
	"github.com/agent-workbench/agent-workbench/internal/redaction"
	"github.com/agent-workbench/agent-workbench/internal/search"
)

// Server implements a scope-pinned, strictly read-only stdio MCP server.
type Server struct {
	scope      project.Scope
	version    string
	store      *project.Store
	board      *board.Service
	search     *search.Service
	analytics  *analytics.Service
	redactions *redaction.Service
}

// NewServer constructs a read-only MCP Server pinned to a single valid scope.
func NewServer(scope project.Scope, version string, store *project.Store) (*Server, error) {
	if !project.ValidScope(scope) {
		return nil, fmt.Errorf("%w: invalid scope %q", project.ErrInvalidInput, scope)
	}
	if store == nil {
		return nil, fmt.Errorf("%w: store is required", project.ErrInvalidInput)
	}
	hSvc, err := handoff.NewService(store)
	if err != nil {
		return nil, err
	}
	bSvc, err := board.NewService(store, hSvc)
	if err != nil {
		return nil, err
	}
	sSvc, err := search.NewService(store, bSvc)
	if err != nil {
		return nil, err
	}
	aSvc, err := analytics.NewService(store)
	if err != nil {
		return nil, err
	}
	rSvc, err := redaction.NewService(store, hSvc)
	if err != nil {
		return nil, err
	}
	return &Server{
		scope:      scope,
		version:    version,
		store:      store,
		board:      bSvc,
		search:     sSvc,
		analytics:  aSvc,
		redactions: rSvc,
	}, nil
}

// Serve reads newline-delimited JSON-RPC 2.0 requests from in and writes responses to out
// until EOF or ctx cancellation.
func (s *Server) Serve(ctx context.Context, in io.Reader, out io.Writer) error {
	if ctx == nil {
		ctx = context.Background()
	}
	reader := bufio.NewReaderSize(in, 64*1024)
	for {
		if err := ctx.Err(); err != nil {
			return nil
		}
		line, needDrain, err := readBoundedLine(reader, MaxRequestBytes)
		if errors.Is(err, errFrameTooLarge) {
			if needDrain {
				if dErr := discardLine(reader); dErr != nil && !errors.Is(dErr, io.EOF) {
					return dErr
				}
			}
			if wErr := writeResponse(out, Response{
				JSONRPC: "2.0",
				ID:      json.RawMessage("null"),
				Error:   &RPCError{Code: -32600, Message: "request frame exceeds 256 KiB limit"},
			}); wErr != nil {
				return wErr
			}
			continue
		}
		if len(line) > 0 {
			trimmed := bytes.TrimSpace(line)
			if len(trimmed) > 0 {
				if resp := s.handleFrame(ctx, trimmed); resp != nil {
					if wErr := writeResponse(out, *resp); wErr != nil {
						return wErr
					}
				}
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
	}
}

var errFrameTooLarge = errors.New("frame exceeds max bytes")

func readBoundedLine(r *bufio.Reader, maxBytes int) ([]byte, bool, error) {
	var buf []byte
	for {
		frag, err := r.ReadSlice('\n')
		buf = append(buf, frag...)
		if len(buf) > maxBytes {
			return nil, errors.Is(err, bufio.ErrBufferFull), errFrameTooLarge
		}
		if err == nil || !errors.Is(err, bufio.ErrBufferFull) {
			return buf, false, err
		}
	}
}

func discardLine(r *bufio.Reader) error {
	for {
		_, err := r.ReadSlice('\n')
		if !errors.Is(err, bufio.ErrBufferFull) {
			return err
		}
	}
}

func writeResponse(w io.Writer, resp Response) error {
	raw, err := json.Marshal(resp)
	if err != nil {
		return err
	}
	if len(raw) > MaxResponseBytes {
		fallback, _ := json.Marshal(Response{
			JSONRPC: "2.0",
			ID:      resp.ID,
			Error:   &RPCError{Code: -32603, Message: "response exceeds 512 KiB limit"},
		})
		if len(fallback) > MaxResponseBytes {
			fallback, _ = json.Marshal(Response{
				JSONRPC: "2.0",
				ID:      json.RawMessage("null"),
				Error:   &RPCError{Code: -32600, Message: "response exceeds 512 KiB limit"},
			})
		}
		raw = fallback
	}
	_, err = fmt.Fprintf(w, "%s\n", raw)
	return err
}

func (s *Server) handleFrame(ctx context.Context, raw []byte) *Response {
	var anyVal any
	if err := decodeStrict(raw, &anyVal); err != nil {
		return &Response{
			JSONRPC: "2.0",
			ID:      json.RawMessage("null"),
			Error:   &RPCError{Code: -32700, Message: "parse error"},
		}
	}
	var envelope map[string]json.RawMessage
	if err := decodeStrict(raw, &envelope); err != nil || envelope == nil {
		return &Response{
			JSONRPC: "2.0",
			ID:      json.RawMessage("null"),
			Error:   &RPCError{Code: -32600, Message: "invalid json-rpc request"},
		}
	}
	var req Request
	if err := decodeStrict(raw, &req); err != nil {
		respID := json.RawMessage("null")
		if rawID, ok := envelope["id"]; ok {
			trimmed := bytes.TrimSpace(rawID)
			if isValidRPCID(trimmed) {
				respID = trimmed
			}
		}
		return &Response{
			JSONRPC: "2.0",
			ID:      respID,
			Error:   &RPCError{Code: -32600, Message: "invalid json-rpc request"},
		}
	}
	trimmedID := bytes.TrimSpace(req.ID)
	isNotification := len(trimmedID) == 0
	if !isNotification && !isValidRPCID(trimmedID) {
		return &Response{
			JSONRPC: "2.0",
			ID:      json.RawMessage("null"),
			Error:   &RPCError{Code: -32600, Message: "invalid json-rpc id"},
		}
	}
	if req.JSONRPC != "2.0" || strings.TrimSpace(req.Method) == "" {
		respID := json.RawMessage("null")
		if !isNotification {
			respID = req.ID
		}
		return &Response{
			JSONRPC: "2.0",
			ID:      respID,
			Error:   &RPCError{Code: -32600, Message: "invalid json-rpc request"},
		}
	}
	if isNotification {
		return nil
	}

	switch req.Method {
	case "initialize":
		return &Response{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"protocolVersion": ProtocolVersion,
				"capabilities": map[string]any{
					"tools": map[string]any{"listChanged": false},
				},
				"serverInfo": map[string]any{
					"name":    "agent-workbench-readonly",
					"version": s.version,
				},
			},
		}
	case "ping":
		return &Response{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  map[string]any{},
		}
	case "tools/list":
		return &Response{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"tools": toolDefinitions(),
			},
		}
	case "tools/call":
		return s.handleToolsCall(ctx, req)
	default:
		return &Response{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &RPCError{Code: -32601, Message: "method not found"},
		}
	}
}

func toolDefinitions() []ToolDefinition {
	return []ToolDefinition{
		{
			Name:        "list_projects",
			Description: "List registered projects in the pinned Workbench scope.",
			InputSchema: map[string]any{
				"type":                 "object",
				"properties":           map[string]any{},
				"additionalProperties": false,
			},
		},
		{
			Name:        "get_board",
			Description: "Get the read-only multi-repo task board and allowlisted Markdown checklists in the pinned scope.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"project_id": map[string]any{"type": "string"},
					"drift":      map[string]any{"type": "boolean"},
				},
				"additionalProperties": false,
			},
		},
		{
			Name:        "get_stats",
			Description: "Get offline aggregated usage and token counts in the pinned scope.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"days": map[string]any{"type": "integer", "minimum": 1, "maximum": analytics.MaxDays},
				},
				"additionalProperties": false,
			},
		},
		{
			Name:        "search_workbench",
			Description: "Search safe Workbench project, task, checklist, and config-root metadata in the pinned scope.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"q":     map[string]any{"type": "string", "minLength": 1, "maxLength": search.MaxQueryBytes},
					"kind":  map[string]any{"type": "string", "enum": []string{search.KindProject, search.KindTask, search.KindChecklist, search.KindConfig}},
					"limit": map[string]any{"type": "integer", "minimum": 1, "maximum": search.MaxLimit},
				},
				"required":             []string{"q"},
				"additionalProperties": false,
			},
		},
		{
			Name:        "get_sanitized_handoff",
			Description: "Read a scan-verified, policy-checked sanitized handoff export in the pinned scope.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"handoff_id":   map[string]any{"type": "string"},
					"target_agent": map[string]any{"type": "string"},
				},
				"required":             []string{"handoff_id", "target_agent"},
				"additionalProperties": false,
			},
		},
	}
}

type callParams struct {
	Name      string          `json:"name"`
	Arguments json.RawMessage `json:"arguments,omitempty"`
}

func (s *Server) handleToolsCall(ctx context.Context, req Request) *Response {
	var params callParams
	if err := decodeStrict(req.Params, &params); err != nil {
		return &Response{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &RPCError{Code: -32602, Message: "invalid tools/call params"},
		}
	}

	var (
		payload any
		callErr error
	)
	switch params.Name {
	case "list_projects":
		var args struct{}
		if len(bytes.TrimSpace(params.Arguments)) > 0 {
			if err := decodeStrict(params.Arguments, &args); err != nil {
				return toolErrorResp(req.ID, "invalid list_projects arguments")
			}
		}
		payload, callErr = s.store.ListProjects(s.scope)
	case "get_board":
		var args struct {
			ProjectID string `json:"project_id"`
			Drift     bool   `json:"drift"`
		}
		if len(bytes.TrimSpace(params.Arguments)) > 0 {
			if err := decodeStrict(params.Arguments, &args); err != nil {
				return toolErrorResp(req.ID, "invalid get_board arguments")
			}
		}
		payload, callErr = s.board.Build(ctx, board.QueryOptions{ProjectID: args.ProjectID, Drift: args.Drift}, s.scope)
	case "get_stats":
		var args struct {
			Days *int `json:"days"`
		}
		if len(bytes.TrimSpace(params.Arguments)) > 0 {
			if err := decodeStrict(params.Arguments, &args); err != nil {
				return toolErrorResp(req.ID, "invalid get_stats arguments")
			}
		}
		days := 0
		if args.Days != nil {
			if *args.Days < 1 || *args.Days > analytics.MaxDays {
				return toolErrorResp(req.ID, fmt.Sprintf("invalid days %d (must be 1..%d)", *args.Days, analytics.MaxDays))
			}
			days = *args.Days
		}
		payload, callErr = s.analytics.Summarize(analytics.QueryOptions{Days: days}, s.scope)
	case "search_workbench":
		var args struct {
			Q     string `json:"q"`
			Kind  string `json:"kind"`
			Limit *int   `json:"limit"`
		}
		if err := decodeStrict(params.Arguments, &args); err != nil {
			return toolErrorResp(req.ID, "invalid search_workbench arguments")
		}
		limit := 0
		if args.Limit != nil {
			if *args.Limit < 1 || *args.Limit > search.MaxLimit {
				return toolErrorResp(req.ID, fmt.Sprintf("invalid limit %d (must be 1..%d)", *args.Limit, search.MaxLimit))
			}
			limit = *args.Limit
		}
		payload, callErr = s.search.Search(ctx, search.QueryOptions{
			Query:    args.Q,
			Kind:     args.Kind,
			Limit:    limit,
			ReadOnly: true,
		}, s.scope)
	case "get_sanitized_handoff":
		var args struct {
			HandoffID   string `json:"handoff_id"`
			TargetAgent string `json:"target_agent"`
		}
		if err := decodeStrict(params.Arguments, &args); err != nil {
			return toolErrorResp(req.ID, "invalid get_sanitized_handoff arguments")
		}
		payload, callErr = s.redactions.ReadSanitizedHandoff(args.HandoffID, args.TargetAgent, s.scope)
	default:
		return &Response{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &RPCError{Code: -32602, Message: fmt.Sprintf("unknown tool %q", params.Name)},
		}
	}

	if callErr != nil {
		return toolErrorResp(req.ID, callErr.Error())
	}
	encoded, err := json.Marshal(payload)
	if err != nil {
		return toolErrorResp(req.ID, "failed to encode tool response")
	}
	return &Response{
		JSONRPC: "2.0",
		ID:      req.ID,
		Result: CallToolResult{
			Content: []TextContent{{Type: "text", Text: string(encoded)}},
		},
	}
}

func toolErrorResp(id json.RawMessage, msg string) *Response {
	return &Response{
		JSONRPC: "2.0",
		ID:      id,
		Result: CallToolResult{
			Content: []TextContent{{Type: "text", Text: msg}},
			IsError: true,
		},
	}
}

func isValidRPCID(raw []byte) bool {
	if len(raw) == 0 {
		return false
	}
	if raw[0] == '"' {
		var s string
		return json.Unmarshal(raw, &s) == nil
	}
	if raw[0] != '-' && (raw[0] < '0' || raw[0] > '9') {
		return false
	}
	var n int64
	if err := json.Unmarshal(raw, &n); err == nil {
		// Reject decimals/exponents even if integral.
		return !bytes.ContainsAny(raw, ".eE")
	}
	return false
}

func decodeStrict(raw []byte, dst any) error {
	if len(bytes.TrimSpace(raw)) == 0 {
		return errors.New("empty json")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return errors.New("trailing json")
	}
	return nil
}
