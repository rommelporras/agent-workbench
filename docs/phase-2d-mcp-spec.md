# Phase 2D Specification — Optional Read-Only Local MCP Server

> **Status:** Approved implementation spec for Phase 2D (`Commit 2D-1` → `Commit 2D-2`).
> **Scope:** Opt-in, single-scope-pinned, strictly read-only stdio JSON-RPC 2.0 MCP server (`agw mcp serve --scope <personal|work>`).

## 1. Goal & Non-Goals

### Goal
Allow external MCP-capable coding clients (started explicitly by the user) to query a single pinned Workbench scope over stdio JSON-RPC 2.0 (`internal/mcp`, `agw mcp serve`) using four strictly read-only tools.

### Explicit Non-Goals
- **No write/mutation tools.** Registration, checkpoints, notes, redaction approvals, exports, snapshots, restores, and validators remain unavailable over MCP.
- **No multi-scope serving.** Each `agw mcp serve` process is pinned at startup to exactly one `--scope` (`personal` or `work`).
- **No unredacted/canonical private handoffs.** Handoff reads run through `redaction.Service.ReadSanitizedHandoff` and fail closed on policy denial or secret findings.
- **No network listener.** Transport is strictly local `stdin`/`stdout` (diagnostics only to `stderr`).

---

## 2. Security, Scope & Framing Invariants

1. **Mandatory Single-Scope Pinning:**
   - `--scope` is required and validated via `project.ValidScope`. Missing or invalid scope exits `2`.
   - Every tool handler passes `[]project.Scope{s.scope}` exclusively; cross-scope IDs fail closed as not found / denied.

2. **Strictly Read-Only Execution (Zero Disk Mutations):**
   - `ReadSanitizedHandoff` runs under `WithScopeReadLock`, computes monotonic classification floor across `proj.DefaultClassification`, `taskMap.Classification`, and `curHof.Classification` (failing closed on invalid/corrupt classifications or unchecked empty floors), checks checkpoint notes/evidence freshness, builds the export payload, runs `ScanArtifact`, and evaluates `evaluateExportPolicy` for `target_agent`.
   - If policy denies or `len(findings) > 0`, `get_sanitized_handoff` fails closed with an error without returning payload bytes or writing any file to disk.

3. **Bounded Stdio Framing:**
   - Newline-delimited JSON-RPC 2.0 messages on `stdin` / `stdout`.
   - Max request frame: `256 KiB` (`MaxRequestBytes`). Oversized frames return JSON-RPC `-32600` (Invalid Request) and discard the rest of the line without unbounded allocation.
   - Max response payload: `512 KiB` (`MaxResponseBytes`). Oversized tool outputs fail closed with `-32603` / tool error.

---

## 3. MCP Methods & Tool Allowlist

- **Protocol methods:** `initialize`, `notifications/initialized` (notification: no response), `ping`, `tools/list`, `tools/call`. Unknown methods return `-32601`.
- **Tools:**
  1. `list_projects` (`{}`) — lists registered projects in the pinned scope.
  2. `get_board` (`{"project_id"?: string, "drift"?: boolean}`) — returns `board.Board` for the pinned scope.
  3. `get_stats` (`{"days"?: integer}`) — returns `analytics.Report` for the pinned scope.
  4. `get_sanitized_handoff` (`{"handoff_id": string, "target_agent": string}`) — returns sanitized handoff Markdown + metadata only when redaction scan passes (`0` findings) and export policy permits `target_agent`.
