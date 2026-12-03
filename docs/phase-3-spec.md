# Phase 3 Specification — Disposable Cross-Repo Search Index & CLI Retention / GC

> **Status:** Approved implementation spec for Phase 3 (`Slice 3A-1` → `Slice 3B-2`).
> **Scope:** Zero-external-dependency (stdlib-only) per-scope search cache (`Phase 3A`) and CLI-only retention/garbage collection + doctor hardening (`Phase 3B`).

## 1. Goal & Non-Goals

### Goal
1. **Phase 3A — Disposable Cross-Repo Search Index (`internal/search`, `agw search`, `GET/HEAD /api/v1/search`, MCP `search_workbench`, Web UI `SearchCard`):**
   - Provide fast, deterministic, offline keyword search across projects, tracked tasks, allowlisted Markdown checklists, and config roots within permitted scopes.
   - Replace the deferred SQLite note with a 100% stdlib, rebuildable, per-scope JSON cache (`<scope>/cache/search-index.json`). Deleting `<scope>/cache/` loses zero authoritative state.
2. **Phase 3B — CLI Retention, Garbage Collection & Doctor Hardening (`internal/gc`, `agw gc`, `agw doctor`):**
   - Provide safe, dry-run-by-default CLI cleanup for expired restore previews, disposable caches, and optional `configs.git` snapshot pruning.
   - Extend `agw doctor` (`project.Store.InspectScopeReadOnly`) to validate `registry/usage-roots.json` schema, scope consistency, and registered directory health.

### Explicit Non-Goals
- **No external CGo/SQLite dependency.** `go.mod` remains stdlib-only.
- **No raw handoff bodies or secrets in the search index.** Canonical private handoff JSON, `MarkdownPreview`, and raw tool logs are never indexed.
- **No HTTP or MCP mutation endpoints for GC.** `agw gc` is strictly CLI-only.
- **No deletion of authoritative state.** `agw gc` never deletes `registry/`, `checkpoints/`, `handoffs/`, or `exports/`.

---

## 2. Phase 3A — Disposable Cross-Repo Search Index

### 2.1 Storage & Confinement
- Cache path: `<stateDir>/<scope>/cache/search-index.json` (`0700` dir, `0600` file, `MaxCacheBytes = 16 MiB`).
- All cache reads/writes use FD-confined primitives (`project.OpenDirAtReadOnly`, `project.EnsurePrivateDirAt`, `project.WriteJSONAtomicAt`) under `WithScopeReadLock` / `WithScopeWriteLock`.
- Corrupt, symlinked, oversized (`> 16 MiB`), or unknown-schema cache files are ignored/rebuilt fail-safely without failing search queries or leaking errors.
- Cache refresh runs out-of-lock (`board.Service.Build` + `ListConfigRoots`) and re-verifies project/root registrations before persisting `<scope>/cache/search-index.json` under `WithScopeWriteLock`.

### 2.2 Indexed Fields & Query Bounds
- Indexed document kinds (`kind`):
  - `project`: `project_id`, `name`, `scope`, `default_classification`, `allowed_agents`
  - `task`: `project_id`, `task_id`, `external_ref`, `classification`, latest checkpoint `objective` & `branch`
  - `checklist`: `project_id`, `rel_path`, `line`, `done`, `section`, `text`
  - `config`: `root_id`, `tool`, `surface`, `logical_path`
- Query bounds:
  - `q`: `1..256` UTF-8 bytes (trimmed, non-empty).
  - `kind`: optional (`"" | "project" | "task" | "checklist" | "config"`).
  - `limit`: `1..100` (default `25`; `0` -> `25`; `< 0` or `> 100` -> `ErrInvalidInput`).
- Deterministic ranking: exact ref/name match > prefix match > multi-token match > substring match, tie-broken by `scope` (`personal` then `work`), `kind`, `project_id`, `id`/`line`.

### 2.3 Surfaces & Slices
- **Slice 3A-1 (`internal/search`):** Index builder, tokenizer, disposable cache read/write, query engine, and unit/adversarial tests (corrupt/symlink/oversized cache fallback, cross-scope isolation, zero secret/handoff-body indexing).
- **Slice 3A-2 (CLI + HTTP + MCP):**
  - `agw search <query> [--scope personal|work] [--kind ...] [--limit 25] [--rebuild] [--json]`
  - `GET/HEAD /api/v1/search?q=...&scope=...&kind=...&limit=...` in `apiRouteTable` (`resolveRequestedScopes`, `403` when disabled, `405` without `Allow`, `OPTIONS` -> `403` without CORS, `Cache-Control: no-store`).
  - `search_workbench` read-only tool in `internal/mcp` (pinned to server's single scope).
- **Slice 3A-3 (Web UI + Playwright + Security Tests):**
  - `web/src/components/SearchCard.tsx` + `fetchSearch` (`AbortController`, `aria-pressed` kind filter, accessible focus rings, escaped plain text).
  - Extend `tests/security/e2e_lifecycle_test.go` (`/api/v1/search` default-deny `403`) and `web/tests/browser/security.spec.ts` (M0 `403`, M8 `?scope=work` `403`, Phase 3A search UI test with zero XSS and zero horizontal overflow at `1440x900` & `768x900`).

---

## 3. Phase 3B — CLI Retention, GC & Doctor Hardening

### 3.1 `agw gc` Policy (`internal/gc`, CLI-only)
- Command: `agw gc --scope <personal|work> [--apply] [--max-age-days 30] [--prune-snapshots] [--json]`.
- **Dry-run by default:** Without `--apply`, reports candidate deletions/actions without modifying disk.
- **Eligible targets (strictly bounded):**
  1. Expired restore previews in `<scope>/restores/previews/*.json` (`expires_at < now`, or older than `max-age-days`). Symlinks, FIFOs, and non-regular files fail closed without unlinking targets outside the FD-confined directory.
  2. Disposable `<scope>/cache/` entries (`search-index.json` or stale temp files).
  3. Snapshot pruning (only when `--prune-snapshots` AND `--apply` are set): runs bounded offline `git -C <configs.git> gc --prune=now` under scope write lock (`SanitizedGitEnv`, `umask 077`, re-verifying `0700`/`0600` tree permissions afterward).
- **Protected directories (never modified or deleted):** `registry/`, `checkpoints/`, `handoffs/`, `exports/`.

### 3.2 `agw doctor` Usage-Root Hardening
- Extend `project.Store.InspectScopeReadOnly` to validate `registry/usage-roots.json` (schema version, opaque `use_` IDs, valid tool, scope match, and directory accessibility via `OpenAbsDirChainNoFollow`), surfacing unhealthy roots in `ScopeInspection.UnhealthyRoots`.

### 3.3 Slices
- **Slice 3B-1 (`internal/gc` + `agw gc` + `agw doctor`):** Implementation + unit/adversarial tests (dry-run immutability, symlink/FIFO rejection, protected dirs untouched, `doctor` catches corrupt `usage-roots.json` or missing root).
- **Slice 3B-2 (Docs + Final Audit + Verification):** Sync `AGENTS.md`, `docs/architecture.md`, `README.md`, `web/src/App.tsx`; run `code-auditor` (`pro`) over `fbe7e29..HEAD`; fix any findings; run full §1 verification + `staticcheck` + source/binary `govulncheck`.
