# Phase 2C Specification — Offline Transcript / Usage & Quota Analytics

> **Status:** Approved implementation spec for Phase 2C (`Commit 2C-1` → `Commit 2C-3`).
> **Scope:** Deterministic, offline, read-only session/token/quota aggregation from explicitly registered local tool-log directories.

## 1. Goal & Non-Goals

### Goal
Provide a local-first, privacy-preserving usage and quota analytics subsystem (`internal/analytics`, `agw stats`, `GET /api/v1/stats`, and `UsageStatsCard`) that:
1. Requires explicit CLI-only registration of allowlisted log/usage directories per scope (`<scope>/registry/usage-roots.json`, opaque ID `use_<16-hex>`).
2. Streams `.jsonl` and `.json` usage logs via FD-confined read-only traversal and outputs **only** numeric and categorical rollups (sessions, requests, input/output/cache tokens, sanitized model names, UTC dates).
3. Enforces strict `personal`/`work` scope partitioning and zero-login HTTP read gates.

### Explicit Non-Goals
- **No uninvited home-directory scraping.** Workbench never reads `~/.claude`, `~/.codex`, `~/.kiro`, or `~/.gemini` unless the user explicitly registers a directory via `agw stats add-root`.
- **No raw transcript, prompt, response, or path persistence.** Raw text is discarded immediately after extracting numeric/categorical fields.
- **No paid API calls or network quota polling.** All aggregation is offline and deterministic.

---

## 2. Security, Privacy & Confinement Invariants

1. **CLI-Only Registration & Cross-Scope Isolation:**
   - `agw stats add-root` and `agw stats disable-root` are CLI-only (never exposed over HTTP).
   - `AddRoot` acquires dual-scope write locks in canonical order (`personal` -> `work`), rejects paths overlapping `stateDir` (`ErrStateInsideRepo`), and rejects paths overlapping usage roots, projects, or config roots in the opposite scope (`ErrCrossScopeConflict`).
   - Root paths are canonicalized and verified as real directories (`project.OpenAbsDirChainNoFollow` + `fstat`).

2. **FD-Confined Bounded Directory Walk & Streaming Parse:**
   - Walk each active root using `project.OpenAbsDirChainNoFollow` and `openat(..., O_RDONLY|O_NONBLOCK|O_NOFOLLOW|O_CLOEXEC)` + `fstat` (skipping symlinks, FIFOs, sockets, devices, and unreadable entries as `files_skipped` without leaking host paths).
   - Hard resource bounds per root:
     - `MaxWalkDepth = 4`
     - `MaxFilesPerRoot = 200` (`.jsonl` / `.json` regular files)
     - `MaxFileBytes = 4 MiB` (files `> 4 MiB` skipped fail-closed)
     - `MaxRootBytes = 16 MiB` total bytes read per root (`truncated = true` when exceeded)
     - `MaxLineBytes = 256 KiB` per JSONL line (`malformed_lines` incremented on oversized/invalid lines)

3. **Zero Raw Content Exposure:**
   - Session IDs are hashed with SHA-256 (`16` hex chars) in memory solely to count distinct sessions; neither raw nor hashed session IDs are returned.
   - Model identifiers are sanitized to `[A-Za-z0-9._:-]` (max `64` chars; anything else becomes `"unknown"`).
   - **Never** include prompts, messages, tool outputs, file paths, or error payloads from log records in CLI, HTTP, or UI responses.

4. **Non-Starving Lock Discipline:**
   - Read `usage-roots.json` under `WithScopeReadLock`, release the lock, stream-parse roots out of lock, and run a brief follow-up `WithScopeReadLock` to verify each root's `RegistrationRevision` and `ExpectedResolvedPath` before aggregating into the final `Report` (marking changed roots `accessible: false`, `warning: "root_changed"`).

---

## 3. Data Model (`internal/analytics`)

- **`UsageRoot`:** `schema_version`, `id` (`use_<16-hex>`), `scope`, `tool` (`claude-code` | `codex-cli` | `kiro-cli` | `agy-cli` | `generic-jsonl`), `label`, `resolved_path`, `registration_revision`, `disabled`, `created_at`, `updated_at`.
- **`Report`:** `generated_at`, `scopes`, `days` (`1..365`, default `30`), `summary` (`UsageSummary`), `by_tool` (`[]ToolUsage`), `by_day` (`[]DayUsage`), `roots` (`[]RootSummary`).
- **`UsageSummary`:** `root_count`, `active_root_count`, `files_scanned`, `files_skipped`, `malformed_lines`, `truncated`, `sessions`, `requests`, `input_tokens`, `output_tokens`, `cache_read_tokens`, `cache_write_tokens`.
- **`ToolUsage`:** `tool`, `models` (`[]string`), `sessions`, `requests`, `input_tokens`, `output_tokens`, `cache_read_tokens`, `cache_write_tokens`.
- **`DayUsage`:** `date` (`YYYY-MM-DD` UTC), `requests`, `input_tokens`, `output_tokens`, `cache_read_tokens`, `cache_write_tokens`.
- **`RootSummary`:** `root_id`, `scope`, `tool`, `label`, `disabled`, `accessible`, `warning` (optional safe code), `files_scanned`, `files_skipped`, `malformed_lines`, `truncated`, `requests`, `input_tokens`, `output_tokens`, `cache_read_tokens`, `cache_write_tokens`.
