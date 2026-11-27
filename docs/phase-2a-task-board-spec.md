# Phase 2A Specification — Read-Only Multi-Repo Task Board

> **Status:** Approved implementation spec for Phase 2A (`Slice 2A-1` → `Slice 2A-3`).
> **Scope:** Read-only cross-repo task and Markdown checklist aggregation across registered `agw` projects.

## 1. Goal & Non-Goals

### Goal
Provide a deterministic, offline, read-only multi-repo Task Board (`internal/board`, `agw board`, `GET /api/v1/board`, and embedded Web UI) that aggregates:
1. Registered projects (`registry/projects.json`) per permitted scope.
2. Tracked Workbench tasks (`registry/tasks.json`) joined with latest checkpoint and latest handoff summaries.
3. Read-only Markdown task checklists (`- [ ]` / `- [x]`) parsed from a fixed allowlist of repository-relative documentation files.

### Explicit Non-Goals
- **No bidirectional Markdown editing or repository writes.** Repo files remain strictly read-only.
- **No Git subprocess execution during board loads.** Live Git-vs-TODO drift detection is deferred to Phase 2B.
- **No recursive directory walks or user-supplied file paths.** Only fixed allowlisted relative paths inside registered project roots are inspected.
- **No SQLite index in Phase 2A.** Aggregation runs directly against bounded registry files and bounded Markdown reads.

---

## 2. Security, Privacy & Confinement Invariants

1. **Physical Scope Partitioning:**
   - Scope reads acquire read locks (`project.Store.WithScopeReadLock`) strictly for permitted scopes in canonical order (`personal`, then `work`).
   - HTTP `GET`/`HEAD /api/v1/board` uses `resolveRequestedScopes` and stays disabled (`403 Forbidden`) unless the requested scope is explicitly enabled under the zero-login HTTP gate.
   - Optional `?project_id=` filtering validates `project.IsValidProjectID` before lookup and returns `404` if the project is outside the permitted scope(s).

2. **FD-Confined Read-Only Markdown Access:**
   - Open each registered `Project.RepoPath` with `openat`/directory flags (`O_RDONLY|O_DIRECTORY|O_CLOEXEC|O_NOFOLLOW`) and verify `fstat` reports a directory.
   - Open only fixed allowlisted relative paths:
     - `TODO.md`
     - `TASKS.md`
     - `docs/TODO.md`
     - `docs/TASKS.md`
   - Traverse every path segment via `openat(..., O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC)` and verify the leaf is a regular file (`S_ISREG`).
   - Missing files are omitted. Symlinks (`ELOOP`), FIFOs/devices (`ENXIO` or non-`S_ISREG`), and permission errors fail closed with `status: "skipped"` and a safe diagnostic code (`symlink_blocked`, `non_regular_file`, `unreadable`) without leaking raw host paths.

3. **Fail-Closed Size & Count Bounds:**
   - Read at most `MaxMarkdownFileBytes + 1` (`256 KiB + 1`) bytes per candidate file. Files exceeding `256 KiB` fail closed as `status: "too_large"` without partial parsing.
   - Reject non-UTF-8 files as `status: "invalid_utf8"`.
   - Cap parsed checklist items at `MaxItemsPerDoc = 200` per file while keeping accurate `open_count`, `done_count`, and `total_count` across the full file (`truncated: true` when total exceeds the display cap).
   - Cap rendered item text at `512` UTF-8 bytes (normalized single-line plain text, control chars stripped).

4. **Classification Floor Preservation:**
   - Task classification derives from the more restrictive of `Project.DefaultClassification` and persisted `TaskMapping.Classification`.
   - Never downgrade a historical `sensitive` task.

5. **Untrusted Display Data:**
   - Checklist text, section headings, task refs, and advisory objectives are untrusted plain text; render strictly as escaped text in React with zero raw HTML or `dangerouslySetInnerHTML`.

---

## 3. Data Model (`internal/board`)

- **`Board`:** `generated_at`, `scopes`, `summary` (`project_count`, `tracked_task_count`, `checkpoint_count`, `handoff_count`, `checklist_open`, `checklist_done`, `checklist_total`), `projects []ProjectBoard`.
- **`ProjectBoard`:** `project_id`, `name`, `scope`, `default_classification`, `allowed_agents`, `registration_revision`, `repo_accessible`, `repo_warning` (optional safe code), `tracked_tasks []TrackedTask`, `checklist_docs []ChecklistDoc`.
- **`TrackedTask`:** `task_id`, `external_ref`, `classification`, `created_at`, `checkpoint_count`, `handoff_count`, `latest_checkpoint` (optional compact summary: `id`, `branch`, `head_sha`, `dirty`, `capture_complete`, `changed_during_capture`, `captured_at`, `notes_revision`, `objective`, `observed_test_status`), `latest_handoff` (optional compact summary: `id`, `handoff_kind`, `classification`, `target_agent`, `created_at`).
- **`ChecklistDoc`:** `rel_path`, `status` (`ok` | `too_large` | `invalid_utf8` | `skipped`), `reason` (optional), `open_count`, `done_count`, `total_count`, `truncated`, `items []ChecklistItem`.
- **`ChecklistItem`:** `line`, `done`, `section`, `text`.

Deterministic ordering:
- Projects: scope (`personal` then `work`), then `name` (case-insensitive), then `project_id`.
- Tracked tasks: most recent activity timestamp descending, then `task_id`.
- Checklist docs: allowlist order (`TODO.md`, `TASKS.md`, `docs/TODO.md`, `docs/TASKS.md`).
- Checklist items: ascending line number.

---

## 4. Incremental Delivery Slices

- **Slice 2A-1 (`internal/board` + `project.ListTasks`):** Core read-only aggregator, FD-confined Markdown parser, and unit/adversarial tests (exact `256 KiB` vs `256 KiB + 1`, symlink/FIFO rejection, invalid UTF-8, item cap with exact totals, scope isolation, classification floor).
- **Slice 2A-2 (`agw board` CLI + `GET/HEAD /api/v1/board`):** CLI command (`--scope`, `--project`, `--json`), single-route-table HTTP endpoint, server tests, and `tests/security/` boundary tests.
- **Slice 2A-3 (Web UI + Playwright + Docs):** `TaskBoardCard` in `web/src/components/`, API client bindings, scope/project/classification/status filters, compiled-bundle Playwright desktop (`1440x900`) and split-screen (`768x900`) tests, and doc sync (`docs/architecture.md`, `AGENTS.md`, `README.md`).
