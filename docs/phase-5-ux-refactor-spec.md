# Phase 5 Specification — Product UX Refactor, Live Repo Visibility & Registry Cleanup

> **Status:** Phase 5 (Slices 5A–5E) complete on `feature/phase-4-control-plane`.
> **Scope:** Bounded Go + CLI additions (`agw project remove`, `agw config remove`, read-only `spec_docs` discovery, opt-in `board?git=1` summary) paired with a cohesive frontend UX overhaul (`Overview`, `Task Board`, resumable 3-step `HandoffWorkspace`, `Config Studio`, `Usage Stats`) and `docs/user-guide.md`.

---

## 1. Problem Statement, Goal & Explicit Non-Goals

### Real-World Dogfooding Pain Points
Testing `agw` immediately after registering `agent-workbench`, `agent-config`, `~/.gemini/config`, `~/.codex`, and usage roots exposed six product/UX gaps:
1. **Empty-looking projects:** Repositories without `TODO.md` render as blank cards showing opaque IDs (`proj_...`) and two scope/classification pills—giving zero visibility into current Git branch, dirty status, or existing `docs/*spec*.md` phases.
2. **Backend-leaking Handoff workflow:** `HandoffWorkspace` presents 7 raw dropdowns with disabled buttons and forces users to manually switch to `Checkpoints & notes`, create a checkpoint, switch back, and re-trigger preview—with no plain-English distinction between *Checkpoint*, *Handoff Preview*, and *Recovery*.
3. **Debug-centric Overview:** Opt-in Overview displays bare numeric counters and a prominent `hello-m0` Loopback Diagnostics Smoke Test instead of actionable project cards and 1-click workflow entry points.
4. **Opaque Config Studio & unremovable stale roots:** Config Studio leads with `cfg_...` IDs and internal enums (`symlink-to-tracked`, `eligible_for_restore`), and `agw` lacks CLI `remove` commands to clean up broken test roots (e.g., `/tmp/...`).
5. **Bare Usage visualization:** `UsageChart` renders unlabeled `64px` SVG bars above an unstyled HTML `<table>`, with no clear explanation when a registered root yields zero parsed events.
6. **Missing end-to-end user guide:** `docs/setup.md` covers `make build`, `agw doctor`, and `systemd`, but lacks a user walkthrough for registration, `TODO.md` formatting, `--enable-personal-reads`, handoffs, and `agw mcp serve`.

### Explicit Non-Goals
- **No weakening of Zero-Login M0 defaults:** Default `agw serve` stays locked to `#overview` with `m0-unlock-hint`, `smoke-count`, and zero private API requests.
- **No weakening of `ShellCSP`:** `internal/security/middleware.go` remains untouched (`style-src 'self'`, `font-src 'self'`, `script-src 'self'`). Zero inline `style=""` attributes and zero `<style>` injection.
- **No HTTP mutation for registration/removal/export/restore:** `project add/remove`, `config add/remove`, `handoff export`, `config restore`, `validator`, and `gc` remain strictly CLI-only.
- **No Git subprocesses on ordinary `GET /api/v1/board`:** Live Git summary runs only when `?git=1` (or `?drift=1`) is explicitly requested.
- **No destructive purge on registry removal:** `agw project remove` and `agw config remove` remove registry entries only—never deleting historical `tasks.json`, `checkpoints/`, `handoffs/`, `exports/`, `snapshots/`, or `restores/previews/`.

---

## 2. Backend & CLI Additions (`Slice 5A`)

### 2.1 CLI-Only Registry Removal (`agw project remove`, `agw config remove`)
- **Commands:**
  - `agw project remove --id <proj_...> [--json]`
  - `agw config remove --id <cfg_...> [--json]`
- **Locking & Two-Commit-Point Invariants (`internal/project`):**
  - Validate opaque ID (`IsValidProjectID` / `IsValidConfigRootID`).
  - Discover the owning scope read-only, release discovery locks, and re-read the target opaque ID under the owning scope write lock (`WithScopeWriteLock`; if dual-scope write locks are ever required, acquire `personal` before `work`).
  - **Config removal commit order:**
    1. Durably prune the `cfg_...` ID from `Project.ConfigRootIDs` in `registry/projects.json` first, bumping `RegistrationRevision` and `UpdatedAt` **only** for projects whose links actually changed.
    2. Only after the prune write is durable, delete the root from `registry/config-roots.json`.
    3. Report partial completion or `ErrDurabilityUncertain` explicitly; on retry, re-read both registries and always perform a successful registry-directory `Sync()` before deleting the root—even when the retry finds zero remaining links—preserving `RegistrationRevision` and `UpdatedAt` on already-pruned projects.
  - **Historical retention & live-ID mutation gates:**
    - Deletion invalidates the removed ID; re-registering the same path allocates a fresh opaque ID.
    - Retain `tasks.json`, `checkpoints/`, `handoffs/`, `exports/`, `snapshots/` manifests/refs, and `restores/previews/` on disk as historical records, and exclude removed registrations from all active views (`projects`, `config-roots`, `board`, `search`, and `GET /api/v1/handoffs` / `ListHandoffs`).
    - Require live registered project/root IDs under the scope lock at every mutation commit point: checkpoint creation, checkpoint notes updates (`UpdateCheckpointNotes`), handoff publication (`GenerateHandoffPreview` / `RecoverHandoff`), export, snapshot creation/use, and restore preview + final native rename (`RestoreService`). For `RestoreService`, preserve lock order `restores/.exec.lock` -> `<scope>/.lock` (never the reverse) and wrap only the brief final live-root recheck + `Renameat` inside `WithScopeReadLock`.
  - **Zero HTTP `DELETE` routes:** `apiRouteTable` in `internal/server/server.go` exposes no removal endpoints.

### 2.2 Bounded Read-Only Repo Spec Discovery (`internal/board/spec_docs.go`)
- **Narrow Allowlist & FD Confinement:**
  - Discover only `docs/*spec*.md` and `docs/specs/<one-dir>/*.md` relative to the pinned repository `rootFD`.
  - Use `openat(..., O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC)`, verify directory and regular-file types on opened descriptors (`fstat`), and skip symlinks, special files (FIFOs/sockets/devices), and unreadable entries.
- **Hard Bounds:**
  - Cap directory enumeration at `256` entries per directory and `16` sorted child directories under `docs/specs/`; skip and mark capped directories as incomplete.
  - Inspect at most `MaxSpecDocs = 20` sorted candidates, reading a `4,096`-byte prefix plus `1` lookahead byte (`limit+1`).
  - Parse complete lines, handle UTF-8 rune splits at the prefix boundary safely, and reject malformed UTF-8 in inspected text.
  - Return only relative paths and redacted, normalized `title` (`<= 256` bytes) and `status_hint` (`<= 160` bytes, matching both `Status:` and `> **Status:**`).
- **Schema & Caller Boundary:**
  - Add `SpecDocs []SpecDocSummary` (`rel_path`, `title`, `status_hint`) and `SpecDocsIncomplete bool` (`json:"spec_docs_incomplete,omitempty"`, `true` when directory enumeration or candidate caps are hit) to `ProjectBoard` (`json:"spec_docs"`).
  - Enable discovery for HTTP and CLI board reads only; keep MCP (`internal/mcp`) and search (`internal/search`) on their existing input set.
  - Extend `board.Service.Build`'s final registration recheck to discard `spec_docs` (and `spec_docs_incomplete`) on revision/path mismatch and omit removed projects.

### 2.3 Opt-In Bounded Live Git Summary (`GET /api/v1/board?git=1`)
- Ordinary `GET /api/v1/board`, denied requests, and malformed requests perform **zero** Git subprocesses (enforced in tests via subprocess counter).
- Accept strictly one `git=1` query value (reject malformed values) and preserve `drift=1`. Whenever **either** `git=1` or `drift=1` (or both) is enabled, start **one** shared 5-second deadline across all scopes and projects; when both are requested, share **one** status scan per repository (zero subprocess starts after expiry).
- Run repository Git inspection outside the scope lock via the existing bounded offline `gitops` runner from the pinned repository descriptor (verifying Git identity), then briefly reacquire the scope read lock to recheck registration revision and paths; discard `git_summary` on mismatch and omit removed projects.
- **Schema (`ProjectBoard`):**
  - `GitSummary *GitSummary` (`json:"git_summary,omitempty"`):
    - `head_state`: `"branch" | "detached" | "unborn"` (`omitempty` — omitted when inspection fails before reading `HEAD`, paired with `status: "incomplete"`)
    - `branch`: branch name (when `head_state == "branch"`)
    - `head_short_sha`: short commit SHA (omitted when unborn)
    - `last_commit_subject`: capped at `160` bytes (omitted when unborn)
    - `dirty_count`: count of porcelain status entries (omitted when status is untrusted or incomplete)
    - `status`: `"complete" | "incomplete"`
- **CLI parity:** `agw board [--git]` mirrors `?git=1`.

---

## 3. Frontend UX & Visual Refactor (`Slices 5B–5D`)

### 3.1 Resumable 3-Step Handoff Wizard (`Slice 5B` — `HandoffWorkspace.tsx`)
Replace the confusing 2-tab form with a guided **"Switch Agent / Create Handoff"** workflow:
1. **Step 1 — Select Project & Task:** Choose registered project + task reference (quick-pick existing tracked task or enter new ref).
2. **Step 2 — Agent Route, Mode & Quick Notes:** Choose `From Agent` → `To Agent` from project `allowed_agents`, plain-English mode selector (`Quick` 8 KiB / `Standard` 24 KiB / `Detailed` 24 KiB), classification override (`Inherit policy` default), and optional quick advisory objective/notes.
3. **Step 3 — Sanitized Preview & CLI Export:** Render `SafeMarkdownPreview`, live `RedactionReport` status (`passed` vs. blocked/findings table), and copyable `agw handoff export --handoff <id>` CLI command (unscanned stored handoffs labeled clearly as unscanned; approval stays CLI-only).
- **Resumable Submission & Partial-Failure Recovery:**
  - Freeze project, task, and agent inputs for the duration of one submission.
  - Wait for a successful checkpoint lookup before auto-capturing via `POST /api/v1/checkpoints`.
  - Save the returned checkpoint ID, merge quick edits into the full versioned `AdvisoryNotesPayload` (`PUT /api/v1/checkpoints/{id}/notes` with expected revision, preserving structured lists and keeping the draft on `409`), and pin that checkpoint ID on `POST /api/v1/handoffs/preview`.
  - Reuse the captured/pinned checkpoint ID if notes or preview fails; preserve existing latest-checkpoint server resolution when no checkpoint or notes edit pins the source.
  - On lost responses or redaction failures, reconcile stored records before offering another `POST`; keep confirmed results visible and release `busy` even if list refresh fails.
- **Secondary Actions:** `"Recover from Dirty Git State"` (`POST /api/v1/handoffs/recover`) and `"Checkpoints & Notes"` tab preserving `data-testid="checkpoint-notes-revision"`, `notes-save-status`, `notes-save-error`, and `409 Conflict` handling.

### 3.2 Actionable Overview & Human-First Task Board (`Slice 5C`)
- **Opt-In Overview (`App.tsx` + `OverviewSummary.tsx`):**
  - Replace bare text links with **Project Cards** showing project name, scope/classification badges, `spec_docs` count, checklist progress bar, and 1-click **"Start Handoff"** (preselects project in `#handoffs`) / **"Open Board"** actions.
  - Load live Git status (`?git=1`) **only after an explicit user action** (e.g., **"Refresh Git status"** button — never automatically on mount). Keep **Compare Git changes** as the `?drift=1` toggle.
  - Move Backend Health + Browser-Isolation Smoke Test into a compact **Loopback Diagnostics** disclosure (M0 locked mode stays unchanged, preserving `m0-unlock-hint` and `smoke-count`).
- **Task Board (`TaskBoardCard.tsx`):**
  - Human-first project headers (name, Git summary when loaded, checklist completion progress bar; opaque `proj_...` ID secondary).
  - Render `spec_docs` chips/list per project.
  - Show the copyable `TODO.md` starter hint **only** when `repo_accessible` is true, registration recheck succeeded, and the **unfiltered** `checklist_docs` confirms all 4 allowlisted checklist paths (`TODO.md`, `TASKS.md`, `docs/TODO.md`, `docs/TASKS.md`) are absent (distinct feedback for inaccessible repos, filtered items, or skipped checklists).

### 3.3 Human-First Config Studio, Usage Stats & Unified Styling (`Slice 5D`)
- Reuse native controls, `PanelTabs`, `CopyCommandButton`, and SVG presentation attributes (zero inline `style=""`, zero `<style>`).
- **Config Studio (`ConfigStudioCard.tsx`):** Display `Tool · Surface · Path` first, opaque `cfg_...` ID secondary; flag broken roots with copyable `agw config remove --id <cfg_...>` hint; map internal ownership enums to readable labels.
- **Usage Stats (`UsageStatsCard.tsx` + `UsageChart.tsx`):** Styled chart container with visible axis/value labels, styled data table, and helpful root-status hints when `0` events are parsed.
- **Unified Styling (`web/src/index.css`):** Consistent token-backed styling across tables, `<select>`, `<input>`, `<dialog>`, `<details>`, and status banners in both dark and light themes.

---

## 4. User Guide & Dogfooding (`Slice 5E`)

- **Create `docs/user-guide.md`:** Step-by-step walkthrough covering build/doctor, registering repos/configs/usage roots, `TODO.md` conventions (`##` sections, `- [ ]`, backticked paths), unlocking `--enable-personal-reads`, 3-step Handoff workflow + `agw handoff export`, Config Studio snapshots/restore, `agw mcp serve --scope personal`, and `agw gc`. Link from `README.md` and `docs/setup.md`.
- **Add `TODO.md` to `agent-workbench`:** Seed a real `TODO.md` so Task Board and Git drift work out of the box.

---

## 5. Per-Slice Implementation, Verification & Doc-Sync Gates

- **Slice 5A (Backend + CLI):** Run baseline Go suites -> write failing regression tests first -> implement contracts, backend logic, and HTTP/CLI wiring -> sync CLI usage, `README.md`, and `docs/architecture.md` -> rerun affected Go packages + full Go `-race` and security gates. Required regression tests: concurrent registration/rebind/removal vs. publication; prune rename-then-sync failure + retry preserving revision/timestamp; `/api/v1/handoffs` exclusion + artifact retention; symlinked ancestors/leaves, FIFOs, `limit+1` & UTF-8 boundary; `git=1` alone, `drift=1` alone, and both together; concurrent writer completing while Git inspection is blocked; zero-Git proof on ordinary/denied/malformed board requests.
- **Slice 5B (Handoff Wizard):** Gate with `make test-web test-privacy test-browser` testing partial successes, ambiguous/redaction failures, `409` conflicts, scope switches, and the existing manual checkpoint workflow.
- **Slice 5C (Overview + Task Board):** Gate with `make test-web test-privacy test-browser` testing project preselection, explicit Git refresh, delayed Git responses, scope loss, and omitted/incomplete metadata.
- **Slice 5D (Config Studio + Usage + Unified UI):** Gate with `make test-web test-privacy test-browser` testing stale config selections, restore eligibility, zero-event charts, and interactive controls.
- **Shared Browser Matrix (`5B–5D`):** Every UI slice must verify dark + light themes at `1440x900` and `768x900`, M0 direct hashes with zero private requests, existing `data-testid` selectors, keyboard focus, WCAG AA contrast, zero horizontal overflow, and zero `[style]`/`<style>` mutations or CSP violations against the compiled embedded binary.
- **Slice 5E (Docs + Final Sign-Off):** Walk `docs/user-guide.md` end-to-end using disposable repos and state, verify all links and commands, and run the final gate:
  ```bash
  HOME=/nonexistent GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1 \
    GOCACHE=/tmp/go-build XDG_CACHE_HOME=/tmp/xdg-cache \
    make fmt-check vet test-shell test-privacy test-go test-web test-security test-browser GO_TEST_FLAGS='-race -count=1'
  ```

---

## Review Decisions (Codex `$spec-plan-critic`)

- **Tier 1:** Config removal prunes `Project.ConfigRootIDs` durably before deleting the root and enforces a retry `regDir.Sync()` durability barrier; retained history stays on disk and inactive (including `/api/v1/handoffs`) while all mutation commit points require live registered IDs (`RestoreService` preserving `.exec.lock` -> `<scope>/.lock`); `board.Service.Build` discards `spec_docs` and `git_summary` on registration mismatch.
- **Tier 2:** Bounded `spec_docs` enumeration (`256` entries / `16` child dirs / `20` docs / `4,096+1` bytes / UTF-8 boundary, `spec_docs_incomplete`) for HTTP/CLI board only; single 5s deadline whenever `git=1`, `drift=1`, or both are enabled, out-of-lock Git inspection + read-lock recheck, optional `head_state` when incomplete, and zero-Git proof on ordinary/denied/malformed board requests; resumable wizard pinning checkpoint ID and reconciling ambiguous/redaction failures; unfiltered `TODO.md` starter gate; TDD test-first ordering + per-slice browser/doc gates in `5A–5D`.
- **Tier 3–4:** Kept additions in `internal/board/spec_docs.go`, `internal/gitops`, and existing UI primitives; gated `TODO.md` starter on all 4 checklist paths absent; accepted `> **Status:**` syntax; Overview Git summary triggered only on explicit user action.

---

## 6. Slice Progress

- **Slice 5A (Backend + CLI):** Complete & signed off (`2b37711`, `4713354`, `3e1014e`)
- **Slice 5B (Handoff Wizard):** Complete and signed off. TypeScript, privacy checks, and all 29 compiled browser tests passed.
- **Slice 5C (Overview + Task Board):** Complete. TypeScript, privacy checks, and all 31 compiled browser tests passed.
- **Slice 5D (Config Studio + Usage + Unified UI):** Complete. TypeScript, privacy checks, and all 33 compiled browser tests passed.
- **Slice 5E (User Guide + Dogfooding + Final Sign-Off):** Complete. `docs/user-guide.md`, `TODO.md`, and doc links verified end-to-end with disposable repos/state; `fmt-check`, `vet`, `test-shell`, `test-privacy` (7/7), `test-go` (`-race -count=1`, 16 packages), `test-web`, `test-security`, and `test-browser` (33/33) passed.
