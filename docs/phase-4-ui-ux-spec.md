# Phase 4 Specification — Modern UI/UX Control Plane & Existing HTTP Workflow Wiring

> **Status:** Reviewed implementation specification.
> **Baseline:** Commit `f0108fa` (`v0.3.0`, Phases `1`, `1.2`, `2A–2D`, and `3A–3B` verified complete).
> **Scope:** Frontend-only (`web/`) UI/UX modernization and wiring of existing Go HTTP routes with zero Go backend (`cmd/`, `internal/`) changes.

---

## 1. Goal, Scope & Explicit Non-Goals

### Goal
1. **Modernize the `web/` Control Plane:** Upgrade `web/` from its current prototype styling (`web/src/index.css` containing only `@import "tailwindcss";`, three minimal primitives in `web/src/components/ui/`, and ad-hoc inline `zinc-*` / `emerald-*` classes) into a cohesive, dark-first precision developer control plane with an optional light theme.
2. **Wire Existing Unwired HTTP Endpoints:** Extend the existing project-detail reader and expose the three mutation routes in `internal/server/server.go` (`POST /api/v1/checkpoints`, `POST /api/v1/handoffs/preview`, `POST /api/v1/handoffs/recover`, and `GET /api/v1/projects/{id}`) in `web/src/lib/api.ts` and the corresponding UI views.

### Explicit Non-Goals
- **Zero Go backend changes:** `cmd/` and `internal/` remain untouched — including `internal/security/middleware.go` and `ShellCSP`.
- **No weakening of Zero-Login M0 defaults:** Default `agw serve` keeps private views locked and clamped to `#overview`, renders the M0 unlock onboarding hint, and performs zero private API requests.
- **No moving CLI-only actions to HTTP:** Project/config/usage/validator registration (`agw project add`, `agw config add`, `agw stats add-root`, `agw validator add`), final handoff export (`agw handoff export`), single-file config restore execution (`agw config restore`), validator runs (`agw validator run`), and garbage collection (`agw gc`) remain strictly CLI-only.
- **No external network or CDN dependencies at runtime:** No Google Fonts `<link>`/`@import`, no external icon/chart CDNs, and no external API calls.

---

## 2. Hard Security, CSP & Verification Guardrails

These invariants are non-negotiable for both Codex implementation and any `ui-ux-pro-max` design recommendations:

1. **Strict `ShellCSP` (`internal/security/middleware.go`, untouched):**
   ```text
   default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; frame-ancestors 'none'; object-src 'none'; base-uri 'none'; form-action 'self'
   ```
   - **Override `ui-ux-pro-max` external font suggestions:** Ignore any Google Fonts `<link>` or `@import url(...)` URLs. All fonts must be bundled locally as `@fontsource` `.woff2` files emitted by Vite into `/assets/` and embedded into `internal/server/static/`.
   - **No runtime inline `style=""` or `<style>` injection (`style-src 'self'` without `'unsafe-inline'`):** Every Radix UI primitive and charting component is permitted **only when verified in compiled-bundle Playwright with zero CSP console errors**. Any Radix Popper primitive (`Select`, `Tooltip`, `Popover`) or charting widget (for example, Recharts inline style props) that emits runtime inline `style="..."` attributes MUST be replaced with a CSP-clean equivalent (such as Radix `Dialog`, `Tabs`, `Accordion`, `Switch`, and `Checkbox` without Popper positioning, native `<select>` or CSS-positioned menus, and CSP-safe `<canvas>` or SVG-attribute charts).
   - **Static asset serving:** `isAllowedShellPath` in `internal/security/middleware.go` allows only `/` and `/assets/*`. Verify bundled `.woff2` assets load from `/assets/*` with valid MIME types under `X-Content-Type-Options: nosniff` and zero browser console errors.
2. **Untrusted Content & XSS Boundary:**
   - All repository, task, checklist, search, handoff, diff, and config file content is untrusted display data. Render strictly as escaped React text nodes (`SafeMarkdownPreview` and plain JSX text).
   - Zero `dangerouslySetInnerHTML`, zero raw HTML parsing, and zero clickable external URLs constructed from untrusted data.
3. **Privacy Hygiene (`scripts/privacy-scan.sh`):**
   - Tracked files must never contain private-key headers, `AKIA`/`ASIA` access keys, or contiguous 12-digit numbers (outside `package-lock.json` integrity hashes).
   - Note that `web/dist/` and `internal/server/static/*` are gitignored; source files under `web/src/` and `web/tests/` are scanned.
4. **Playwright Accessibility & Layout Invariants (`web/tests/browser/security.spec.ts`):**
   - Zero unexpected console errors and zero `pageerror` events. Negative security cases explicitly account for the expected HTTP denials.
   - Single `<h1>` per view and strictly non-skipping heading hierarchy (`h1 -> h2 -> h3`).
   - Visible `:focus-visible` rings on all interactive controls; keyboard `Tab` order verified.
   - Zero horizontal overflow (`document.documentElement.scrollWidth <= document.documentElement.clientWidth`) at `1440x900` and `768x900` across every view and both dark and light themes.
   - Preserve existing `data-testid` hooks and M0/scope-isolation assertions (updating layout/tab-order selectors only in lockstep when an intentional UI change alters element order, without weakening any security check).

---

## 3. Design System, Theme & Typography Architecture

### Visual Direction & Theme Mode
- **Aesthetic:** Dark-first precision developer control plane (layered obsidian/slate surfaces, crisp 1px borders, subtle elevation, clear typographic hierarchy, and `prefers-reduced-motion` support).
- **Theme toggle:** Dark default (`<html lang="en" class="dark">`), paired with an accessible Light/Dark toggle persisted in `localStorage` under `agw.theme`.
- **CSP-safe theme hydration:** Because `script-src 'self'` blocks inline `<script>` in `web/index.html`, apply the stored theme class in `web/src/main.tsx` before `createRoot(...).render(...)` so the first React render uses the selected theme.

### Semantic CSS Tokens (`web/src/index.css`)
Define semantic custom properties in `web/src/index.css` via Tailwind CSS v4 `@theme` plus `:root` (light) and `.dark` (dark) token sets:
- **Surfaces:** `--surface-canvas`, `--surface-sidebar`, `--surface-card`, `--surface-elevated`, `--surface-code`
- **Borders & Text:** `--border-subtle`, `--border-strong`, `--text-primary`, `--text-secondary`, `--text-muted`, `--focus-ring`
- **Domain Semantic Tokens (consistent across every screen):**
  - **Scope badges:** `personal` (sky/cyan), `work` (amber/gold)
  - **Classification badges (monotonic rank 1→4):** `personal` (slate/sky), `general_development` (emerald), `internal` (amber), `sensitive` (rose/red, highest visual prominence)
  - **Status badges:** M0 Locked (emerald), Opt-In Active (amber), Error / Blocked (rose), Drift / Warning (amber)

### Self-Hosted Typography
- **UI Sans:** `@fontsource-variable/inter` (Latin subset)
- **Monospace:** `@fontsource-variable/jetbrains-mono` (Latin subset) — used for opaque IDs, commit SHAs, repo/file paths, CLI commands, unified diffs, and tabular metrics (`tabular-nums`).

### Reusable UI Primitive Kit (`web/src/components/ui/`)
- Upgrade `badge.tsx`, `button.tsx`, and `card.tsx` to consume semantic CSS tokens.
- Add domain and layout primitives:
  - `ScopeBadge` & `ClassificationBadge`
  - `CopyCommandButton` (copies CLI commands with `aria-live="polite"` confirmation)
  - `MetricStrip` for labeled summary values
  - Native dialogs and disclosures, with keyboard-operable tabs
  - `DiffViewer` (pure React line-by-line `+`, `-`, and `@@` styling without inline `style=""`)

---

## 4. Verified API Contracts for Currently Unwired HTTP Routes

All 4 endpoints already exist in `internal/server/server.go` (`apiRouteTable`) and enforce `Host`, `Sec-Fetch-Site: same-origin`, `X-AGW-Request: 1`, `Cache-Control: no-store`, and (for `POST`) canonical `Origin` + `Content-Type: application/json` + `DisallowUnknownFields`:

1. **`GET /api/v1/projects/{id}`** (`handleProjectByID`)
   - **Response `200`:** `{ project: ProjectDetail, checkpoints: CheckpointSummary[] }`
   - **`ProjectDetail` fields:** `schema_version`, `id`, `name`, `scope`, `repo_path`, `git_common_dir`, `default_classification`, `policy_revision`, `allowed_agents`, `config_root_ids`, `registration_revision`, `created_at`, `updated_at`.
2. **`POST /api/v1/checkpoints`** (`handleCheckpoints`)
   - **Request:** `{ project_id: string, task_ref: string, advisory_notes?: AdvisoryNotesPayload }`
   - **Response `201`:** `{ checkpoint: CheckpointSummary }`
3. **`POST /api/v1/handoffs/preview`** (`handleHandoffPreview`)
   - **Request:** `{ project_id: string, task_ref: string, source_checkpoint_id?: string, source_agent: string, target_agent: string, mode?: "quick" | "standard" | "detailed", classification?: "personal" | "general_development" | "internal" | "sensitive" }`
   - **Response `201`:** `{ handoff: HandoffSummary, redaction_report: RedactionReport }`
   - **`RedactionReport` fields:** `schema_version`, `id` (`red_...`), `handoff_id`, `project_id`, `task_id`, `scope`, `delivery_channel`, `export_payload_sha256`, `scanner_revision`, `policy_revision`, `notes_revision`, `evidence_notes_revision`, `evidence_observed_tests_digest?`, `target_agent`, `effective_classification`, `scan_outcome`, `findings: RedactionFinding[]` (`rule_id`, `severity`, `location`, `redacted_preview`), `blocked_by_policy`, `block_reasons`, `approved_by_user`, `approved_at?`, `approval_expires_at?`, `created_at`.
4. **`POST /api/v1/handoffs/recover`** (`handleHandoffRecover`)
   - **Request:** `{ project_id: string, task_ref: string, source_agent: string, target_agent: string, mode?: "quick" | "standard" | "detailed", classification?: string }`
   - **Response `201`:** `{ handoff: HandoffSummary }`

### Verified Enum & Policy Rules
- **Allowed agents (`internal/project/types.go`):** `kiro-cli`, `kiro-ide`, `claude-code`, `codex-cli`, `codex-web`, `agy-cli`, `agy-desktop`.
- **Handoff modes (`internal/handoff/types.go`):** `quick` (8 KiB cap), `standard` (24 KiB cap), `detailed` (24 KiB cap).
- **Classification rules:** `personal` (`personal` scope only), `general_development` and `internal` (`work` scope only), `sensitive` (both scopes; monotonic floor cannot downgrade).

---

## 5. Navigation Shell & Per-View UX Specifications

### Global Shell & Navigation
- **Desktop (`1024px+`):** Sticky left sidebar (`240px–256px`) with brand header, scope/mode badge, `<nav aria-label="Primary">` links with active rail indicator and `aria-current="page"`, Light/Dark theme toggle, and scope ceiling summary card.
- **Tablet / Split-Screen (`768px–1023px`):** Compact sticky top bar with accessible navigation links and theme toggle, maintaining zero horizontal overflow at `768x900`.
- **Command Palette (`Ctrl+K` / `Cmd+K`, opt-in mode only):** A native dialog with shortcuts to every view. Live `GET /api/v1/search` results open a filtered board or the matched config root. M0 mounts no palette.

### View 1 — Adaptive Overview (`#overview`)
- **M0 Mode (zero enabled read scopes):** Security posture banner, Backend Health KPI card, Browser-Isolation Smoke Test card, and upgraded M0 Unlock Onboarding card (`data-testid="m0-unlock-hint"`) with `CopyCommandButton` controls for CLI registration and `agw serve --enable-...` commands. Preserves `data-testid="smoke-count"` and `data-testid="smoke-result"`.
- **Opt-In Mode (`enabled_read_scopes.length > 0`):** Live Control Plane Dashboard with a KPI summary strip (active scopes, registered projects, tracked tasks, open checklists, stored handoffs, recent token rollup), quick-jump cards to recent projects/handoffs, and a **Loopback Diagnostics** disclosure containing Backend Health and the Smoke Test (`security.spec.ts` Tab-order / smoke assertions updated in lockstep if collapsed by default).

### View 2 — Cross-Repo Search (`#search`)
- Search bar with `/` focus shortcut, scope selector (when multiple scopes enabled), `aria-pressed` kind filter chips, and **clickable hits** that navigate directly to `#board` (pre-filtered by project/query) or `#config` (selecting the matched root).

### View 3 — Multi-Repo Task Board (`#board`)
- Top KPI summary strip, unified filter toolbar (text filter, scope, project, classification, All/Open/Done, `Compare Git changes`, and `Drift only` toggle when drift is active), collapsible project sections with CSP-safe checklist completion progress bars, and a **Project Detail Drawer/Dialog** wired to `GET /api/v1/projects/{id}` showing `repo_path`, `allowed_agents`, `policy_revision`, `registration_revision`, linked `config_root_ids`, and checkpoints.

### View 4 — Offline Usage & Quota Rollup (`#usage`)
- Scope selector (wired to existing `fetchStats(scope, days)`), `7d`/`30d`/`90d` segmented control, top KPI cards (active roots, sessions, requests, input/output tokens, cache reads and writes, plus the share of cache tokens read), **CSP-safe visual charts** (by-tool token breakdown + recent UTC daily trend, verified zero inline `style=""` CSP violations), accessible fallback tables, and root health warnings.

### View 5 — Handoffs & Checkpoints (`#handoffs`)
- Keyboard-operated tabs separate:
  1. **Handoff Previews & Redaction:** Master-detail view listing stored handoffs (kind, scope, classification, agent route, `estimated_tokens`, `capture_warnings`, `omitted_sections`), `SafeMarkdownPreview` reader, copyable CLI export command (`agw handoff export --handoff <id>`), **Generate Handoff Preview** (`POST /api/v1/handoffs/preview` displaying the live `RedactionReport` — `scan_outcome`, `blocked_by_policy`, `block_reasons`, and `findings` table), and **Recover Handoff** (`POST /api/v1/handoffs/recover`).
  2. **Checkpoints & Advisory Notes:** **Create Checkpoint** workflow (`POST /api/v1/checkpoints`) plus structured Checkpoint Advisory Notes editor preserving `409 Conflict` handling and `data-testid="checkpoint-notes-revision"`, `notes-save-status`, and `notes-save-error`.

### View 6 — Config Studio (`#config`)
- Master-detail split-pane layout: left pane for Config Root selector, topology/fs-type/drift summary, and browsable file list (ownership + write-policy badges, mandatory exclusions); right pane with tabbed **File Content / Unified Diff / Restore Preview** (`DiffViewer` with green `+`, rose `-`, sky `@@` lines), copyable CLI restore command (`agw config restore --execute --preview-id <id> --confirm-agent-stopped`), and an organized **Allowlisted Snapshots** panel.

---

## 6. Phased Implementation Slices

- **Slice 4A — Design System, Fonts, Theme & API Bindings:** Install the local `@fontsource` dependencies, define semantic CSS tokens (`web/src/index.css`), add Light/Dark hydration (`web/src/main.tsx`) and toggle, expand `web/src/components/ui/`, and extend project-detail reads and bind the three mutations to `web/src/lib/api.ts`.
- **Slice 4B — App Shell, Adaptive Overview, Command Palette & Interactive Search:** Upgrade `App.tsx` shell (desktop sidebar + `768px` top bar), adaptive Overview (M0 onboarding vs. Opt-In dashboard + Loopback Diagnostics), `Ctrl/Cmd+K` Command Palette, and jump-to-view `SearchCard`.
- **Slice 4C — Handoffs & Checkpoints Workflow Upgrade:** Wire `POST /api/v1/checkpoints`, `POST /api/v1/handoffs/preview` (with live `RedactionReport` viewer), and `POST /api/v1/handoffs/recover`; upgrade `CheckpointNotesCard` and Handoff master-detail previewer with copyable CLI export command.
- **Slice 4D — Config Studio Split-Pane, Usage Charts & Task Board Detail Drawer:** Split-pane `ConfigStudioCard` with inert `DiffViewer`, CSP-safe charts & scope selector in `UsageStatsCard`, and KPI/progress/project-detail (`GET /api/v1/projects/{id}`) in `TaskBoardCard`.
- **Slice 4E — Playwright Expansion, Docs Sync & Final Audit:** Expand `web/tests/browser/security.spec.ts` for dark/light themes, zero CSP violations and inline style mutations across dialogs, charts, and self-hosted fonts, new checkpoint/handoff preview/recover UI flows, project detail drawer, Command Palette M0 lock, and `1440x900`/`768x900` zero-overflow checks; sync `README.md` and `docs/architecture.md`; run full verification + `code-auditor`.

---

## 7. Verification Gate

Each slice runs `make test-web test-privacy test-browser`. Final sign-off must pass against the compiled embedded binary with a scrubbed Git environment:

```bash
HOME=/nonexistent GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1 \
  make fmt-check vet test-shell test-privacy test-go test-web test-security test-browser GO_TEST_FLAGS='-race -count=1'
```

## Review decisions

- **Tier 1 — Persisted workflow state.** A failed redaction scan can follow a stored handoff. Recovery can store a checkpoint before its handoff. Disable duplicate submissions, refresh stored records after errors, and require explicit retry. Display a report only beside its matching handoff.
- **Tier 2 — Policy and usability.** Select agents from the project allowlist. Default to inherited classification. Normal previews require a matching checkpoint. Recovery creates one. Use the CLI's `--handoff` flag. Leave approval to the operator.
- **Tier 2 — Browser verification.** A clean console alone cannot establish the absence of inline styles. Check the DOM, runtime CSP violations, font URLs and MIME types. Exercise the controls in each slice before proceeding.
- **Tier 3 — Component selection.** Use native dialogs, disclosures, select controls and SVG presentation attributes. Add third-party primitives only where an existing control lacks required behavior.

### Suggested Plan Patch

Verify the API contracts and local font delivery in 4A, scope clamping and keyboard routing in 4B, stored workflow results in 4C, and interactive details and charts in 4D. Reserve 4E for the cross-view, two-theme matrix and full suite. Use layered slate surfaces, readable sans-serif labels, and tabular monospace values. Pair status colors with explicit labels. Keep command text selectable when clipboard access fails.
