# Agent Workbench (`agw`) — Phase 1 Specification

> **Status:** Phase 1 Specification — **Implemented (`v0.2`, Milestones 0–8)**.

## 1. Release Strategy & Trust Boundary

Phase 1 delivers two focused workspaces incrementally, with **basic automated security tests and real-browser CI starting in Milestone 0**:

- **Release `v0.1` (Milestones 0–4): Handoff & Quota Recovery**
  Foreground WSL2 baseline (`127.0.0.1:<port>`, default `47821`; opt-in `systemd --user` boot profile qualified separately), zero-login HTTP limited to shell/health/smoke in M0 (private work HTTP reads gated until user-bound access or explicit scope opt-in), CLI-only registration, bounded read-only Git inspection, checkpoints with checkpoint-owned notes, bounded handoffs & recovery, export-time payload-bound redaction, and **CLI-by-default export (`agw handoff export`)**.
- **Release `v0.2` (Milestones 5–8): Native Config Studio & Integration Hardening**
  Read-only config browsing with mandatory exclusions overriding `include_globs`, expected-vs-observed per-file ownership & filesystem-type checks, allowlisted Git-backed snapshots scanning the exact blob buffer before commit, **CLI-by-default single-file restore (`agw config restore`)** on WSL ext4, and full end-to-end security/race hardening.
- **Phase 1.2 (Follow-up):** Allowlisted read-only validator runner (fixed executable, fixed argv, scrubbed env without AWS credentials, timeout, explicit confirmation).
- **Deferred (Phase 2 / Phase 3):** Read-only Multi-Repo Task Board, Git-vs-TODO Drift Detector, offline transcript/usage analytics, and optional read-only local MCP server.

**Trust Boundary Invariant:** Agent Workbench is an application-level policy and accidental-disclosure prevention layer, **not** an OS agent sandbox. Loopback TCP carries no WSL user identity; any reachable local caller can supply HTTP headers to an exposed zero-login route. AWS-connected operations and live AWS data remain Kiro CLI-only; `sensitive` tasks cannot be downgraded; and sanitizing a handoff never authorizes direct repository access.

---

## 2. Core Data Contracts (`schema_version: 1`)

All persisted records are versioned JSON (`schema_version: 1`) stored under `~/.local/share/agent-workbench/<scope>/` (`0700` dirs, `0600` files) using per-scope `.lock` files across full read–modify–write cycles (and canonical dual-lock ordering `personal` → `work` for registration/rebind) with atomic replacement. **Unknown `schema_version` values fail closed** with an explicit diagnostic (no migration engine in Phase 1).

| Entity | Required Fields & Semantics |
|---|---|
| **`Project`** | `schema_version`, `id` (stable opaque ID), `name`, `scope` (`personal` \| `work`, server-enforced via lookup), `repo_path` (canonical root), `git_common_dir` (repo identity), `default_classification` (`sensitive` \| `internal` \| `general_development` \| `personal`), `policy_revision`, `allowed_agents[]` (`kiro-cli`, `kiro-ide`, `claude-code`, `codex-cli`, `codex-web`, `agy-cli`, `agy-desktop`), `registration_revision`. Linked worktrees receive distinct project `id`s sharing `git_common_dir`; conflicting scopes sharing `git_common_dir` are rejected under dual-scope locking; moved checkouts retain their `id` via `agw project rebind`. |
| **`ConfigRoot`** | `schema_version`, `id`, `tool`, `surface` (`wsl_cli` \| `windows_desktop` \| `project_local`), `scope`, `logical_path`, `expected_resolved_path`, `observed_resolved_path` (`null`/omitted when dangling or inaccessible), `expected_kind` (`regular_file` \| `directory` \| `symlink`), `write_policy`, `registration_revision`, `observed_at`, `include_globs[]`, `exclude_globs[]`, `snapshot_exclude_globs[]`. Mandatory exclusions override `include_globs` for both browsing and snapshots. Per-file 6-dimension ownership (`fs_kind`, `resolution_status`, `git_provenance`, `config_provenance`, `drift_status`, `write_policy`) and filesystem type are computed dynamically on inspection; unresolved ownership or unregistered nested links default to `write_policy: blocked`. |
| **`Checkpoint`** | `schema_version`, `id`, `project_id`, `task_id` (opaque storage ID mapped from `task_ref`), `task_ref`, `capture_started_at`, `capture_finished_at`, `capture_complete`, `changed_during_capture`, `git_state` (branch, `head` incl. unborn/detached, local-only upstream & ahead/behind, staged/unstaged/unmerged/untracked counts), `fingerprint_version: 1`, `worktree_fingerprint`, `observed_tests[]` (empty when no Workbench-observed run occurred; `status`: `not_run` \| `observed` \| `stale` \| `unknown`, `command_ref`, `exit_code`, `observed_at`, `test_worktree_fingerprint`), `notes` (`advisory_notes` incl. `reported_tests[]`, `notes_revision`, `advisory_notes_updated_at`, nullable when none recorded). |
| **`Handoff`** | `schema_version`, `id`, `handoff_kind` (`normal` \| `recovery`), `created_at`, `project_id`, `task_id`, `task_ref`, `source_checkpoint_id`, `source_notes_revision`, `live_checkpoint_id` (required for `recovery`, bound to same `project_id` + `task_id`), `scope`, `classification` (most restrictive of project/task policy; `sensitive` project cannot be downgraded), `source_agent`, `target_agent`, `mode` (`quick` \| `standard` \| `detailed`), `machine_verified` (repo state, changed files, diff stat, `worktree_fingerprint`, `observed_tests[]`), `advisory_agent_notes` (`objective`, `requirements`, `acceptance_criteria`, `constraints`, `source_references[]`, `completed[]`, `decisions[]`, `assumptions[]`, `known_issues[]`, `next_steps[]`, `reported_tests[]`, `advisory_notes_updated_at`), `capture_warnings[]`, `omitted_sections[]`, `verification_contract`. |
| **`RedactionReport`** | `schema_version`, `handoff_id`, `scope` (server-derived), `delivery_channel` (`file` \| `clipboard`), `export_payload_sha256`, `scanner_revision`, `policy_revision`, `notes_revision`, `target_agent`, `effective_classification`, `scan_outcome` (`passed` \| `failed`), `findings[]` (`rule_id`, `severity`, `location`, `redacted_preview`), `blocked_by_policy`, `approved_by_user`, `approved_at`, `approval_expires_at`. |
| **`ConfigSnapshot`** | `schema_version`, `id`, `scope`, `root_id`, `immutable_commit_sha`, `capture_policy_revision`, `created_at`, `reason`, `manifest_complete`, `capture_warnings[]`, `file_manifest[]` (`relative_path`, `sha256`, `mode`). |
| **`RestorePreview`** | `schema_version`, `preview_id`, `root_id`, `registration_revision`, `file_id`, `source_store` (`native_repo_git` \| `private_configs_git`), `source_repo_or_root_id`, `source_manifest_entry`, `target_resolved_path`, `expected_current_sha256`, `replacement_sha256`, `snapshot_commit_sha`, `expires_at`. |

### Fingerprint, Provenance & List-State Rules
- **Deterministic Fingerprint (`fingerprint_version: 1`):** Computed over sorted records using raw NUL-delimited path-byte encoding (`-z`, safely encoded for non-UTF-8 paths at JSON boundaries) and explicit record tags covering canonical unborn/detached `HEAD`, index/staged entries, unmerged conflict stages (`1`/`2`/`3`), tracked working-tree modifications & content hashes, symlinks hashed as links, modes/deletions/renames, and untracked-path inventory (excluding untracked file contents). Milestone 2 enforces bounds on bytes read, elapsed time, and child processes, and publishes a golden fixture with an expected SHA-256 digest.
- **Test Evidence Provenance:** `observed_tests[]` remains empty when there was no Workbench-observed execution. User/agent-claimed tests live strictly in `advisory_agent_notes.reported_tests[]`. Any `capture_complete == false` or `changed_during_capture == true` takes precedence and forces freshness to `unknown`; untracked files or post-run fingerprint changes mark `observed` runs `stale`/`unknown`.
- **Structured Task Lists (`requirements`, `acceptance_criteria`, `constraints`):** Each carries an explicit `list_state` (`unknown` | `provided` | `confirmed_empty`) and per-item provenance (`user` | `agent` | `document`).
- **Minimum `verification_contract`:** Instructs the receiver to independently inspect repository files, Git state, and tests permitted by its repo access; treat prior notes/decisions as advisory; and revise or replace the prior approach when justified. Recovery handoffs with no prior checkpoint reasoning display an explicit `unknown` marker.

---

## 3. Handoff Generation, Advisory-Note Ingestion, Token Budgets & Constrained Git WIP

### Advisory-Note Ingestion (`v0.1` Workflow)
Users or source agents supply structured advisory notes persisted directly on `Checkpoint` without hooks, MCP, or extra LLM calls:
- **CLI:** `agw checkpoint create --project <id> --task <ref> [--notes-file <path> | --notes-json -]`
- **Web UI (when enabled):** Structured checkpoint form (`PUT /api/v1/checkpoints/{id}/notes` with `notes_revision` check)
- Updating notes increments `notes_revision`, refreshes `advisory_notes_updated_at`, and invalidates any prior `RedactionReport` approval. Milestone 3 handoff previews remain strictly private inside Workbench until Milestone 4 authorizes external delivery.

### Token & Byte Budgets
| Mode | Target Estimated Tokens | Hard Markdown Ceiling | Typical Use |
|---|---|---|---|
| `quick` | ~1,000 | 8 KB | Small, focused task transfer |
| `standard` | ~2,500 | 24 KB (default) | Normal multi-file feature or bugfix |
| `detailed` | ~5,000 | 24 KB (default) | Complex architecture or investigation |

- Budgets use deterministic offline estimation and list excluded items in `omitted_sections[]`. Full conversation transcripts and uncapped Git patches are never included by default.

### Constrained Offline Read-Only Git WIP Rules
- **Never** run `git commit`, `git stash`, `git checkout`, `git switch`, or create worktrees.
- Execute only allowlisted read-only subcommands with `--no-optional-locks`, disabled external diff/textconv/fsmonitor/hooks helpers, sanitized `GIT_*` env, `GIT_TERMINAL_PROMPT=0`, `--no-lazy-fetch` (or verified offline partial-clone equivalent), plus explicit bounds on bytes read, elapsed time, and child processes. Record untracked file names only.

### Export-Time Recheck & Storage Rules
- Private canonical JSON handoffs and sanitized exports are stored **separately** under `~/.local/share/agent-workbench/<scope>/` using opaque `task_id` paths (never inside a project repo).
- The redaction scanner inspects the **entire** export artifact (filenames, branch names, doc references, metadata, advisory notes, and body).
- **CLI-by-default final export (`agw handoff export`):** Recheck and delivery are serialized under the scope lock against concurrent edits, verifying `approved_by_user == true`, `scan_outcome == passed`, `blocked_by_policy == false`, non-expired `approval_expires_at`, and exact match on `export_payload_sha256`, `delivery_channel`, server-derived `scope`, `target_agent`, `effective_classification`, `notes_revision`, `policy_revision`, and `scanner_revision`. Any scanner-rule change forces a fresh scan.
- **Clipboard export is prohibited by default for `sensitive` tasks.**

---

## 4. Native Config Studio & Single-File Conservative Restore Workflow

Config Studio progresses from **read-only inspection** (Milestone 5) → **allowlisted blob-buffer snapshots** (Milestone 6) → **CLI-by-default single-file restoration** (Milestone 7):

- **Milestone 7 Scope & Execution:** Under the zero-login design, the browser prepares `RestorePreview` (when enabled) while **`agw config restore` executes in the local CLI by default**. Supports **single-file restoration only** of explicitly eligible existing regular files on WSL ext4 (no multi-file restores, deletions, creations, symlink repair, mutable/materialized configs, or `/mnt/c/` restores).
- **6-Step Single-File Restore Workflow (Reject Before Backup):**
  1. **Select root & snapshot** — display `tool`, `surface`, `logical_path`, `resolved_path`, per-file ownership, `source_store`, `source_repo_or_root_id`, `source_manifest_entry`, and immutable `snapshot_commit_sha`.
  2. **Inspect diff & issue `RestorePreview`** — bind `preview_id`, `registration_revision`, `source_store`, `expected_current_sha256`, `replacement_sha256`, and `expires_at`.
  3. **Verify eligibility, preview & backup safety BEFORE backup** — reject expired previews, stale `registration_revision`, `nlink > 1`, unsupported metadata/mode, parent/target mismatch, unexpected/detached symlinks, mutable/materialized/Windows targets, hash mismatches, or targets failing backup eligibility/secret scan (aborting before writing to `configs.git`), and require user confirmation that the target agent is stopped.
  4. **Verify replacement bytes & create pre-restore backup** — read replacement bytes from the bound `source_store` + `source_manifest_entry`, verify SHA-256 == `replacement_sha256`, and commit the **exact scanned preimage buffer** as backup in `configs.git` under the scope lock.
  5. **Atomic single-file replace** — write sibling temp file preserving permitted mode, re-read and re-verify source SHA-256 immediately before `os.Rename` (abort on mismatch).
  6. **Post-write verification** — recalculate SHA-256 and report exact outcome (explicitly reporting if `os.Rename` already succeeded before a post-write check failed).

---

## 5. CLI (`agw`) & REST API (`/api/v1`) Surface

Both interfaces share the same Go internal services. Project and config-root registration are **CLI-only** in Phase 1. Listener bind, exact `Host`, and canonical `Origin` are derived from **one validated configured port** (default `47821`). Unlisted methods/routes are denied; `X-Forwarded-*`/`Forwarded` are ignored; `GET`/`HEAD` are side-effect-free; HTTP server enforces finite `ReadHeaderTimeout`, `ReadTimeout`, `WriteTimeout`, `IdleTimeout`, `MaxHeaderBytes`, and `MaxBytesReader`. *(Skip OpenAPI codegen in Milestone 0; keep hand-aligned Go structs and TypeScript types.)*

- **Bundled SPA shell (`GET /`, `/assets/*`):** Exact `Host`, HTTP header `Content-Security-Policy` with `frame-ancestors 'none'`, locally bundled assets only, zero CORS.
- **Liveness (`GET /healthz`):** Exact `Host`, minimal `{"status":"ok"}` (zero sensitive data, for operator/systemd), `Cache-Control: no-store`.
- **API reads (`GET /api/v1/*`):** Exact `Host`, `Sec-Fetch-Site: same-origin`, `X-AGW-Request: 1`, `Cache-Control: no-store`, zero CORS. *Private work `GET` routes remain disabled by default until user-bound access or explicit config opt-in acknowledging loopback caller disclosure.*
- **API mutations (`POST`/`PUT` `/api/v1/*`):** Exact `Host`, canonical `Origin`, `Sec-Fetch-Site: same-origin`, `Content-Type: application/json`, `X-AGW-Request: 1`, `Cache-Control: no-store`, zero CORS. *`handoffs/export` and `config-roots/{id}/restore` remain disabled over zero-login HTTP by default (CLI-executed via `agw handoff export` and `agw config restore`).*
- **API preflight (`OPTIONS /api/v1/*`):** Rejected (`403 Forbidden`) with zero `Access-Control-Allow-*` headers.

### Initial CLI Commands
| Command | Purpose |
|---|---|
| `agw serve` | Start foreground WSL2 `127.0.0.1:<port>` server (default `47821`; opt-in `systemd --user` profile documented separately) |
| `agw doctor` | Verify runtime tools, permissions, and registered root health |
| `agw project list \| add \| rebind \| inspect` | List, register (**CLI-only**), rebind moved repo paths, or run bounded Git inspection |
| `agw config list \| add \| inspect \| snapshot \| restore` | Register (**CLI-only**), inspect, snapshot, or execute single-file restore (**CLI-by-default**) |
| `agw checkpoint create \| notes` | Capture Git state & update checkpoint-owned `--notes-file` / `--notes-json` |
| `agw handoff preview \| export \| recover` | Generate, redact-preview, execute final export (**CLI-by-default**), or recover a handoff |

### Initial REST Endpoints (`/api/v1` + `/healthz`)
| Endpoint | Method | Purpose & Exposure |
|---|---|---|
| `/healthz` | `GET` | Minimal liveness (`{"status":"ok"}`, exact `Host`) |
| `/api/v1/health` | `GET` | Same-origin browser API health (M0) |
| `/api/v1/smoke` | `POST` | M0 side-effect-free synthetic test mutation route |
| `/api/v1/projects` | `GET` | List registered projects (work scope gated) |
| `/api/v1/projects/{id}` | `GET` | Project details & checkpoints (work scope gated) |
| `/api/v1/checkpoints` | `POST` | Create checkpoint for registered project (opt-in scope) |
| `/api/v1/checkpoints/{id}/notes` | `PUT` | Update checkpoint-owned advisory notes (opt-in scope) |
| `/api/v1/handoffs` | `GET` | List stored handoffs (work scope gated) |
| `/api/v1/handoffs/preview` | `POST` | Generate private handoff + `RedactionReport` preview (opt-in scope) |
| `/api/v1/handoffs/recover` | `POST` | Reconstruct recovery handoff (opt-in scope) |
| `/api/v1/config-roots` | `GET` | List registered config roots (work scope gated) |
| `/api/v1/config-roots/{id}/files` | `GET` | Browse allowlisted files & ownership (work scope gated) |
| `/api/v1/config-roots/{id}/diff` | `GET` | Compare file revisions (work scope gated) |
| `/api/v1/config-roots/{id}/snapshots` | `GET` \| `POST` | List or create allowlisted snapshots (work scope gated / opt-in scope) |
| `/api/v1/config-roots/{id}/restore-preview` | `POST` | Preview single-file restore & `RestorePreview` (execute via `agw config restore`) |

---

## 6. Milestones 0–8 & Incremental Acceptance Criteria

Automated tests and CI start in **Milestone 0** and expand with every milestone:

| Milestone | Deliverable | Key Acceptance Criteria |
|---|---|---|
| **0. Foundation, Foreground Baseline & Browser Contract** | Go binary (foreground `agw serve` on single validated port, default `47821`), compiled embedded Vite/React/Tailwind/shadcn shell, exact `Host`/canonical `Origin`/`Sec-Fetch-Site: same-origin`/`X-AGW-Request: 1`/zero-CORS/HTTP `frame-ancestors 'none'`/`no-store`/ignored forwarded headers/finite server timeouts, `GET /healthz`, `GET /api/v1/health`, side-effect-free `POST /api/v1/smoke`, opt-in `deploy/systemd/agw.service.example` + `docs/setup.md` qualification checklist, **CI with real-browser + HTTP tests**. Isolated from real repos/configs. | Real-browser CI against compiled embedded SPA + second localhost origin asserts same-origin health/smoke pass, denied framing, denied foreign & same-site/different-port reads/mutations, and untouched synthetic fixture after denial; HTTP tests cover `OPTIONS /api/v1/...`, wrong `Host`, unlisted routes/methods, `no-store`, zero request-body logging; foreground WSL2→Windows Chrome smoke check passes. |
| **1. CLI-Only Registry & Dual-Scope Locking** | `agw project add/rebind` & `agw config add`, partitioned `personal/` & `work/` JSON (`0700`/`0600`) with opaque `task_id`, dual-lock canonical ordering (`personal` → `work`) preventing shared `git_common_dir` / overlapping-root races (`409 Conflict` on stale revision), private work HTTP read gate. | Simultaneous conflicting registrations across scopes yield exactly one winner; only registered paths accessible; private work HTTP reads stay disabled unless explicitly opted in. |
| **2. Bounded Git Inspector** | Offline read-only Git runner (`--no-optional-locks`, `--no-lazy-fetch`, sanitized env, bounds on bytes read/elapsed time/child processes) + `worktree_fingerprint` v1 (sorted NUL-delimited, non-UTF-8 safe, symlinks as links, unborn HEAD, conflict stages) + golden fixture. | Zero Git mutations on dirty repos; golden fixture produces exact expected digest; incomplete/timed-out/missing-object captures return incomplete/unknown. |
| **3. Handoff & Recovery Engine** | Checkpoint-owned `notes`, `Handoff` with list state/provenance (`unknown`/`provided`/`confirmed_empty`), empty `observed_tests[]` when unexecuted, `reported_tests[]` in advisory notes, minimum `verification_contract`, safe untrusted Markdown/diff rendering, private-only previews. | Machine-verified facts separated from advisory/reported items; recovery works before any normal handoff exists and marks missing reasoning `unknown`; raw HTML in Markdown disabled. |
| **4. Redaction & CLI Export (`v0.1` Cut)** | Full-artifact scanner, restrictive policy precedence, serialized export-time recheck+delivery under scope lock (bound to `delivery_channel`, `notes_revision`, `policy_revision`, `scanner_revision`), **CLI-by-default `agw handoff export`**, sensitive clipboard block. | Editing notes, changing channel/destination, or updating scanner rules invalidates prior approval; synthetic secrets caught; `sensitive` tasks blocked from personal agents & clipboard. |
| **5. Config Studio (Read-Only)** | Expected-vs-observed root topology, dynamic per-file 6-dimension ownership + filesystem-type check (`ext4` vs `9p/drvfs`), mandatory exclusions overriding `include_globs` on reads/diffs, explicit nested-link registration/unresolved `blocked`, `os.Root` confinement. | Escaping symlinks, cycles, special files, and disallowed runtime files rejected on reads/diffs; detached symlinks & mutable tracked settings surfaced. |
| **6. Allowlisted Snapshots** | Snapshot eligibility + scanning the **exact bounded blob buffer** before object creation, `configs.git` commits under scope lock, atomic commit+manifest publish + crash-recovery handling. | Secret-bearing files excluded even when browsable; TOCTOU prevented by scanning blob buffer; interrupted ref/manifest writes recover cleanly. |
| **7. CLI Single-File Atomic Restore** | 6-step **CLI-by-default (`agw config restore`)** single-file restore bound to `RestorePreview` (`source_store` + `source_manifest_entry`), pre-backup rejection, scanned preimage backup, mode/metadata checks, post-rename reporting. | Ineligible/expired/hard-linked/detached/mutable targets or unsafe backups abort *before* writing to `configs.git`; preimage buffer scanned before backup; post-rename outcomes reported clearly. |
| **8. Final Hardening (`v0.2` Cut)** | End-to-end integration tests, cross-process race, disk-full/interrupted-write & symlink-escape security suite, release readiness verification. | Full Go + browser + security CI green; Phase 1 invariants verified end-to-end. |

---

## 7. Pre-Implementation Sign-Off

All pre-implementation security and architecture review gates are incorporated into [`architecture.md`](architecture.md) and this specification. Phase 1 (`v0.2`, Milestones 0–8) is implemented and verified.
