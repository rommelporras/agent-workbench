# Agent Workbench (`agw`) — Architecture

> **Status:** Architecture — **Implemented (`Phase 1` `v0.3` + `Phase 1.2` + `Phase 2A/2B` Task Board & Drift + `Phase 2C` Offline Usage Analytics + `Phase 2D` Read-Only Local MCP + `Phase 3A/3B` Disposable Search Index & CLI Retention/GC)**.

## 1. Product Thesis & Non-Goals

**Agent Workbench (`agw`)** is a local-first development control plane for switching across multiple AI coding tools (such as Kiro, Claude Code, Codex, and Antigravity) while managing their native configurations safely.

### Explicit Non-Goals
- **No cloud backend or remote hosting.** Runs strictly on loopback (`127.0.0.1`).
- **No additional paid LLM API calls.** All parsing, Git inspection, redaction, snapshots, and indexing are deterministic and offline.
- **No autonomous agent loops.** The human chooses which agent runs and when to switch.
- **No forced config migration.** Native tool configurations stay in their native locations (`~/.kiro/`, `~/.gemini/`, `~/.claude/`, `~/.codex/`, and project-local `.kiro/` / `.agents/`).
- **No bidirectional Markdown task editing in Phase 1.** Existing repository task documents remain authoritative and read-only from Workbench.
- **No live hook telemetry daemon in Phase 1.** Cross-tool hooks are asymmetric across CLI and Desktop surfaces; handoffs rely on Git ground truth and explicit checkpoints instead.
- **No external CGo/SQLite dependency.** All persistence and disposable search caching (`<scope>/cache/search-index.json`) use 100% stdlib Go; pre-registered CLI-only validators are implemented in Phase 1.2, and read-only stdio MCP in Phase 2D.

---

## 2. Runtime & Stack Architecture (Option A: Single Go Binary + Embedded SPA)

Agent Workbench is built as a **modular monolith** in a single Go executable (`agw`):

- **Backend & CLI (`Go`, `net/http`, `embed.FS`, stdlib-first):** One binary provides both the `agw` CLI and the localhost HTTP/JSON server (`agw serve`), calling the same internal domain services. Because CLI and Web Server run as separate OS processes, persisted state mutations are coordinated via cross-process file locking (§5.6).
- **Frontend (`React + TypeScript + Vite + Tailwind CSS + shadcn/ui`):** Compiled to static assets and embedded into the Go binary via `embed.FS`. Node.js is required **only** during frontend development and build—the distributed runtime requires zero Node.js installation.

```mermaid
flowchart LR
  UI["Windows 11 Browser (http://localhost:PORT)"] -->|"Loopback HTTP + Host/Origin/Sec-Fetch-Site + CSP"| HTTP["Go HTTP Server (127.0.0.1:PORT, embed.FS)"]
  CLI["WSL2 Terminal (agw CLI)"] --> Services
  HTTP --> Services["Shared Go Services (ProjectRegistry, GitInspector, HandoffEngine, RedactionEngine, ConfigStudio)"]
  Services --> State["Private Local State (~/.local/share/agent-workbench/personal|work)"]
  Services --> Repos["Registered Git Repos (Offline Read-Only Inspection)"]
  Services --> Configs["Native Config Roots (~/.kiro, ~/.gemini, ~/.claude, ~/.codex)"]
```

### 2.1 Runtime Startup: Foreground Baseline & Opt-In Always-On Profile
- **Milestone 0 Supported Baseline:** Foreground `agw serve` in WSL2 bound to `127.0.0.1:<port>` (validated configured port, default `47821`), verified from Windows 11 Chrome at `http://localhost:<port>`. On bind conflict, fail visibly with an explicit port override.
- **Opt-In Always-On Deployment Profile (`deploy/systemd/agw.service.example` + `docs/setup.md`):** Clearly documented as **opt-in**, applicable only where host Windows/WSL versions, user lingering (`loginctl enable-linger`), separate WSL distro and utility-VM idle timers, and device IT policy permit:
  1. **WSL2 user service (`~/.config/systemd/user/agw.service`):** Single foreground process owned by `systemd` (`Restart=on-failure`, bounded restart backoff, clean process-group shutdown).
  2. **Windows 11 logon wake & keepalive:** User-scoped Task Scheduler logon trigger + WSL distro/VM idle-timer configuration, gated by a qualification checklist covering: cold logon, final terminal close past both distro and VM idle intervals, sleep/hibernate resume, VPN/proxy checks, battery/RAM measurement, Windows & Linux port-collision checks, and clean rollback instructions.
  - If corporate policy or idle timers prevent persistence, the foreground WSL workflow remains fully supported without changes.

---

## 3. Storage & Source-of-Truth Boundaries

### Authoritative Ownership Matrix

| Information | Source of Truth | Notes |
|---|---|---|
| Project tasks & specs | Existing repository Markdown files | Read-only from Workbench in Phase 1 |
| Registered projects & config roots | Workbench registry (`projects.json`, `config-roots.json`, `tasks.json`) | Stored outside repos under `~/.local/share/agent-workbench/` |
| Checkpoints & canonical handoffs | Workbench JSON records | Private canonical JSON kept separate from sanitized export artifacts |
| Sanitized handoff exports | Derived export artifacts | Bound to immutable payload hash & export-time policy recheck |
| Native configuration files | Native tool locations on disk | Never duplicated as a second primary config store |
| Config revision history | Existing repo Git history (if tracked) or private `configs.git` | Read-only project Git inspection (`internal/gitops`) is strictly separate from writes to the private snapshot store (`internal/snapshots`, `configs.git`) |
| Cross-repo task search index | Disposable per-scope JSON cache (`<scope>/cache/search-index.json`) | Stdlib-only, rebuildable, `16 MiB` cap; never stores raw handoff bodies, secrets, or irreplaceable state |

### Physical Local State Layout (`0700` dirs, `0600` files)

Personal and Work data are **physically partitioned** on disk so Work state can be audited, backed up, or wiped independently. State paths must never resolve inside registered project repositories or unexpected symlink targets. The `<task-id>` directory segment is always an **opaque storage ID** (e.g., ULID/UUID) mapped from the user-facing `task_ref`, so document references can never choose or traverse a state path:

```text
~/.local/share/agent-workbench/
├── personal/
│   ├── .lock
│   ├── registry/
│   │   ├── projects.json
│   │   ├── config-roots.json
│   │   ├── tasks.json
│   │   ├── usage-roots.json
│   │   ├── validators.json
│   │   └── .validator-<project-id>.lock
│   ├── checkpoints/<project-id>/<task-id>/
│   ├── handoffs/<project-id>/<task-id>/
│   ├── redactions/
│   ├── exports/<project-id>/<task-id>/
│   ├── cache/
│   │   └── search-index.json
│   ├── restores/
│   │   ├── .exec.lock
│   │   └── previews/
│   └── snapshots/
│       ├── configs.git/
│       └── manifests/<root-id>/
└── work/
    ├── .lock
    ├── registry/
    │   ├── projects.json
    │   ├── config-roots.json
    │   ├── tasks.json
    │   ├── usage-roots.json
    │   ├── validators.json
    │   └── .validator-<project-id>.lock
    ├── checkpoints/<project-id>/<task-id>/
    ├── handoffs/<project-id>/<task-id>/
    ├── redactions/
    ├── exports/<project-id>/<task-id>/
    ├── cache/
    │   └── search-index.json
    ├── restores/
    │   ├── .exec.lock
    │   └── previews/
    └── snapshots/
        ├── configs.git/
        └── manifests/<root-id>/
```

*Snapshot Retention Note:* Deleting a Git snapshot reference in `configs.git` does **not** immediately purge the underlying Git objects until `agw gc --scope <personal|work> --apply --prune-snapshots` runs. `agw gc` is strictly CLI-only and dry-run by default; it never modifies `registry/`, `checkpoints/`, `handoffs/`, or `exports/`.

---

## 4. Native Config Ownership, Symlink Taxonomy & OS Support

Real-world AI CLI tools frequently co-locate runtime state (`sessions/`, `logs/`, `identities/`, `brain/`, `conversation_summaries.db`, `session-env/`, CLI history) alongside configuration files, and manage configs through symlinks into Git repositories.

### 4.1 Exclusions Precedence, Browse vs. Snapshot Eligibility & Atomic Blob Safety
Config Studio **never** recursively snapshots an entire tool home directory. Every `ConfigRoot` requires explicit `include_globs` (e.g., `agents/**`, `skills/**`, `steering/**`, `hooks/**`) and `exclude_globs`.

- **Mandatory exclusions take precedence over `include_globs` for BOTH browsing/diffs (Milestone 5) and snapshots (Milestone 6).**
- **Snapshot eligibility is stricter than browse eligibility:** A file may be browsed locally while being prohibited from persistent Git snapshots (`snapshot_exclude_globs` block credential stores, `.env*`, known secret-bearing settings/MCP auth files, and runtime artifacts).
- **Zero-TOCTOU blob scanning (Milestone 6):** Snapshot secret scanning runs on the **exact bounded buffer** that becomes the Git blob *before* object creation; a snapshot is published only when the `configs.git` commit and JSON manifest agree, with crash-recovery handling between ref and manifest updates.
- **Pre-restore backups obey the same eligibility and secret-scan rules:** If a target file fails snapshot eligibility or secret scanning, no Git objects are written to `configs.git` and the restore aborts cleanly.

### 4.2 Expected vs. Observed Topology & Per-File Ownership Model
Workbench separates **expected topology** (established by explicit CLI registration and never silently updated on drift) from **observed filesystem state** (discovered dynamically per file at inspection time):

| Dimension | Possible Values |
|---|---|
| `fs_kind` | `regular_file`, `directory`, `symlink`, `missing`, `unsupported` |
| `resolution_status` | `valid`, `dangling`, `cycle`, `outside_root`, `inaccessible` |
| `git_provenance` | `tracked`, `untracked`, `ignored`, `outside_git`, `unknown` |
| `config_provenance` | `native`, `managed_source`, `generated`, `unknown` |
| `drift_status` | `expected`, `detached`, `retargeted`, `unexpected`, `unknown` |
| `write_policy` | `read_only`, `eligible_for_restore`, `blocked` |

- Separately managed nested symlinks require explicit CLI registration or retained approved per-file mappings at Milestone 5; any file with unresolved ownership is marked `write_policy: blocked` (ineligible for restore).
- The four UI labels (`symlink-to-tracked`, `symlink-to-materialized`, `native-standalone`, `missing-optional`) are **derived UI badges** computed from these dimensions—not the underlying storage model.

### 4.3 No Automatic Topology Repair & Single-File Restore Policy
Detached or retargeted symlinks produce diagnostics and block restoration; Workbench never auto-recreates symlinks, re-runs setup scripts, or performs multi-file transactional directory restores:

| Configuration State | Phase 1 Behavior |
|---|---|
| Approved existing regular file on WSL ext4 | Eligible for single-file CLI restore (Milestone 7) |
| Stable registered root symlink | Inspect approved physical target |
| Unexpected nested symlink or unresolved ownership | Block restore |
| Detached or retargeted symlink | Diagnose drift; block restore |
| Generated / materialized configuration | Read-only |
| Actively mutable settings (e.g., CLI auto-written settings) | Read-only |
| Windows-mounted configuration (`/mnt/c/` / drvfs / 9p) | Read-only / restore unsupported |

### 4.4 WSL2 vs. Windows Surface Support & Filesystem Type Check
CLI and Desktop/IDE surfaces of the same vendor are registered as **separate `ConfigRoot` entries** with explicit OS/surface tags (`wsl_cli`, `windows_desktop`, `project_local`). Because Go's `os.Root` permits contained symlinks and mount crossings, Milestone 5 explicitly checks the **underlying filesystem type** (e.g., WSL ext4 vs. Windows 9p/drvfs) and approved physical target at access time rather than relying on literal path prefixes alone. No Windows-native companion bridge is built in Phase 1:

| Environment | Browse | Snapshot | Restore |
|---|---|---|---|
| WSL ext4, approved root | Yes | Yes | Limited (CLI single-file) |
| Desktop config physically on WSL ext4 | Yes | If eligible | Limited (CLI, after tool stops) |
| Windows filesystem via `/mnt/c/` (9p/drvfs) | If supported | No | No |
| Unsupported Windows-native path | No | No | No |

---

## 5. Security & Privacy Model

### 5.1 Trust Boundary & Non-Sandbox Scope
**Agent Workbench is an application-level policy enforcement and accidental-disclosure prevention layer—not an OS-level agent sandbox.** External CLI agents running under the same WSL user can access local files independently of Workbench. Phase 1 does **not** introduce containers, separate Linux users, or OS sandboxing.

Enforced application invariants:
1. AWS-connected operations and live AWS data remain **Kiro CLI-only**.
2. `sensitive` tasks cannot be downgraded merely to enable another agent.
3. Sanitizing a handoff does **not** authorize direct access to the original repository.
4. Work-to-personal exports require explicit user authorization and company-policy compatibility.
5. Workbench never claims to prevent an external CLI agent from independently reading local files.

### 5.2 Zero-Login Localhost Ceiling, Browser Isolation & Server Limits
Because Phase 1 uses plain HTTP over loopback without login credentials, **loopback TCP carries no WSL user identity**: any native caller with loopback reach (including a Windows tool, another Linux UID, or a restricted agent lacking direct file permissions) can supply HTTP headers and act as the daemon within its exposed API.

**Zero-Login HTTP Ceiling:**
1. **Milestone 0 scope:** Zero-login HTTP is strictly limited to bundled static shell assets (`GET /`, `/assets/*`), minimal unauthenticated liveness (`GET /healthz`, returning `{"status":"ok"}` with zero sensitive data), same-origin API health (`GET /api/v1/health`), and a side-effect-free synthetic smoke route (`POST /api/v1/smoke`).
2. **Private work HTTP reads gated (`M1+`):** Private work routes remain **disabled by default** under zero-login HTTP until either a user-bound access mechanism is specified OR the user explicitly opts in via local config acknowledging disclosure to all reachable loopback callers for that scope.
3. **CLI-by-default high-impact actions:** Final work-export approval (`agw handoff export`) and native single-file config restore execution (`agw config restore`) remain **CLI-executed by default**. Once private reads are enabled, the Web UI prepares previews only; any future browser execution path requires an independently authorized, single-use approval bound to the specific operation.

#### Route Access & Browser Isolation Contract
Listener bind (`127.0.0.1:<port>`), exact `Host` (`localhost:<port>`), and canonical `Origin` (`http://localhost:<port>`) are all derived from **one validated configured port**. Unlisted methods/routes are denied; missing or ambiguous required headers fail closed; `X-Forwarded-*` and `Forwarded` headers are ignored; `GET`/`HEAD` are strictly side-effect-free.

| Route Class | `Host` Check | `Origin` Check | Fetch Metadata & Custom Header | Headers, CORS & Caching |
|---|---|---|---|---|
| **Bundled SPA shell (`GET /`, `/assets/*`)** | Exact `localhost:<port>` | N/A (`GET`) | Locally bundled assets only | HTTP header `Content-Security-Policy` with `frame-ancestors 'none'`; zero CORS |
| **Liveness (`GET /healthz`)** | Exact `localhost:<port>` | N/A (`GET`) | Minimal `{status:"ok"}`, zero sensitive data | `Cache-Control: no-store`; zero CORS |
| **API reads (`GET /api/v1/*`)** | Exact `localhost:<port>` | N/A (`GET`) | `Sec-Fetch-Site: same-origin` + `X-AGW-Request: 1` (reject `same-site`, `cross-site`, `none`, absent) | Zero CORS; `Cache-Control: no-store` |
| **API mutations (`POST`/`PUT` `/api/v1/*`)** | Exact `localhost:<port>` | Canonical `http://localhost:<port>` (reject missing/`null`/foreign) | `Sec-Fetch-Site: same-origin` + `Content-Type: application/json` + `X-AGW-Request: 1` | Zero CORS; `Cache-Control: no-store` |
| **API preflight (`OPTIONS /api/v1/*`)** | Exact `localhost:<port>` | Rejected | Rejected (`403 Forbidden`) | Zero `Access-Control-Allow-*` headers |

#### Server Limits, Dev-Server Boundary & Logging
- **HTTP server bounds:** Enforce finite `ReadHeaderTimeout`, `ReadTimeout`, `WriteTimeout`, `IdleTimeout`, `MaxHeaderBytes`, and request body `http.MaxBytesReader` limits from Milestone 0.
- **CORS mechanics:** Simple cross-origin requests can reach the listener and are rejected by our checks; scripted cross-origin requests carrying `X-AGW-Request: 1` trigger browser preflight (`OPTIONS /api/v1/...`), which fails with `403` and zero CORS allow headers.
- **Compiled bundle testing:** Vite dev server and proxies sit outside the supported security boundary; all Milestone 0 security tests run against the **compiled embedded SPA**.
- **Logging boundary:** Persistent logs (`journald`/CLI) must **never** record handoff contents, raw request bodies, or sensitive file contents.

### 5.3 CLI-Only Registration, Removal & Resource-ID API
- Project and configuration-root registration and removal are **CLI-only** (`agw project add/rebind/remove`, `agw config add/remove`). The HTTP API exposes **no** registration `POST` or removal `DELETE` endpoints; registry removal keeps historical handoffs, checkpoints, exports, and snapshots on disk while excluding removed registrations from active views.
- The search cache digest only reads task and checkpoint state for registered projects. Retained artifacts from removed projects stay outside search reads and cache validation.
- HTTP endpoints **never** accept raw filesystem paths; clients pass registered `project_id` / `root_id` and validated relative `file_id` values resolved server-side.

### 5.4 Fail-Closed Path Confinement

The task board pins each repository ancestor before reading allowlisted Markdown files. Validators use the same no-follow directory walk. Registry snapshots are read under the scope read lock, repository and optional Git reads run outside the lock to avoid writer starvation, and a brief follow-up read lock re-verifies each project's registration revision and paths (failing closed on concurrent rebind).

Phase 2B optionally compares literal repo-relative paths in single-backtick checklist spans with staged, unstaged, deleted, and untracked Git paths. Both sides of a rename are eligible. The ordinary board load performs no Git calls. Drift inspection runs from the pinned repository directory outside the scope lock, verifies the registered Git identity, and uses the existing bounded offline Git runner. Only paths referenced by returned checklist items can appear in drift results. The scan covers the registered worktree and excludes submodules. A shared five-second Git budget, a truncated status inventory (200 entries), or skipped or truncated checklist documents can yield incomplete evidence. The scoped board endpoint accepts `?drift=1`. Its response adds `drift_status` (complete or incomplete) per project and `changed_paths` on matching checklist items.

String-prefix checks on resolved paths are insufficient. Workbench uses FD-confined directory traversal and leaf access (`openat(..., O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC)` combined with `fstat` and `statfs` filesystem-type checks from §4.4, mapping `ELOOP`/`ENXIO` fail-closed) rather than trusting lexical paths or `os.Root` alone:

| Edge Case | Required Behavior |
|---|---|
| `../` traversal or absolute path | Reject |
| Nested symlink escaping approved root | Reject |
| Registered root changes physical target | Require CLI re-registration / `rebind` |
| Dangling symlink | Report unavailable (`observed_resolved_path` absent) |
| Symlink cycle | Reject |
| Special file, socket, FIFO, or device | Reject |
| Hard-linked restore target (`nlink > 1`) | Reject in Phase 1 |
| Parent directory replaced during operation | Abort where detected |
| Overlapping Work and Personal physical roots (or shared `git_common_dir` across scopes) | Reject conflicting registration |

### 5.5 Classification, Payload-Bound Redaction & Export-Time Recheck
- **Classification (`sensitive` | `internal` | `general_development` | `personal`) is the primary policy control;** deterministic redaction is a secondary DLP aid. Most restrictive policy prevails (`sensitive` project default cannot be downgraded by task). Server-side lookups derive `scope`, `effective_classification`, and agent eligibility and record policy authorship/revisions.
- Canonical private JSON and sanitized export artifacts remain separate.
- Every export approval is bound to the **immutable final export payload SHA-256**, `delivery_channel`, `scope`, `target_agent`, `effective_classification`, `notes_revision`, `policy_revision`, `scanner_revision`, and `approval_expires_at`. Editing notes, changing destination/channel, or updating scanner rules invalidates prior approval and triggers a fresh scan.
- Recheck and export delivery are serialized under the scope lock against concurrent edits.
- The scanner inspects the **entire** export artifact (filenames, branch names, doc references, metadata, advisory notes, and body).
- Clipboard export is **prohibited by default for `sensitive` tasks**.

### 5.6 Cross-Process Concurrency & Best-Effort Single-File Writes
- **Persisted Workbench JSON & Snapshot Store:** A stable per-scope lockfile (`~/.local/share/agent-workbench/<scope>/.lock`) is held across each **full read–modify–write** cycle (including registry updates, checkpoint/note edits, export recheck+delivery, and `configs.git` ref/manifest updates), paired with atomic temp-file + `fsync` + `os.Rename` (`0700` dirs, `0600` files).
- **Cross-scope registration locking (Milestone 1):** Registration and rebind acquire **both** `personal/.lock` and `work/.lock` in one canonical order (`personal` then `work`) so simultaneous conflicting registrations across scopes cannot race past the shared `git_common_dir` / overlapping-root check. Stale `registration_revision` or `notes_revision` mutations fail explicitly (`409 Conflict` / CLI error).
- **Single-file CLI restore (Milestone 7):** Best-effort concurrent-modification defense (external agents cannot be locked out; user must confirm target agent is stopped). All eligibility and backup checks run **before** creating any backup:
  1. Validate `RestorePreview` (`registration_revision`, `expires_at`, concrete `source_store` repo/root & manifest entry, WSL ext4 regular file, `nlink == 1`, parent/target identity, permitted file mode, no unsupported metadata or unexpected symlink, not mutable/materialized).
  2. Read current disk bytes into a bounded buffer, verify SHA-256 == `expected_current_sha256`, and verify snapshot/secret-scan eligibility on that **exact scanned preimage buffer** before backup.
  3. Extract replacement bytes from the bound `source_store` at `snapshot_commit_sha` and verify SHA-256 == `replacement_sha256`.
  4. Write the pre-restore backup to `configs.git` from the exact scanned preimage buffer (under the scope lock).
  5. Write replacement bytes to a sibling temp file preserving permitted mode, re-read and re-verify source SHA-256 immediately before `os.Rename` (abort on mismatch).
  6. Verify resulting file SHA-256; if rename already occurred before a post-write check fails, report that exact outcome clearly to the user.

### 5.7 Browser Rendering Security
All repository-derived and agent-generated content (Markdown, diffs, filenames, config files) is **untrusted display data**: render code/diffs as plain text, disable raw HTML in Markdown rendering, block automatic external image/resource loading, enforce HTTP `Content-Security-Policy` with `frame-ancestors 'none'`, and serve only locally bundled assets.

### 5.8 Constrained Read-Only Offline Git Execution
Project Git inspection (`internal/gitops`) uses a fixed allowlist of read-only subcommands with `--no-optional-locks`, disabled external diff/textconv/fsmonitor/hooks helpers, sanitized `GIT_*` environment overrides, `GIT_TERMINAL_PROMPT=0`, no network fetching (`--no-lazy-fetch` or verified offline equivalent for supported Git, local upstream refs only), plus explicit bounds on **bytes read, elapsed time, and child processes**. Symlinks are hashed as links, raw non-UTF-8 paths are safely encoded at JSON boundaries, and incomplete inspections (limits exceeded or missing partial-clone objects) return incomplete/unknown rather than expanding privileges. No generic Git command endpoint is exposed.

### 5.9 Local Execution Boundary & Corporate Device Caveat
- No generic `agw exec` or arbitrary command runner. Pre-registered allowlisted validators are CLI-only (`agw validator <add|list|disable|run>`, Phase 1.2 `trusted_repo_cli` mode): resolved non-shell/non-repo executable checked for caller execute mode and noexec mount restrictions before sealing, pinned by owner, mode, and SHA-256, fixed argv, scrubbed `executil.SanitizedValidatorEnv` without AWS/host credentials, out-of-lock execution with a direct-child parent-death signal, `120s` max timeout, `64 KiB` output cap, explicit confirmation + revision pinning, and zero persisted raw logs.
- Physical `personal/` vs. `work/` partitioning isolates local Workbench data cleanly, but does **not** override corporate endpoint monitoring, backups, or retention policies on a company-managed laptop.

---

## 6. Public Repository Layout

Packages are created **incrementally per milestone** (Milestone 0 scaffolds only `cmd/agw`, minimal `internal/server`, `internal/security`, `web/`, `deploy/systemd/`, `docs/setup.md`, and CI tests—not empty stubs for later milestones):

```text
agent-workbench/
├── cmd/agw/main.go
├── internal/
│   ├── executil/       # Phase 1.1: shared Git env scrubbing, bounded output buffers & pgid cleanup
│   ├── project/        # Milestone 1+: registry, classification, dual-scope locking, opaque IDs & FD ops
│   ├── gitops/         # Milestone 2: bounded offline git inspection & fingerprinting
│   ├── handoff/        # Milestone 3: checkpoints, handoff schema, markdown export, recovery
│   ├── redaction/      # Milestone 4: full-artifact scanner & export-time approval
│   ├── configstudio/   # Milestones 5 & 7: per-file ownership, fs-type checks, CLI restore
│   ├── snapshots/      # Milestone 6: allowlisted configs.git blob-buffer snapshot store
│   ├── validators/     # Phase 1.2: CLI-only allowlisted validator runner & freshness binding
│   ├── board/          # Phase 2A/2B: read-only multi-repo task board & opt-in Git drift
│   ├── analytics/      # Phase 2C: offline usage/quota rollup over allowlisted log roots
│   ├── mcp/            # Phase 2D: single-scope-pinned read-only stdio JSON-RPC 2.0 MCP server
│   ├── search/         # Phase 3A: stdlib disposable per-scope search cache (<scope>/cache/search-index.json)
│   ├── gc/             # Phase 3B: CLI-only dry-run-default retention cleanup & configs.git pruning
│   ├── security/       # Milestone 0+: Host/Origin/Fetch-Metadata/CSP & RouteSpec matching
│   └── server/         # Milestone 0+: net/http limits, single route table, embedded SPA
├── deploy/
│   └── systemd/agw.service.example
├── scripts/
│   ├── privacy-scan.sh
│   └── test-privacy-scan.sh
├── web/                # React + TypeScript + Vite + Tailwind + shadcn/ui + Playwright
├── docs/
│   ├── architecture.md
│   ├── phase-1-spec.md
│   ├── phase-1.2-validator-spec.md
│   ├── phase-2a-task-board-spec.md
│   ├── phase-2c-analytics-spec.md
│   ├── phase-2d-mcp-spec.md
│   ├── phase-3-spec.md
│   └── setup.md        # Milestone 0: foreground baseline + opt-in boot qualification guide
├── tests/
│   └── security/
├── .github/workflows/
├── AGENTS.md
├── go.mod
├── Makefile
├── README.md
└── .gitignore
```

### Embedded control plane

The embedded React shell defaults to dark mode. Its external entry module restores the local theme preference before rendering. Vite packages the Latin Inter and JetBrains Mono fonts under `/assets/`. Native dialogs and disclosures, external CSS, and SVG presentation attributes support the existing shell CSP.

Health determines which private views may mount. Enabled scopes expose board and usage summaries, metadata search, project detail, checkpoint capture and revision-checked notes, handoff preview and recovery, and Config Studio. The redaction report applies to the returned handoff. CLI commands prepare the operator for final export or single-file restore. The browser renders repository-derived strings as escaped text.

Overview and Task Board read the same board response. Their ordinary requests leave Git inspection disabled. An explicit refresh adds `git=1`, and checklist drift is a separate `drift=1` option. The board endpoint can return bounded spec summaries and an incomplete flag. It rechecks the live registration before publishing repository metadata. The UI offers a checklist starter only from an accessible current registration with a verified empty, unfiltered checklist list.

The handoff wizard pins a checkpoint when it captures one or edits its notes. After an uncertain write, the wizard keeps the current attempt gated until the user reconciles or dismisses it. Config Studio discards results from stale root and file selections. Usage results are keyed to the selected scope and lookback window.
