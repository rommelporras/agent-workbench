# Agent Workbench (`agw`) — Repository Guide

> **Scope:** Local-first Go + embedded React/TypeScript control plane (`Phase 1` + `Phase 1.2` + `Phase 2A` Read-Only Task Board + `Phase 2B` opt-in Git drift + `Phase 2C` Offline Usage Analytics + `Phase 2D` Read-Only Local MCP + `Phase 3A` Disposable Cross-Repo Search Index + `Phase 3B` CLI Retention / GC & Doctor Hardening).

## 1. Architecture & Package Boundaries

- **Single binary modular monolith:** `cmd/agw` exposes both CLI commands and `agw serve` over shared domain packages.
- **Internal packages:**
  - `internal/executil`: Shared stdlib subprocess helpers (`SanitizedGitEnv`, `SanitizedValidatorEnv`, `BoundedBuffer` with `OnTruncate`, `ConfigureProcessGroup` process-group `SIGKILL`). All production Git runners (`project.ResolveGitRepo`, `gitops`, `configstudio`, `snapshots`, `agw doctor`) and `validators` must reuse this package.
  - `internal/project`: Dual-scope registry (`projects.json`, `config-roots.json`, `tasks.json`), monotonic `personal` -> `work` `flock` locking, shared opaque ID helpers (`IsValidOpaqueID`, `NewOpaqueID`), and FD-confined file/dir primitives (`EnsurePrivateDirAt`, `OpenTaskDirAtReadOnly`, `EnsureTaskDirAt`, `GetTaskInScopeLocked`, `WriteBytesAtomicAt`).
  - `internal/gitops`: Bounded, offline, read-only project Git inspection (`--no-optional-locks`, `--no-lazy-fetch`, `LC_ALL=C`, scrubbed `GIT_*` env).
  - `internal/handoff`: Authoritative locked handoff reads (`ReadHandoffInScopeLocked`), checkpoint/notes revisions (`CurrentCheckpointNotesRevisionsLocked`), fail-closed classification floor reconciliation (`ReconcileTaskClassificationFloorLocked`), Markdown export rendering, and recovery.
  - `internal/redaction`: Deterministic full-artifact DLP scanner (`DefaultScannerRevision`), export-time approval binding (payload SHA-256, `channel`, `target_agent`, `classification`, `notes_revision`, `policy_revision`, `scanner_revision`, expiry), and CLI-only delivery.
  - `internal/configstudio`: Read-only config inspection, 6-dimension ownership, WSL `ext4` vs `9p`/drvfs filesystem checks, `buildUnifiedDiff` (3-line context hunks, binary/UTF-8 check, bounded DP), and CLI single-file `RestoreService`.
  - `internal/snapshots`: Allowlisted `configs.git` loose-object blob storage with pre-object exact-buffer secret scanning, child `umask 077`, loose-object verification/chmod, and atomic manifest/ref reconciliation.
  - `internal/validators`: Phase 1.2 CLI-only allowlisted validator registration (`registry/validators.json`), SHA-256 + FD binary pinning, out-of-lock execution (`trusted_repo_cli`), `120s` timeout cap, and `ObservedTest` attachment.
  - `internal/board`: Phase 2A/2B read-only multi-repo task board aggregating projects, tracked tasks, checkpoints, handoffs, FD-confined allowlisted Markdown checklists (`TODO.md`, `TASKS.md`, `docs/TODO.md`, `docs/TASKS.md`, `256 KiB` cap), and opt-in Git drift.
  - `internal/analytics`: Phase 2C offline usage & quota analytics over CLI-registered `usage-roots.json` directories (FD-confined bounded streaming, numeric/categorical rollups only, zero raw prompts/paths).
  - `internal/mcp`: Phase 2D optional, single-scope-pinned, strictly read-only stdio JSON-RPC 2.0 MCP server (`agw mcp serve --scope <personal|work>`).
  - `internal/search`: Phase 3A stdlib-only disposable per-scope search cache (`<scope>/cache/search-index.json`, `16 MiB` cap, FD-confined, out-of-lock refresh + re-verify) indexing safe metadata only (zero raw handoff bodies or secrets).
  - `internal/gc`: Phase 3B CLI-only, dry-run-by-default retention cleanup (`restores/previews/`, `cache/`, opt-in `--prune-snapshots` on `configs.git`); never modifies `registry/`, `checkpoints/`, `handoffs/`, or `exports/`.
  - `internal/security`: Loopback `Authority` (`Host`, `Origin`, `Sec-Fetch-Site: same-origin`, `X-AGW-Request: 1`, `OPTIONS -> 403`), `RouteSpec` matching (`MatchAPIRoute`), `SafeRouteLabel`, and strict CSP. **Must stay independent of domain packages** (`project`, `handoff`, etc.).
  - `internal/server`: HTTP timeouts/body limits, single `apiRouteTable` driving `http.ServeMux`, `security.Wrap`, and `withSafeLogging`, and `embed.FS` serving `internal/server/static/`.
  - `web/`: React 19 + TypeScript (`strict: true`) + Vite + Tailwind CSS SPA and Playwright compiled-bundle suite.

## 2. Core Engineering & Security Invariants

1. **Physical scope partitioning:** `personal/` and `work/` state live separately under `~/.local/share/agent-workbench/`. Dual-scope registration and rebind acquire locks strictly in order `personal` -> `work`; never share `git_common_dir` or overlapping roots across scopes.
2. **Classification is primary policy:** Monotonic floor enforcement cannot downgrade historical `sensitive` tasks. Empty/corrupt legacy classifications fail closed (`ErrUnsupportedSchema`) before marking `ClassificationHistoryChecked`.
3. **FD-bound confinement & fail-closed permissions:** Access user-visible state and native config paths using `openat(..., O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC)`, `fstat`, and `statfs` (map `ELOOP`/`ENXIO` to `project.ErrInsecurePermissions` or `ErrPathEscape`). Never trust lexical path prefixes or raw client filesystem paths over HTTP.
4. **Zero-login loopback HTTP ceiling:** Only bundled shell/assets, `/healthz`, `/api/v1/health`, `/api/v1/smoke`, and opt-in gated scope reads and preview/checkpoint/notes/snapshot routes run over HTTP (`405` without `Allow`; `OPTIONS` -> `403` without CORS). Final work export (`agw handoff export`), config restore (`agw config restore`), validators (`agw validator`), and garbage collection (`agw gc`) remain CLI-only.
5. **Single route table:** Add/edit HTTP routes in `apiRouteTable` inside `internal/server/server.go` so `http.ServeMux`, `security.Wrap`, and `SafeRouteLabel` stay synchronized.

## 3. Hermetic Build, Verification & Hygiene

- Always run Go tests with a scrubbed user Git environment to prevent host `~/.gitconfig` leaks:
  ```bash
  HOME=/nonexistent GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1 \
    make fmt-check vet test-go test-web test-privacy
  ```
- End-to-end security and browser suites (compiled/embedded binary):
  ```bash
  HOME=/nonexistent GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1 \
    make test-security test-browser
  ```
- **Privacy scan requirement (`scripts/privacy-scan.sh`):** Tracked files must never contain private-key headers, `AKIA`/`ASIA` access keys, or contiguous 12-digit numbers (outside `package-lock.json` integrity hashes). Construct any synthetic test fixtures by concatenation (e.g. `"123456" + "789012"`).
- **Feature branch naming:** Use `feature/<name>` with a short, descriptive name.
- **Doc sync & git hygiene:** Update `docs/architecture.md` alongside layout/security changes; keep `docs/phase-1.2-validator-spec.md` approved before Phase 1.2 coding; commit verified changes locally on branch without force-pushing or adding AI attribution.
