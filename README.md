# Agent Workbench (`agw`)

A local-first development control plane for switching across multiple AI coding tools (Kiro, Claude Code, Codex, Antigravity) while managing their native configurations safely.

> **Current status.** Phase 1 and 1.2 provide the local registry, checkpoints, handoffs, config snapshots and CLI validators. Phase 2A–2D add the read-only multi-repo task board, optional Git drift detection, offline usage/quota analytics, and optional read-only stdio MCP server. Phase 3A–3B add the stdlib disposable cross-repo search index (`agw search`, `GET /api/v1/search`, MCP `search_workbench`, `SearchCard`) and dry-run-default CLI retention/GC (`agw gc`) plus `agw doctor` usage-root checks.

## Quickstart (`v0.3`)

Prerequisites: Go 1.24+, Node.js 22+, npm, and Git.

```bash
# 1. Install frontend dependencies
cd web && npm ci && cd ..

# 2. Build the single Go binary with embedded React/Vite SPA
make build

# 3. Check runtime tools and local state health (read-only)
./bin/agw doctor

# 4. Run in foreground (WSL2 -> http://localhost:47821 in Windows Chrome)
./bin/agw serve
```

Private scope HTTP reads remain **disabled by default** (`--enable-personal-reads` / `--enable-work-reads` are explicit opt-in flags acknowledging loopback caller disclosure). High-impact registration, final handoff export (`agw handoff export`), and single-file config restore (`agw config restore`) execute via CLI by default.

## Browser workspace

The dark-first workspace includes a persistent light theme. In opt-in mode, use Ctrl+K or Cmd+K to find views and scoped records. The board shows project details and optional Git drift. Usage charts summarize local token counts. Handoffs & Checkpoints supports capture, preview, recovery, and revision-checked notes. Config Studio shows file content, diffs, snapshots, and restore previews. Export approval and restore execution use the CLI.

Follow the [user guide](docs/user-guide.md) to try the complete workflow with disposable repositories and state.

## CLI Commands

| Command | Purpose |
|---|---|
| `agw serve` | Start foreground `127.0.0.1:<port>` server (`47821` default; opt-in `--enable-personal-reads`, `--enable-work-reads`) |
| `agw doctor` | Verify Git runtime, state directory permissions (`0700`/`0600`), schema versions, and registered root health |
| `agw project <list\|add\|rebind\|inspect\|remove>` | Manage and inspect registered Git repositories under dual-scope locking |
| `agw config <list\|add\|inspect\|snapshot\|restore\|remove>` | Inspect native config roots, create allowlisted `configs.git` snapshots, run CLI single-file restore, and remove stale registrations |
| `agw checkpoint <create\|notes>` | Capture bounded repository fingerprints and update versioned checkpoint advisory notes |
| `agw validator <add\|list\|disable\|run>` | Manage allowlisted CLI validators (`trusted_repo_cli`, SHA-256 pinned) and attach observed test results |
| `agw handoff <preview\|recover\|export>` | Generate/recover private handoffs, run full-artifact redaction scans, and export via CLI |
| `agw board [--scope personal\|work] [--project <id>] [--drift] [--git] [--json]` | Inspect read-only multi-repo task board (tracked tasks, checkpoints, allowlisted Markdown checklists, repo spec summaries) |
| `agw search [--scope personal\|work] [--kind ...] [--limit 25] [--rebuild] [--json] <query>` | Search safe project, task, checklist, and config-root metadata using disposable per-scope JSON caches |
| `agw stats [<add-root\|list-roots\|disable-root>] [flags]` | Aggregate offline token/session usage from explicitly registered local log roots |
| `agw mcp serve --scope <personal\|work>` | Run opt-in, single-scope-pinned, strictly read-only stdio MCP server |
| `agw gc --scope <personal\|work> [--apply] [--max-age-days 30] [--prune-snapshots] [--json]` | Dry-run-default CLI-only cleanup for expired restore previews, disposable caches, and optional `configs.git` pruning |
| `agw version` | Print binary version and Go runtime metadata |

For example, a checklist item such as “Update `docs/setup.md`” appears in `agw board --drift` when Git reports that exact path changed. Both open and completed items qualify. Select **Compare Git changes** in the board to see the same matches. An incomplete scan can omit matches.

## Verification

```bash
make fmt-check    # Go formatting check
make vet          # Go static checks
make test-go      # Full Go unit, integration, and security tests (-race)
make test-security # End-to-end lifecycle, cross-process race, disk-full, and symlink-escape tests (-race)
make test-web     # TypeScript typecheck
make test-shell   # Shell script syntax & shellcheck validation
make test-privacy # Privacy scanner self-tests and tracked-file hygiene scan
make test-browser # Real-browser Playwright security & accessibility suite (compiled embedded SPA)
```

## Documentation
- [Repository Guide](AGENTS.md)
- [Architecture](docs/architecture.md)
- [Phase 1 Specification](docs/phase-1-spec.md)
- [Phase 1.2 Validator Spec (Approved & Implemented)](docs/phase-1.2-validator-spec.md)
- [Phase 2A Read-Only Multi-Repo Task Board Spec](docs/phase-2a-task-board-spec.md)
- [Phase 2C Offline Usage & Quota Analytics Spec](docs/phase-2c-analytics-spec.md)
- [Phase 2D Read-Only Local MCP Spec](docs/phase-2d-mcp-spec.md)
- [Phase 3 Search & GC Spec](docs/phase-3-spec.md)
- [Phase 4 UI and Workflow Specification](docs/phase-4-ui-ux-spec.md)
- [Phase 5 Workspace Specification](docs/phase-5-ux-refactor-spec.md)
- [Setup & Opt-In Boot Guide](docs/setup.md)
- [User Guide](docs/user-guide.md)
