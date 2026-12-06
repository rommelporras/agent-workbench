# Changelog

All notable changes to this project will be documented here.

Format based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/).
Versioning follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [v0.1.0](https://github.com/rommelporras/agent-workbench/releases/tag/v0.1.0) - 2026-12-07

Initial release of Agent Workbench (`agw`), covering Phases 1–5.

### Added
- **Dual-scope registry & Git handoffs (`Phase 1` + `Phase 1.2`)**: Partitioned `personal` and `work` state under monotonic `flock` locking, FD-confined file access, bounded offline Git inspection, deterministic DLP redaction with CLI-only export approval (`agw handoff export`), Config Studio snapshots/diffs/single-file restore (`agw config restore`), and allowlisted CLI validators (`agw validator`).
- **Task board, usage analytics, MCP & search/GC (`Phase 2` + `Phase 3`)**: Read-only multi-repo task board (`agw board`, opt-in `?git=1` and `?drift=1`), offline usage/quota aggregation (`agw stats`), single-scope stdio MCP server (`agw mcp serve`), disposable per-scope search index (`agw search`), and dry-run-default retention cleanup (`agw gc`).
- **Embedded control plane & UX refactor (`Phase 4` + `Phase 5`)**: Loopback-isolated React 19 + TypeScript + Tailwind CSS SPA with command palette (`Ctrl+K`/`Cmd+K`), dark/light themes, actionable Overview project cards, human-first Task Board with bounded `docs/*spec*.md` discovery, resumable 3-step Handoff Wizard, Config Studio, Usage charts, CLI `agw project remove` / `agw config remove`, and `docs/user-guide.md`.

### Fixed
- Avoided GitHub Actions `GOTMPDIR` `/work/` path token collision in `TestSearch_RankingAndScopeIsolation` and hardened `docs/user-guide.md` demo rule permissions (`chmod 600`).
