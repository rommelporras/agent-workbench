# Agent Workbench (`agw`)

A local-first development control plane for switching across multiple AI coding tools (Kiro, Claude Code, Codex, Antigravity) while managing their native configurations safely.

> **Current Status:** **Milestone 0 (Foundation, Foreground Baseline & Browser Isolation)**. Real repositories and native agent configurations remain disconnected until Milestones 1–7.

## Quickstart (Milestone 0)

Prerequisites: Go 1.24+, Node.js 22+, and npm.

```bash
# 1. Install frontend dependencies
cd web && npm install && cd ..

# 2. Build the single Go binary with embedded React/Vite SPA
make build

# 3. Run in foreground (WSL2 -> http://localhost:47821 in Windows Chrome)
./bin/agw serve
```

## Verification

```bash
make vet         # Go static checks
make test-go     # Go unit & browser-isolation security tests (-race)
make test-web    # TypeScript typecheck
make test-browser # Real-browser Playwright security suite (compiled embedded SPA)
```

## Documentation
- [Architecture](docs/architecture.md)
- [Phase 1 Specification](docs/phase-1-spec.md)
- [Setup & Opt-In Boot Guide](docs/setup.md)
