import { useCallback, useEffect, useState } from "react";
import {
  Activity,
  ArrowRightLeft,
  FolderGit2,
  Lock,
  RefreshCw,
  Send,
  ShieldCheck,
  SlidersHorizontal,
  Terminal,
} from "lucide-react";
import { Badge } from "./components/ui/badge";
import { Button } from "./components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "./components/ui/card";
import { CheckpointNotesCard } from "./components/CheckpointNotesCard";
import { ConfigStudioCard } from "./components/ConfigStudioCard";
import { SafeMarkdownPreview } from "./components/SafeMarkdownPreview";
import { SearchCard } from "./components/SearchCard";
import { TaskBoardCard } from "./components/TaskBoardCard";
import { UsageStatsCard } from "./components/UsageStatsCard";
import {
  fetchHandoffs,
  fetchHealth,
  runSmoke,
  type HandoffSummary,
  type HealthResponse,
  type SmokeResponse,
} from "./lib/api";

const UPCOMING_NAV = [
  { label: "Handoffs", badge: "v0.1", icon: ArrowRightLeft },
  { label: "Config Studio", badge: "v0.2", icon: SlidersHorizontal },
  { label: "Projects", badge: "CLI", icon: FolderGit2 },
] as const;

const ACTIVE_GATES = ["Host", "Origin", "Sec-Fetch-Site", "frame-ancestors", "no-store"] as const;

export default function App() {
  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [healthError, setHealthError] = useState<string | null>(null);
  const [loadingHealth, setLoadingHealth] = useState<boolean>(true);

  const [smokeInput, setSmokeInput] = useState<string>("hello-m0");
  const [smokeResult, setSmokeResult] = useState<SmokeResponse | null>(null);
  const [smokeError, setSmokeError] = useState<string | null>(null);
  const [runningSmoke, setRunningSmoke] = useState<boolean>(false);

  const [handoffs, setHandoffs] = useState<HandoffSummary[]>([]);
  const [handoffsError, setHandoffsError] = useState<string | null>(null);

  const loadHealth = useCallback(async () => {
    setLoadingHealth(true);
    setHealthError(null);
    try {
      const data = await fetchHealth();
      setHealth(data);
      if ((data.enabled_read_scopes ?? []).length > 0) {
        try {
          const list = await fetchHandoffs();
          setHandoffs(list);
          setHandoffsError(null);
        } catch (err) {
          setHandoffsError(err instanceof Error ? err.message : "Failed to load handoffs");
        }
      } else {
        setHandoffs([]);
      }
    } catch (err) {
      setHealthError(err instanceof Error ? err.message : "Unknown error");
    } finally {
      setLoadingHealth(false);
    }
  }, []);

  useEffect(() => {
    void loadHealth();
  }, [loadHealth]);

  async function handleSmokeSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (runningSmoke) return;
    setRunningSmoke(true);
    setSmokeError(null);
    try {
      const res = await runSmoke(smokeInput);
      setSmokeResult(res);
      await loadHealth();
    } catch (err) {
      setSmokeError(err instanceof Error ? err.message : "Unknown error");
    } finally {
      setRunningSmoke(false);
    }
  }

  const enabledScopes = health?.enabled_read_scopes ?? [];
  const hasEnabledReads = health !== null && enabledScopes.length > 0;
  const scopeUnknown = health === null;

  return (
    <div className="min-h-screen bg-zinc-950 text-zinc-100 flex flex-col lg:flex-row">
      {/* Sidebar (collapses to top bar below lg) */}
      <aside className="w-full shrink-0 border-b border-zinc-800 bg-zinc-950/90 p-4 flex flex-col justify-between gap-4 lg:w-64 lg:border-b-0 lg:border-r">
        <div className="space-y-4 lg:space-y-6">
          <div className="flex items-center justify-between px-2">
            <div>
              <div className="text-sm font-semibold tracking-tight text-zinc-100">Agent Workbench</div>
              <div className="text-xs text-zinc-400 font-mono">agw · loopback</div>
            </div>
            <Badge
              variant={scopeUnknown ? "secondary" : hasEnabledReads ? "outline" : "success"}
              className={hasEnabledReads ? "border-amber-500/40 bg-amber-500/15 text-amber-300" : undefined}
            >
              {scopeUnknown ? (loadingHealth ? "..." : "ERR") : hasEnabledReads ? (health?.milestone ?? "v0.2") : "M0"}
            </Badge>
          </div>

          <nav aria-label="Primary">
            <ul className="flex flex-wrap gap-1.5 text-sm lg:flex-col lg:gap-1">
              <li>
                <a
                  href="/"
                  aria-current="page"
                  className="flex items-center justify-between rounded-lg bg-zinc-900 px-3 py-2 font-medium text-zinc-100 border border-zinc-800 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-400 focus-visible:ring-offset-2 focus-visible:ring-offset-zinc-950"
                >
                  <span className="flex items-center gap-2.5">
                    <Activity className="h-4 w-4 text-emerald-400" />
                    Overview
                  </span>
                </a>
              </li>
              {UPCOMING_NAV.map((item) => {
                const Icon = item.icon;
                return (
                  <li key={item.label}>
                    <button
                      type="button"
                      disabled
                      aria-disabled="true"
                      className="w-full flex items-center justify-between gap-2 rounded-lg px-3 py-2 text-zinc-400 opacity-70 cursor-not-allowed"
                    >
                      <span className="flex items-center gap-2.5">
                        <Icon className="h-4 w-4" />
                        {item.label}
                      </span>
                      <Badge variant="outline" className="border-zinc-800 bg-zinc-900/60 text-zinc-400">
                        {item.badge}
                      </Badge>
                    </button>
                  </li>
                );
              })}
            </ul>
          </nav>
        </div>

        <div className="block rounded-lg border border-zinc-800 bg-zinc-900/60 p-3 text-xs text-zinc-400 space-y-1.5">
          <div className="flex items-center gap-1.5 font-medium text-zinc-200">
            <Lock
              className={`h-3.5 w-3.5 ${
                scopeUnknown ? "text-zinc-400" : hasEnabledReads ? "text-amber-400" : "text-emerald-400"
              }`}
            />
            {scopeUnknown
              ? "HTTP Scope Access: Unknown"
              : hasEnabledReads
                ? `Opt-In HTTP Scope (${enabledScopes.join(", ")})`
                : "Zero-Login M0 Ceiling"}
          </div>
          <p className="leading-relaxed">
            {scopeUnknown
              ? "Unable to confirm active HTTP scopes until /api/v1/health responds."
              : hasEnabledReads
                ? `Registry reads and checkpoint/handoff operations enabled over HTTP for ${enabledScopes.join(", ")}. Loopback TCP carries no user identity; any reachable local caller can access enabled scopes. Registration, export & restore stay CLI-only.`
                : "Real repositories and native agent configs are disconnected. High-impact export & restore stay CLI-only."}
          </p>
        </div>
      </aside>

      {/* Main content */}
      <main className="flex-1 min-w-0 p-5 sm:p-6 lg:p-8">
        <div className="mx-auto w-full max-w-6xl space-y-6">
          <header className="flex flex-wrap items-center justify-between gap-4 border-b border-zinc-800 pb-5">
            <div className="min-w-0">
              <h1 className="text-xl font-semibold tracking-tight">
                Local Control Plane — {hasEnabledReads ? "Phase 3 (v0.2)" : "Milestone 0"}
              </h1>
              <p className="text-sm text-zinc-400 mt-0.5">
                Foreground WSL2 baseline with browser-isolation &amp; single-port authority checks.
              </p>
            </div>
            <Button variant="secondary" onClick={() => void loadHealth()} disabled={loadingHealth}>
              <RefreshCw className={`h-4 w-4 ${loadingHealth ? "animate-spin" : ""}`} />
              Refresh Status
            </Button>
          </header>

          <div className="grid grid-cols-1 gap-5 md:grid-cols-2">
            {/* Live Backend Status */}
            <Card>
              <CardHeader>
                <div className="flex items-center justify-between gap-2">
                  <CardTitle className="flex items-center gap-2">
                    <ShieldCheck className="h-4 w-4 text-emerald-400 shrink-0" />
                    Backend Health
                  </CardTitle>
                  <Badge variant={health ? "success" : "secondary"}>
                    {health ? health.status.toUpperCase() : loadingHealth ? "LOADING" : "ERROR"}
                  </Badge>
                </div>
                <CardDescription>Same-origin GET /api/v1/health with Sec-Fetch-Site &amp; X-AGW-Request.</CardDescription>
              </CardHeader>
              <CardContent>
                {healthError && (
                  <div className="rounded-lg border border-red-500/30 bg-red-500/10 p-3 text-sm text-red-300">
                    {healthError}
                  </div>
                )}
                {health && (
                  <dl className="grid grid-cols-2 gap-y-2.5 gap-x-4 text-sm">
                    <dt className="text-zinc-400">Version</dt>
                    <dd className="font-mono text-zinc-100 break-all">{health.version}</dd>
                    <dt className="text-zinc-400">Instance ID</dt>
                    <dd className="font-mono text-zinc-100 break-all">{health.instance_id}</dd>
                    <dt className="text-zinc-400">Listen Addr</dt>
                    <dd className="font-mono text-zinc-100 break-all">{health.listen_addr}</dd>
                    <dt className="text-zinc-400">HTTP Ceiling</dt>
                    <dd className="font-mono text-zinc-100 break-all">{health.ceiling}</dd>
                    <dt className="text-zinc-400">Smoke Counter</dt>
                    <dd className="font-mono text-emerald-400" data-testid="smoke-count">
                      {health.smoke_count}
                    </dd>
                  </dl>
                )}
              </CardContent>
            </Card>

            {/* Synthetic Smoke Test */}
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <Terminal className="h-4 w-4 text-sky-400 shrink-0" />
                  Browser-Isolation Smoke Test
                </CardTitle>
                <CardDescription>
                  Executes side-effect-free POST /api/v1/smoke (in-memory counter only).
                </CardDescription>
              </CardHeader>
              <CardContent className="space-y-4">
                <form onSubmit={(e) => void handleSmokeSubmit(e)} className="flex flex-col gap-2 sm:flex-row">
                  <input
                    type="text"
                    value={smokeInput}
                    onChange={(e) => setSmokeInput(e.target.value)}
                    maxLength={256}
                    aria-label="Smoke payload message"
                    className="min-w-0 flex-1 rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-2 text-sm text-zinc-100 placeholder:text-zinc-500 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-400 focus-visible:ring-offset-2 focus-visible:ring-offset-zinc-950 focus-visible:border-emerald-400"
                  />
                  <Button type="submit" disabled={runningSmoke} className="shrink-0">
                    <Send className="h-4 w-4" />
                    Run Smoke
                  </Button>
                </form>

                {smokeError && (
                  <div className="rounded-lg border border-red-500/30 bg-red-500/10 p-3 text-sm text-red-300">
                    {smokeError}
                  </div>
                )}

                {smokeResult ? (
                  <div
                    className="rounded-lg border border-zinc-800 bg-zinc-950 p-3 text-xs font-mono space-y-1"
                    data-testid="smoke-result"
                  >
                    <div className="text-emerald-400">status: {smokeResult.status}</div>
                    <div className="text-zinc-300 break-all">echo: {smokeResult.echo}</div>
                    <div className="text-zinc-400">smoke_count: {smokeResult.smoke_count}</div>
                  </div>
                ) : (
                  <div className="rounded-lg border border-zinc-800/80 bg-zinc-950/60 p-3 text-xs text-zinc-400">
                    Ready — sends POST /api/v1/smoke with X-AGW-Request: 1 &amp; canonical Origin.
                  </div>
                )}

                <div className="flex flex-wrap gap-1.5 pt-1">
                  {ACTIVE_GATES.map((gate) => (
                    <Badge key={gate} variant="outline" className="border-zinc-800 bg-zinc-950/60 text-zinc-400">
                      {gate}
                    </Badge>
                  ))}
                </div>
              </CardContent>
            </Card>
          </div>

          {hasEnabledReads && <SearchCard enabledScopes={enabledScopes} />}
          {hasEnabledReads && <TaskBoardCard />}
          {hasEnabledReads && <UsageStatsCard />}
          {hasEnabledReads && <CheckpointNotesCard />}
          {hasEnabledReads && <ConfigStudioCard />}

          {/* Private Handoff Previews (only shown when HTTP read scopes are opted in) */}
          {hasEnabledReads && (
            <Card>
              <CardHeader>
                <div className="flex items-center justify-between gap-2">
                  <CardTitle className="flex items-center gap-2">
                    <ArrowRightLeft className="h-4 w-4 text-emerald-400 shrink-0" />
                    Private Handoff Previews
                  </CardTitle>
                  <Badge variant="outline" className="border-zinc-700 text-zinc-300">
                    {handoffs.length} stored
                  </Badge>
                </div>
                <CardDescription>
                  Untrusted repository and advisory Markdown rendered strictly as plain escaped blocks.
                </CardDescription>
              </CardHeader>
              <CardContent className="space-y-4">
                {handoffsError && (
                  <div className="rounded-lg border border-red-500/30 bg-red-500/10 p-3 text-sm text-red-300">
                    {handoffsError}
                  </div>
                )}
                {handoffs.length === 0 && !handoffsError ? (
                  <div className="rounded-lg border border-zinc-800/80 bg-zinc-950/60 p-3 text-xs text-zinc-400">
                    No handoffs stored for enabled scopes yet. Create via `agw handoff preview` or `agw handoff recover`.
                  </div>
                ) : (
                  handoffs.map((hof) => (
                    <div key={hof.id} className="rounded-lg border border-zinc-800 bg-zinc-950/70 p-4 space-y-3">
                      <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                        <span className="font-mono text-zinc-200">{hof.id}</span>
                        <div className="flex flex-wrap items-center gap-1.5">
                          <Badge variant="outline" className="border-zinc-700 text-zinc-300">
                            {hof.handoff_kind}
                          </Badge>
                          <Badge variant="outline" className="border-zinc-700 text-zinc-300">
                            {hof.classification}
                          </Badge>
                          <Badge variant="outline" className="border-zinc-700 text-zinc-300">
                            {hof.source_agent} -&gt; {hof.target_agent}
                          </Badge>
                        </div>
                      </div>
                      <SafeMarkdownPreview markdown={hof.markdown_preview} />
                    </div>
                  ))
                )}
              </CardContent>
            </Card>
          )}

          {/* Roadmap Strip */}
          <Card>
            <CardHeader>
              <CardTitle>Delivery Roadmap</CardTitle>
              <CardDescription>Incremental milestones isolated until each security gate is verified.</CardDescription>
            </CardHeader>
            <CardContent>
              <div className="grid grid-cols-1 gap-3 md:grid-cols-3 text-sm">
                <div className="rounded-lg border border-emerald-500/30 bg-emerald-500/5 p-3">
                  <div className="font-medium text-emerald-300">M0–M4 · v0.1 Foundation &amp; Handoffs (Verified)</div>
                  <p className="text-xs text-zinc-400 mt-1">
                    Go + embedded SPA, isolation gates, bounded Git fingerprint, redaction &amp; CLI export.
                  </p>
                </div>
                <div className="rounded-lg border border-zinc-800 bg-zinc-950/60 p-3">
                  <div className="font-medium text-zinc-200">M5–M8 &amp; Phase 1.2 · Config &amp; Validators (Verified)</div>
                  <p className="text-xs text-zinc-400 mt-1">
                    Per-file ownership, allowlisted snapshots, CLI restore &amp; allowlisted validators.
                  </p>
                </div>
                <div className="rounded-lg border border-zinc-800 bg-zinc-950/60 p-3">
                  <div className="font-medium text-zinc-200">Phase 2–3 · Board, Analytics, MCP &amp; Search (Verified)</div>
                  <p className="text-xs text-zinc-400 mt-1">
                    Task board, Git drift, offline usage rollups, stdio MCP, cross-repo search &amp; CLI GC.
                  </p>
                </div>
              </div>
            </CardContent>
          </Card>
        </div>
      </main>
    </div>
  );
}
