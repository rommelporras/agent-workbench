import { CommandPalette } from "./components/CommandPalette";
import { OverviewSummary } from "./components/OverviewSummary";
import { CopyCommandButton } from "./components/ui/CopyCommandButton";
import type { SearchHit } from "./lib/api";
import { ThemeToggle } from "./components/ThemeToggle";
import { useCallback, useEffect, useRef, useState } from "react";
import {
  Activity,
  ArrowRightLeft,
  BarChart3,
  KanbanSquare,
  Lock,
  RefreshCw,
  Search,
  Send,
  ShieldCheck,
  SlidersHorizontal,
  Terminal,
} from "lucide-react";
import { Badge } from "./components/ui/badge";
import { Button } from "./components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "./components/ui/card";
import { HandoffWorkspace } from "./components/HandoffWorkspace";
import { ConfigStudioCard } from "./components/ConfigStudioCard";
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

type ViewId = "overview" | "search" | "board" | "usage" | "handoffs" | "config";

interface NavItem {
  id: ViewId;
  label: string;
  requiresReads: boolean;
  icon: typeof Activity;
}

const NAV_ITEMS: readonly NavItem[] = [
  { id: "overview", label: "Overview", requiresReads: false, icon: Activity },
  { id: "search", label: "Search", requiresReads: true, icon: Search },
  { id: "board", label: "Task Board", requiresReads: true, icon: KanbanSquare },
  { id: "usage", label: "Usage Stats", requiresReads: true, icon: BarChart3 },
  { id: "handoffs", label: "Handoffs & Checkpoints", requiresReads: true, icon: ArrowRightLeft },
  { id: "config", label: "Config Studio", requiresReads: true, icon: SlidersHorizontal },
] as const;

function parseViewFromHash(hash: string): ViewId {
  const normalized = hash.replace(/^#\/?/, "").trim().toLowerCase();
  const matched = NAV_ITEMS.find((item) => item.id === normalized);
  return matched ? matched.id : "overview";
}

function privateContext(health: HealthResponse | null) {
  return JSON.stringify([health?.instance_id, [...(health?.enabled_read_scopes ?? [])].sort()]);
}

const ACTIVE_GATES = ["Host", "Origin", "Sec-Fetch-Site", "frame-ancestors", "no-store"] as const;

export default function App() {
  const [jump, setJump] = useState({ project: "", root: "", query: "", handoff: "" });
  const [selectedView, setSelectedView] = useState<ViewId>(() => parseViewFromHash(window.location.hash));
  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [healthError, setHealthError] = useState<string | null>(null);
  const [loadingHealth, setLoadingHealth] = useState<boolean>(true);

  const [smokeInput, setSmokeInput] = useState<string>("hello-m0");
  const [smokeResult, setSmokeResult] = useState<SmokeResponse | null>(null);
  const [smokeError, setSmokeError] = useState<string | null>(null);
  const [runningSmoke, setRunningSmoke] = useState<boolean>(false);

  const [handoffContext, setHandoffContext] = useState("");
  const [storedHandoffs, setHandoffs] = useState<HandoffSummary[]>([]);
  const [handoffsError, setHandoffsError] = useState<string | null>(null);

  const healthSequence = useRef(0);
  const loadHealth = useCallback(async () => {
    const sequence = ++healthSequence.current;
    setLoadingHealth(true);
    setHealthError(null);
    try {
      const data = await fetchHealth();
      if (sequence !== healthSequence.current) return;
      setHealth(data);
      const nextContext = privateContext(data);
      setHandoffContext((prev) => {
        if (prev && prev !== nextContext) {
          setJump({ project: "", root: "", query: "", handoff: "" });
        }
        return prev;
      });
      if ((data.enabled_read_scopes ?? []).length > 0) {
        try {
          const list = await fetchHandoffs();
          if (sequence !== healthSequence.current) return;
          setHandoffContext(nextContext);
          setHandoffs(list);
          setHandoffsError(null);
        } catch (err) {
          if (sequence !== healthSequence.current) return;
          setHandoffs([]);
          setHandoffsError(err instanceof Error ? err.message : "Failed to load handoffs");
        }
      } else {
        setHandoffs([]);
      }
    } catch (err) {
      if (sequence !== healthSequence.current) return;
      setHealth(null);
      setHandoffs([]);
      setHealthError(err instanceof Error ? err.message : "Unknown error");
    } finally {
      if (sequence === healthSequence.current) setLoadingHealth(false);
    }
  }, []);

  useEffect(() => {
    void loadHealth();
  }, [loadHealth]);

  useEffect(() => {
    const syncViewFromLocation = () => {
      setJump({ project: "", root: "", query: "", handoff: "" });
      setSelectedView(parseViewFromHash(window.location.hash));
    };
    window.addEventListener("hashchange", syncViewFromLocation);
    window.addEventListener("popstate", syncViewFromLocation);
    return () => {
      window.removeEventListener("hashchange", syncViewFromLocation);
      window.removeEventListener("popstate", syncViewFromLocation);
    };
  }, []);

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
  const context = privateContext(health);
  const handoffs = handoffContext === context ? storedHandoffs : [];
  const scopeUnknown = health === null;
  const activeView: ViewId = hasEnabledReads ? selectedView : "overview";

  function navigate(view: ViewId, project = "", root = "", query = "", handoff = "") {
    setJump({ project, root, query, handoff });
    setSelectedView(view);
    if (location.hash !== `#${view}`) history.pushState(null, "", `#${view}`);
  }

  function openHit(hit: SearchHit) {
    if (hit.kind === "config") navigate("config", "", hit.root_id || hit.id);
    else navigate("board", hit.project_id || (hit.kind === "project" ? hit.id : ""), "", hit.kind === "project" ? "" : hit.title);
  }

  useEffect(() => {
    if (health && !hasEnabledReads && location.hash && location.hash !== "#overview") {
      history.replaceState(null, "", "#overview");
      setSelectedView("overview");
    }
  }, [health, hasEnabledReads, selectedView]);

  function handleNavSelect(e: React.MouseEvent<HTMLAnchorElement>, viewId: ViewId) {
    if (e.metaKey || e.ctrlKey || e.shiftKey || e.altKey || e.button !== 0) {
      return;
    }
    e.preventDefault();
    navigate(viewId);
  }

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
              {scopeUnknown ? (loadingHealth ? "..." : "ERR") : hasEnabledReads ? (health?.milestone ?? "v0.3") : "M0"}
            </Badge>
          </div>

          <nav aria-label="Primary">
            <ul className="flex flex-wrap gap-1.5 text-sm lg:flex-col lg:gap-1">
              {NAV_ITEMS.map((item) => {
                const Icon = item.icon;
                const enabled = !item.requiresReads || hasEnabledReads;
                const isActive = activeView === item.id;
                if (!enabled) {
                  return (
                    <li key={item.id} className="w-auto lg:w-full">
                      <button
                        type="button"
                        disabled
                        aria-disabled="true"
                        className="w-auto lg:w-full flex items-center justify-between gap-2 rounded-lg px-3 py-2 text-zinc-400 opacity-60 cursor-not-allowed"
                      >
                        <span className="flex items-center gap-2.5">
                          <Icon className="h-4 w-4 shrink-0" />
                          <span>{item.label}</span>
                        </span>
                        <Badge variant="outline" className="border-zinc-800 bg-zinc-900/60 text-zinc-400 gap-1">
                          <Lock className="h-3 w-3" />
                          M0
                        </Badge>
                      </button>
                    </li>
                  );
                }
                return (
                  <li key={item.id} className="w-auto lg:w-full">
                    <a
                      href={`#${item.id}`}
                      aria-current={isActive ? "page" : undefined}
                      onClick={(e) => handleNavSelect(e, item.id)}
                      className={`w-auto lg:w-full flex items-center justify-between gap-2 rounded-lg px-3 py-2 font-medium transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-400 focus-visible:ring-offset-2 focus-visible:ring-offset-zinc-950 ${
                        isActive
                          ? "bg-zinc-900 text-zinc-100 border border-zinc-800"
                          : "text-zinc-300 border border-transparent hover:bg-zinc-900/60 hover:text-zinc-100"
                      }`}
                    >
                      <span className="flex items-center gap-2.5">
                        <Icon className={`h-4 w-4 shrink-0 ${isActive ? "text-emerald-400" : "text-zinc-400"}`} />
                        <span>{item.label}</span>
                      </span>
                    </a>
                  </li>
                );
              })}
            </ul>
          </nav>
          <ThemeToggle />
          {hasEnabledReads && <CommandPalette key={context} views={NAV_ITEMS} onNavigate={id => navigate(parseViewFromHash(id))} onHit={openHit} />}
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
        <div key={context} className="mx-auto w-full max-w-6xl space-y-6">
          <header className="flex flex-wrap items-center justify-between gap-4 border-b border-zinc-800 pb-5">
            <div className="min-w-0">
              <h1 className="text-xl font-semibold tracking-tight">
                {hasEnabledReads ? NAV_ITEMS.find(item => item.id === activeView)?.label : "Local Control Plane — Milestone 0"}
              </h1>
              {!hasEnabledReads && (
                <p className="text-sm text-zinc-400 mt-0.5">
                  Foreground WSL2 baseline with browser-isolation &amp; single-port authority checks.
                </p>
              )}
            </div>
            <Button variant="secondary" onClick={() => void loadHealth()} disabled={loadingHealth}>
              <RefreshCw className={`h-4 w-4 ${loadingHealth ? "animate-spin" : ""}`} />
              Refresh Status
            </Button>
          </header>

          {activeView === "overview" && (
            <>
              {hasEnabledReads && (
                <OverviewSummary
                  handoffs={handoffs}
                  onHandoff={id => navigate("handoffs", "", "", "", id)}
                  scopes={enabledScopes.length}
                  onProject={id => navigate("board", id)}
                  onStartHandoff={id => navigate("handoffs", id)}
                />
              )}
              <details open={!hasEnabledReads} className={hasEnabledReads ? "diagnostics" : undefined}>
                <summary hidden={!hasEnabledReads}>Loopback diagnostics</summary>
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

              </details>
              {health !== null && !hasEnabledReads && (
                <Card data-testid="m0-unlock-hint" className="border-amber-500/30 bg-amber-500/5">
                  <CardHeader>
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <CardTitle className="flex items-center gap-2 text-amber-200">
                        <Lock className="h-4 w-4 text-amber-400 shrink-0" />
                        Private Scope Views Locked (Zero-Login M0)
                      </CardTitle>
                      <Badge variant="outline" className="border-amber-500/40 bg-amber-500/15 text-amber-300">
                        Opt-In CLI
                      </Badge>
                    </div>
                    <CardDescription className="text-zinc-300">
                      Search, Task Board, Usage Stats, Handoffs &amp; Checkpoints, and Config Studio stay hidden by default because loopback TCP carries no user identity.
                    </CardDescription>
                  </CardHeader>
                  <CardContent className="space-y-3 text-xs text-zinc-300">
                    <div>
                      <p className="font-medium text-zinc-200 mb-1.5">1. Register local repositories, config roots, or usage logs via CLI:</p>
                      <CopyCommandButton command={`./bin/agw project add --scope personal --name my-repo --path /path/to/repo --agent codex-cli\n./bin/agw config add --scope personal --tool kiro-cli --path ~/.kiro --include-glob "**"\n./bin/agw stats add-root --scope personal --tool claude-code --path ~/.claude/projects`} />
                    </div>
                    <div>
                      <p className="font-medium text-zinc-200 mb-1.5">2. Restart the server with explicit scope read opt-in:</p>
                      <CopyCommandButton command={`./bin/agw serve --enable-personal-reads\n# or include work scope:\n./bin/agw serve --enable-personal-reads --enable-work-reads`} />
                    </div>
                  </CardContent>
                </Card>
              )}

            </>
          )}

          {hasEnabledReads && activeView === "search" && <SearchCard onHit={openHit} enabledScopes={enabledScopes} />}
          {hasEnabledReads && activeView === "board" && <TaskBoardCard key={JSON.stringify(jump)} initialProject={jump.project} initialQuery={jump.query} onConfigRoot={id => navigate("config", "", id)} />}
          {hasEnabledReads && activeView === "usage" && <UsageStatsCard scopes={enabledScopes} />}
          {hasEnabledReads && activeView === "handoffs" && (
            <HandoffWorkspace
              key={`${jump.project}:${jump.handoff}`}
              scopeContext={context}
              initialProject={jump.project}
              initialSelection={jump.handoff}
              handoffs={handoffs}
              error={handoffsError}
              onRefresh={loadHealth}
            />
          )}
          {hasEnabledReads && activeView === "config" && <ConfigStudioCard key={jump.root} initialRoot={jump.root} />}
        </div>
      </main>
    </div>
  );
}
