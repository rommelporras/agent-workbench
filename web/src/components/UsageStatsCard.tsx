import { MetricStrip } from "./ui/MetricStrip";
import { UsageChart } from "./UsageChart";
import { useCallback, useEffect, useRef, useState } from "react";
import { BarChart3, RefreshCw } from "lucide-react";
import { Button } from "./ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "./ui/card";
import { fetchStats, type StatsResponse, type StatsRootSummary } from "../lib/api";

const DAY_WINDOWS = [7, 30, 90] as const;

function usageRootStatus(root: StatsRootSummary): string {
  if (root.disabled) return "Disabled";
  if (!root.accessible) return "Log root is inaccessible";
  if (root.files_scanned === 0) return root.files_skipped ? "No readable log files" : "No matching log files";
  return root.requests === 0 ? "No events matched this window" : `${root.requests.toLocaleString()} events parsed`;
}

export function UsageStatsCard({ scopes }: { scopes: string[] }) {
  const [scope, setScope] = useState("");
  const [days, setDays] = useState<number>(30);
  const [result, setResult] = useState<{ scope: string; days: number; data: StatsResponse } | null>(null);
  const [loading, setLoading] = useState<boolean>(true);
  const [error, setError] = useState<string | null>(null);
  const reqSeqRef = useRef<number>(0);
  const abortRef = useRef<AbortController | null>(null);
  const stats = result?.scope === scope && result.days === days ? result.data : null;
  const rootsWithStatus = stats?.roots.filter((root) =>
    root.disabled || !root.accessible || root.requests === 0 || root.files_skipped > 0 ||
    root.malformed_lines > 0 || root.truncated,
  ) ?? [];

  const loadStats = useCallback(async () => {
    abortRef.current?.abort();
    const controller = new AbortController();
    abortRef.current = controller;
    const seq = ++reqSeqRef.current;
    setLoading(true);
    setError(null);
    try {
      const data = await fetchStats(scope || undefined, days, controller.signal);
      if (seq !== reqSeqRef.current) return;
      setResult({ scope, days, data });
    } catch (err) {
      if (seq !== reqSeqRef.current) return;
      if (err instanceof DOMException && err.name === "AbortError") return;
      setResult(null);
      setError(err instanceof Error ? err.message : "Failed to load usage stats");
    } finally {
      if (seq === reqSeqRef.current) {
        setLoading(false);
      }
    }
  }, [days, scope]);

  useEffect(() => {
    void loadStats();
    return () => {
      reqSeqRef.current += 1;
      abortRef.current?.abort();
    };
  }, [loadStats]);

  return (
    <Card data-testid="usage-stats-card">
      <CardHeader>
        <div className="flex flex-wrap items-center justify-between gap-2">
          <CardTitle className="flex items-center gap-2">
            <BarChart3 aria-hidden="true" className="h-4 w-4 text-emerald-400 shrink-0" />
            Offline Usage &amp; Quota Rollup
          </CardTitle>
          <div className="flex flex-wrap items-center gap-2">
            <select className="record-select" aria-label="Usage scope" value={scope} onChange={event => setScope(event.target.value)}>
              <option value="">All enabled scopes</option>{scopes.map(item => <option key={item}>{item}</option>)}
            </select>
            <div className="flex items-center gap-1" role="group" aria-label="Usage lookback window">
              {DAY_WINDOWS.map((w) => (
                <Button
                  key={w}
                  type="button"
                  className="px-2.5 py-1 text-xs"
                  variant={days === w ? "default" : "secondary"}
                  aria-pressed={days === w}
                  onClick={() => setDays(w)}
                >
                  {w}d
                </Button>
              ))}
            </div>
            <Button variant="secondary" className="px-2.5 py-1 text-xs" onClick={() => void loadStats()} disabled={loading}>
              <RefreshCw aria-hidden="true" className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
              Refresh Stats
            </Button>
          </div>
        </div>
        <CardDescription>
          Aggregated local token and session counts from explicitly registered log roots (zero raw prompts or paths).
        </CardDescription>
      </CardHeader>

      <CardContent className="space-y-4">
        {error && (
          <div role="alert" className="alert-error">
            {error}
          </div>
        )}
        {loading && <p role="status" className="text-sm text-zinc-400">Loading usage stats…</p>}

        {stats && (
          <>
            <MetricStrip metrics={{
              "Active roots": `${stats.summary.active_root_count}/${stats.summary.root_count}`,
              Sessions: stats.summary.sessions, Requests: stats.summary.requests,
              "Input tokens": stats.summary.input_tokens, "Output tokens": stats.summary.output_tokens,
              "Cache read": stats.summary.cache_read_tokens, "Cache write": stats.summary.cache_write_tokens,
              "Cache hit share¹": stats.summary.cache_read_tokens + stats.summary.cache_write_tokens
                ? Math.round(100 * stats.summary.cache_read_tokens / (stats.summary.cache_read_tokens + stats.summary.cache_write_tokens)) + "%" : "—",
            }} />
            <p className="text-xs text-zinc-400">¹ Share of cache tokens read among cache reads and writes.</p>
            {stats.summary.truncated && <p>Scan truncated</p>}
            {stats.roots.length === 0 ? (
              <div className="rounded-lg border border-zinc-800/80 bg-zinc-950/60 p-3 text-xs text-zinc-400">
                No usage roots registered for enabled scopes. Register via `agw stats add-root`.
              </div>
            ) : stats.summary.requests === 0 ? (
              <p className="alert-warning">No usage events were parsed in the last {stats.days} days.</p>
            ) : (
              <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
                <div className="rounded-lg border border-zinc-800 bg-zinc-950/70 p-3 space-y-2">
                  {stats.by_tool.length ? <UsageChart title="Tokens by tool" category="Tool" rows={stats.by_tool.map(item => ({
                    label: item.tool, input: item.input_tokens, output: item.output_tokens, requests: item.requests, models: item.models,
                  }))} /> : <p>No usage events in the last {stats.days} days.</p>}
                </div>
                <div className="rounded-lg border border-zinc-800 bg-zinc-950/70 p-3 space-y-2">
                  {stats.by_day.length ? <UsageChart title="Daily tokens (UTC)" category="Date" rows={stats.by_day.slice(0, 10).reverse().map(item => ({
                    label: item.date, input: item.input_tokens, output: item.output_tokens, requests: item.requests,
                  }))} /> : <p>No daily usage recorded.</p>}
                </div>
              </div>
            )}

            {rootsWithStatus.length > 0 && (
              <section aria-labelledby="usage-root-status" className="space-y-2">
                <h3 id="usage-root-status" className="text-sm font-semibold">Log root status</h3>
                <dl className="usage-roots">
                  {rootsWithStatus.map((root) => (
                    <div key={root.root_id}>
                      <dt>{root.label || root.tool}</dt>
                      <dd>{usageRootStatus(root)}</dd>
                      {root.files_skipped > 0 && <dd>{root.files_skipped} files skipped</dd>}
                      {root.malformed_lines > 0 && <dd>{root.malformed_lines} malformed lines</dd>}
                      {root.truncated && <dd>Scan truncated</dd>}
                    </div>
                  ))}
                </dl>
              </section>
            )}
          </>
        )}
      </CardContent>
    </Card>
  );
}
