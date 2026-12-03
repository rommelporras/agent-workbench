import { useCallback, useEffect, useRef, useState } from "react";
import { BarChart3, RefreshCw } from "lucide-react";
import { Badge } from "./ui/badge";
import { Button } from "./ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "./ui/card";
import { fetchStats, type StatsResponse } from "../lib/api";

const DAY_WINDOWS = [7, 30, 90] as const;

export function UsageStatsCard() {
  const [days, setDays] = useState<number>(30);
  const [stats, setStats] = useState<StatsResponse | null>(null);
  const [loading, setLoading] = useState<boolean>(true);
  const [error, setError] = useState<string | null>(null);
  const reqSeqRef = useRef<number>(0);
  const abortRef = useRef<AbortController | null>(null);

  const loadStats = useCallback(async () => {
    abortRef.current?.abort();
    const controller = new AbortController();
    abortRef.current = controller;
    const seq = ++reqSeqRef.current;
    setLoading(true);
    setError(null);
    try {
      const data = await fetchStats(undefined, days, controller.signal);
      if (seq !== reqSeqRef.current) return;
      setStats(data);
    } catch (err) {
      if (seq !== reqSeqRef.current) return;
      if (err instanceof DOMException && err.name === "AbortError") return;
      setStats(null);
      setError(err instanceof Error ? err.message : "Failed to load usage stats");
    } finally {
      if (seq === reqSeqRef.current) {
        setLoading(false);
      }
    }
  }, [days]);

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
            <BarChart3 className="h-4 w-4 text-emerald-400 shrink-0" />
            Offline Usage &amp; Quota Rollup
          </CardTitle>
          <div className="flex flex-wrap items-center gap-2">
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
              <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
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
          <div className="rounded-lg border border-red-500/30 bg-red-500/10 p-3 text-sm text-red-300">
            {error}
          </div>
        )}

        {stats && (
          <>
            <div className="flex flex-wrap gap-2">
              <Badge variant="outline" className="border-zinc-700 text-zinc-300">
                {stats.summary.active_root_count}/{stats.summary.root_count} roots active
              </Badge>
              <Badge variant="outline" className="border-zinc-700 text-zinc-300">
                {stats.summary.sessions} sessions
              </Badge>
              <Badge variant="outline" className="border-zinc-700 text-zinc-300">
                {stats.summary.requests} requests
              </Badge>
              <Badge variant="outline" className="border-zinc-700 text-zinc-300">
                {stats.summary.input_tokens.toLocaleString()} in / {stats.summary.output_tokens.toLocaleString()} out
              </Badge>
              {(stats.summary.cache_read_tokens > 0 || stats.summary.cache_write_tokens > 0) && (
                <Badge variant="outline" className="border-zinc-700 text-zinc-300">
                  cache {stats.summary.cache_read_tokens.toLocaleString()} read / {stats.summary.cache_write_tokens.toLocaleString()} write
                </Badge>
              )}
              {stats.summary.truncated && (
                <Badge variant="outline" className="border-amber-500/40 bg-amber-500/10 text-amber-300">
                  scan truncated
                </Badge>
              )}
            </div>

            {stats.roots.length === 0 ? (
              <div className="rounded-lg border border-zinc-800/80 bg-zinc-950/60 p-3 text-xs text-zinc-400">
                No usage roots registered for enabled scopes. Register via `agw stats add-root`.
              </div>
            ) : (
              <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
                <div className="rounded-lg border border-zinc-800 bg-zinc-950/70 p-3 space-y-2">
                  <h3 className="text-xs font-medium uppercase tracking-wide text-zinc-400">By Tool</h3>
                  {stats.by_tool.length === 0 ? (
                    <div className="text-xs text-zinc-500">No usage events in the last {stats.days} days.</div>
                  ) : (
                    <ul className="space-y-1.5 text-xs">
                      {stats.by_tool.map((t) => (
                        <li key={t.tool} className="flex flex-wrap items-center justify-between gap-2 border-b border-zinc-800/70 pb-1.5 last:border-b-0 last:pb-0">
                          <div>
                            <span className="font-mono text-zinc-100">{t.tool}</span>
                            {t.models.length > 0 && (
                              <span className="ml-2 text-zinc-400">({t.models.join(", ")})</span>
                            )}
                          </div>
                          <span className="font-mono text-zinc-300">
                            {t.requests} req · {t.input_tokens.toLocaleString()} in / {t.output_tokens.toLocaleString()} out
                          </span>
                        </li>
                      ))}
                    </ul>
                  )}
                </div>

                <div className="rounded-lg border border-zinc-800 bg-zinc-950/70 p-3 space-y-2">
                  <h3 className="text-xs font-medium uppercase tracking-wide text-zinc-400">Recent UTC Days</h3>
                  {stats.by_day.length === 0 ? (
                    <div className="text-xs text-zinc-500">No daily usage recorded.</div>
                  ) : (
                    <ul className="space-y-1.5 text-xs">
                      {stats.by_day.slice(0, 10).map((d) => (
                        <li key={d.date} className="flex items-center justify-between gap-2 border-b border-zinc-800/70 pb-1.5 last:border-b-0 last:pb-0">
                          <span className="font-mono text-zinc-200">{d.date}</span>
                          <span className="font-mono text-zinc-300">
                            {d.requests} req · {d.input_tokens.toLocaleString()} in / {d.output_tokens.toLocaleString()} out
                          </span>
                        </li>
                      ))}
                    </ul>
                  )}
                </div>
              </div>
            )}

            {stats.roots.some((r) => !r.accessible || r.files_skipped > 0 || r.malformed_lines > 0) && (
              <div className="flex flex-wrap gap-2 text-xs text-zinc-400">
                {stats.roots
                  .filter((r) => !r.accessible || r.files_skipped > 0 || r.malformed_lines > 0)
                  .map((r) => (
                    <Badge key={r.root_id} variant="outline" className="border-amber-500/40 bg-amber-500/10 text-amber-300">
                      {r.label || r.tool}: {!r.accessible ? r.warning || "inaccessible" : `skipped=${r.files_skipped} malformed=${r.malformed_lines}`}
                    </Badge>
                  ))}
              </div>
            )}
          </>
        )}
      </CardContent>
    </Card>
  );
}
