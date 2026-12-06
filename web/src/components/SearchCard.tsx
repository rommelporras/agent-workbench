import { ClassificationBadge, ScopeBadge } from "./ui/PolicyBadge";
import { useCallback, useEffect, useRef, useState } from "react";
import { Search } from "lucide-react";
import { Badge } from "./ui/badge";
import { Button } from "./ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "./ui/card";
import { fetchSearch, type SearchHit, type SearchKind, type SearchResponse } from "../lib/api";

const KIND_FILTERS: { value: SearchKind; label: string }[] = [
  { value: "", label: "All" },
  { value: "project", label: "Projects" },
  { value: "task", label: "Tasks" },
  { value: "checklist", label: "Checklists" },
  { value: "config", label: "Configs" },
];

export function SearchCard({ enabledScopes, onHit }: { enabledScopes: string[]; onHit: (hit: SearchHit) => void }) {
  const [query, setQuery] = useState<string>("");
  const [submittedQuery, setSubmittedQuery] = useState<string>("");
  const [kind, setKind] = useState<SearchKind>("");
  const [scope, setScope] = useState<string>("");
  const [loading, setLoading] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<SearchResponse | null>(null);

  const input = useRef<HTMLInputElement>(null);
  useEffect(() => {
    const focusSearch = (event: KeyboardEvent) => {
      if (event.key === "/" && !document.querySelector("dialog[open]") && !(event.target instanceof HTMLElement && event.target.closest("input, textarea, select, [contenteditable]"))) {
        event.preventDefault();
        input.current?.focus();
      }
    };
    window.addEventListener("keydown", focusSearch);
    return () => window.removeEventListener("keydown", focusSearch);
  }, []);

  const reqSeqRef = useRef<number>(0);
  const abortRef = useRef<AbortController | null>(null);

  const runSearch = useCallback(async (q: string, selectedKind: SearchKind, selectedScope: string) => {
    const trimmed = q.trim();
    if (!trimmed) {
      reqSeqRef.current += 1;
      abortRef.current?.abort();
      setLoading(false);
      setResult(null);
      setError(null);
      return;
    }

    abortRef.current?.abort();
    const controller = new AbortController();
    abortRef.current = controller;
    const seq = ++reqSeqRef.current;

    setLoading(true);
    setError(null);
    try {
      const data = await fetchSearch({
        q: trimmed,
        kind: selectedKind,
        scope: selectedScope || undefined,
        limit: 25,
        signal: controller.signal,
      });
      if (seq !== reqSeqRef.current) return;
      setResult(data);
    } catch (err) {
      if (seq !== reqSeqRef.current) return;
      if (err instanceof DOMException && err.name === "AbortError") return;
      setResult(null);
      setError(err instanceof Error ? err.message : "Search failed");
    } finally {
      if (seq === reqSeqRef.current) {
        setLoading(false);
      }
    }
  }, []);

  useEffect(() => {
    return () => {
      reqSeqRef.current += 1;
      abortRef.current?.abort();
    };
  }, []);

  function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    const trimmed = query.trim();
    setSubmittedQuery(trimmed);
    void runSearch(trimmed, kind, scope);
  }

  function handleKindSelect(nextKind: SearchKind) {
    setKind(nextKind);
    if (submittedQuery) {
      void runSearch(submittedQuery, nextKind, scope);
    }
  }

  function handleScopeChange(nextScope: string) {
    setScope(nextScope);
    setResult(null);
    setError(null);
    if (submittedQuery) {
      void runSearch(submittedQuery, kind, nextScope);
    }
  }

  return (
    <Card data-testid="search-card">
      <CardHeader>
        <div className="flex flex-wrap items-center justify-between gap-2">
          <CardTitle className="flex items-center gap-2">
            <Search className="h-4 w-4 text-sky-400 shrink-0" />
            Cross-Repo Search
          </CardTitle>
          {result && (
            <Badge variant="outline" className="border-zinc-700 text-zinc-300">
              {result.truncated
                ? `${result.hits.length} of ${result.total_matches} matches`
                : `${result.total_matches} matches`}
            </Badge>
          )}
        </div>
        <CardDescription>
          Offline read-only search over projects, tracked tasks, allowlisted checklists, and config roots. Never indexes raw handoff bodies or secrets.
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        <form onSubmit={handleSubmit} className="flex flex-col gap-2 sm:flex-row">
          <input ref={input}
            type="search"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Search projects, tasks, checklists, configs..."
            aria-label="Search Workbench"
            className="flex-1 min-w-0 rounded-lg border border-zinc-800 bg-zinc-950 px-3 py-2 text-sm text-zinc-100 placeholder:text-zinc-500 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-400 focus-visible:ring-offset-2 focus-visible:ring-offset-zinc-950"
          />
          {enabledScopes.length > 1 && (
            <select
              aria-label="Search scope"
              value={scope}
              onChange={(e) => handleScopeChange(e.target.value)}
              className="rounded-lg border border-zinc-800 bg-zinc-950 px-3 py-2 text-sm text-zinc-100 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-400 focus-visible:ring-offset-2 focus-visible:ring-offset-zinc-950"
            >
              <option value="">All enabled scopes</option>
              {enabledScopes.map((sc) => (
                <option key={sc} value={sc}>
                  {sc}
                </option>
              ))}
            </select>
          )}
          <Button type="submit" disabled={loading || query.trim() === ""}>
            {loading ? "Searching..." : "Search"}
          </Button>
        </form>

        <div className="flex flex-wrap gap-1.5" role="group" aria-label="Search kind filter">
          {KIND_FILTERS.map((f) => {
            const active = kind === f.value;
            return (
              <button
                key={f.label}
                type="button"
                aria-pressed={active}
                onClick={() => handleKindSelect(f.value)}
                className={`rounded-md border px-2.5 py-1 text-xs font-medium transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-400 focus-visible:ring-offset-2 focus-visible:ring-offset-zinc-950 ${
                  active
                    ? "border-emerald-500/50 bg-emerald-500/15 text-emerald-300"
                    : "border-zinc-800 bg-zinc-950/60 text-zinc-400 hover:text-zinc-200"
                }`}
              >
                {f.label}
              </button>
            );
          })}
        </div>

        {error && (
          <div className="rounded-lg border border-red-500/30 bg-red-500/10 p-3 text-sm text-red-300">
            {error}
          </div>
        )}

        {!result && !error && (
          <div className="rounded-lg border border-zinc-800/80 bg-zinc-950/60 p-3 text-xs text-zinc-400">
            Enter a keyword or identifier (e.g., project name, task ref, checklist item, or tool) to search enabled scopes.
          </div>
        )}

        {result && result.hits.length === 0 && !error && (
          <div className="rounded-lg border border-zinc-800/80 bg-zinc-950/60 p-3 text-xs text-zinc-400">
            No matches found for &ldquo;{result.query}&rdquo;.
          </div>
        )}

        {result && result.hits.length > 0 && (
          <ul className="space-y-2" data-testid="search-results">
            {result.hits.map((hit) => (
              <li
                key={`${hit.scope}:${hit.kind}:${hit.id}`}
                className="rounded-lg border border-zinc-800 bg-zinc-950/70 p-3 space-y-1"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <button type="button" className="jump-link" onClick={() => onHit(hit)}>{hit.title}</button>
                  <div className="flex flex-wrap items-center gap-1.5 text-xs">
                    <ScopeBadge scope={hit.scope} />
                    <Badge variant="outline" className="border-zinc-700 text-zinc-300">
                      {hit.kind}
                    </Badge>
                    {hit.classification && (
                      <ClassificationBadge classification={hit.classification} />
                    )}
                    <Badge variant="outline" className="border-sky-500/40 bg-sky-500/10 text-sky-300">
                      {hit.match_type} · {hit.score}
                    </Badge>
                  </div>
                </div>
                {hit.subtitle && (
                  <div className="text-xs text-zinc-400 break-words">{hit.subtitle}</div>
                )}
              </li>
            ))}
          </ul>
        )}
      </CardContent>
    </Card>
  );
}
