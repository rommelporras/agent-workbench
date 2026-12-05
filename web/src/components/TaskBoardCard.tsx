import { MetricStrip } from "./ui/MetricStrip";
import { ClassificationBadge, ScopeBadge } from "./ui/PolicyBadge";
import { ProjectDetailDialog } from "./ProjectDetailDialog";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { CheckSquare, FolderGit2, RefreshCw, Square } from "lucide-react";
import { Badge } from "./ui/badge";
import { Button } from "./ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "./ui/card";
import { fetchBoard, type BoardResponse } from "../lib/api";

type ChecklistFilter = "all" | "open" | "done";

export function TaskBoardCard({ initialProject, initialQuery, onConfigRoot }: { initialProject: string; initialQuery: string; onConfigRoot: (id: string) => void }) {
  const [board, setBoard] = useState<BoardResponse | null>(null);
  const [loading, setLoading] = useState<boolean>(true);
  const [error, setError] = useState<string | null>(null);
  const [query, setQuery] = useState(initialQuery);
  const [detailID, setDetailID] = useState("");
  const [driftOnly, setDriftOnly] = useState(false);
  const [drift, setDrift] = useState(false);
  const [scope, setScope] = useState("");
  const [projectID, setProjectID] = useState(initialProject);
  const [classification, setClassification] = useState("");
  const [checklistFilter, setChecklistFilter] = useState<ChecklistFilter>("all");
  const reqSeqRef = useRef<number>(0);
  const abortRef = useRef<AbortController | null>(null);

  const loadBoard = useCallback(async () => {
    abortRef.current?.abort();
    const controller = new AbortController();
    abortRef.current = controller;
    const seq = ++reqSeqRef.current;
    setLoading(true);
    setError(null);
    try {
      const data = await fetchBoard(undefined, drift, controller.signal);
      if (seq !== reqSeqRef.current) return;
      setBoard(data);
    } catch (err) {
      if (seq !== reqSeqRef.current) return;
      if (err instanceof DOMException && err.name === "AbortError") return;
      setBoard(null);
      setError(err instanceof Error ? err.message : "Failed to load task board");
    } finally {
      if (seq === reqSeqRef.current) {
        setLoading(false);
      }
    }
  }, [drift]);

  useEffect(() => {
    void loadBoard();
    return () => {
      reqSeqRef.current += 1;
      abortRef.current?.abort();
    };
  }, [loadBoard]);

  const normalizedQuery = query.trim().toLowerCase();

  const filteredProjects = useMemo(() => {
    if (!board) return [];
    return board.projects
      .filter((proj) => (!scope || proj.scope === scope) && (!projectID || proj.project_id === projectID))
      .map((proj) => {
        const defaultMatches = !classification || proj.default_classification === classification;
        const projMatches =
          normalizedQuery === "" ||
          proj.name.toLowerCase().includes(normalizedQuery) ||
          proj.project_id.toLowerCase().includes(normalizedQuery) ||
          proj.scope.toLowerCase().includes(normalizedQuery);

        const trackedTasks = proj.tracked_tasks.filter((task) => {
          if (classification && task.classification !== classification) return false;
          if (projMatches) return true;
          return (
            task.external_ref.toLowerCase().includes(normalizedQuery) ||
            task.task_id.toLowerCase().includes(normalizedQuery) ||
            (task.latest_checkpoint?.objective ?? "").toLowerCase().includes(normalizedQuery)
          );
        });

        const hasActiveFilter = checklistFilter !== "all" || normalizedQuery !== "";
        const checklistDocs = (defaultMatches ? proj.checklist_docs : [])
          .map((doc) => {
            const items = doc.items.filter((item) => {
              if (driftOnly && !item.changed_paths?.length) return false;
              if (checklistFilter === "open" && item.done) return false;
              if (checklistFilter === "done" && !item.done) return false;
              if (projMatches) return true;
              return (
                item.text.toLowerCase().includes(normalizedQuery) ||
                (item.section ?? "").toLowerCase().includes(normalizedQuery)
              );
            });
            return { ...doc, items };
          })
          .filter((doc) => !hasActiveFilter || doc.items.length > 0 || doc.status !== "ok");

        const hasMatchingDoc = checklistDocs.some((d) => d.items.length > 0 || (projMatches && d.status !== "ok"));
        if (driftOnly && !checklistDocs.some(doc => doc.items.length)) return null;
        if (!(projMatches && defaultMatches) && trackedTasks.length === 0 && !hasMatchingDoc) {
          return null;
        }
        return {
          ...proj,
          tracked_tasks: driftOnly ? [] : trackedTasks,
          checklist_docs: checklistDocs,
        };
      })
      .filter((p): p is NonNullable<typeof p> => p !== null);
  }, [board, checklistFilter, normalizedQuery, scope, projectID, classification, driftOnly]);

  return (
    <Card data-testid="task-board-card">
      <CardHeader>
        <div className="flex flex-wrap items-center justify-between gap-2">
          <CardTitle className="flex items-center gap-2">
            <FolderGit2 className="h-4 w-4 text-emerald-400 shrink-0" />
            Multi-Repo Task Board
          </CardTitle>
          <div className="flex flex-wrap items-center gap-2">
            <label className="flex items-center gap-2 text-sm">
              <input
                type="checkbox"
                checked={drift}
                onChange={(event) => { setDrift(event.target.checked); setDriftOnly(false); }}
                className="rounded border border-zinc-700 bg-zinc-950 text-emerald-500 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-400 focus-visible:ring-offset-2 focus-visible:ring-offset-zinc-950"
              />
              Compare Git changes
            </label>
            {drift && <label><input type="checkbox" checked={driftOnly} onChange={event => setDriftOnly(event.target.checked)} /> Drift only</label>}
            <Button variant="secondary" className="px-2.5 py-1 text-xs" onClick={() => void loadBoard()} disabled={loading}>
              <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
              Refresh Board
            </Button>
          </div>
        </div>
        <CardDescription>
          Read-only aggregation of registered projects, tracked tasks, checkpoints, and allowlisted Markdown checklists.
        </CardDescription>
      </CardHeader>

      <CardContent className="space-y-4">
        {board && <MetricStrip metrics={{ Projects: board.summary.project_count, "Tracked tasks": board.summary.tracked_task_count,
          "Open items": board.summary.checklist_open, "Completed items": board.summary.checklist_done }} />}
        <div className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
          <input
            type="search"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Filter projects, task refs, or checklist items..."
            aria-label="Filter task board"
            className="min-w-0 flex-1 rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-1.5 text-sm text-zinc-100 placeholder:text-zinc-500 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-400 focus-visible:ring-offset-2 focus-visible:ring-offset-zinc-950"
          />
          <div className="flex items-center gap-1.5" role="group" aria-label="Checklist status filter">
            {(["all", "open", "done"] as const).map((mode) => (
              <Button
                key={mode}
                type="button"
                className="px-2.5 py-1 text-xs"
                variant={checklistFilter === mode ? "default" : "secondary"}
                aria-pressed={checklistFilter === mode}
                onClick={() => setChecklistFilter(mode)}
              >
                {mode === "all" ? "All" : mode === "open" ? "Open" : "Done"}
              </Button>
            ))}
          </div>
        </div>

        {board && (
          <div className="flex flex-wrap gap-2 text-sm">
            <select aria-label="Board scope" value={scope} onChange={(e) => { setScope(e.target.value); setProjectID(""); }} className="rounded border border-zinc-700 bg-zinc-900 p-1 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-400 focus-visible:ring-offset-2 focus-visible:ring-offset-zinc-950">
              <option value="">All scopes</option>
              {board.scopes.map((sc) => <option key={sc} value={sc}>{sc}</option>)}
            </select>
            <select aria-label="Board project" value={projectID} onChange={(e) => setProjectID(e.target.value)} className="max-w-full rounded border border-zinc-700 bg-zinc-900 p-1 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-400 focus-visible:ring-offset-2 focus-visible:ring-offset-zinc-950">
              <option value="">All projects</option>
              {board.projects.filter((p) => !scope || p.scope === scope).map((p) => (
                <option key={p.project_id} value={p.project_id}>{p.name}</option>
              ))}
            </select>
            <select aria-label="Board classification" value={classification} onChange={(e) => setClassification(e.target.value)} className="rounded border border-zinc-700 bg-zinc-900 p-1 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-400 focus-visible:ring-offset-2 focus-visible:ring-offset-zinc-950">
              <option value="">All classifications</option>
              {["personal", "general_development", "internal", "sensitive"].map((c) => <option key={c} value={c}>{c}</option>)}
            </select>
          </div>
        )}

        {error && (
          <div className="rounded-lg border border-red-500/30 bg-red-500/10 p-3 text-sm text-red-300">
            {error}
          </div>
        )}

        {!loading && !error && filteredProjects.length === 0 && (
          <div className="rounded-lg border border-zinc-800/80 bg-zinc-950/60 p-3 text-xs text-zinc-400">
            {board && board.projects.length === 0
              ? "No projects registered for enabled scopes yet. Register via `agw project add`."
              : "No projects or tasks match the current filter."}
          </div>
        )}

        <div className="space-y-4">
          {filteredProjects.map((proj) => (
            <details open
              key={proj.project_id}
              data-testid={`board-project-${proj.project_id}`}
              className="rounded-lg border border-zinc-800 bg-zinc-950/70 p-4 space-y-3"
            >
              <summary className="flex flex-wrap items-center justify-between gap-2">
                <div className="min-w-0">
                  <h3 className="text-sm font-semibold text-zinc-100 break-words">{proj.name}</h3>
                  <div className="text-xs font-mono text-zinc-400 break-all">{proj.project_id}</div>
                </div>
                <div className="flex flex-wrap items-center gap-1.5">
                  <ScopeBadge scope={proj.scope} />
                  <ClassificationBadge classification={proj.default_classification} />
                  {drift && proj.drift_status && (
                    <Badge variant="outline">
                      {proj.drift_status === "incomplete" ? "Git scan incomplete" : "Git scan complete"}
                    </Badge>
                  )}
                  {!proj.repo_accessible && (
                    <Badge variant="outline" className="border-amber-500/40 bg-amber-500/10 text-amber-300">
                      repo: {proj.repo_warning || "inaccessible"}
                    </Badge>
                  )}
                </div>
              </summary>

              <Button variant="outline" onClick={() => setDetailID(proj.project_id)}>Project details</Button>
              {proj.tracked_tasks.length > 0 && (
                <div className="space-y-2">
                  <div className="text-xs font-medium uppercase tracking-wide text-zinc-400">Tracked Tasks</div>
                  <ul className="space-y-2">
                    {proj.tracked_tasks.map((task) => (
                      <li
                        key={task.task_id}
                        className="rounded-md border border-zinc-800/90 bg-zinc-900/50 p-2.5 text-xs space-y-1.5"
                      >
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <span className="font-mono font-medium text-zinc-100 break-all">
                            {task.external_ref}
                          </span>
                          <div className="flex flex-wrap items-center gap-1.5">
                            <ClassificationBadge classification={task.classification} />
                            <Badge variant="outline" className="border-zinc-700 text-zinc-400">
                              {task.checkpoint_count} chk · {task.handoff_count} hof
                            </Badge>
                            {task.latest_checkpoint && (
                              <Badge variant="outline" className="border-zinc-700 text-zinc-300">
                                {task.latest_checkpoint.branch || "detached"} ·{" "}
                                {task.latest_checkpoint.dirty ? "dirty" : "clean"} · tests:{" "}
                                {task.latest_checkpoint.observed_test_status}
                              </Badge>
                            )}
                          </div>
                        </div>
                        {task.latest_checkpoint?.objective && (
                          <p className="text-zinc-300 break-words">{task.latest_checkpoint.objective}</p>
                        )}
                      </li>
                    ))}
                  </ul>
                </div>
              )}

              {proj.checklist_docs.length > 0 && (
                <div className="space-y-2">
                  <div className="text-xs font-medium uppercase tracking-wide text-zinc-400">
                    Repository Checklists
                  </div>
                  <div className="space-y-2">
                    {proj.checklist_docs.map((doc) => (
                      <div
                        key={doc.rel_path}
                        className="rounded-md border border-zinc-800/90 bg-zinc-900/40 p-2.5 space-y-2"
                      >
                        <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                          <span className="font-mono text-zinc-200">{doc.rel_path}</span>
                          {doc.status === "ok" ? (
                            <span className="text-zinc-400">
                              <progress aria-label={doc.rel_path + " completion"} max={Math.max(1, doc.total_count)} value={doc.done_count} /> {doc.open_count} open · {doc.done_count} done
                              {doc.truncated ? ` (showing ${doc.items.length} of ${doc.total_count})` : ""}
                            </span>
                          ) : (
                            <Badge variant="outline" className="border-amber-500/40 bg-amber-500/10 text-amber-300">
                              {doc.status}
                              {doc.reason ? `: ${doc.reason}` : ""}
                            </Badge>
                          )}
                        </div>
                        {doc.status === "ok" && doc.items.length > 0 && (
                          <ul className="space-y-1 text-xs">
                            {doc.items.map((item) => (
                              <li
                                key={`${doc.rel_path}:${item.line}`}
                                className="flex items-start gap-2 text-zinc-200"
                              >
                                {item.done ? (
                                  <CheckSquare
                                    className="h-3.5 w-3.5 mt-0.5 text-emerald-400 shrink-0"
                                    aria-label="Done"
                                  />
                                ) : (
                                  <Square
                                    className="h-3.5 w-3.5 mt-0.5 text-zinc-400 shrink-0"
                                    aria-label="Open"
                                  />
                                )}
                                <div className="min-w-0 flex-1 break-words">
                                  {item.section && (
                                    <span className="mr-1.5 font-mono text-zinc-400">[{item.section}]</span>
                                  )}
                                  <span className={item.done ? "line-through text-zinc-400" : "text-zinc-200"}>
                                    {item.text}
                                  </span>
                                  <span className="ml-1.5 font-mono text-zinc-500">L{item.line}</span>
                                  {drift && item.changed_paths && (
                                    <div className="break-all text-amber-300">Changed in Git: {item.changed_paths.join(", ")}</div>
                                  )}
                                </div>
                              </li>
                            ))}
                          </ul>
                        )}
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </details>
          ))}
        </div>
        {detailID && <ProjectDetailDialog id={detailID} onConfigRoot={onConfigRoot} onClose={() => setDetailID("")} />}
      </CardContent>
    </Card>
  );
}
