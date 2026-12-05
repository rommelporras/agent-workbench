import { MetricStrip } from "./ui/MetricStrip";
import { ClassificationBadge, ScopeBadge } from "./ui/PolicyBadge";
import { CopyCommandButton } from "./ui/CopyCommandButton";
import { ChecklistProgress, ProjectGitStatus } from "./ProjectBoardMetadata";
import { ProjectDetailDialog } from "./ProjectDetailDialog";
import { useMemo, useState } from "react";
import { CheckSquare, FolderGit2, RefreshCw, Square } from "lucide-react";
import { Badge } from "./ui/badge";
import { Button } from "./ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "./ui/card";
import { useBoard } from "../lib/useBoard";

type ChecklistFilter = "all" | "open" | "done";
const TODO_STARTER = "# Tasks\n\n## Next steps\n- [ ] Update `README.md`";

export function TaskBoardCard({ initialProject, initialQuery, onConfigRoot }: { initialProject: string; initialQuery: string; onConfigRoot: (id: string) => void }) {
  const [query, setQuery] = useState(initialQuery);
  const [detailID, setDetailID] = useState("");
  const [driftOnly, setDriftOnly] = useState(false);
  const [drift, setDrift] = useState(false);
  const [scope, setScope] = useState("");
  const [projectID, setProjectID] = useState(initialProject);
  const [classification, setClassification] = useState("");
  const [checklistFilter, setChecklistFilter] = useState<ChecklistFilter>("all");
  const { board, loading, error, loadBoard } = useBoard(drift);

  const isSelectedProjectUnavailable = Boolean(
    board && projectID && !board.projects.some((project) => project.project_id === projectID),
  );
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
        const sourceDocs = Array.isArray(proj.checklist_docs) ? proj.checklist_docs : [];
        const checklistDocs = (defaultMatches ? sourceDocs : [])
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
          project: proj,
          trackedTasks: driftOnly ? [] : trackedTasks,
          checklistDocs,
          checklistItemsFiltered: sourceDocs.some((source) =>
            source.items.length > (checklistDocs.find((doc) => doc.rel_path === source.rel_path)?.items.length ?? 0)),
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
            <Button variant="secondary" onClick={() => void loadBoard(true)} disabled={loading}>
              Refresh Git status
            </Button>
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
              {isSelectedProjectUnavailable && <option value={projectID} disabled>Unavailable project</option>}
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

        {isSelectedProjectUnavailable && (
          <div className="alert-warning flex flex-wrap items-center gap-3">
            <p role="status">Selected project unavailable.</p>
            <Button variant="outline" onClick={() => setProjectID("")}>Show all projects</Button>
          </div>
        )}

        {!loading && !error && !isSelectedProjectUnavailable && filteredProjects.length === 0 && (
          <div className="rounded-lg border border-zinc-800/80 bg-zinc-950/60 p-3 text-xs text-zinc-400">
            {board && board.projects.length === 0
              ? "No projects registered for enabled scopes yet. Register via `agw project add`."
              : "No projects or tasks match the current filter."}
          </div>
        )}

        <div className="space-y-4">
          {filteredProjects.map(({ project: proj, trackedTasks, checklistDocs, checklistItemsFiltered }) => (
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
                </div>
              </summary>

              {proj.repo_warning === "project_rebound" ? (
                <p className="alert-warning">Repository registration changed. Refresh the board.</p>
              ) : !proj.repo_accessible ? (
                <p className="alert-warning">Repository is inaccessible. Check its registered path.</p>
              ) : (
                <ChecklistProgress documents={proj.checklist_docs} />
              )}
              <ProjectGitStatus summary={proj.git_summary} />

              {(!!proj.spec_docs?.length || proj.spec_docs_incomplete) && (
                <section className="space-y-2">
                  <h4 className="text-sm font-semibold">Spec documents</h4>
                  <ul className="flex flex-wrap gap-2 text-sm">
                    {proj.spec_docs?.map((doc) => (
                      <li key={doc.rel_path} className="max-w-full break-words rounded border border-zinc-800 bg-zinc-900 px-3 py-2">
                        <p>{doc.title}</p>
                        <code className="break-all text-xs text-zinc-400">{doc.rel_path}</code>
                        {doc.status_hint && <p className="text-xs text-zinc-400">{doc.status_hint}</p>}
                      </li>
                    ))}
                  </ul>
                  {proj.spec_docs_incomplete && <p className="text-sm text-zinc-400">Spec document discovery incomplete</p>}
                </section>
              )}

              <Button variant="outline" onClick={() => setDetailID(proj.project_id)}>Project details</Button>
              {trackedTasks.length > 0 && (
                <div className="space-y-2">
                  <div className="text-xs font-medium uppercase tracking-wide text-zinc-400">Tracked Tasks</div>
                  <ul className="space-y-2">
                    {trackedTasks.map((task) => (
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

              {proj.repo_accessible && !proj.repo_warning && (
                Array.isArray(proj.checklist_docs) ? (
                  proj.checklist_docs.length === 0 && (
                    <div className="space-y-2">
                      <p className="text-sm">Create <code>TODO.md</code> in the repository to track tasks here.</p>
                      <CopyCommandButton command={TODO_STARTER} label="Copy TODO.md starter" />
                    </div>
                  )
                ) : <p className="text-sm text-zinc-400">Checklist availability could not be verified.</p>
              )}
              {checklistItemsFiltered && <p className="text-sm text-zinc-400">Some checklist items are hidden by the current filters.</p>}
              {checklistDocs.length > 0 && (
                <div className="space-y-2">
                  <div className="text-xs font-medium uppercase tracking-wide text-zinc-400">
                    Repository Checklists
                  </div>
                  <div className="space-y-2">
                    {checklistDocs.map((doc) => (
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
