import { useEffect, useState } from "react";
import { fetchStats, type HandoffSummary } from "../lib/api";
import { useBoard } from "../lib/useBoard";
import { ChecklistProgress, ProjectGitStatus } from "./ProjectBoardMetadata";
import { Button } from "./ui/button";
import { MetricStrip } from "./ui/MetricStrip";
import { ClassificationBadge, ScopeBadge } from "./ui/PolicyBadge";

export function OverviewSummary({ scopes, onProject, onStartHandoff, handoffs, onHandoff }: {
  scopes: number;
  onProject: (id: string) => void;
  onStartHandoff: (id: string) => void;
  handoffs: HandoffSummary[];
  onHandoff: (id: string) => void;
}) {
  const { board, loading, error, loadBoard } = useBoard();
  const [tokens, setTokens] = useState<number>();
  useEffect(() => {
    const controller = new AbortController();
    fetchStats(undefined, 7, controller.signal)
      .then(({ summary }) => {
        if (!controller.signal.aborted && summary) setTokens(summary.input_tokens + summary.output_tokens);
      })
      .catch(() => {
        if (!controller.signal.aborted) setTokens(undefined);
      });
    return () => controller.abort();
  }, []);

  const summary = board?.summary;
  const recentHandoffs = [...handoffs]
    .sort((first, second) => second.created_at.localeCompare(first.created_at))
    .slice(0, 3);

  return (
    <section aria-labelledby="overview-projects-title" data-testid="overview-projects" className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h2 id="overview-projects-title" className="text-lg font-semibold">Projects</h2>
        <Button variant="secondary" onClick={() => void loadBoard(true)} disabled={loading}>
          Refresh Git status
        </Button>
      </div>
      {loading && <p role="status" className="text-sm text-zinc-400">Loading projects…</p>}
      {error && <p role="alert" className="alert-error">{error}</p>}
      {board?.projects.length === 0 && <p className="text-sm text-zinc-400">Register a repository with <code>agw project add</code>.</p>}
      <div className="project-grid">
        {board?.projects.map((project) => (
          <article key={project.project_id} className="project-card">
            <h3 className="break-words font-semibold">{project.name}</h3>
            <div className="flex flex-wrap gap-2">
              <ScopeBadge scope={project.scope} />
              <ClassificationBadge classification={project.default_classification} />
            </div>
            {project.repo_accessible ? (
              <>
                <ChecklistProgress documents={project.checklist_docs} />
                <p className="text-sm text-zinc-400">
                  {project.spec_docs?.length ?? 0} spec documents{project.spec_docs_incomplete ? " · discovery incomplete" : ""}
                </p>
              </>
            ) : <p className="text-sm text-zinc-400">Repository metadata unavailable</p>}
            <ProjectGitStatus summary={project.git_summary} />
            <div className="flex flex-wrap gap-2">
              <Button type="button" onClick={() => onStartHandoff(project.project_id)}>Start Handoff</Button>
              <Button type="button" variant="outline" onClick={() => onProject(project.project_id)}>Open Board</Button>
            </div>
          </article>
        ))}
      </div>
      <MetricStrip metrics={{
        "Active scopes": scopes,
        Tasks: summary?.tracked_task_count,
        "Open items": summary?.checklist_open,
        Handoffs: summary?.handoff_count,
        "Tokens · 7 days": tokens,
      }} />
      {recentHandoffs.length > 0 && (
        <div className="flex flex-wrap gap-3">
          {recentHandoffs.map((item) => (
            <button type="button" key={item.id} className="jump-link" onClick={() => onHandoff(item.id)}>
              Handoff · {item.task_ref}
            </button>
          ))}
        </div>
      )}
    </section>
  );
}
