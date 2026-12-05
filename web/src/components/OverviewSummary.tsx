import { MetricStrip } from "./ui/MetricStrip";
import { useEffect, useState } from "react";
import { fetchBoard, fetchStats, type HandoffSummary, type BoardResponse } from "../lib/api";

export function OverviewSummary({ scopes, onProject, handoffs, onHandoff }: { handoffs: HandoffSummary[]; onHandoff: (id: string) => void; scopes: number; onProject: (id: string) => void }) {
  const [board, setBoard] = useState<BoardResponse>();
  const [tokens, setTokens] = useState<number>();
  const [error, setError] = useState("");
  useEffect(() => {
    const controller = new AbortController();
    const showError = () => { if (!controller.signal.aborted) setError("Some metrics are unavailable."); };
    fetchBoard(undefined, false, controller.signal).then(setBoard).catch(showError);
    fetchStats(undefined, 7, controller.signal).then(stats => setTokens((stats.summary?.input_tokens ?? 0) + (stats.summary?.output_tokens ?? 0))).catch(showError);
    return () => controller.abort();
  }, []);
  const summary = board?.summary;
  const projects = (board?.projects ?? []).map(project => ({
    project, latest: project.tracked_tasks.reduce((latest, task) =>
      [latest, task.created_at, task.latest_checkpoint?.captured_at ?? "", task.latest_handoff?.created_at ?? ""].sort().at(-1) ?? "", ""),
  })).sort((first, second) => second.latest.localeCompare(first.latest));
  const recentHandoffs = [...handoffs].sort((first, second) => second.created_at.localeCompare(first.created_at)).slice(0, 3);
  return <section aria-label="Workspace activity">
    <MetricStrip metrics={{
      "Active scopes": scopes, Projects: summary?.project_count, Tasks: summary?.tracked_task_count,
      "Open items": summary?.checklist_open, Handoffs: summary?.handoff_count, "Tokens · 7 days": tokens,
    }} />
    {error && <p role="alert">{error}</p>}
    {!!projects.length && <div className="mt-4 flex flex-wrap gap-3">{projects.slice(0, 4).map(({ project }) =>
      <button type="button" className="jump-link" key={project.project_id} onClick={() => onProject(project.project_id)}>{project.name} ›</button>)}</div>}
    {!!recentHandoffs.length && <div className="mt-3 flex flex-wrap gap-3">{recentHandoffs.map(item =>
      <button type="button" key={item.id} className="jump-link" onClick={() => onHandoff(item.id)}>Handoff · {item.task_ref}</button>)}</div>}
  </section>;
}
