import type { BoardChecklistDoc, BoardGitSummary } from "../lib/api";

export function ChecklistProgress({ documents }: { documents: BoardChecklistDoc[] | undefined }) {
  if (!Array.isArray(documents)) return null;
  const total = documents.reduce((count, doc) => count + doc.total_count, 0);
  const done = documents.reduce((count, doc) => count + doc.done_count, 0);
  return (
    <p className="flex flex-wrap items-center gap-2 text-sm text-zinc-400">
      <progress aria-label="Checklist completion" max={Math.max(total, 1)} value={done} />
      {total > 0 ? `${done} of ${total} checklist items complete` : "No checklist items found"}
    </p>
  );
}

export function ProjectGitStatus({ summary }: { summary?: BoardGitSummary }) {
  if (!summary) return null;
  const head = summary.head_state === "detached"
    ? "Detached HEAD"
    : summary.head_state === "unborn"
      ? `${summary.branch || "Branch"} has no commits`
      : summary.branch;
  return (
    <div className="space-y-1 break-words text-sm text-zinc-400">
      {(head || summary.head_short_sha) && (
        <p>
          {head}
          {head && summary.head_short_sha ? " · " : ""}
          {summary.head_short_sha && <code>{summary.head_short_sha}</code>}
        </p>
      )}
      {summary.last_commit_subject && <p>{summary.last_commit_subject}</p>}
      {summary.dirty_count !== undefined && (
        <p>{summary.dirty_count} changed {summary.dirty_count === 1 ? "path" : "paths"}</p>
      )}
      {summary.status === "incomplete" && <p>Git scan incomplete</p>}
    </div>
  );
}
