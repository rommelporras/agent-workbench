import type {
  AdvisoryNotesPayload,
  CheckpointSummary,
  HandoffSummary,
  StructuredList,
} from "./api";

export interface HandoffModeOption {
  value: "quick" | "standard" | "detailed";
  label: string;
  limitLabel: string;
  description: string;
}

export const HANDOFF_MODES: readonly HandoffModeOption[] = [
  {
    value: "quick",
    label: "Quick",
    limitLabel: "~8 KiB",
    description: "compact summary for fast switches",
  },
  {
    value: "standard",
    label: "Standard",
    limitLabel: "~24 KiB",
    description: "balanced diff stat, notes, and context",
  },
  {
    value: "detailed",
    label: "Detailed",
    limitLabel: "~24 KiB",
    description: "full structured notes and verification details",
  },
] as const;

export function createEmptyAdvisoryNotes(): AdvisoryNotesPayload {
  const emptyList = (): StructuredList => ({ list_state: "unknown", items: [] });
  return {
    objective: "",
    requirements: emptyList(),
    acceptance_criteria: emptyList(),
    constraints: emptyList(),
    source_references: [],
    completed: [],
    decisions: [],
    assumptions: [],
    known_issues: [],
    next_steps: [],
    reported_tests: [],
  };
}

export function mergeQuickNotes(
  base: AdvisoryNotesPayload | null | undefined,
  quickObjective: string,
  quickNextSteps: string,
): AdvisoryNotesPayload {
  const source = base ?? createEmptyAdvisoryNotes();
  return {
    ...source,
    objective: quickObjective,
    next_steps: quickNextSteps
      .split("\n")
      .map((line) => line.trim())
      .filter((line) => line !== ""),
  };
}

export function getLatestMatchingCheckpoint(
  checkpoints: readonly CheckpointSummary[],
  taskRef: string,
): CheckpointSummary | null {
  const normalizedRef = taskRef.trim();
  if (!normalizedRef) return null;
  for (let i = checkpoints.length - 1; i >= 0; i -= 1) {
    const candidate = checkpoints[i];
    if (candidate && candidate.task_ref === normalizedRef) {
      return candidate;
    }
  }
  return null;
}

export function findReconciledCheckpoint(
  checkpoints: readonly CheckpointSummary[],
  knownIDs: ReadonlySet<string>,
  taskRef: string,
): CheckpointSummary | null {
  const normalizedRef = taskRef.trim();
  if (!normalizedRef) return null;
  for (let i = checkpoints.length - 1; i >= 0; i -= 1) {
    const candidate = checkpoints[i];
    if (candidate && candidate.task_ref === normalizedRef && !knownIDs.has(candidate.id)) {
      return candidate;
    }
  }
  return null;
}

export function findReconciledHandoff(
  handoffs: readonly HandoffSummary[],
  knownIDs: ReadonlySet<string>,
  projectID: string,
  taskRef: string,
  pinnedCheckpointID?: string,
): HandoffSummary | null {
  const normalizedRef = taskRef.trim();
  if (!projectID || !normalizedRef) return null;
  const freshMatches = handoffs.filter(
    (item) =>
      !knownIDs.has(item.id) &&
      item.project_id === projectID &&
      item.task_ref === normalizedRef,
  );
  if (freshMatches.length === 0) return null;
  const sorted = [...freshMatches].sort((a, b) => {
    const aMs = Date.parse(a.created_at);
    const bMs = Date.parse(b.created_at);
    if (Number.isFinite(aMs) && Number.isFinite(bMs) && aMs !== bMs) {
      return bMs - aMs;
    }
    const timeOrder = b.created_at.localeCompare(a.created_at);
    return timeOrder !== 0 ? timeOrder : b.id.localeCompare(a.id);
  });
  if (pinnedCheckpointID) {
    const pinnedMatch = sorted.find((item) => item.source_checkpoint_id === pinnedCheckpointID);
    if (pinnedMatch) return pinnedMatch;
  }
  return sorted[0] ?? null;
}
