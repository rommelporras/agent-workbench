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

export interface QuickNoteEdits {
  objective?: string;
  nextSteps?: string;
}

export interface ReconcileHandoffCriteria {
  knownIDs: ReadonlySet<string>;
  projectID: string;
  taskRef: string;
  sourceAgent: string;
  targetAgent: string;
  mode: string;
  classification?: string;
  pinnedCheckpointID?: string;
  startedAtMs: number;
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

export function normalizeNextSteps(raw: string): string[] {
  return raw
    .split("\n")
    .map((line) => line.trim())
    .filter((line) => line !== "");
}

export function mergeQuickNotes(
  base: AdvisoryNotesPayload | null | undefined,
  edits: QuickNoteEdits,
): AdvisoryNotesPayload {
  const source = base ?? createEmptyAdvisoryNotes();
  return {
    ...source,
    objective: edits.objective !== undefined ? edits.objective : source.objective,
    next_steps: edits.nextSteps !== undefined ? normalizeNextSteps(edits.nextSteps) : source.next_steps,
  };
}

export function areQuickNoteEditsPersisted(
  advisory: AdvisoryNotesPayload | null | undefined,
  edits: QuickNoteEdits,
): boolean {
  if (!advisory) return false;
  if (edits.objective !== undefined && advisory.objective !== edits.objective) {
    return false;
  }
  if (edits.nextSteps !== undefined) {
    const expected = normalizeNextSteps(edits.nextSteps);
    const actual = advisory.next_steps ?? [];
    if (actual.length !== expected.length || actual.some((item, idx) => item !== expected[idx])) {
      return false;
    }
  }
  return true;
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
  startedAtMs?: number,
): CheckpointSummary[] {
  const normalizedRef = taskRef.trim();
  if (!normalizedRef) return [];
  return checkpoints.filter((candidate) => {
    if (candidate.task_ref !== normalizedRef || knownIDs.has(candidate.id)) return false;
    if (startedAtMs !== undefined && candidate.capture_started_at) {
      const capturedMs = Date.parse(candidate.capture_started_at);
      if (Number.isFinite(capturedMs) && capturedMs < startedAtMs - 2000) return false;
    }
    return true;
  });
}

export function findReconciledHandoff(
  handoffs: readonly HandoffSummary[],
  criteria: ReconcileHandoffCriteria,
): HandoffSummary[] {
  const normalizedRef = criteria.taskRef.trim();
  if (!criteria.projectID || !normalizedRef) return [];
  const freshMatches = handoffs.filter((item) => {
    if (criteria.knownIDs.has(item.id)) return false;
    if (item.handoff_kind !== "normal") return false;
    if (item.project_id !== criteria.projectID || item.task_ref !== normalizedRef) return false;
    if (item.source_agent !== criteria.sourceAgent || item.target_agent !== criteria.targetAgent) return false;
    if (item.mode !== criteria.mode) return false;
    if (criteria.classification && item.classification !== criteria.classification) return false;
    if (criteria.pinnedCheckpointID && item.source_checkpoint_id !== criteria.pinnedCheckpointID) return false;
    if (item.created_at) {
      const createdMs = Date.parse(item.created_at);
      if (Number.isFinite(createdMs) && createdMs < criteria.startedAtMs - 2000) return false;
    }
    return true;
  });
  return [...freshMatches].sort((a, b) => {
    const aMs = Date.parse(a.created_at);
    const bMs = Date.parse(b.created_at);
    if (Number.isFinite(aMs) && Number.isFinite(bMs) && aMs !== bMs) {
      return bMs - aMs;
    }
    const timeOrder = b.created_at.localeCompare(a.created_at);
    return timeOrder !== 0 ? timeOrder : b.id.localeCompare(a.id);
  });
}
