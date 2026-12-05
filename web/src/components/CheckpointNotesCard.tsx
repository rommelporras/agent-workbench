import { useCallback, useEffect, useRef, useState } from "react";
import { NotebookPen } from "lucide-react";
import { Badge } from "./ui/badge";
import { Button } from "./ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "./ui/card";
import {
  ApiError,
  fetchProjectCheckpoints,
  fetchProjects,
  updateCheckpointNotes,
  type AdvisoryNotesPayload,
  type CheckpointSummary,
  type StructuredList,
} from "../lib/api";

const LIST_STATES = ["unknown", "provided", "confirmed_empty"] as const;
const FIELD =
  "w-full rounded-md border border-zinc-700 bg-zinc-950 px-2.5 py-1.5 text-sm text-zinc-100 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-400";

function emptyNotes(): AdvisoryNotesPayload {
  const list = (): StructuredList => ({ list_state: "unknown", items: [] });
  return {
    objective: "",
    requirements: list(),
    acceptance_criteria: list(),
    constraints: list(),
    source_references: [],
    completed: [],
    decisions: [],
    assumptions: [],
    known_issues: [],
    next_steps: [],
    reported_tests: [],
  };
}

function StructuredField(props: {
  id: string;
  label: string;
  value: StructuredList;
  onChange: (v: StructuredList) => void;
}) {
  const { id, label, value, onChange } = props;
  return (
    <fieldset className="space-y-1.5 rounded-md border border-zinc-800 p-2.5">
      <legend className="px-1 text-xs font-medium text-zinc-300">{label}</legend>
      <label htmlFor={`${id}-state`} className="block text-xs text-zinc-400">
        {label} list state
      </label>
      <select
        id={`${id}-state`}
        className={FIELD}
        value={value.list_state}
        onChange={(e) => onChange({ ...value, list_state: e.target.value })}
      >
        {LIST_STATES.map((s) => (
          <option key={s} value={s}>
            {s}
          </option>
        ))}
      </select>
      {value.items.map((item, index) => (
        <div key={index} className="space-y-1">
          <label htmlFor={`${id}-${index}`} className="block text-xs text-zinc-400">
            {label} item {index + 1} ({item.provenance})
          </label>
          <textarea
            id={`${id}-${index}`}
            rows={2}
            className={FIELD}
            value={item.text}
            onChange={(e) => onChange({
              ...value,
              items: value.items.map((entry, i) =>
                i === index ? { text: e.target.value, provenance: "user" } : entry),
            })}
          />
          <Button type="button" variant="secondary" aria-label={`Remove ${label} item ${index + 1}`}
            onClick={() => onChange({ ...value, items: value.items.filter((_, i) => i !== index) })}>
            Remove
          </Button>
        </div>
      ))}
      <Button type="button" variant="secondary" aria-label={`Add ${label} item`}
        onClick={() => onChange({ list_state: "provided", items: [...value.items, { text: "", provenance: "user" }] })}>
        Add item
      </Button>
    </fieldset>
  );
}

function LinesField(props: { id: string; label: string; value: string[]; onChange: (v: string[]) => void }) {
  return (
    <div className="space-y-1">
      <label htmlFor={props.id} className="block text-xs text-zinc-400">
        {props.label} (one per line)
      </label>
      <textarea
        id={props.id}
        rows={2}
        className={FIELD}
        value={props.value.join("\n")}
        onChange={(e) => props.onChange(e.target.value.split("\n"))}
      />
    </div>
  );
}

export function CheckpointNotesCard({ additionalCheckpoints }: { additionalCheckpoints: CheckpointSummary[] }) {
  const [checkpoints, setCheckpoints] = useState<CheckpointSummary[]>([]);
  const [selectedID, setSelectedID] = useState<string>("");
  const [notes, setNotes] = useState<AdvisoryNotesPayload>(emptyNotes());
  const [loadError, setLoadError] = useState<string | null>(null);
  const [status, setStatus] = useState<string | null>(null);
  const [saveError, setSaveError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const [loading, setLoading] = useState(true);
  const loadSeqRef = useRef(0);
  const loadAbortRef = useRef<AbortController | null>(null);

  const selected = checkpoints.find((c) => c.id === selectedID) ?? null;
  const revision = selected?.notes?.notes_revision ?? 0;

  const load = useCallback(async (keepID?: string) => {
    loadAbortRef.current?.abort();
    const controller = new AbortController();
    loadAbortRef.current = controller;
    const seq = ++loadSeqRef.current;
    setLoading(true);
    try {
      const projects = await fetchProjects(controller.signal);
      const all: CheckpointSummary[] = [];
      for (const p of projects) {
        all.push(...(await fetchProjectCheckpoints(p.id, controller.signal)));
      }
      if (seq !== loadSeqRef.current) return;
      setCheckpoints(all);
      setLoadError(null);
      setSaveError(null);
      setStatus(null);
      const next = all.find((c) => c.id === keepID) ?? all[all.length - 1];
      setSelectedID(next?.id ?? "");
      setNotes(next?.notes?.advisory_notes ?? emptyNotes());
    } catch (err) {
      if (seq !== loadSeqRef.current) return;
      if (err instanceof DOMException && err.name === "AbortError") return;
      setLoadError(err instanceof Error ? err.message : "Failed to load checkpoints");
    } finally {
      if (seq === loadSeqRef.current) {
        setLoading(false);
      }
    }
  }, []);

  useEffect(() => {
    void load();
    return () => {
      loadSeqRef.current += 1;
      loadAbortRef.current?.abort();
    };
  }, [load]);

  useEffect(() => {
    setCheckpoints(previous => {
      const knownIDs = new Set(previous.map(checkpoint => checkpoint.id));
      const additions = additionalCheckpoints.filter(checkpoint => !knownIDs.has(checkpoint.id));
      return additions.length ? [...previous, ...additions] : previous;
    });
  }, [additionalCheckpoints, loading]);

  function selectCheckpoint(id: string) {
    const c = checkpoints.find((x) => x.id === id);
    setSelectedID(id);
    setNotes(c?.notes?.advisory_notes ?? emptyNotes());
    setStatus(null);
    setSaveError(null);
  }

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    if (!selected || saving) return;
    setSaving(true);
    setStatus(null);
    setSaveError(null);
    try {
      const updated = await updateCheckpointNotes(selected.id, revision, {
        ...notes,
        next_steps: notes.next_steps.filter((line) => line.trim() !== ""),
        decisions: notes.decisions.filter((line) => line.trim() !== ""),
        known_issues: notes.known_issues.filter((line) => line.trim() !== ""),
      });
      setCheckpoints((prev) => prev.map((c) => (c.id === updated.id ? updated : c)));
      setNotes(updated.notes?.advisory_notes ?? notes);
      setStatus(`Saved notes_revision ${updated.notes?.notes_revision ?? "?"}`);
    } catch (err) {
      setSaveError(
        err instanceof ApiError && err.status === 409
          ? "Conflict: notes changed since loaded (stale revision). Reload to see the latest notes."
          : err instanceof Error
            ? err.message
            : "Save failed",
      );
    } finally {
      setSaving(false);
    }
  }

  return (
    <Card>
      <CardHeader>
        <div className="flex items-center justify-between gap-2">
          <CardTitle className="flex items-center gap-2">
            <NotebookPen className="h-4 w-4 text-emerald-400 shrink-0" />
            Checkpoint Advisory Notes
          </CardTitle>
          <Badge variant="outline" className="border-zinc-700 text-zinc-300">
            notes_revision <span data-testid="checkpoint-notes-revision">{revision}</span>
          </Badge>
        </div>
        <CardDescription>
          Advisory, unverified notes owned by a checkpoint. Saving checks the expected revision and rejects stale edits.
        </CardDescription>
      </CardHeader>
      <CardContent>
        {loadError && (
          <div className="mb-3 rounded-lg border border-red-500/30 bg-red-500/10 p-3 text-sm text-red-300">{loadError}</div>
        )}
        {loading && checkpoints.length === 0 ? (
          <div className="rounded-lg border border-zinc-800/80 bg-zinc-950/60 p-3 text-xs text-zinc-400">
            Loading checkpoints…
          </div>
        ) : checkpoints.length === 0 && !loadError ? (
          <div className="rounded-lg border border-zinc-800/80 bg-zinc-950/60 p-3 text-xs text-zinc-400">
            No checkpoints yet. Capture one above or run `agw checkpoint create`.
          </div>
        ) : (
          <form onSubmit={(e) => void submit(e)}>
            <fieldset disabled={loading || saving} className="min-w-0 space-y-3">
              <div className="space-y-1">
                <label htmlFor="notes-checkpoint" className="block text-xs text-zinc-400">
                  Checkpoint
                </label>
                <select
                  id="notes-checkpoint"
                  className={FIELD}
                  value={selectedID}
                  onChange={(e) => selectCheckpoint(e.target.value)}
                >
                  {!selectedID && <option value="">Select checkpoint</option>}
                  {checkpoints.map((c) => (
                    <option key={c.id} value={c.id}>
                      {c.id} · {c.task_ref}
                    </option>
                  ))}
                </select>
              </div>
              <div className="space-y-1">
                <label htmlFor="notes-objective" className="block text-xs text-zinc-400">
                  Objective
                </label>
                <textarea
                  id="notes-objective"
                  rows={2}
                  className={FIELD}
                  value={notes.objective}
                  onChange={(e) => setNotes({ ...notes, objective: e.target.value })}
                />
              </div>
              <div className="grid grid-cols-1 gap-3 lg:grid-cols-3">
                <StructuredField id="notes-req" label="Requirements" value={notes.requirements} onChange={(v) => setNotes({ ...notes, requirements: v })} />
                <StructuredField id="notes-acc" label="Acceptance criteria" value={notes.acceptance_criteria} onChange={(v) => setNotes({ ...notes, acceptance_criteria: v })} />
                <StructuredField id="notes-con" label="Constraints" value={notes.constraints} onChange={(v) => setNotes({ ...notes, constraints: v })} />
              </div>
              <div className="grid grid-cols-1 gap-3 lg:grid-cols-3">
                <LinesField id="notes-next" label="Next steps" value={notes.next_steps} onChange={(v) => setNotes({ ...notes, next_steps: v })} />
                <LinesField id="notes-dec" label="Decisions" value={notes.decisions} onChange={(v) => setNotes({ ...notes, decisions: v })} />
                <LinesField id="notes-issues" label="Known issues" value={notes.known_issues} onChange={(v) => setNotes({ ...notes, known_issues: v })} />
              </div>
              <div className="flex flex-wrap items-center gap-3">
                <Button type="submit" disabled={saving || !selected}>
                  Save notes
                </Button>
                <Button type="button" variant="secondary" onClick={() => void load(selectedID)}>
                  Reload
                </Button>
                {status && (
                  <span role="status" data-testid="notes-save-status" className="text-xs text-emerald-300">
                    {status}
                  </span>
                )}
              </div>
            </fieldset>
            {saveError && (
              <div role="alert" data-testid="notes-save-error" className="rounded-lg border border-red-500/30 bg-red-500/10 p-3 text-sm text-red-300">
                {saveError}
              </div>
            )}
          </form>
        )}
      </CardContent>
    </Card>
  );
}
