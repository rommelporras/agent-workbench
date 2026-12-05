import { useEffect, useMemo, useRef, useState } from "react";
import {
  ApiError,
  createCheckpoint,
  fetchHandoffs,
  fetchProjectDetail,
  fetchProjects,
  previewHandoff,
  recoverHandoff,
  updateCheckpointNotes,
  type CheckpointSummary,
  type HandoffSummary,
  type ProjectDetail,
  type RedactionReport,
} from "../lib/api";
import {
  HANDOFF_MODES,
  areQuickNoteEditsPersisted,
  findReconciledCheckpoint,
  findReconciledHandoff,
  getLatestMatchingCheckpoint,
  mergeQuickNotes,
  type QuickNoteEdits,
  type ReconcileHandoffCriteria,
} from "../lib/handoffWizard";
import { CheckpointNotesCard } from "./CheckpointNotesCard";
import { SafeMarkdownPreview } from "./SafeMarkdownPreview";
import { Badge } from "./ui/badge";
import { Button } from "./ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "./ui/card";
import { CopyCommandButton } from "./ui/CopyCommandButton";
import { PanelTabs } from "./ui/PanelTabs";
import { ClassificationBadge, ScopeBadge } from "./ui/PolicyBadge";

type WizardStep = 1 | 2 | 3;
type LookupStatus = "idle" | "loading" | "ready" | "error";
type ReconcileState = "none" | "candidates" | "unverified" | "not_found";

interface AmbiguousCaptureContext {
  projectID: string;
  taskRef: string;
  knownCheckpointIDs: Set<string>;
  startedAtMs: number;
  status: "unverified" | "not_found" | "candidates";
  candidates: CheckpointSummary[];
}

const WIZARD_STEPS: ReadonlyArray<{ step: WizardStep; label: string }> = [
  { step: 1, label: "1. Project & Task" },
  { step: 2, label: "2. Route, Mode & Notes" },
  { step: 3, label: "3. Preview & Export" },
];

export function HandoffWorkspace({
  scopeContext = "",
  handoffs,
  error,
  onRefresh,
  initialSelection,
  initialProject,
}: {
  scopeContext?: string;
  initialSelection: string;
  initialProject: string;
  handoffs: HandoffSummary[];
  error: string | null;
  onRefresh: () => Promise<void>;
}) {
  const [notesOpen, setNotesOpen] = useState(false);
  const [step, setStep] = useState<WizardStep>(1);

  const [projects, setProjects] = useState<ProjectDetail[]>([]);
  const [loadingProjects, setLoadingProjects] = useState(true);
  const [projectID, setProjectID] = useState("");
  const [task, setTask] = useState("");
  const [source, setSource] = useState("");
  const [target, setTarget] = useState("");
  const [mode, setMode] = useState<"quick" | "standard" | "detailed">("standard");
  const [classification, setClassification] = useState("");

  const [checkpoints, setCheckpoints] = useState<CheckpointSummary[]>([]);
  const [checkpointsStatus, setCheckpointsStatus] = useState<LookupStatus>("idle");
  const [checkpointID, setCheckpointID] = useState("");
  const [lookupNonce, setLookupNonce] = useState(0);

  const [quickObjective, setQuickObjective] = useState("");
  const [quickNextSteps, setQuickNextSteps] = useState("");
  const [objectiveDirty, setObjectiveDirty] = useState(false);
  const [nextStepsDirty, setNextStepsDirty] = useState(false);

  const [pinnedCheckpoint, setPinnedCheckpoint] = useState<CheckpointSummary | null>(null);
  const [ambiguousCaptureContext, setAmbiguousCaptureContext] =
    useState<AmbiguousCaptureContext | null>(null);
  const [notesConflict, setNotesConflict] = useState(false);
  const [reconcileState, setReconcileState] = useState<ReconcileState>("none");
  const [reconcileContext, setReconcileContext] = useState<ReconcileHandoffCriteria | null>(null);
  const [reconcileCandidates, setReconcileCandidates] = useState<HandoffSummary[]>([]);

  const [confirmedHandoff, setConfirmedHandoff] = useState<HandoffSummary | null>(null);
  const [selection, setSelection] = useState(initialSelection);
  const [report, setReport] = useState<RedactionReport>();

  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState("");
  const [readError, setReadError] = useState("");
  const [submitError, setSubmitError] = useState("");
  const [revision, setRevision] = useState(0);

  const mountedRef = useRef(true);
  const scopeContextRef = useRef(scopeContext);
  const reconcileEpochRef = useRef(0);
  const submitAbortRef = useRef<AbortController | null>(null);
  const ambiguousCaptureRef = useRef<AmbiguousCaptureContext | null>(null);
  ambiguousCaptureRef.current = ambiguousCaptureContext;

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      submitAbortRef.current?.abort();
    };
  }, []);

  useEffect(() => {
    if (scopeContextRef.current === scopeContext) return;
    scopeContextRef.current = scopeContext;
    submitAbortRef.current?.abort();
    reconcileEpochRef.current += 1;
    setConfirmedHandoff(null);
    setReport(undefined);
    setPinnedCheckpoint(null);
    setAmbiguousCaptureContext(null);
    setNotesConflict(false);
    setReconcileState("none");
    setReconcileContext(null);
    setReconcileCandidates([]);
    setObjectiveDirty(false);
    setNextStepsDirty(false);
    setBusy(false);
    setSubmitError("");
    setMessage("");
  }, [scopeContext]);

  useEffect(() => {
    const controller = new AbortController();
    const snapContext = scopeContextRef.current;
    setLoadingProjects(true);
    fetchProjects(controller.signal)
      .then((records) => {
        if (!controller.signal.aborted && mountedRef.current && scopeContextRef.current === snapContext) {
          setProjects(records);
          setProjectID((prev) => {
            const requestedProject = prev || initialProject;
            if (records.some((item) => item.id === requestedProject)) return requestedProject;
            return initialProject ? "" : records[0]?.id ?? "";
          });
          setReadError("");
        }
      })
      .catch(() => {
        if (!controller.signal.aborted && mountedRef.current && scopeContextRef.current === snapContext) {
          setReadError("Could not load projects.");
        }
      })
      .finally(() => {
        if (!controller.signal.aborted && mountedRef.current && scopeContextRef.current === snapContext) {
          setLoadingProjects(false);
        }
      });
    return () => controller.abort();
  }, [scopeContext, initialProject]);

  useEffect(() => {
    if (!projectID) {
      setCheckpoints([]);
      setCheckpointsStatus("idle");
      return;
    }
    const controller = new AbortController();
    const snapContext = scopeContextRef.current;
    setCheckpointsStatus("loading");
    fetchProjectDetail(projectID, controller.signal)
      .then((detail) => {
        if (controller.signal.aborted || !mountedRef.current || scopeContextRef.current !== snapContext) {
          return;
        }
        const nextCheckpoints = detail.checkpoints ?? [];
        setCheckpoints(nextCheckpoints);
        setCheckpointsStatus("ready");
        setReadError("");

        const pendingCapture = ambiguousCaptureRef.current;
        if (pendingCapture && pendingCapture.projectID === projectID) {
          const candidates = findReconciledCheckpoint(
            nextCheckpoints,
            pendingCapture.knownCheckpointIDs,
            pendingCapture.taskRef,
            pendingCapture.startedAtMs,
          );
          setAmbiguousCaptureContext({
            ...pendingCapture,
            status: candidates.length > 0 ? "candidates" : "not_found",
            candidates,
          });
        }
      })
      .catch(() => {
        if (!controller.signal.aborted && mountedRef.current && scopeContextRef.current === snapContext) {
          setCheckpointsStatus("error");
          setReadError("Could not load checkpoints for the selected project.");
        }
      });
    return () => controller.abort();
  }, [projectID, revision, lookupNonce, scopeContext]);

  const project = projects.find((item) => item.id === projectID);
  const agents = project?.allowed_agents ?? [];
  const defaultTargetAgent = agents[1] ?? agents[0] ?? "";
  const trimmedTask = task.trim();

  const matching = useMemo(
    () => checkpoints.filter((item) => item.task_ref === trimmedTask),
    [checkpoints, trimmedTask],
  );
  const selectedCheckpointID = matching.some((item) => item.id === checkpointID) ? checkpointID : "";

  const activePinned =
    pinnedCheckpoint &&
    project &&
    pinnedCheckpoint.project_id === project.id &&
    pinnedCheckpoint.task_ref === trimmedTask
      ? (checkpoints.find((c) => c.id === pinnedCheckpoint.id) ?? pinnedCheckpoint)
      : null;

  const targetNoteCheckpoint = useMemo(() => {
    if (activePinned) return activePinned;
    if (selectedCheckpointID) {
      return matching.find((item) => item.id === selectedCheckpointID) ?? null;
    }
    return getLatestMatchingCheckpoint(checkpoints, trimmedTask);
  }, [activePinned, selectedCheckpointID, matching, checkpoints, trimmedTask]);

  useEffect(() => {
    if (step !== 2) return;
    const advisory = targetNoteCheckpoint?.notes?.advisory_notes;
    if (!objectiveDirty) {
      setQuickObjective(advisory?.objective ?? "");
    }
    if (!nextStepsDirty) {
      setQuickNextSteps((advisory?.next_steps ?? []).join("\n"));
    }
  }, [step, objectiveDirty, nextStepsDirty, targetNoteCheckpoint]);

  const projectTasks = useMemo(() => {
    if (!projectID) return [];
    const seen = new Set<string>();
    const refs: string[] = [];
    for (const chk of checkpoints) {
      if (chk.task_ref && !seen.has(chk.task_ref)) {
        seen.add(chk.task_ref);
        refs.push(chk.task_ref);
      }
    }
    for (const hof of handoffs) {
      if (hof.project_id === projectID && hof.task_ref && !seen.has(hof.task_ref)) {
        seen.add(hof.task_ref);
        refs.push(hof.task_ref);
      }
    }
    return refs;
  }, [projectID, checkpoints, handoffs]);

  const displayHandoffs = useMemo(() => {
    if (!confirmedHandoff || handoffs.some((item) => item.id === confirmedHandoff.id)) {
      return handoffs;
    }
    return [confirmedHandoff, ...handoffs];
  }, [handoffs, confirmedHandoff]);

  const selected = displayHandoffs.find((item) => item.id === selection) ?? displayHandoffs[0];

  function resetTaskTransientState() {
    setCheckpointID("");
    setPinnedCheckpoint(null);
    setNotesConflict(false);
    setObjectiveDirty(false);
    setNextStepsDirty(false);
    setQuickObjective("");
    setQuickNextSteps("");
    setSubmitError("");
  }

  function handleProjectChange(nextProjectID: string) {
    setProjectID(nextProjectID);
    setSource("");
    setTarget("");
    setClassification("");
    setCheckpoints([]);
    setCheckpointsStatus(nextProjectID ? "loading" : "idle");
    setTask("");
    setMessage("");
    setStep(1);
    resetTaskTransientState();
  }

  function handleTaskChange(nextTask: string) {
    setTask(nextTask);
    resetTaskTransientState();
  }

  function enterStep2() {
    if (!project || !trimmedTask) return;
    const advisory = targetNoteCheckpoint?.notes?.advisory_notes;
    if (!objectiveDirty) {
      setQuickObjective(advisory?.objective ?? "");
    }
    if (!nextStepsDirty) {
      setQuickNextSteps((advisory?.next_steps ?? []).join("\n"));
    }
    setStep(2);
  }

  async function refreshParentHandoffsSafely() {
    try {
      await onRefresh();
    } catch {
      // Keep confirmed preview visible and release busy even if list refresh fails.
    }
  }

  function beginSubmission(): { controller: AbortController; snapContext: string } {
    submitAbortRef.current?.abort();
    const controller = new AbortController();
    submitAbortRef.current = controller;
    return { controller, snapContext: scopeContextRef.current };
  }

  function isActiveSubmission(signal: AbortSignal, snapContext: string): boolean {
    return mountedRef.current && !signal.aborted && scopeContextRef.current === snapContext;
  }

  const captureBlockedForCurrentTask =
    ambiguousCaptureContext !== null &&
    project !== undefined &&
    ambiguousCaptureContext.projectID === project.id &&
    ambiguousCaptureContext.taskRef === trimmedTask;
  const canUseCaptureCandidate =
    captureBlockedForCurrentTask && checkpointsStatus === "ready" && !busy;

  function retryPendingCaptureLookup() {
    if (busy || !ambiguousCaptureContext) return;
    if (!captureBlockedForCurrentTask) {
      if (projectID !== ambiguousCaptureContext.projectID) {
        handleProjectChange(ambiguousCaptureContext.projectID);
      }
      handleTaskChange(ambiguousCaptureContext.taskRef);
    }
    setLookupNonce((nonce) => nonce + 1);
  }

  async function submitManualCheckpoint() {
    if (busy || !project || !trimmedTask || captureBlockedForCurrentTask) return;
    const { controller, snapContext } = beginSubmission();
    setBusy(true);
    setMessage("");
    setSubmitError("");
    try {
      const result = await createCheckpoint(project.id, trimmedTask, controller.signal);
      if (!isActiveSubmission(controller.signal, snapContext)) return;
      setCheckpointID(result.checkpoint.id);
      setCheckpoints((prev) =>
        prev.some((c) => c.id === result.checkpoint.id) ? prev : [...prev, result.checkpoint],
      );
      setMessage(`Created checkpoint ${result.checkpoint.id}`);
      setRevision((v) => v + 1);
      await refreshParentHandoffsSafely();
    } catch (cause) {
      if (!isActiveSubmission(controller.signal, snapContext)) return;
      setSubmitError(
        `${cause instanceof Error ? cause.message : "Request failed"}. Check stored records before retrying.`,
      );
    } finally {
      if (mountedRef.current && scopeContextRef.current === snapContext) setBusy(false);
    }
  }

  async function reloadLatestCheckpointForConflict() {
    if (busy || !project) return;
    const { controller, snapContext } = beginSubmission();
    setBusy(true);
    setSubmitError("");
    try {
      const detail = await fetchProjectDetail(project.id, controller.signal);
      if (!isActiveSubmission(controller.signal, snapContext)) return;
      const latestList = detail.checkpoints ?? [];
      setCheckpoints(latestList);
      setCheckpointsStatus("ready");
      if (pinnedCheckpoint) {
        const refreshed = latestList.find((c) => c.id === pinnedCheckpoint.id);
        if (refreshed) setPinnedCheckpoint(refreshed);
      }
      setNotesConflict(false);
      setMessage("Reloaded latest checkpoint revision. Review and resume when ready.");
    } catch (cause) {
      if (!isActiveSubmission(controller.signal, snapContext)) return;
      setSubmitError(cause instanceof Error ? cause.message : "Failed to reload checkpoint.");
    } finally {
      if (mountedRef.current && scopeContextRef.current === snapContext) setBusy(false);
    }
  }

  async function reconcileStoredHandoffs(
    contextOverride?: ReconcileHandoffCriteria,
    parentSignal?: AbortSignal,
    parentContext?: string,
  ) {
    const ctx = contextOverride ?? reconcileContext;
    if (!ctx) return;
    const standalone = !contextOverride;
    let signal = parentSignal;
    let snapContext = parentContext ?? scopeContextRef.current;
    if (standalone) {
      if (busy) return;
      const sub = beginSubmission();
      signal = sub.controller.signal;
      snapContext = sub.snapContext;
      setBusy(true);
      setSubmitError("");
    }
    const epoch = reconcileEpochRef.current;
    try {
      const latestHandoffs = await fetchHandoffs(signal);
      if (!mountedRef.current || signal?.aborted || scopeContextRef.current !== snapContext) return;
      if (epoch !== reconcileEpochRef.current) return;
      const candidates = findReconciledHandoff(latestHandoffs, ctx);
      if (candidates.length > 0) {
        setReconcileCandidates(candidates);
        setReconcileState("candidates");
        setReconcileContext(ctx);
        setMessage("Found stored handoff candidate(s); inspect a candidate or dismiss before retrying.");
      } else {
        setReconcileCandidates([]);
        setReconcileState("not_found");
        setReconcileContext(ctx);
        if (standalone) {
          setMessage("No attributable stored handoff found yet.");
        }
      }
    } catch {
      if (!mountedRef.current || signal?.aborted || scopeContextRef.current !== snapContext) return;
      if (epoch !== reconcileEpochRef.current) return;
      setReconcileState("unverified");
      setReconcileContext(ctx);
      if (standalone) {
        setSubmitError("Could not reach /api/v1/handoffs to verify stored records. Try again or dismiss.");
      }
    } finally {
      if (standalone && mountedRef.current && scopeContextRef.current === snapContext) setBusy(false);
    }
  }

  async function submitPreview() {
    if (
      busy ||
      !project ||
      !trimmedTask ||
      !agents.length ||
      checkpointsStatus !== "ready" ||
      reconcileState !== "none" ||
      ambiguousCaptureContext !== null ||
      notesConflict
    ) {
      return;
    }

    const { controller, snapContext } = beginSubmission();
    const signal = controller.signal;
    const snapProjectID = project.id;
    const snapTaskRef = trimmedTask;
    const snapSourceAgent = source || agents[0] || "";
    const snapTargetAgent = target || defaultTargetAgent || "";
    const snapMode = mode;
    const snapClassification = classification || undefined;
    const snapSelectedCheckpointID = selectedCheckpointID;
    const snapObjectiveDirty = objectiveDirty;
    const snapNextStepsDirty = nextStepsDirty;
    const snapHasNoteEdits = snapObjectiveDirty || snapNextStepsDirty;
    const snapNoteEdits: QuickNoteEdits = {
      ...(snapObjectiveDirty ? { objective: quickObjective } : {}),
      ...(snapNextStepsDirty ? { nextSteps: quickNextSteps } : {}),
    };
    const snapMatching = matching;
    const snapCheckpoints = checkpoints;
    const knownCheckpointIDs = new Set(snapCheckpoints.map((c) => c.id));
    const knownHandoffIDs = new Set(displayHandoffs.map((h) => h.id));

    setBusy(true);
    setMessage("");
    setSubmitError("");
    setNotesConflict(false);
    setReport(undefined);

    let resolvedCheckpoint: CheckpointSummary | null = activePinned;
    let shouldPinCheckpoint = Boolean(activePinned);

    try {
      // Phase A: Resolve or auto-capture checkpoint.
      if (!resolvedCheckpoint) {
        if (snapSelectedCheckpointID) {
          resolvedCheckpoint = snapMatching.find((c) => c.id === snapSelectedCheckpointID) ?? null;
          shouldPinCheckpoint = Boolean(resolvedCheckpoint);
          if (resolvedCheckpoint) setPinnedCheckpoint(resolvedCheckpoint);
        } else if (snapMatching.length > 0) {
          if (snapHasNoteEdits) {
            resolvedCheckpoint = getLatestMatchingCheckpoint(snapCheckpoints, snapTaskRef);
            shouldPinCheckpoint = Boolean(resolvedCheckpoint);
            if (resolvedCheckpoint) setPinnedCheckpoint(resolvedCheckpoint);
          } else {
            shouldPinCheckpoint = false;
          }
        } else {
          const captureStartedAtMs = Date.now();
          try {
            const created = await createCheckpoint(snapProjectID, snapTaskRef, signal);
            if (!isActiveSubmission(signal, snapContext)) return;
            resolvedCheckpoint = created.checkpoint;
            shouldPinCheckpoint = true;
            setPinnedCheckpoint(created.checkpoint);
            setCheckpointID(created.checkpoint.id);
            setCheckpoints((prev) =>
              prev.some((c) => c.id === created.checkpoint.id) ? prev : [...prev, created.checkpoint],
            );
          } catch (cause) {
            if (!isActiveSubmission(signal, snapContext)) return;
            if (cause instanceof ApiError && (cause.status === 400 || cause.status === 413 || cause.status === 415)) {
              setSubmitError(cause.message);
              return;
            }
            try {
              const detail = await fetchProjectDetail(snapProjectID, signal);
              if (!isActiveSubmission(signal, snapContext)) return;
              const freshList = detail.checkpoints ?? [];
              setCheckpoints(freshList);
              const candidates = findReconciledCheckpoint(
                freshList,
                knownCheckpointIDs,
                snapTaskRef,
                captureStartedAtMs,
              );
              setAmbiguousCaptureContext({
                projectID: snapProjectID,
                taskRef: snapTaskRef,
                knownCheckpointIDs,
                startedAtMs: captureStartedAtMs,
                status: candidates.length > 0 ? "candidates" : "not_found",
                candidates,
              });
              setSubmitError(
                candidates.length > 0
                  ? `${cause instanceof Error ? cause.message : "Checkpoint capture failed"}. Choose an existing checkpoint candidate below or dismiss before creating another.`
                  : `${cause instanceof Error ? cause.message : "Checkpoint capture failed"}. Retry lookup or dismiss before creating another checkpoint.`,
              );
              return;
            } catch {
              if (!isActiveSubmission(signal, snapContext)) return;
              setAmbiguousCaptureContext({
                projectID: snapProjectID,
                taskRef: snapTaskRef,
                knownCheckpointIDs,
                startedAtMs: captureStartedAtMs,
                status: "unverified",
                candidates: [],
              });
              setCheckpointsStatus("error");
              setSubmitError(
                `${cause instanceof Error ? cause.message : "Checkpoint capture failed"}. Could not verify stored checkpoints; retry lookup before continuing.`,
              );
              return;
            }
          }
        }
      }

      // Phase B: Merge and save quick advisory notes if edited.
      if (snapHasNoteEdits && resolvedCheckpoint) {
        const expectedRevision = resolvedCheckpoint.notes?.notes_revision ?? 0;
        const mergedNotes = mergeQuickNotes(
          resolvedCheckpoint.notes?.advisory_notes,
          snapNoteEdits,
        );
        try {
          const updated = await updateCheckpointNotes(
            resolvedCheckpoint.id,
            expectedRevision,
            mergedNotes,
            signal,
          );
          if (!isActiveSubmission(signal, snapContext)) return;
          resolvedCheckpoint = updated;
          shouldPinCheckpoint = true;
          setPinnedCheckpoint(updated);
          setCheckpoints((prev) => prev.map((c) => (c.id === updated.id ? updated : c)));
          setObjectiveDirty(false);
          setNextStepsDirty(false);
          setNotesConflict(false);
        } catch (cause) {
          if (!isActiveSubmission(signal, snapContext)) return;
          if (cause instanceof ApiError && cause.status === 409) {
            setNotesConflict(true);
            setSubmitError(
              "Notes changed since loaded (409 conflict). Reload the latest checkpoint and resume; your draft is preserved.",
            );
            return;
          }
          try {
            const detail = await fetchProjectDetail(snapProjectID, signal);
            if (!isActiveSubmission(signal, snapContext)) return;
            const freshList = detail.checkpoints ?? [];
            setCheckpoints(freshList);
            const refreshed = freshList.find((c) => c.id === resolvedCheckpoint?.id);
            if (refreshed) {
              setPinnedCheckpoint(refreshed);
              const revAdvanced = (refreshed.notes?.notes_revision ?? 0) > expectedRevision;
              if (revAdvanced && areQuickNoteEditsPersisted(refreshed.notes?.advisory_notes, snapNoteEdits)) {
                resolvedCheckpoint = refreshed;
                setObjectiveDirty(false);
                setNextStepsDirty(false);
              } else if (revAdvanced) {
                setNotesConflict(true);
                setSubmitError(
                  "Checkpoint notes changed concurrently on disk. Reload the latest checkpoint and resume; your draft is preserved.",
                );
                return;
              } else {
                setSubmitError(
                  `${cause instanceof Error ? cause.message : "Notes save failed"}. Your draft is preserved; resume when ready.`,
                );
                return;
              }
            } else {
              setSubmitError(
                `${cause instanceof Error ? cause.message : "Notes save failed"}. Check stored records before retrying.`,
              );
              return;
            }
          } catch {
            if (!isActiveSubmission(signal, snapContext)) return;
            setSubmitError(
              `${cause instanceof Error ? cause.message : "Notes save failed"}. Your draft is preserved; check stored records before retrying.`,
            );
            return;
          }
        }
      }

      // Phase C: Generate sanitized preview.
      const previewStartedAtMs = Date.now();
      try {
        const result = await previewHandoff(
          {
            project_id: snapProjectID,
            task_ref: snapTaskRef,
            source_agent: snapSourceAgent,
            target_agent: snapTargetAgent,
            mode: snapMode,
            classification: snapClassification,
            source_checkpoint_id: shouldPinCheckpoint && resolvedCheckpoint ? resolvedCheckpoint.id : undefined,
          },
          signal,
        );
        if (!isActiveSubmission(signal, snapContext)) return;
        setConfirmedHandoff(result.handoff);
        setSelection(result.handoff.id);
        setReport(result.redaction_report);
        setMessage(`Generated preview ${result.handoff.id}`);
        setPinnedCheckpoint(null);
        setObjectiveDirty(false);
        setNextStepsDirty(false);
        setNotesConflict(false);
        setReconcileState("none");
        setReconcileContext(null);
        setReconcileCandidates([]);
        setStep(3);
        setRevision((v) => v + 1);
        await refreshParentHandoffsSafely();
      } catch (cause) {
        if (!isActiveSubmission(signal, snapContext)) return;
        if (cause instanceof ApiError && (cause.status === 400 || cause.status === 413 || cause.status === 415)) {
          setSubmitError(cause.message);
          return;
        }
        const errMsg = cause instanceof Error ? cause.message : "Preview request failed";
        setSubmitError(`${errMsg}. Reconciling stored handoffs before allowing another preview.`);
        await reconcileStoredHandoffs(
          {
            knownIDs: knownHandoffIDs,
            projectID: snapProjectID,
            taskRef: snapTaskRef,
            sourceAgent: snapSourceAgent,
            targetAgent: snapTargetAgent,
            mode: snapMode,
            classification: snapClassification,
            pinnedCheckpointID: shouldPinCheckpoint ? resolvedCheckpoint?.id : undefined,
            startedAtMs: previewStartedAtMs,
          },
          signal,
          snapContext,
        );
      }
    } finally {
      if (mountedRef.current && scopeContextRef.current === snapContext) setBusy(false);
    }
  }

  async function submitRecover() {
    if (busy || !project || !trimmedTask || !agents.length) return;
    const { controller, snapContext } = beginSubmission();
    const snapInput = {
      project_id: project.id,
      task_ref: trimmedTask,
      source_agent: source || agents[0] || "",
      target_agent: target || defaultTargetAgent || "",
      mode,
      classification: classification || undefined,
    };
    setBusy(true);
    setMessage("");
    setSubmitError("");
    setReport(undefined);
    try {
      const result = await recoverHandoff(snapInput, controller.signal);
      if (!isActiveSubmission(controller.signal, snapContext)) return;
      if (result.handoff.live_checkpoint_id && ambiguousCaptureRef.current) {
        const pending = ambiguousCaptureRef.current;
        const nextKnown = new Set(pending.knownCheckpointIDs);
        nextKnown.add(result.handoff.live_checkpoint_id);
        setAmbiguousCaptureContext({
          ...pending,
          knownCheckpointIDs: nextKnown,
          candidates: pending.candidates.filter((c) => c.id !== result.handoff.live_checkpoint_id),
        });
      }
      setConfirmedHandoff(result.handoff);
      setSelection(result.handoff.id);
      setMessage(`Recovered handoff ${result.handoff.id}`);
      setStep(3);
      setRevision((v) => v + 1);
      await refreshParentHandoffsSafely();
    } catch (cause) {
      if (!isActiveSubmission(controller.signal, snapContext)) return;
      setSubmitError(
        `${cause instanceof Error ? cause.message : "Recovery failed"}. Check stored records before retrying.`,
      );
    } finally {
      if (mountedRef.current && scopeContextRef.current === snapContext) setBusy(false);
    }
  }

  const reconcileBanner = reconcileState !== "none" && (
    <div role="alert" data-testid="handoff-reconcile-banner" className="alert-warning space-y-2">
      <p>
        {reconcileState === "candidates"
          ? "Stored handoff candidate(s) matched this request. Inspect a candidate below (unscanned in this session) or dismiss before sending another preview."
          : reconcileState === "not_found"
            ? "No attributable stored handoff matched yet. Check stored records again or dismiss before sending another preview."
            : "Could not verify whether the previous preview request persisted. Check stored records before sending another preview."}
      </p>
      <div className="flex flex-wrap gap-2">
        {reconcileState === "candidates" &&
          reconcileCandidates.map((candidate) => (
            <Button
              key={candidate.id}
              variant="secondary"
              disabled={busy}
              onClick={() => {
                setConfirmedHandoff(candidate);
                setSelection(candidate.id);
                setReport(undefined);
              }}
            >
              Inspect {candidate.id}
            </Button>
          ))}
        <Button
          variant="secondary"
          disabled={busy}
          onClick={() => void reconcileStoredHandoffs()}
        >
          Check stored records
        </Button>
        <Button
          variant="outline"
          disabled={busy}
          onClick={() => {
            reconcileEpochRef.current += 1;
            setReconcileState("none");
            setReconcileContext(null);
            setReconcileCandidates([]);
          }}
        >
          Dismiss &amp; allow new preview
        </Button>
      </div>
    </div>
  );

  const captureReconcileBanner = ambiguousCaptureContext !== null && (
    <div role="alert" data-testid="handoff-capture-reconcile-banner" className="alert-warning space-y-2">
      <p>
        {ambiguousCaptureContext.status === "candidates"
          ? `Checkpoint candidate(s) found for ${ambiguousCaptureContext.taskRef}. Choose the checkpoint to use or dismiss.`
          : ambiguousCaptureContext.status === "not_found"
            ? `No captured checkpoint is visible yet for ${ambiguousCaptureContext.taskRef}. Retry lookup for delayed writes or dismiss.`
            : `Could not verify whether checkpoint capture succeeded for ${ambiguousCaptureContext.taskRef}. Retry lookup or dismiss.`}
      </p>
      <div className="flex flex-wrap gap-2">
        {ambiguousCaptureContext.status === "candidates" &&
          ambiguousCaptureContext.candidates.map((candidate) => (
            <Button
              key={candidate.id}
              variant="secondary"
              disabled={!canUseCaptureCandidate}
              onClick={() => {
                if (!canUseCaptureCandidate) return;
                setPinnedCheckpoint(candidate);
                setCheckpointID(candidate.id);
                setAmbiguousCaptureContext(null);
                setSubmitError("");
                setMessage(`Selected checkpoint ${candidate.id} for resume.`);
              }}
            >
              Use checkpoint {candidate.id}
            </Button>
          ))}
        <Button
          variant="secondary"
          disabled={busy}
          onClick={retryPendingCaptureLookup}
        >
          {captureBlockedForCurrentTask ? "Retry lookup" : "Return to capture task and retry lookup"}
        </Button>
        <Button
          variant="outline"
          disabled={busy}
          onClick={() => setAmbiguousCaptureContext(null)}
        >
          Dismiss &amp; allow new capture
        </Button>
      </div>
    </div>
  );

  return (
    <>
      <PanelTabs
        label="Handoff workspace"
        panelID="handoff-panel"
        choices={["Switch Agent / Create Handoff", "Checkpoints & Notes"]}
        selected={notesOpen ? "Checkpoints & Notes" : "Switch Agent / Create Handoff"}
        onSelect={(choice) => setNotesOpen(choice === "Checkpoints & Notes")}
      />
      <div
        role="tabpanel"
        id="handoff-panel"
        aria-labelledby={notesOpen ? "handoff-panel-tab-1" : "handoff-panel-tab-0"}
        className="space-y-4"
      >
        {!notesOpen ? (
          <>
            <Card data-testid="handoff-wizard">
              <CardHeader>
                <CardTitle>Switch Agent / Create Handoff</CardTitle>
                <CardDescription>
                  <strong>Checkpoint</strong> captures a machine-verified Git snapshot + optional notes.{" "}
                  <strong>Handoff Preview</strong> builds a sanitized Markdown brief for CLI export.{" "}
                  <strong>Recovery</strong> captures directly from dirty Git state without a prior checkpoint.
                </CardDescription>
              </CardHeader>
              <CardContent className="space-y-4">
                <ol aria-label="Handoff steps" className="wizard-steps">
                  {WIZARD_STEPS.map((item) => {
                    const stepDisabled =
                      busy ||
                      (item.step === 2 && (!project || !trimmedTask)) ||
                      (item.step === 3 && !selected);
                    return (
                      <li key={item.step}>
                        <button
                          type="button"
                          className="wizard-step-btn"
                          aria-current={step === item.step ? "step" : undefined}
                          disabled={stepDisabled}
                          onClick={() => {
                            if (item.step === 2) enterStep2();
                            else setStep(item.step);
                          }}
                        >
                          {item.label}
                        </button>
                      </li>
                    );
                  })}
                </ol>

                {!loadingProjects && projects.length === 0 && !readError ? (
                  <p className="text-xs text-zinc-400">
                    No projects registered for enabled scopes yet. Register via `agw project add`.
                  </p>
                ) : (
                  <>
                    {step === 1 && (
                      <div className="space-y-4">
                        <fieldset disabled={busy} className="workflow">
                          <label>
                            Project
                            <select
                              value={projectID}
                              onChange={(event) => handleProjectChange(event.target.value)}
                            >
                              <option value="" disabled>Select a project</option>
                              {projects.map((item) => (
                                <option key={item.id} value={item.id}>
                                  {item.name} · {item.scope}
                                </option>
                              ))}
                            </select>
                          </label>
                          <label>
                            Task reference
                            <input
                              value={task}
                              placeholder="e.g. PROJ-99 or phase-5b"
                              onChange={(event) => handleTaskChange(event.target.value)}
                            />
                          </label>
                          {checkpointsStatus === "ready" && matching.length > 0 && (
                            <label>
                              Source checkpoint
                              <select
                                value={selectedCheckpointID}
                                onChange={(event) => {
                                  setCheckpointID(event.target.value);
                                  setPinnedCheckpoint(null);
                                  setNotesConflict(false);
                                  setSubmitError("");
                                  setObjectiveDirty(false);
                                  setNextStepsDirty(false);
                                }}
                              >
                                <option value="">Latest matching checkpoint</option>
                                {matching.map((item) => (
                                  <option key={item.id} value={item.id}>
                                    {item.id}
                                  </option>
                                ))}
                              </select>
                            </label>
                          )}
                        </fieldset>

                        {projectTasks.length > 0 && (
                          <div className="space-y-1.5">
                            <p className="text-xs text-zinc-400">Tracked tasks in this project:</p>
                            <div className="flex flex-wrap gap-2">
                              {projectTasks.map((ref) => (
                                <Button
                                  key={ref}
                                  variant={trimmedTask === ref ? "default" : "outline"}
                                  disabled={busy}
                                  onClick={() => handleTaskChange(ref)}
                                >
                                  {ref}
                                </Button>
                              ))}
                            </div>
                          </div>
                        )}

                        {checkpointsStatus === "loading" && (
                          <p role="status" className="text-xs text-zinc-400">
                            Loading checkpoints for this project…
                          </p>
                        )}
                        {checkpointsStatus === "error" && !ambiguousCaptureContext && (
                          <div role="alert" className="alert-error flex flex-wrap items-center gap-3">
                            <span>Could not verify existing checkpoints for this project.</span>
                            <Button
                              variant="secondary"
                              disabled={busy}
                              onClick={() => setLookupNonce((n) => n + 1)}
                            >
                              Retry lookup
                            </Button>
                          </div>
                        )}
                        {captureReconcileBanner}
                        {reconcileBanner}
                        {checkpointsStatus === "ready" && trimmedTask && matching.length === 0 && (
                          <p className="text-xs text-zinc-400">
                            No existing checkpoint for {trimmedTask}. Continuing and generating a preview will
                            automatically capture a checkpoint first.
                          </p>
                        )}

                        <div className="flex flex-wrap gap-2">
                          <Button
                            disabled={busy || !project || !trimmedTask}
                            onClick={enterStep2}
                          >
                            Continue to Step 2
                          </Button>
                        </div>
                      </div>
                    )}

                    {step === 2 && (
                      <div className="space-y-4">
                        <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-zinc-800 bg-zinc-950/60 px-3 py-2 text-xs text-zinc-300">
                          <span>
                            <strong>{project?.name}</strong> · {trimmedTask}
                            {activePinned ? ` · Resuming checkpoint ${activePinned.id}` : ""}
                          </span>
                          <Button variant="outline" disabled={busy} onClick={() => setStep(1)}>
                            Back to Step 1
                          </Button>
                        </div>

                        {activePinned && (
                          <div className="flex items-center gap-2 text-xs">
                            <Badge variant="outline">Resuming with checkpoint {activePinned.id}</Badge>
                          </div>
                        )}

                        <fieldset disabled={busy} className="space-y-4">
                          <div className="workflow">
                            <label>
                              Source agent
                              <select
                                value={source || agents[0] || ""}
                                onChange={(event) => setSource(event.target.value)}
                              >
                                {agents.map((agent) => (
                                  <option key={agent}>{agent}</option>
                                ))}
                              </select>
                            </label>
                            <label>
                              Target agent
                              <select
                                value={target || defaultTargetAgent || ""}
                                onChange={(event) => setTarget(event.target.value)}
                              >
                                {agents.map((agent) => (
                                  <option key={agent}>{agent}</option>
                                ))}
                              </select>
                            </label>
                            <label>
                              Classification
                              <select
                                value={classification}
                                onChange={(event) => setClassification(event.target.value)}
                              >
                                <option value="">Inherit policy</option>
                                {(project?.scope === "work"
                                  ? ["general_development", "internal", "sensitive"]
                                  : ["personal", "sensitive"]
                                ).map((item) => (
                                  <option key={item}>{item}</option>
                                ))}
                              </select>
                            </label>
                          </div>

                          <fieldset className="space-y-2">
                            <legend className="text-sm font-medium">Handoff mode</legend>
                            <div className="mode-grid">
                              {HANDOFF_MODES.map((item) => (
                                <label key={item.value} className="mode-option">
                                  <input
                                    type="radio"
                                    name="handoff-mode"
                                    value={item.value}
                                    checked={mode === item.value}
                                    onChange={() => setMode(item.value)}
                                  />
                                  <span>
                                    <span className="block font-medium text-zinc-100">
                                      {item.label} ({item.limitLabel})
                                    </span>
                                    <span className="block text-xs text-zinc-400">
                                      {item.description}
                                    </span>
                                  </span>
                                </label>
                              ))}
                            </div>
                          </fieldset>

                          <div className="workflow">
                            <label>
                              Quick objective (optional)
                              <textarea
                                rows={2}
                                value={quickObjective}
                                onChange={(event) => {
                                  setQuickObjective(event.target.value);
                                  setObjectiveDirty(true);
                                }}
                              />
                            </label>
                            <label>
                              Quick next steps (optional, one per line)
                              <textarea
                                rows={2}
                                value={quickNextSteps}
                                onChange={(event) => {
                                  setQuickNextSteps(event.target.value);
                                  setNextStepsDirty(true);
                                }}
                              />
                            </label>
                          </div>
                        </fieldset>

                        {notesConflict && (
                          <div role="alert" data-testid="handoff-notes-conflict" className="alert-warning space-y-2">
                            <p>
                              Conflict: checkpoint notes changed on disk since loaded. Your quick draft
                              is preserved below—reload the latest revision before resuming.
                            </p>
                            <Button
                              variant="secondary"
                              disabled={busy}
                              onClick={() => void reloadLatestCheckpointForConflict()}
                            >
                              Reload latest checkpoint
                            </Button>
                          </div>
                        )}

                        {captureReconcileBanner}
                        {reconcileBanner}

                        {checkpointsStatus === "error" && !ambiguousCaptureContext && (
                          <div role="alert" className="alert-error flex flex-wrap items-center gap-3">
                            <span>Checkpoint lookup failed; retry before generating a preview.</span>
                            <Button
                              variant="secondary"
                              disabled={busy}
                              onClick={() => setLookupNonce((n) => n + 1)}
                            >
                              Retry lookup
                            </Button>
                          </div>
                        )}

                        <div className="flex flex-wrap gap-2">
                          <Button
                            disabled={
                              busy ||
                              !project ||
                              !trimmedTask ||
                              !agents.length ||
                              checkpointsStatus !== "ready" ||
                              reconcileState !== "none" ||
                              ambiguousCaptureContext !== null ||
                              notesConflict
                            }
                            onClick={() => void submitPreview()}
                          >
                            {activePinned ? "Resume handoff preview" : "Generate handoff preview"}
                          </Button>
                          <Button
                            variant="outline"
                            disabled={busy || !project || !trimmedTask || !agents.length}
                            onClick={() => void submitRecover()}
                          >
                            Recover from Dirty Git State
                          </Button>
                        </div>
                      </div>
                    )}

                    {step === 3 && (
                      <div className="space-y-3">
                        <p className="text-sm text-zinc-300">
                          {selected
                            ? `Viewing ${selected.handoff_kind} handoff ${selected.id} for ${selected.task_ref}. Review the sanitized Markdown and redaction status below, then export via CLI.`
                            : "No handoff selected."}
                        </p>
                        <div className="flex flex-wrap gap-2">
                          <Button variant="secondary" disabled={busy} onClick={() => setStep(2)}>
                            Adjust route &amp; notes
                          </Button>
                          <Button
                            variant="outline"
                            disabled={busy}
                            onClick={() => {
                              setTask("");
                              setMessage("");
                              setReport(undefined);
                              resetTaskTransientState();
                              setStep(1);
                            }}
                          >
                            Start another handoff
                          </Button>
                        </div>
                      </div>
                    )}
                  </>
                )}

                <p role="status">{busy ? "Saving…" : message}</p>
                {submitError && (
                  <p role="alert" className="alert-error">
                    {submitError}
                  </p>
                )}
                {(readError || error) && (
                  <p role="alert" className="alert-error">
                    {readError || error}
                  </p>
                )}
              </CardContent>
            </Card>

            <Card data-testid="handoff-preview-card">
              <CardHeader>
                <CardTitle>Stored handoffs</CardTitle>
              </CardHeader>
              <CardContent className="space-y-3">
                {selected ? (
                  <>
                    <label>
                      Stored handoff
                      <select
                        className="record-select"
                        value={selected.id}
                        onChange={(event) => setSelection(event.target.value)}
                      >
                        {displayHandoffs.map((item) => (
                          <option key={item.id} value={item.id}>
                            {item.task_ref} · {item.handoff_kind} · {item.id}
                          </option>
                        ))}
                      </select>
                    </label>
                    <p className="my-3">
                      <ScopeBadge scope={selected.scope} />{" "}
                      <ClassificationBadge classification={selected.classification} /> ·{" "}
                      {selected.source_agent} → {selected.target_agent} · {selected.estimated_tokens}{" "}
                      tokens
                    </p>
                    {[...(selected.capture_warnings ?? []), ...(selected.omitted_sections ?? [])].map(
                      (item, index) => (
                        <p key={index} className="text-xs text-amber-300">
                          {item}
                        </p>
                      ),
                    )}
                    <SafeMarkdownPreview markdown={selected.markdown_preview} />
                    {report && report.handoff_id === selected.id ? (
                      <section aria-label="Redaction report" className="space-y-2 pt-2">
                        <h3 className="text-sm font-semibold">Redaction report</h3>
                        <p className="text-sm">
                          {report.scan_outcome} ·{" "}
                          {report.blocked_by_policy
                            ? "Blocked by policy"
                            : report.scan_outcome === "passed"
                              ? "Awaiting CLI approval"
                              : "Export blocked by scan"}
                        </p>
                        {report.block_reasons?.map((reason) => (
                          <p key={reason} className="text-xs text-red-300">
                            {reason}
                          </p>
                        ))}
                        {!!report.findings?.length && (
                          <table className="redaction-table">
                            <thead>
                              <tr>
                                {["Rule", "Severity", "Location", "Preview"].map((label) => (
                                  <th key={label}>{label}</th>
                                ))}
                              </tr>
                            </thead>
                            <tbody>
                              {report.findings.map((finding, index) => (
                                <tr key={index}>
                                  <td>{finding.rule_id}</td>
                                  <td>{finding.severity}</td>
                                  <td>{finding.location}</td>
                                  <td>{finding.redacted_preview}</td>
                                </tr>
                              ))}
                            </tbody>
                          </table>
                        )}
                      </section>
                    ) : (
                      <div
                        data-testid="handoff-unscanned-notice"
                        className="rounded-lg border border-zinc-800 bg-zinc-950/60 p-3 text-xs text-zinc-400"
                      >
                        Unscanned in this browser session — live redaction scan and export approval
                        run when you execute the CLI export command below.
                      </div>
                    )}
                    {/^hof_[a-f0-9]{16}$/.test(selected.id) && (
                      <CopyCommandButton command={`agw handoff export --handoff ${selected.id}`} />
                    )}
                  </>
                ) : (
                  <p>No handoffs stored for enabled scopes.</p>
                )}
              </CardContent>
            </Card>
          </>
        ) : (
          <Card>
            <CardHeader>
              <CardTitle>Capture checkpoint</CardTitle>
            </CardHeader>
            <CardContent className="space-y-4">
              {!loadingProjects && projects.length === 0 && !readError ? (
                <p className="text-xs text-zinc-400">
                  No projects registered for enabled scopes yet. Register via `agw project add`.
                </p>
              ) : (
                <>
                  <fieldset disabled={busy} className="workflow">
                    <label>
                      Project
                      <select
                        value={projectID}
                        onChange={(event) => handleProjectChange(event.target.value)}
                      >
                        {projects.map((item) => (
                          <option key={item.id} value={item.id}>
                            {item.name} · {item.scope}
                          </option>
                        ))}
                      </select>
                    </label>
                    <label>
                      Task reference
                      <input
                        value={task}
                        onChange={(event) => handleTaskChange(event.target.value)}
                      />
                    </label>
                  </fieldset>
                  <div className="flex flex-wrap gap-2">
                    <Button
                      disabled={busy || !project || !trimmedTask || captureBlockedForCurrentTask}
                      onClick={() => void submitManualCheckpoint()}
                    >
                      Create checkpoint
                    </Button>
                  </div>
                  {captureBlockedForCurrentTask && captureReconcileBanner}
                  <p role="status">{busy ? "Saving…" : message}</p>
                </>
              )}
              {submitError && (
                <p role="alert" className="alert-error">
                  {submitError}
                </p>
              )}
              {(readError || error) && (
                <p role="alert" className="alert-error">
                  {readError || error}
                </p>
              )}
            </CardContent>
          </Card>
        )}

        <div hidden={!notesOpen}>
          <CheckpointNotesCard additionalCheckpoints={checkpoints} />
        </div>
      </div>
    </>
  );
}
