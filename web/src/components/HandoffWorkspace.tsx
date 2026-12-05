import { PanelTabs } from "./ui/PanelTabs";
import { ClassificationBadge, ScopeBadge } from "./ui/PolicyBadge";
import { useEffect, useState } from "react";
import {
  createCheckpoint, fetchProjectDetail, fetchProjects, previewHandoff, recoverHandoff,
  type CheckpointSummary, type HandoffSummary, type ProjectDetail, type RedactionReport,
} from "../lib/api";
import { SafeMarkdownPreview } from "./SafeMarkdownPreview";
import { CheckpointNotesCard } from "./CheckpointNotesCard";
import { Button } from "./ui/button";
import { CopyCommandButton } from "./ui/CopyCommandButton";
import { Card, CardContent, CardHeader, CardTitle } from "./ui/card";

export function HandoffWorkspace({ handoffs, error, onRefresh, initialSelection }: {
  initialSelection: string; handoffs: HandoffSummary[]; error: string | null; onRefresh: () => Promise<void>;
}) {
  const [notesOpen, setNotesOpen] = useState(false);
  const [projects, setProjects] = useState<ProjectDetail[]>([]);
  const [loadingProjects, setLoadingProjects] = useState(true);
  const [projectID, setProjectID] = useState("");
  const [task, setTask] = useState("");
  const [source, setSource] = useState("");
  const [target, setTarget] = useState("");
  const [mode, setMode] = useState("standard");
  const [classification, setClassification] = useState("");
  const [checkpoints, setCheckpoints] = useState<CheckpointSummary[]>([]);
  const [checkpointID, setCheckpointID] = useState("");
  const [selection, setSelection] = useState(initialSelection);
  const [report, setReport] = useState<RedactionReport>();
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState("");
  const [readError, setReadError] = useState("");
  const [submitError, setSubmitError] = useState("");
  const [revision, setRevision] = useState(0);
  const project = projects.find(item => item.id === projectID);
  const selected = handoffs.find(item => item.id === selection) ?? handoffs[0];
  const matching = checkpoints.filter(item => item.task_ref === task.trim());
  const selectedCheckpointID = matching.some(item => item.id === checkpointID) ? checkpointID : "";
  const agents = project?.allowed_agents ?? [];
  useEffect(() => {
    const controller = new AbortController();
    setLoadingProjects(true);
    fetchProjects(controller.signal).then(records => {
      if (!controller.signal.aborted) {
        setProjects(records);
        setProjectID(records[0]?.id ?? "");
        setReadError("");
      }
    }).catch(() => {
      if (!controller.signal.aborted) setReadError("Could not load projects.");
    }).finally(() => {
      if (!controller.signal.aborted) setLoadingProjects(false);
    });
    return () => controller.abort();
  }, []);
  useEffect(() => {
    if (!projectID) return;
    const controller = new AbortController();
    fetchProjectDetail(projectID, controller.signal).then(detail => {
      if (!controller.signal.aborted) {
        setCheckpoints(detail.checkpoints ?? []);
        setReadError("");
      }
    }).catch(() => {
      if (!controller.signal.aborted) setReadError("Could not load checkpoints.");
    });
    return () => controller.abort();
  }, [projectID, revision]);

  async function submit(action: "checkpoint" | "preview" | "recover") {
    if (busy || !project || !task.trim()) return;
    if (action !== "checkpoint" && !agents.length) return;
    setBusy(true); setMessage(""); setSubmitError(""); setReport(undefined);
    const input = { project_id: project.id, task_ref: task.trim(), source_agent: source || agents[0],
      target_agent: target || agents[0], mode, classification: classification || undefined };
    try {
      if (action === "checkpoint") {
        const result = await createCheckpoint(project.id, task.trim());
        setCheckpointID(result.checkpoint.id);
        setMessage(`Created checkpoint ${result.checkpoint.id}`);
      } else if (action === "recover") {
        const result = await recoverHandoff(input);
        setSelection(result.handoff.id);
        setMessage(`Recovered handoff ${result.handoff.id}`);
      } else {
        const result = await previewHandoff({ ...input, source_checkpoint_id: selectedCheckpointID || undefined });
        setSelection(result.handoff.id);
        setReport(result.redaction_report);
        setMessage(`Generated preview ${result.handoff.id}`);
      }
    } catch (cause) {
      setSubmitError(`${cause instanceof Error ? cause.message : "Request failed"}. Check stored records before retrying.`);
    } finally {
      setRevision(value => value + 1);
      await onRefresh();
      setBusy(false);
    }
  }
  return <>
    <PanelTabs label="Handoff workspace" panelID="handoff-panel" choices={["Handoff previews", "Checkpoints & notes"]}
      selected={notesOpen ? "Checkpoints & notes" : "Handoff previews"} onSelect={choice => setNotesOpen(choice === "Checkpoints & notes")} />
    <div role="tabpanel" id="handoff-panel" aria-labelledby={notesOpen ? "handoff-panel-tab-1" : "handoff-panel-tab-0"} className="space-y-4">
    <Card><CardHeader><CardTitle>{notesOpen ? "Capture checkpoint" : "Prepare handoff"}</CardTitle></CardHeader>
      <CardContent>
        {!loadingProjects && projects.length === 0 && !readError ? (
          <p className="text-xs text-zinc-400">
            No projects registered for enabled scopes yet. Register via `agw project add`.
          </p>
        ) : (
        <>
        <fieldset disabled={busy} className="workflow">
          <label>Project<select value={projectID} onChange={event => {
            setProjectID(event.target.value); setSource(""); setTarget(""); setClassification("");
            setCheckpoints([]); setCheckpointID(""); setTask(""); setSubmitError("");
          }}>{projects.map(item => <option key={item.id} value={item.id}>{item.name} · {item.scope}</option>)}</select></label>
          <label>Task reference<input value={task} onChange={event => { setTask(event.target.value); setCheckpointID(""); }} /></label>
          {!notesOpen && <>
            <label>Source agent<select value={source || agents[0] || ""} onChange={event => setSource(event.target.value)}>{agents.map(agent => <option key={agent}>{agent}</option>)}</select></label>
            <label>Target agent<select value={target || agents[0] || ""} onChange={event => setTarget(event.target.value)}>{agents.map(agent => <option key={agent}>{agent}</option>)}</select></label>
            <label>Mode<select value={mode} onChange={event => setMode(event.target.value)}>{["quick","standard","detailed"].map(item => <option key={item}>{item}</option>)}</select></label>
            <label>Classification<select value={classification} onChange={event => setClassification(event.target.value)}>
              <option value="">Inherit policy</option>
              {(project?.scope === "work" ? ["general_development","internal","sensitive"] : ["personal","sensitive"]).map(item => <option key={item}>{item}</option>)}
            </select></label>
            <label>Source checkpoint<select value={selectedCheckpointID} onChange={event => setCheckpointID(event.target.value)}>
              <option value="">Latest matching checkpoint</option>{matching.map(item => <option key={item.id}>{item.id}</option>)}
            </select></label>
          </>}
        </fieldset>
        <div className="mt-4 flex flex-wrap gap-2">
          {notesOpen ? <Button disabled={busy || !project || !task.trim()} onClick={() => void submit("checkpoint")}>Create checkpoint</Button> :
            <><Button disabled={busy || !matching.length || !agents.length} onClick={() => void submit("preview")}>Generate handoff preview</Button>
            <Button variant="outline" disabled={busy || !agents.length || !task.trim()} onClick={() => void submit("recover")}>Recover handoff</Button></>}
        </div>
        {!notesOpen && task && !matching.length && <p>Create a matching checkpoint to generate a normal preview.</p>}
        <p role="status">{busy ? "Saving…" : message}</p>
        </>
        )}
        {submitError && <p role="alert">{submitError}</p>}
        {(readError || error) && <p role="alert">{readError || error}</p>}
      </CardContent>
    </Card>
    <div hidden={!notesOpen}><CheckpointNotesCard additionalCheckpoints={checkpoints} /></div>
    {!notesOpen && <Card><CardHeader><CardTitle>Stored handoffs</CardTitle></CardHeader>
      <CardContent>{selected ? <>
        <label>Stored handoff<select className="record-select" value={selected.id} onChange={event => setSelection(event.target.value)}>
          {handoffs.map(item => <option key={item.id} value={item.id}>{item.task_ref} · {item.handoff_kind} · {item.id}</option>)}
        </select></label>
        <p className="my-3"><ScopeBadge scope={selected.scope} /> <ClassificationBadge classification={selected.classification} /> · {selected.source_agent} → {selected.target_agent} · {selected.estimated_tokens} tokens</p>
        {[...(selected.capture_warnings ?? []), ...(selected.omitted_sections ?? [])].map((item, index) => <p key={index}>{item}</p>)}
        <SafeMarkdownPreview markdown={selected.markdown_preview} />
        {report && report.handoff_id === selected.id && <section aria-label="Redaction report">
          <h3>Redaction report</h3><p>{report.scan_outcome} · {report.blocked_by_policy ? "Blocked by policy" : report.scan_outcome === "passed" ? "Awaiting CLI approval" : "Export blocked by scan"}</p>
          {report.block_reasons?.map(reason => <p key={reason}>{reason}</p>)}
          {!!report.findings?.length && <table><thead><tr>{["Rule","Severity","Location","Preview"].map(label => <th key={label}>{label}</th>)}</tr></thead>
            <tbody>{report.findings.map((finding, index) => <tr key={index}><td>{finding.rule_id}</td><td>{finding.severity}</td><td>{finding.location}</td><td>{finding.redacted_preview}</td></tr>)}</tbody></table>}
        </section>}
        {/^hof_[a-f0-9]{16}$/.test(selected.id) && <CopyCommandButton command={`agw handoff export --handoff ${selected.id}`} />}
      </> : <p>No handoffs stored for enabled scopes.</p>}</CardContent>
    </Card>}
    </div>
  </>;
}
