import { useEffect, useRef, useState } from "react";
import { fetchProjectDetail } from "../lib/api";
import { Button } from "./ui/button";

export function ProjectDetailDialog({ id, onClose, onConfigRoot }: { id: string; onClose: () => void; onConfigRoot: (id: string) => void }) {
  const dialog = useRef<HTMLDialogElement>(null);
  const [detail, setDetail] = useState<Awaited<ReturnType<typeof fetchProjectDetail>>>();
  const [error, setError] = useState("");
  useEffect(() => {
    const el = dialog.current;
    if (el && !el.open) el.showModal();
  }, []);

  useEffect(() => {
    setDetail(undefined);
    setError("");
    const controller = new AbortController();
    fetchProjectDetail(id, controller.signal).then((data) => {
      if (!controller.signal.aborted) setDetail(data);
    }).catch(() => {
      if (!controller.signal.aborted) setError("Could not load project details.");
    });
    return () => controller.abort();
  }, [id]);
  const currentDetail = detail?.project.id === id ? detail : undefined;
  return <dialog ref={dialog} className="drawer" aria-label="Project details" onClose={() => { if (!dialog.current?.open) onClose(); }}>
    <h2>{currentDetail?.project.name ?? "Project details"}</h2>
    {error && <p role="alert">{error}</p>}
    {!currentDetail && !error && <p>Loading project details…</p>}
    {currentDetail && <>
      <dl>{Object.entries({
        Repository: currentDetail.project.repo_path, "Git common directory": currentDetail.project.git_common_dir,
        "Allowed agents": (currentDetail.project.allowed_agents ?? []).join(", "), "Policy revision": currentDetail.project.policy_revision,
        "Registration revision": currentDetail.project.registration_revision,
      }).map(([label, value]) => <div key={label}><dt>{label}</dt><dd>{value}</dd></div>)}
        <div>
          <dt>Config roots</dt>
          <dd>
            {currentDetail.project.config_root_ids?.length ? <ul>{currentDetail.project.config_root_ids.map(rootID =>
              <li key={rootID}><button type="button" className="jump-link" onClick={() => {
                dialog.current?.close();
                onConfigRoot(rootID);
              }}>{rootID}</button></li>)}</ul> : "None"}
          </dd>
        </div>
      </dl>
      <h3>Checkpoints</h3>{currentDetail.checkpoints?.length ? <ul>{currentDetail.checkpoints.map(item =>
        <li key={item.id}>{item.task_ref} · <code>{item.id}</code></li>)}</ul> : <p>No checkpoints.</p>}
    </>}
    <Button variant="outline" onClick={() => dialog.current?.close()}>Close</Button>
  </dialog>;
}
