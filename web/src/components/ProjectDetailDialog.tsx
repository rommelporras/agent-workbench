import { useEffect, useRef, useState } from "react";
import { fetchProjectDetail } from "../lib/api";
import { Button } from "./ui/button";

export function ProjectDetailDialog({ id, onClose, onConfigRoot }: { id: string; onClose: () => void; onConfigRoot: (id: string) => void }) {
  const dialog = useRef<HTMLDialogElement>(null);
  const [detail, setDetail] = useState<Awaited<ReturnType<typeof fetchProjectDetail>>>();
  const [error, setError] = useState("");
  useEffect(() => {
    dialog.current?.showModal();
    const controller = new AbortController();
    fetchProjectDetail(id, controller.signal).then(setDetail).catch(() => {
      if (!controller.signal.aborted) setError("Could not load project details.");
    });
    return () => controller.abort();
  }, [id]);
  return <dialog ref={dialog} className="drawer" aria-label="Project details" onClose={onClose}>
    <h2>{detail?.project.name ?? "Project details"}</h2>
    {error && <p role="alert">{error}</p>}
    {detail && <>
      <dl>{Object.entries({
        Repository: detail.project.repo_path, "Git common directory": detail.project.git_common_dir,
        "Allowed agents": detail.project.allowed_agents.join(", "), "Policy revision": detail.project.policy_revision,
        "Registration revision": detail.project.registration_revision,
      }).map(([label, value]) => <div key={label}><dt>{label}</dt><dd>{value}</dd></div>)}
        <div>
          <dt>Config roots</dt>
          <dd>
            {detail.project.config_root_ids?.length ? <ul>{detail.project.config_root_ids.map(rootID =>
              <li key={rootID}><button className="jump-link" onClick={() => {
                dialog.current?.close();
                onConfigRoot(rootID);
              }}>{rootID}</button></li>)}</ul> : "None"}
          </dd>
        </div>
      </dl>
      <h3>Checkpoints</h3>{detail.checkpoints?.length ? <ul>{detail.checkpoints.map(item =>
        <li key={item.id}>{item.task_ref} · <code>{item.id}</code></li>)}</ul> : <p>No checkpoints.</p>}
    </>}
    <Button variant="outline" onClick={() => dialog.current?.close()}>Close</Button>
  </dialog>;
}
