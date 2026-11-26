import { useCallback, useEffect, useRef, useState } from "react";
import { SlidersHorizontal } from "lucide-react";
import { Badge } from "./ui/badge";
import { Button } from "./ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "./ui/card";
import {
  createConfigRootSnapshot,
  fetchConfigRootDiff,
  fetchConfigRootFile,
  fetchConfigRootFiles,
  fetchConfigRootSnapshots,
  fetchConfigRoots,
  type ConfigFileDiff,
  type ConfigRootInspection,
  type ConfigRootSummary,
  type ConfigSnapshot,
} from "../lib/api";

export function ConfigStudioCard() {
  const [roots, setRoots] = useState<ConfigRootSummary[]>([]);
  const [selectedRootID, setSelectedRootID] = useState<string>("");
  const [inspection, setInspection] = useState<ConfigRootInspection | null>(null);
  const [snapshots, setSnapshots] = useState<ConfigSnapshot[]>([]);
  const [snapshotReason, setSnapshotReason] = useState<string>("");
  const [creatingSnapshot, setCreatingSnapshot] = useState<boolean>(false);
  const [selectedFileID, setSelectedFileID] = useState<string>("");
  const [fileContent, setFileContent] = useState<string | null>(null);
  const [fileDiff, setFileDiff] = useState<ConfigFileDiff | null>(null);
  const [error, setError] = useState<string | null>(null);
  const reqSeqRef = useRef(0);

  const loadRoots = useCallback(async () => {
    const seq = ++reqSeqRef.current;
    try {
      const list = await fetchConfigRoots();
      if (seq !== reqSeqRef.current) return;
      setRoots(list);
      setError(null);
      if (list.length > 0) {
        const firstID = list[0].id;
        setSelectedRootID(firstID);
        const [insp, snaps] = await Promise.all([
          fetchConfigRootFiles(firstID),
          fetchConfigRootSnapshots(firstID),
        ]);
        if (seq !== reqSeqRef.current) return;
        setInspection(insp);
        setSnapshots(snaps);
      }
    } catch (err) {
      if (seq !== reqSeqRef.current) return;
      setInspection(null);
      setSnapshots([]);
      setError(err instanceof Error ? err.message : "Failed to load config roots");
    }
  }, []);

  useEffect(() => {
    void loadRoots();
  }, [loadRoots]);

  async function handleSelectRoot(id: string) {
    const seq = ++reqSeqRef.current;
    setSelectedRootID(id);
    setSelectedFileID("");
    setFileContent(null);
    setFileDiff(null);
    setInspection(null);
    setSnapshots([]);
    try {
      const [insp, snaps] = await Promise.all([
        fetchConfigRootFiles(id),
        fetchConfigRootSnapshots(id),
      ]);
      if (seq !== reqSeqRef.current) return;
      setInspection(insp);
      setSnapshots(snaps);
      setError(null);
    } catch (err) {
      if (seq !== reqSeqRef.current) return;
      setInspection(null);
      setSnapshots([]);
      setError(err instanceof Error ? err.message : "Failed to inspect config root");
    }
  }

  async function handleCreateSnapshot(e: React.FormEvent) {
    e.preventDefault();
    if (!selectedRootID || creatingSnapshot) return;
    const seq = reqSeqRef.current;
    setCreatingSnapshot(true);
    try {
      const created = await createConfigRootSnapshot(selectedRootID, snapshotReason);
      if (seq !== reqSeqRef.current) return;
      setSnapshots((prev) => [created, ...prev]);
      setSnapshotReason("");
      setError(null);
    } catch (err) {
      if (seq !== reqSeqRef.current) return;
      setError(err instanceof Error ? err.message : "Failed to create snapshot");
    } finally {
      setCreatingSnapshot(false);
    }
  }

  async function handleInspectFile(fileID: string) {
    if (!selectedRootID) return;
    const seq = ++reqSeqRef.current;
    setSelectedFileID(fileID);
    try {
      const [f, d] = await Promise.all([
        fetchConfigRootFile(selectedRootID, fileID),
        fetchConfigRootDiff(selectedRootID, fileID),
      ]);
      if (seq !== reqSeqRef.current) return;
      setFileContent(f.content);
      setFileDiff(d);
      setError(null);
    } catch (err) {
      if (seq !== reqSeqRef.current) return;
      setFileContent(null);
      setFileDiff(null);
      setError(err instanceof Error ? err.message : "Failed to read config file");
    }
  }

  return (
    <Card>
      <CardHeader>
        <div className="flex items-center justify-between gap-2">
          <CardTitle className="flex items-center gap-2">
            <SlidersHorizontal className="h-4 w-4 text-sky-400 shrink-0" />
            Config Studio (Read-Only)
          </CardTitle>
          <Badge variant="outline" className="border-zinc-700 text-zinc-300">
            {roots.length} roots
          </Badge>
        </div>
        <CardDescription>
          Expected vs. observed root topology, 6-dimension ownership badges, and inert file/diff previews.
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        {error && (
          <div role="alert" data-testid="config-studio-error" className="rounded-lg border border-red-500/30 bg-red-500/10 p-3 text-sm text-red-300">
            {error}
          </div>
        )}
        {roots.length === 0 && !error ? (
          <div className="rounded-lg border border-zinc-800/80 bg-zinc-950/60 p-3 text-xs text-zinc-400">
            No config roots registered for enabled scopes yet. Register via `agw config add`.
          </div>
        ) : (
          <>
            <div className="flex flex-wrap items-center gap-2">
              <label htmlFor="config-root-select" className="text-xs text-zinc-400">
                Config Root
              </label>
              <select
                id="config-root-select"
                disabled={creatingSnapshot}
                className="rounded-md border border-zinc-700 bg-zinc-950 px-2.5 py-1.5 text-sm text-zinc-100 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-400"
                value={selectedRootID}
                onChange={(e) => void handleSelectRoot(e.target.value)}
              >
                {roots.map((r) => (
                  <option key={r.id} value={r.id}>
                    {r.id} · {r.tool} ({r.surface})
                  </option>
                ))}
              </select>
              {inspection && (
                <div className="flex flex-wrap gap-1.5 text-xs">
                  <Badge variant="outline" className="border-zinc-700 text-zinc-300">
                    fs:{inspection.fs_type}
                  </Badge>
                  <Badge variant="outline" className="border-zinc-700 text-zinc-300">
                    {inspection.root_ownership.ui_badge}
                  </Badge>
                  <Badge variant="outline" className="border-zinc-700 text-zinc-300">
                    {inspection.files_total} files{inspection.files_truncated ? " (truncated)" : ""}
                  </Badge>
                </div>
              )}
            </div>

            {inspection && inspection.warnings.length > 0 && (
              <div data-testid="config-studio-warnings" className="space-y-1 rounded-lg border border-amber-500/30 bg-amber-500/10 p-2.5 text-xs text-amber-200">
                {inspection.warnings.map((w, idx) => (
                  <div key={idx}>{w}</div>
                ))}
              </div>
            )}

            {inspection && inspection.files.length > 0 && (
              <div className="space-y-1.5" data-testid="config-studio-files">
                {inspection.files.map((f) => (
                  <div
                    key={f.file_id}
                    className="flex flex-wrap items-center justify-between gap-2 rounded border border-zinc-800 bg-zinc-950/60 px-3 py-2 text-xs"
                  >
                    <div className="min-w-0">
                      <span className="font-mono text-zinc-200 break-all">{f.file_id}</span>
                      <div className="mt-1 flex flex-wrap gap-1">
                        <Badge variant="outline" className="border-zinc-800 text-zinc-400">
                          {f.ownership.ui_badge}
                        </Badge>
                        <Badge variant="outline" className="border-zinc-800 text-zinc-400">
                          {f.ownership.write_policy}
                        </Badge>
                        <Badge variant="outline" className="border-zinc-800 text-zinc-400">
                          {f.ownership.git_provenance}
                        </Badge>
                      </div>
                    </div>
                    {f.browse_allowed ? (
                      <Button
                        type="button"
                        variant="secondary"
                        onClick={() => void handleInspectFile(f.file_id)}
                      >
                        Inspect
                      </Button>
                    ) : (
                      <span className="text-zinc-500">{f.exclude_reason || "blocked"}</span>
                    )}
                  </div>
                ))}
              </div>
            )}

            {selectedFileID && fileContent !== null && (
              <div className="space-y-2 rounded-lg border border-zinc-800 bg-zinc-950 p-3">
                <div className="text-xs font-mono text-emerald-300">{selectedFileID}</div>
                <pre
                  data-testid="config-file-content"
                  className="overflow-x-auto rounded border border-zinc-800 bg-zinc-950 p-2 font-mono text-[11px] text-zinc-300"
                >
                  <code>{fileContent}</code>
                </pre>
                {fileDiff && fileDiff.has_diff && (
                  <pre
                    data-testid="config-file-diff"
                    className="overflow-x-auto rounded border border-zinc-800 bg-zinc-950 p-2 font-mono text-[11px] text-amber-300"
                  >
                    <code>{fileDiff.diff}</code>
                  </pre>
                )}
                {fileDiff && !fileDiff.has_diff && fileDiff.note && (
                  <div className="text-[11px] text-zinc-400">{fileDiff.note}</div>
                )}
              </div>
            )}

            <div className="space-y-2 rounded-lg border border-zinc-800 bg-zinc-950/60 p-3" data-testid="config-snapshots-panel">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="text-xs font-medium text-zinc-200">Allowlisted Snapshots</div>
                <Badge variant="outline" className="border-zinc-700 text-zinc-300">
                  {snapshots.length} snapshots
                </Badge>
              </div>
              <form onSubmit={(e) => void handleCreateSnapshot(e)} className="flex flex-wrap items-center gap-2">
                <label htmlFor="snapshot-reason-input" className="sr-only">
                  Snapshot reason
                </label>
                <input
                  id="snapshot-reason-input"
                  type="text"
                  value={snapshotReason}
                  onChange={(e) => setSnapshotReason(e.target.value)}
                  placeholder="Optional snapshot reason"
                  maxLength={512}
                  className="min-w-0 flex-1 rounded-md border border-zinc-700 bg-zinc-950 px-2.5 py-1.5 text-xs text-zinc-100 placeholder:text-zinc-500 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-400"
                />
                <Button
                  type="submit"
                  variant="secondary"
                  disabled={
                    creatingSnapshot ||
                    !inspection ||
                    inspection.fs_type !== "ext4" ||
                    inspection.root_ownership.drift_status !== "expected"
                  }
                >
                  {creatingSnapshot ? "Snapshotting..." : "Create Snapshot"}
                </Button>
              </form>
              {snapshots.length === 0 ? (
                <div className="text-xs text-zinc-500">No snapshots recorded for this root yet.</div>
              ) : (
                <div className="space-y-1.5">
                  {snapshots.map((snap) => (
                    <div key={snap.id} className="rounded border border-zinc-800 bg-zinc-950 px-2.5 py-2 text-xs">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span className="font-mono text-zinc-200">{snap.id}</span>
                        <div className="flex flex-wrap gap-1">
                          <Badge variant="outline" className="border-zinc-800 text-zinc-400">
                            {snap.immutable_commit_sha.slice(0, 12)}
                          </Badge>
                          <Badge variant="outline" className="border-zinc-800 text-zinc-400">
                            {snap.file_manifest.length} files
                          </Badge>
                          <Badge variant="outline" className="border-zinc-800 text-zinc-400">
                            {snap.manifest_complete ? "complete" : "partial"}
                          </Badge>
                        </div>
                      </div>
                      {snap.reason && <div className="mt-1 text-zinc-400 break-words">{snap.reason}</div>}
                      {snap.capture_warnings.length > 0 && (
                        <div className="mt-1 space-y-0.5 text-[11px] text-amber-300">
                          {snap.capture_warnings.map((w, idx) => (
                            <div key={idx}>{w}</div>
                          ))}
                        </div>
                      )}
                    </div>
                  ))}
                </div>
              )}
            </div>
          </>
        )}
      </CardContent>
    </Card>
  );
}
