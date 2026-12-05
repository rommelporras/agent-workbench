import { PanelTabs } from "./ui/PanelTabs";
import { DiffViewer } from "./DiffViewer";
import { CopyCommandButton } from "./ui/CopyCommandButton";
import { useCallback, useEffect, useRef, useState } from "react";
import { SlidersHorizontal } from "lucide-react";
import { Badge } from "./ui/badge";
import { Button } from "./ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "./ui/card";
import {
  createConfigRootSnapshot,
  createRestorePreview,
  fetchConfigRootDiff,
  fetchConfigRootFile,
  fetchConfigRootFiles,
  fetchConfigRootSnapshots,
  fetchConfigRoots,
  type ConfigFileDiff,
  type ConfigRootInspection,
  type ConfigRootSummary,
  type ConfigSnapshot,
  type RestorePreview,
} from "../lib/api";

const SURFACE_LABELS: Record<string, string> = {
  wsl_cli: "WSL CLI",
  windows_desktop: "Windows desktop",
  project_local: "Project local",
};

const OWNERSHIP_LABELS: Record<string, string> = {
  "symlink-to-tracked": "Symlink to tracked file",
  "symlink-to-materialized": "Symlink to materialized config",
  "native-standalone": "Standalone config",
  "missing-optional": "Optional root missing",
  drifted: "Root changed",
  blocked: "Blocked",
  eligible_for_restore: "Restore eligible",
  read_only: "Read only",
  tracked: "Tracked by Git",
  untracked: "Untracked by Git",
  ignored: "Ignored by Git",
  outside_git: "Outside a Git repository",
  unknown: "Unknown",
};

function ownershipLabel(value: string): string {
  return Object.hasOwn(OWNERSHIP_LABELS, value) ? OWNERSHIP_LABELS[value] : "Unknown";
}

export function ConfigStudioCard({ initialRoot }: { initialRoot: string }) {
  const [panel, setPanel] = useState("File content");
  const [roots, setRoots] = useState<ConfigRootSummary[]>([]);
  const [selectedRootID, setSelectedRootID] = useState<string>("");
  const [inspection, setInspection] = useState<ConfigRootInspection | null>(null);
  const [snapshots, setSnapshots] = useState<ConfigSnapshot[]>([]);
  const [snapshotReason, setSnapshotReason] = useState<string>("");
  const [creatingSnapshot, setCreatingSnapshot] = useState<boolean>(false);
  const [selectedFileID, setSelectedFileID] = useState<string>("");
  const [fileContent, setFileContent] = useState<string | null>(null);
  const [fileDiff, setFileDiff] = useState<ConfigFileDiff | null>(null);
  const [restoreSourceStore, setRestoreSourceStore] = useState<string>("private_configs_git");
  const [restoreSnapshotID, setRestoreSnapshotID] = useState<string>("");
  const [restoreCommitSHA, setRestoreCommitSHA] = useState<string>("HEAD");
  const [restorePreview, setRestorePreview] = useState<RestorePreview | null>(null);
  const [restorePreviewKey, setRestorePreviewKey] = useState<string>("");
  const [creatingRestorePreview, setCreatingRestorePreview] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);
  const [loadingRoots, setLoadingRoots] = useState<boolean>(true);
  const rootSeqRef = useRef(0);
  const fileSeqRef = useRef(0);
  const restoreSeqRef = useRef(0);
  const rootAbortRef = useRef<AbortController | null>(null);
  const fileAbortRef = useRef<AbortController | null>(null);

  const currentRestoreKey = `${selectedRootID}:${selectedFileID}:${restoreSourceStore}:${restoreSourceStore === "private_configs_git" ? restoreSnapshotID : restoreCommitSHA}`;
  const selectedFile = inspection?.files.find((file) => file.file_id === selectedFileID);
  const canPreviewRestore =
    selectedFile?.browse_allowed === true &&
    selectedFile.snapshot_allowed &&
    fileDiff?.fs_type === "ext4" &&
    fileDiff.ownership.write_policy === "eligible_for_restore";
  const canSubmitRestorePreview = canPreviewRestore && !creatingRestorePreview &&
    (restoreSourceStore !== "private_configs_git" || Boolean(restoreSnapshotID));
  const canCreateSnapshot = !creatingSnapshot && inspection?.fs_type === "ext4" &&
    inspection.root_ownership.drift_status === "expected";
  const hasBrokenRoot = inspection && inspection.root_ownership.resolution_status !== "valid" &&
    inspection.root_ownership.ui_badge !== "missing-optional" && /^cfg_[a-f0-9]{16}$/.test(inspection.root.id);

  function invalidateRestorePreview() {
    restoreSeqRef.current += 1;
    setRestorePreview(null);
    setRestorePreviewKey("");
    setCreatingRestorePreview(false);
  }

  const loadRoots = useCallback(async () => {
    rootAbortRef.current?.abort();
    const controller = new AbortController();
    rootAbortRef.current = controller;
    const seq = ++rootSeqRef.current;
    setLoadingRoots(true);
    try {
      const list = await fetchConfigRoots(controller.signal);
      if (seq !== rootSeqRef.current) return;
      setRoots(list);
      const root = initialRoot ? list.find((item) => item.id === initialRoot) : list[0];
      setError(initialRoot && !root ? "The linked config root is unavailable." : null);
      setSelectedRootID(root?.id ?? "");
      if (!root) return;

      const [insp, snaps] = await Promise.all([
        fetchConfigRootFiles(root.id, controller.signal),
        fetchConfigRootSnapshots(root.id, controller.signal),
      ]);
      if (seq !== rootSeqRef.current) return;
      setInspection(insp);
      setSnapshots(snaps);
      setRestoreSnapshotID(snaps[0]?.id ?? "");
    } catch (err) {
      if (seq !== rootSeqRef.current) return;
      if (err instanceof DOMException && err.name === "AbortError") return;
      setInspection(null);
      setSnapshots([]);
      setError(err instanceof Error ? err.message : "Failed to load config roots");
    } finally {
      if (seq === rootSeqRef.current) {
        setLoadingRoots(false);
      }
    }
  }, [initialRoot]);

  useEffect(() => {
    void loadRoots();
    return () => {
      rootSeqRef.current += 1;
      fileSeqRef.current += 1;
      restoreSeqRef.current += 1;
      rootAbortRef.current?.abort();
      fileAbortRef.current?.abort();
    };
  }, [loadRoots]);

  async function handleSelectRoot(id: string) {
    rootAbortRef.current?.abort();
    fileAbortRef.current?.abort();
    const controller = new AbortController();
    rootAbortRef.current = controller;
    const seq = ++rootSeqRef.current;
    ++fileSeqRef.current;
    setSelectedRootID(id);
    setSelectedFileID("");
    setFileContent(null);
    setFileDiff(null);
    invalidateRestorePreview();
    setRestoreSnapshotID("");
    setInspection(null);
    setSnapshots([]);
    setError(null);
    try {
      const [insp, snaps] = await Promise.all([
        fetchConfigRootFiles(id, controller.signal),
        fetchConfigRootSnapshots(id, controller.signal),
      ]);
      if (seq !== rootSeqRef.current) return;
      setInspection(insp);
      setSnapshots(snaps);
      if (snaps.length > 0) setRestoreSnapshotID(snaps[0].id);
      setError(null);
    } catch (err) {
      if (seq !== rootSeqRef.current) return;
      if (err instanceof DOMException && err.name === "AbortError") return;
      setInspection(null);
      setSnapshots([]);
      setError(err instanceof Error ? err.message : "Failed to inspect config root");
    }
  }

  async function handleCreateSnapshot(e: React.FormEvent) {
    e.preventDefault();
    if (!selectedRootID || !canCreateSnapshot) return;
    const seq = rootSeqRef.current;
    setCreatingSnapshot(true);
    try {
      const created = await createConfigRootSnapshot(selectedRootID, snapshotReason);
      if (seq !== rootSeqRef.current) return;
      setSnapshots((prev) => [created, ...prev]);
      setRestoreSnapshotID(created.id);
      invalidateRestorePreview();
      setSnapshotReason("");
      setError(null);
    } catch (err) {
      if (seq !== rootSeqRef.current) return;
      setError(err instanceof Error ? err.message : "Failed to create snapshot");
    } finally {
      setCreatingSnapshot(false);
    }
  }

  async function handleInspectFile(fileID: string) {
    if (!selectedRootID) return;
    fileAbortRef.current?.abort();
    const controller = new AbortController();
    fileAbortRef.current = controller;
    const rSeq = rootSeqRef.current;
    const fSeq = ++fileSeqRef.current;
    setPanel("File content");
    setSelectedFileID(fileID);
    setFileContent(null);
    setFileDiff(null);
    invalidateRestorePreview();
    try {
      const [f, d] = await Promise.all([
        fetchConfigRootFile(selectedRootID, fileID, controller.signal),
        fetchConfigRootDiff(selectedRootID, fileID, controller.signal),
      ]);
      if (rSeq !== rootSeqRef.current || fSeq !== fileSeqRef.current) return;
      setFileContent(f.content);
      setFileDiff(d);
      setError(null);
    } catch (err) {
      if (rSeq !== rootSeqRef.current || fSeq !== fileSeqRef.current) return;
      if (err instanceof DOMException && err.name === "AbortError") return;
      setFileContent(null);
      setFileDiff(null);
      setError(err instanceof Error ? err.message : "Failed to read config file");
    }
  }

  async function handleCreateRestorePreview(e: React.FormEvent) {
    e.preventDefault();
    if (!selectedRootID || !selectedFileID || !canSubmitRestorePreview) return;
    const rSeq = rootSeqRef.current;
    const fSeq = fileSeqRef.current;
    const pSeq = ++restoreSeqRef.current;
    const reqKey = currentRestoreKey;
    setCreatingRestorePreview(true);
    try {
      const preview = await createRestorePreview(selectedRootID, {
        file_id: selectedFileID,
        source_store: restoreSourceStore,
        snapshot_id: restoreSourceStore === "private_configs_git" ? restoreSnapshotID : undefined,
        commit_sha: restoreSourceStore === "native_repo_git" ? restoreCommitSHA : undefined,
      });
      if (rSeq !== rootSeqRef.current || fSeq !== fileSeqRef.current || pSeq !== restoreSeqRef.current) return;
      setRestorePreview(preview);
      setRestorePreviewKey(reqKey);
      setError(null);
    } catch (err) {
      if (rSeq !== rootSeqRef.current || fSeq !== fileSeqRef.current || pSeq !== restoreSeqRef.current) return;
      invalidateRestorePreview();
      setError(err instanceof Error ? err.message : "Failed to create restore preview");
    } finally {
      if (pSeq === restoreSeqRef.current) setCreatingRestorePreview(false);
    }
  }

  return (
    <Card data-testid="config-studio-card">
      <CardHeader>
        <div className="flex items-center justify-between gap-2">
          <CardTitle className="flex items-center gap-2">
            <SlidersHorizontal aria-hidden="true" className="h-4 w-4 text-sky-400 shrink-0" />
            Config Studio (Read-Only)
          </CardTitle>
          <Badge variant="outline" className="border-zinc-700 text-zinc-300">
            {roots.length} roots
          </Badge>
        </div>
        <CardDescription>
          Inspect registered config files and preview changes before restoring from the CLI.
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        {error && (
          <div role="alert" data-testid="config-studio-error" className="alert-error">
            {error}
          </div>
        )}
        {loadingRoots && roots.length === 0 ? (
          <div className="rounded-lg border border-zinc-800/80 bg-zinc-950/60 p-3 text-xs text-zinc-400">
            Loading config roots…
          </div>
        ) : roots.length === 0 && !error ? (
          <div className="rounded-lg border border-zinc-800/80 bg-zinc-950/60 p-3 text-xs text-zinc-400">
            No config roots registered for enabled scopes yet. Register via `agw config add`.
          </div>
        ) : roots.length > 0 ? (
          <div className="studio-grid"><div className="space-y-3 min-w-0">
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
                <option value="" disabled>Select a config root</option>
                {roots.map((r) => (
                  <option key={r.id} value={r.id}>
                    {r.tool} · {SURFACE_LABELS[r.surface] ?? r.surface} · {r.logical_path}
                  </option>
                ))}
              </select>
              {inspection && (
                <div className="flex flex-wrap gap-1.5 text-xs">
                  <Badge variant="outline" className="border-zinc-700 text-zinc-300">
                    File system: {inspection.fs_type}
                  </Badge>
                  <Badge variant="outline" className="border-zinc-700 text-zinc-300">
                    {ownershipLabel(inspection.root_ownership.ui_badge)}
                  </Badge>
                  <Badge variant="outline" className="border-zinc-700 text-zinc-300">
                    {inspection.files_total} files{inspection.files_truncated ? " (truncated)" : ""}
                  </Badge>
                </div>
              )}
            </div>
            {selectedRootID && <p className="break-all text-xs text-zinc-400">Registration ID: <code>{selectedRootID}</code></p>}

            {hasBrokenRoot && (
              <div className="alert-warning space-y-2">
                <p>Check this root’s registered path. If it is no longer needed, remove its registration from the CLI.</p>
                <CopyCommandButton command={`agw config remove --id ${inspection.root.id}`} />
              </div>
            )}

            {inspection && inspection.warnings.length > 0 && (
              <div data-testid="config-studio-warnings" className="alert-warning space-y-1 break-words">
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
                          {ownershipLabel(f.ownership.ui_badge)}
                        </Badge>
                        <Badge variant="outline" className="border-zinc-800 text-zinc-400">
                          {ownershipLabel(f.ownership.write_policy)}
                        </Badge>
                        <Badge variant="outline" className="border-zinc-800 text-zinc-400">
                          {ownershipLabel(f.ownership.git_provenance)}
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

            </div><div className="space-y-4 min-w-0">
            {selectedFileID && fileContent !== null && (
              <div className="space-y-2 rounded-lg border border-zinc-800 bg-zinc-950 p-3">
                <div className="text-xs font-mono text-emerald-300">{selectedFileID}</div>
                <PanelTabs label="File views" panelID="config-panel" choices={["File content", "Unified diff", "Restore preview"]}
                  selected={panel} onSelect={setPanel} disabled={canPreviewRestore ? undefined : "Restore preview"} />
                {!canPreviewRestore && <p className="text-xs text-zinc-400">Restore preview is unavailable for this file.</p>}
                <div id="config-panel" role="tabpanel" aria-labelledby={`config-panel-tab-${["File content","Unified diff","Restore preview"].indexOf(panel)}`}>
                <pre hidden={panel !== "File content"}
                  data-testid="config-file-content"
                  className="overflow-x-auto rounded border border-zinc-800 bg-zinc-950 p-2 font-mono text-[11px] text-zinc-300"
                >
                  <code>{fileContent}</code>
                </pre>
                {panel === "Unified diff" && (fileDiff?.has_diff ? <DiffViewer diff={fileDiff.diff} /> : <p>{fileDiff?.note || "No changes."}</p>)}
                {panel === "Restore preview" && canPreviewRestore && (
                  <div className="space-y-2 border-t border-zinc-800 pt-2" data-testid="config-restore-preview-panel">
                    <div className="text-xs font-medium text-zinc-200">Restore Preview (CLI Execution Only)</div>
                    <form onSubmit={(e) => void handleCreateRestorePreview(e)} className="flex flex-wrap items-center gap-2">
                      <label htmlFor="restore-source-select" className="sr-only">
                        Restore source store
                      </label>
                      <select
                        id="restore-source-select" disabled={creatingRestorePreview}
                        value={restoreSourceStore}
                        onChange={(e) => {
                          setRestoreSourceStore(e.target.value);
                          invalidateRestorePreview();
                        }}
                        className="rounded-md border border-zinc-700 bg-zinc-950 px-2 py-1 text-xs text-zinc-100 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-400"
                      >
                        <option value="private_configs_git">Private config snapshot</option>
                        <option value="native_repo_git">Native Git commit</option>
                      </select>
                      {restoreSourceStore === "private_configs_git" ? (
                        <>
                          <label htmlFor="restore-snapshot-select" className="sr-only">
                            Snapshot ID
                          </label>
                          <select
                            id="restore-snapshot-select" disabled={creatingRestorePreview}
                            value={restoreSnapshotID}
                            onChange={(e) => { setRestoreSnapshotID(e.target.value); invalidateRestorePreview(); }}
                            className="rounded-md border border-zinc-700 bg-zinc-950 px-2 py-1 text-xs text-zinc-100 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-400"
                          >
                            {snapshots.length === 0 ? (
                              <option value="">No snapshots available</option>
                            ) : (
                              snapshots.map((s) => (
                                <option key={s.id} value={s.id}>
                                  {s.id} ({s.immutable_commit_sha.slice(0, 8)})
                                </option>
                              ))
                            )}
                          </select>
                        </>
                      ) : (
                        <>
                          <label htmlFor="restore-commit-input" className="sr-only">
                            Commit SHA
                          </label>
                          <input
                            id="restore-commit-input" disabled={creatingRestorePreview}
                            type="text"
                            value={restoreCommitSHA}
                            onChange={(e) => { setRestoreCommitSHA(e.target.value); invalidateRestorePreview(); }}
                            placeholder="HEAD"
                            className="w-32 rounded-md border border-zinc-700 bg-zinc-950 px-2 py-1 text-xs text-zinc-100 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-400"
                          />
                        </>
                      )}
                      <Button
                        type="submit"
                        variant="secondary"
                        disabled={!canSubmitRestorePreview}
                      >
                        {creatingRestorePreview ? "Preparing..." : "Preview Restore"}
                      </Button>
                    </form>
                    {restorePreview && restorePreviewKey === currentRestoreKey && (
                      <div className="space-y-1.5 rounded border border-zinc-800 bg-zinc-950 p-2 text-[11px]" data-testid="config-restore-preview-result">
                        <div className="font-mono text-emerald-300">
                          {restorePreview.preview_id} · {restorePreview.source_store} · reg_rev:{restorePreview.registration_revision}
                        </div>
                        <div className="font-mono text-zinc-400 break-all">
                          target: {restorePreview.target_resolved_path}
                        </div>
                        <div className="font-mono text-zinc-400 break-all">
                          source: {restorePreview.source_repo_or_root_id} · {restorePreview.source_manifest_entry} · commit:{restorePreview.snapshot_commit_sha.slice(0, 12)}
                        </div>
                        <div className="font-mono text-zinc-400 break-all">
                          current: {restorePreview.expected_current_sha256} · replacement: {restorePreview.replacement_sha256} · expires: {restorePreview.expires_at}
                        </div>
                        {/^rst_[a-f0-9]{16}$/.test(restorePreview.preview_id) &&
                          <CopyCommandButton command={`agw config restore --execute --preview-id ${restorePreview.preview_id} --confirm-agent-stopped`} />}
                        {restorePreview.has_diff && <DiffViewer diff={restorePreview.diff} />}
                      </div>
                    )}
                  </div>
                )}
                </div>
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
                  disabled={!canCreateSnapshot}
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
          </div></div>
        ) : null}
      </CardContent>
    </Card>
  );
}
