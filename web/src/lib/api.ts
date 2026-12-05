export interface HealthResponse {
  status: string;
  product: string;
  version: string;
  instance_id: string;
  milestone: string;
  listen_addr: string;
  ceiling: string;
  enabled_read_scopes?: string[];
  smoke_count: number;
}

export interface SmokeResponse {
  status: string;
  echo: string;
  smoke_count: number;
  side_effect: string;
}

export async function fetchHealth(signal?: AbortSignal): Promise<HealthResponse> {
  const res = await fetch("/api/v1/health", {
    method: "GET",
    headers: {
      "X-AGW-Request": "1",
    },
    cache: "no-store",
    signal,
  });
  return readJSON<HealthResponse>(res, "Health check");
}

export interface HandoffSummary {
  id: string;
  handoff_kind: string;
  created_at: string;
  project_id: string;
  task_id: string;
  task_ref: string;
  source_checkpoint_id?: string;
  live_checkpoint_id?: string;
  scope: string;
  classification: string;
  source_agent: string;
  target_agent: string;
  mode: string;
  estimated_tokens: number;
  markdown_preview: string;
  omitted_sections: string[];
  capture_warnings: string[];
}

export async function fetchHandoffs(signal?: AbortSignal): Promise<HandoffSummary[]> {
  const res = await fetch("/api/v1/handoffs", {
    method: "GET",
    headers: {
      "X-AGW-Request": "1",
    },
    cache: "no-store",
    signal,
  });
  const data = await readJSON<{ handoffs?: HandoffSummary[] }>(res, "Handoffs fetch");
  return data.handoffs ?? [];
}

export async function runSmoke(message: string, signal?: AbortSignal): Promise<SmokeResponse> {
  const res = await fetch("/api/v1/smoke", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "X-AGW-Request": "1",
    },
    body: JSON.stringify({ message }),
    cache: "no-store",
    signal,
  });
  return readJSON<SmokeResponse>(res, "Smoke request");
}

export class ApiError extends Error {
  status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

export interface ProvenanceItem {
  text: string;
  provenance: string;
}

export interface StructuredList {
  list_state: string;
  items: ProvenanceItem[];
}

export interface AdvisoryNotesPayload {
  objective: string;
  requirements: StructuredList;
  acceptance_criteria: StructuredList;
  constraints: StructuredList;
  source_references: string[];
  completed: string[];
  decisions: string[];
  assumptions: string[];
  known_issues: string[];
  next_steps: string[];
  reported_tests: Array<{ command: string; outcome: string; summary?: string; provenance: string }>;
}

export interface CheckpointSummary {
  id: string;
  project_id: string;
  task_ref: string;
  scope: string;
  capture_started_at?: string;
  capture_finished_at?: string;
  notes: { advisory_notes: AdvisoryNotesPayload; notes_revision: number } | null;
}

export interface ProjectSummary {
  id: string;
  name: string;
}

async function readJSON<T>(res: Response, label: string): Promise<T> {
  if (!res.ok) {
    let detail = "";
    try {
      const body = (await res.json()) as { error?: string };
      detail = body.error ? `: ${body.error}` : "";
    } catch {
      // ignore non-JSON error bodies
    }
    throw new ApiError(res.status, `${label} failed (${res.status})${detail}`);
  }
  return (await res.json()) as T;
}

export async function fetchProjects(signal?: AbortSignal): Promise<ProjectDetail[]> {
  const res = await fetch("/api/v1/projects", {
    method: "GET",
    headers: { "X-AGW-Request": "1" },
    cache: "no-store",
    signal,
  });
  const data = await readJSON<{ projects?: ProjectDetail[] }>(res, "Projects fetch");
  return data.projects ?? [];
}

export interface ProjectDetail extends ProjectSummary {
  scope: string;
  repo_path: string;
  git_common_dir: string;
  default_classification: string;
  policy_revision: number;
  registration_revision: number;
  allowed_agents: string[];
  config_root_ids: string[] | null;
}

export async function fetchProjectDetail(projectID: string, signal?: AbortSignal) {
  const response = await fetch(`/api/v1/projects/${encodeURIComponent(projectID)}`, {
    headers: { "X-AGW-Request": "1" }, cache: "no-store", signal,
  });
  return readJSON<{ project: ProjectDetail; checkpoints: CheckpointSummary[] }>(response, "Project detail");
}

export async function fetchProjectCheckpoints(projectID: string, signal?: AbortSignal) {
  return (await fetchProjectDetail(projectID, signal)).checkpoints ?? [];
}

export interface HandoffInput {
  project_id: string;
  task_ref: string;
  source_agent: string;
  target_agent: string;
  mode?: string;
  classification?: string;
}

export interface RedactionReport {
  id: string;
  handoff_id: string;
  scan_outcome: string;
  blocked_by_policy: boolean;
  block_reasons: string[] | null;
  findings: { rule_id: string; severity: string; location: string; redacted_preview: string }[] | null;
}

async function postWorkflow<T>(path: string, payload: object, signal?: AbortSignal) {
  const response = await fetch(`/api/v1/${path}`, {
    method: "POST", headers: { "Content-Type": "application/json", "X-AGW-Request": "1" },
    body: JSON.stringify(payload), cache: "no-store", signal,
  });
  return readJSON<T>(response, path);
}

export function createCheckpoint(projectID: string, taskRef: string, signal?: AbortSignal) {
  return postWorkflow<{ checkpoint: CheckpointSummary }>("checkpoints", { project_id: projectID, task_ref: taskRef }, signal);
}

export function previewHandoff(input: HandoffInput & { source_checkpoint_id?: string }, signal?: AbortSignal) {
  return postWorkflow<{ handoff: HandoffSummary; redaction_report: RedactionReport }>("handoffs/preview", input, signal);
}

export function recoverHandoff(input: HandoffInput, signal?: AbortSignal) {
  return postWorkflow<{ handoff: HandoffSummary }>("handoffs/recover", input, signal);
}

export async function updateCheckpointNotes(
  checkpointID: string,
  expectedNotesRevision: number,
  advisoryNotes: AdvisoryNotesPayload,
  signal?: AbortSignal,
): Promise<CheckpointSummary> {
  const res = await fetch(`/api/v1/checkpoints/${encodeURIComponent(checkpointID)}/notes`, {
    method: "PUT",
    headers: { "Content-Type": "application/json", "X-AGW-Request": "1" },
    body: JSON.stringify({ expected_notes_revision: expectedNotesRevision, advisory_notes: advisoryNotes }),
    cache: "no-store",
    signal,
  });
  const data = await readJSON<{ checkpoint: CheckpointSummary }>(res, "Notes update");
  return data.checkpoint;
}

export interface ConfigRootSummary {
  id: string;
  tool: string;
  surface: string;
  scope: string;
  logical_path: string;
  optional: boolean;
}

export interface FileOwnership {
  fs_kind: string;
  resolution_status: string;
  git_provenance: string;
  config_provenance: string;
  drift_status: string;
  write_policy: string;
  ui_badge: string;
}

export interface ConfigFileEntry {
  file_id: string;
  size_bytes: number;
  fs_type: string;
  browse_allowed: boolean;
  snapshot_allowed: boolean;
  exclude_reason?: string;
  ownership: FileOwnership;
}

export interface ConfigRootInspection {
  root: ConfigRootSummary;
  fs_type: string;
  root_ownership: FileOwnership;
  files: ConfigFileEntry[];
  files_total: number;
  files_truncated: boolean;
  warnings: string[];
}

export interface ConfigFileContent {
  root_id: string;
  file_id: string;
  size_bytes: number;
  fs_type: string;
  ownership: FileOwnership;
  content: string;
}

export interface ConfigFileDiff {
  root_id: string;
  file_id: string;
  fs_type: string;
  ownership: FileOwnership;
  has_diff: boolean;
  diff: string;
  note?: string;
}

export async function fetchConfigRoots(signal?: AbortSignal): Promise<ConfigRootSummary[]> {
  const res = await fetch("/api/v1/config-roots", {
    method: "GET",
    headers: { "X-AGW-Request": "1" },
    cache: "no-store",
    signal,
  });
  const data = await readJSON<{ config_roots?: ConfigRootSummary[] }>(res, "Config roots fetch");
  return data.config_roots ?? [];
}

export async function fetchConfigRootFiles(rootID: string, signal?: AbortSignal): Promise<ConfigRootInspection> {
  const res = await fetch(`/api/v1/config-roots/${encodeURIComponent(rootID)}/files`, {
    method: "GET",
    headers: { "X-AGW-Request": "1" },
    cache: "no-store",
    signal,
  });
  return readJSON<ConfigRootInspection>(res, "Config root inspection");
}

export async function fetchConfigRootFile(
  rootID: string,
  fileID: string,
  signal?: AbortSignal,
): Promise<ConfigFileContent> {
  const res = await fetch(
    `/api/v1/config-roots/${encodeURIComponent(rootID)}/files?file_id=${encodeURIComponent(fileID)}`,
    { method: "GET", headers: { "X-AGW-Request": "1" }, cache: "no-store", signal },
  );
  const data = await readJSON<{ file: ConfigFileContent }>(res, "Config file read");
  return data.file;
}

export async function fetchConfigRootDiff(
  rootID: string,
  fileID: string,
  signal?: AbortSignal,
): Promise<ConfigFileDiff> {
  const res = await fetch(
    `/api/v1/config-roots/${encodeURIComponent(rootID)}/diff?file_id=${encodeURIComponent(fileID)}`,
    { method: "GET", headers: { "X-AGW-Request": "1" }, cache: "no-store", signal },
  );
  return readJSON<ConfigFileDiff>(res, "Config diff read");
}

export interface SnapshotFileEntry {
  relative_path: string;
  sha256: string;
  mode: string;
  size_bytes: number;
}

export interface ConfigSnapshot {
  schema_version: number;
  id: string;
  scope: string;
  root_id: string;
  registration_revision: number;
  immutable_commit_sha: string;
  capture_policy_revision: string;
  created_at: string;
  reason?: string;
  manifest_complete: boolean;
  capture_warnings: string[];
  file_manifest: SnapshotFileEntry[];
}

export async function fetchConfigRootSnapshots(rootID: string, signal?: AbortSignal): Promise<ConfigSnapshot[]> {
  const res = await fetch(`/api/v1/config-roots/${encodeURIComponent(rootID)}/snapshots`, {
    method: "GET",
    headers: { "X-AGW-Request": "1" },
    cache: "no-store",
    signal,
  });
  const data = await readJSON<{ snapshots?: ConfigSnapshot[] }>(res, "Snapshots fetch");
  return data.snapshots ?? [];
}

export async function createConfigRootSnapshot(rootID: string, reason: string): Promise<ConfigSnapshot> {
  const res = await fetch(`/api/v1/config-roots/${encodeURIComponent(rootID)}/snapshots`, {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-AGW-Request": "1" },
    body: JSON.stringify({ reason }),
    cache: "no-store",
  });
  const data = await readJSON<{ snapshot: ConfigSnapshot }>(res, "Snapshot create");
  return data.snapshot;
}

export interface RestorePreview {
  schema_version: number;
  preview_id: string;
  scope: string;
  root_id: string;
  registration_revision: number;
  file_id: string;
  tool: string;
  surface: string;
  logical_path: string;
  target_resolved_path: string;
  source_store: string;
  source_repo_or_root_id: string;
  source_manifest_entry: string;
  snapshot_commit_sha: string;
  expected_current_sha256: string;
  replacement_sha256: string;
  has_diff: boolean;
  diff: string;
  created_at: string;
  expires_at: string;
}

export async function createRestorePreview(
  rootID: string,
  payload: { file_id: string; source_store: string; snapshot_id?: string; commit_sha?: string },
): Promise<RestorePreview> {
  const res = await fetch(`/api/v1/config-roots/${encodeURIComponent(rootID)}/restore-preview`, {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-AGW-Request": "1" },
    body: JSON.stringify(payload),
    cache: "no-store",
  });
  const data = await readJSON<{ restore_preview: RestorePreview }>(res, "Restore preview");
  return data.restore_preview;
}

export interface BoardSummary {
  project_count: number;
  tracked_task_count: number;
  checkpoint_count: number;
  handoff_count: number;
  checklist_open: number;
  checklist_done: number;
  checklist_total: number;
}

export interface BoardCheckpointSummary {
  id: string;
  branch: string;
  head_sha: string;
  dirty: boolean;
  capture_complete: boolean;
  changed_during_capture: boolean;
  captured_at: string;
  notes_revision: number;
  objective?: string;
  observed_test_status: string;
}

export interface BoardHandoffSummary {
  id: string;
  handoff_kind: string;
  classification: string;
  target_agent: string;
  created_at: string;
}

export interface BoardTrackedTask {
  task_id: string;
  external_ref: string;
  classification: string;
  created_at: string;
  checkpoint_count: number;
  handoff_count: number;
  latest_checkpoint?: BoardCheckpointSummary;
  latest_handoff?: BoardHandoffSummary;
}

export interface BoardChecklistItem {
  changed_paths?: string[];
  line: number;
  done: boolean;
  section?: string;
  text: string;
}

export interface BoardChecklistDoc {
  rel_path: string;
  status: string;
  reason?: string;
  open_count: number;
  done_count: number;
  total_count: number;
  truncated: boolean;
  items: BoardChecklistItem[];
}

export interface ProjectBoard {
  drift_status?: "complete" | "incomplete";
  project_id: string;
  name: string;
  scope: string;
  default_classification: string;
  allowed_agents: string[];
  registration_revision: number;
  repo_accessible: boolean;
  repo_warning?: string;
  tracked_tasks: BoardTrackedTask[];
  checklist_docs?: BoardChecklistDoc[];
  spec_docs?: { rel_path: string; title: string; status_hint?: string }[];
  spec_docs_incomplete?: boolean;
  git_summary?: BoardGitSummary;
}

export interface BoardGitSummary {
  head_state?: "branch" | "detached" | "unborn";
  branch?: string;
  head_short_sha?: string;
  last_commit_subject?: string;
  dirty_count?: number;
  status: "complete" | "incomplete";
}

export interface BoardResponse {
  generated_at: string;
  scopes: string[];
  summary: BoardSummary;
  projects: ProjectBoard[];
}

export async function fetchBoard({ drift, git, signal }: {
  drift?: boolean;
  git?: boolean;
  signal?: AbortSignal;
}): Promise<BoardResponse> {
  const params = new URLSearchParams();
  if (drift) params.set("drift", "1");
  if (git) params.set("git", "1");
  const qs = params.size ? `?${params}` : "";
  const res = await fetch(`/api/v1/board${qs}`, {
    method: "GET",
    headers: { "X-AGW-Request": "1" },
    cache: "no-store",
    signal,
  });
  const board = await readJSON<BoardResponse>(res, "Task board fetch");
  if (!Array.isArray(board?.projects) || !Array.isArray(board.scopes) || !board.summary) {
    throw new Error("The task board response is incomplete.");
  }
  return board;
}

export interface StatsSummary {
  root_count: number;
  active_root_count: number;
  files_scanned: number;
  files_skipped: number;
  malformed_lines: number;
  truncated: boolean;
  sessions: number;
  requests: number;
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
  cache_write_tokens: number;
}

export interface ToolUsage {
  tool: string;
  models: string[];
  sessions: number;
  requests: number;
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
  cache_write_tokens: number;
}

export interface DayUsage {
  date: string;
  requests: number;
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
  cache_write_tokens: number;
}

export interface StatsRootSummary {
  root_id: string;
  scope: string;
  tool: string;
  label?: string;
  disabled: boolean;
  accessible: boolean;
  warning?: string;
  files_scanned: number;
  files_skipped: number;
  malformed_lines: number;
  truncated: boolean;
  requests: number;
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
  cache_write_tokens: number;
}

export interface StatsResponse {
  generated_at: string;
  scopes: string[];
  days: number;
  summary: StatsSummary;
  by_tool: ToolUsage[];
  by_day: DayUsage[];
  roots: StatsRootSummary[];
}

export async function fetchStats(scope?: string, days = 30, signal?: AbortSignal): Promise<StatsResponse> {
  const params = new URLSearchParams();
  if (scope) params.set("scope", scope);
  params.set("days", String(days));
  const res = await fetch(`/api/v1/stats?${params}`, {
    method: "GET",
    headers: { "X-AGW-Request": "1" },
    cache: "no-store",
    signal,
  });
  return readJSON<StatsResponse>(res, "Usage stats fetch");
}

export type SearchKind = "" | "project" | "task" | "checklist" | "config";

export interface SearchHit {
  kind: "project" | "task" | "checklist" | "config";
  scope: string;
  id: string;
  project_id?: string;
  root_id?: string;
  title: string;
  subtitle?: string;
  classification?: string;
  rel_path?: string;
  line?: number;
  done?: boolean;
  section?: string;
  tool?: string;
  surface?: string;
  allowed_agents?: string[];
  match_type: string;
  score: number;
}

export interface SearchResponse {
  generated_at: string;
  scopes: string[];
  query: string;
  kind?: string;
  limit: number;
  total_matches: number;
  truncated: boolean;
  hits: SearchHit[];
}

export async function fetchSearch(opts: {
  q: string;
  scope?: string;
  kind?: SearchKind;
  limit?: number;
  signal?: AbortSignal;
}): Promise<SearchResponse> {
  const params = new URLSearchParams();
  params.set("q", opts.q);
  if (opts.scope) params.set("scope", opts.scope);
  if (opts.kind) params.set("kind", opts.kind);
  if (opts.limit && opts.limit > 0) params.set("limit", String(opts.limit));
  const res = await fetch(`/api/v1/search?${params}`, {
    method: "GET",
    headers: { "X-AGW-Request": "1" },
    cache: "no-store",
    signal: opts.signal,
  });
  return readJSON<SearchResponse>(res, "Workbench search");
}
