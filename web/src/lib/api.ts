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

export async function fetchHealth(): Promise<HealthResponse> {
  const res = await fetch("/api/v1/health", {
    method: "GET",
    headers: {
      "X-AGW-Request": "1",
    },
    cache: "no-store",
  });
  if (!res.ok) {
    throw new Error(`Health check failed (${res.status})`);
  }
  return (await res.json()) as HealthResponse;
}

export interface HandoffSummary {
  id: string;
  handoff_kind: string;
  created_at: string;
  project_id: string;
  task_id: string;
  task_ref: string;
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

export async function fetchHandoffs(): Promise<HandoffSummary[]> {
  const res = await fetch("/api/v1/handoffs", {
    method: "GET",
    headers: {
      "X-AGW-Request": "1",
    },
    cache: "no-store",
  });
  if (!res.ok) {
    throw new Error(`Handoffs fetch failed (${res.status})`);
  }
  const data = (await res.json()) as { handoffs?: HandoffSummary[] };
  return data.handoffs ?? [];
}

export async function runSmoke(message: string): Promise<SmokeResponse> {
  const res = await fetch("/api/v1/smoke", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "X-AGW-Request": "1",
    },
    body: JSON.stringify({ message }),
    cache: "no-store",
  });
  if (!res.ok) {
    throw new Error(`Smoke request failed (${res.status})`);
  }
  return (await res.json()) as SmokeResponse;
}
