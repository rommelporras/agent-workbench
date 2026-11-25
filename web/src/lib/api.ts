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
