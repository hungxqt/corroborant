import type {
  AgentItem,
  BoundarySummary,
  ChainStatus,
  ClaimItem,
  EngagementItem,
  FindingDetail,
  FindingItem,
  IncidentEventItem,
  IncidentsResponse,
  MeasureItem,
  ProjectItem,
  ReachabilityVerdict,
  ReportItem,
  RiskAcceptanceItem,
  RolloutPlanItem,
  SlaItem,
  SnapshotItem,
  SyncStatus,
} from "./types";

export class ApiClientError extends Error {
  readonly status: number;
  readonly code: string;

  constructor(status: number, code: string, message: string) {
    super(message);
    this.name = "ApiClientError";
    this.status = status;
    this.code = code;
  }

  get isUnauthenticated(): boolean {
    return this.status === 401;
  }

  get isForbidden(): boolean {
    return this.status === 403;
  }

  get isPermissionDenied(): boolean {
    return this.status === 401 || this.status === 403;
  }
}

export interface SessionConfig {
  baseUrl: string;
  boundaryId: string;
  bearerToken: string;
}

function validateBaseUrl(raw: string): string {
  const trimmed = raw.trim().replace(/\/+$/, "");
  if (trimmed.length === 0) return "";
  const parsed = new URL(trimmed);
  const host = parsed.hostname;
  const isLoopback = host === "127.0.0.1" || host === "localhost" || host === "[::1]" || host === "::1";
  if (parsed.protocol !== "https:" && !(parsed.protocol === "http:" && isLoopback)) {
    throw new Error("Server URL must use https:// (or http:// on loopback for local development).");
  }
  if (parsed.username || parsed.password) {
    throw new Error("Server URL must not embed credentials.");
  }
  return trimmed;
}

async function getJson<T>(session: SessionConfig, path: string, signal?: AbortSignal): Promise<T> {
  const base = validateBaseUrl(session.baseUrl);
  const headers: Record<string, string> = { Accept: "application/json" };
  if (session.bearerToken.trim().length > 0) {
    headers["Authorization"] = `Bearer ${session.bearerToken.trim()}`;
  }
  const res = await fetch(`${base}${path}`, { method: "GET", headers, signal });
  if (!res.ok) {
    let code = `http-${res.status}`;
    let message = res.statusText || "Request failed";
    try {
      const body = (await res.json()) as { code?: string; message?: string };
      if (typeof body.code === "string") code = body.code;
      if (typeof body.message === "string") message = body.message;
    } catch {
      // keep default HTTP status message
    }
    throw new ApiClientError(res.status, code, message);
  }
  return (await res.json()) as T;
}

const bnd = (s: SessionConfig): string => encodeURIComponent(s.boundaryId.trim());

export const api = {
  summary: (s: SessionConfig, signal?: AbortSignal) =>
    getJson<BoundarySummary>(s, `/v1/boundaries/${bnd(s)}/summary`, signal),
  engagements: (s: SessionConfig, signal?: AbortSignal) =>
    getJson<{ items: EngagementItem[] }>(s, `/v1/boundaries/${bnd(s)}/engagements`, signal),
  engagementDetail: (s: SessionConfig, id: string, signal?: AbortSignal) =>
    getJson<EngagementItem>(s, `/v1/boundaries/${bnd(s)}/engagements/${encodeURIComponent(id)}`, signal),
  projects: (s: SessionConfig, signal?: AbortSignal) =>
    getJson<{ items: ProjectItem[] }>(s, `/v1/boundaries/${bnd(s)}/projects`, signal),
  projectSnapshots: (s: SessionConfig, id: string, signal?: AbortSignal) =>
    getJson<{ items: SnapshotItem[] }>(
      s,
      `/v1/boundaries/${bnd(s)}/projects/${encodeURIComponent(id)}/snapshots`,
      signal,
    ),
  projectMeasures: (s: SessionConfig, id: string, snapshotId?: string, signal?: AbortSignal) => {
    const q = snapshotId ? `?snapshot=${encodeURIComponent(snapshotId)}` : "";
    return getJson<{ snapshot: string | null; items: MeasureItem[] }>(
      s,
      `/v1/boundaries/${bnd(s)}/projects/${encodeURIComponent(id)}/measures${q}`,
      signal,
    );
  },
  findings: (
    s: SessionConfig,
    params: {
      engagement?: string;
      status?: string;
      remediation_status?: string;
      sort?: string;
      cursor?: string;
      limit?: number;
    },
    signal?: AbortSignal,
  ) => {
    const sp = new URLSearchParams();
    if (params.engagement) sp.set("engagement", params.engagement);
    if (params.status) sp.set("status", params.status);
    if (params.remediation_status) sp.set("remediation_status", params.remediation_status);
    if (params.sort) sp.set("sort", params.sort);
    if (params.cursor) sp.set("cursor", params.cursor);
    if (params.limit) sp.set("limit", String(params.limit));
    const qs = sp.toString();
    return getJson<{ items: FindingItem[]; next_cursor: string | null }>(
      s,
      `/v1/boundaries/${bnd(s)}/findings${qs ? `?${qs}` : ""}`,
      signal,
    );
  },
  findingDetail: (s: SessionConfig, id: string, signal?: AbortSignal) =>
    getJson<FindingDetail>(s, `/v1/boundaries/${bnd(s)}/findings/${encodeURIComponent(id)}`, signal),
  reachability: (s: SessionConfig, id: string, signal?: AbortSignal) =>
    getJson<{ finding: string; verdicts: ReachabilityVerdict[] }>(
      s,
      `/v1/boundaries/${bnd(s)}/findings/${encodeURIComponent(id)}/reachability`,
      signal,
    ),
  reviewQueue: (s: SessionConfig, signal?: AbortSignal) =>
    getJson<{ items: FindingItem[] }>(s, `/v1/boundaries/${bnd(s)}/review-queue`, signal),
  evidenceStatus: (s: SessionConfig, engagementId: string, signal?: AbortSignal) =>
    getJson<ChainStatus>(
      s,
      `/v1/boundaries/${bnd(s)}/evidence/${encodeURIComponent(engagementId)}/status`,
      signal,
    ),
  auditStatus: (s: SessionConfig, signal?: AbortSignal) =>
    getJson<ChainStatus>(s, `/v1/boundaries/${bnd(s)}/audit/status`, signal),
  sla: (s: SessionConfig, signal?: AbortSignal) =>
    getJson<{ items: SlaItem[]; risk_acceptances: RiskAcceptanceItem[] }>(
      s,
      `/v1/boundaries/${bnd(s)}/sla`,
      signal,
    ),
  syncStatus: (s: SessionConfig, signal?: AbortSignal) =>
    getJson<SyncStatus>(s, `/v1/boundaries/${bnd(s)}/sync/status`, signal),
  reports: (s: SessionConfig, signal?: AbortSignal) =>
    getJson<{ items: ReportItem[] }>(s, `/v1/boundaries/${bnd(s)}/reports`, signal),
  claims: (s: SessionConfig, signal?: AbortSignal) =>
    getJson<{ items: ClaimItem[] }>(s, `/v1/boundaries/${bnd(s)}/claims`, signal),
  incidents: (s: SessionConfig, engagementId: string, signal?: AbortSignal) =>
    getJson<IncidentsResponse>(
      s,
      `/v1/boundaries/${bnd(s)}/incidents?engagement_id=${encodeURIComponent(engagementId)}`,
      signal,
    ),
  incidentEvents: (s: SessionConfig, incidentId: string, signal?: AbortSignal) =>
    getJson<{ items: IncidentEventItem[] }>(
      s,
      `/v1/boundaries/${bnd(s)}/incidents/${encodeURIComponent(incidentId)}/events`,
      signal,
    ),
  fleetAgents: (s: SessionConfig, signal?: AbortSignal) =>
    getJson<{ items: AgentItem[] }>(s, `/v1/boundaries/${bnd(s)}/fleet/agents`, signal),
  fleetRollouts: (s: SessionConfig, signal?: AbortSignal) =>
    getJson<{ items: RolloutPlanItem[] }>(s, `/v1/boundaries/${bnd(s)}/fleet/rollouts`, signal),
};
