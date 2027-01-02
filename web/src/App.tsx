import { type FormEvent, useCallback, useEffect, useRef, useState } from "react";
import { ApiClientError, type SessionConfig, api } from "./api";
import type {
  AgentItem,
  BoundarySummary,
  ChainStatus,
  ClaimItem,
  EngagementItem,
  FindingDetail,
  FindingItem,
  IncidentEventItem,
  IncidentItem,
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

type ViewId =
  | "dashboard"
  | "engagements"
  | "projects"
  | "findings"
  | "review-queue"
  | "custody"
  | "sla"
  | "claims"
  | "incidents"
  | "fleet"
  | "reports";

const NAV_ITEMS: { id: ViewId; label: string }[] = [
  { id: "dashboard", label: "Dashboard" },
  { id: "engagements", label: "Engagements" },
  { id: "projects", label: "Projects" },
  { id: "findings", label: "Findings" },
  { id: "review-queue", label: "Review Queue" },
  { id: "custody", label: "Custody & Sync" },
  { id: "sla", label: "SLA & Deadlines" },
  { id: "claims", label: "Claims" },
  { id: "incidents", label: "Incidents" },
  { id: "fleet", label: "Fleet" },
  { id: "reports", label: "Reports" },
];

type LoadState<T> =
  | { kind: "idle" }
  | { kind: "loading" }
  | { kind: "unauthenticated"; code: string; message: string }
  | { kind: "denied"; code: string; message: string }
  | { kind: "error"; message: string }
  | { kind: "ready"; data: T };

function isAbortError(err: unknown): boolean {
  return err instanceof DOMException && err.name === "AbortError";
}

function mapError(err: unknown): Extract<LoadState<never>, { kind: "unauthenticated" | "denied" | "error" }> {
  if (err instanceof ApiClientError) {
    if (err.isUnauthenticated) {
      return { kind: "unauthenticated", code: err.code, message: err.message };
    }
    if (err.isForbidden) {
      return { kind: "denied", code: err.code, message: err.message };
    }
  }
  if (err instanceof Error) {
    return { kind: "error", message: err.message };
  }
  return { kind: "error", message: "Unexpected error" };
}

function StatusBox<T>({
  state,
  emptyCheck,
  emptyText,
  children,
}: {
  state: LoadState<T>;
  emptyCheck?: (d: T) => boolean;
  emptyText?: string;
  children: (d: T) => React.ReactNode;
}) {
  if (state.kind === "idle") {
    return (
      <div className="state-box" role="status">
        Enter a Boundary ID and connect to view live records from <code className="mono">corro-server</code>.
      </div>
    );
  }
  if (state.kind === "loading") {
    return (
      <div className="state-box" role="status" aria-live="polite">
        Loading live data…
      </div>
    );
  }
  if (state.kind === "unauthenticated") {
    return (
      <div className="state-box state-danger" role="alert">
        <strong>Authentication required ({state.code})</strong>
        <p>{state.message} — verify your OIDC bearer token has not expired.</p>
      </div>
    );
  }
  if (state.kind === "denied") {
    return (
      <div className="state-box state-danger" role="alert">
        <strong>Permission denied ({state.code})</strong>
        <p>{state.message}</p>
      </div>
    );
  }
  if (state.kind === "error") {
    return (
      <div className="state-box state-danger" role="alert">
        <strong>Request failed</strong>
        <p>{state.message}</p>
      </div>
    );
  }
  if (emptyCheck && emptyCheck(state.data)) {
    return (
      <div className="state-box" role="status">
        {emptyText ?? "No records found."}
      </div>
    );
  }
  return <>{children(state.data)}</>;
}

function ChainCard({ title, state }: { title: string; state: LoadState<ChainStatus> }) {
  return (
    <section className="card" aria-label={title}>
      <h2>{title}</h2>
      <StatusBox state={state}>
        {(chain) => (
          <div className="stack-sm">
            <p>
              <span className={`pill ${chain.intact ? "pill-ok" : "pill-danger"}`}>
                {chain.intact ? "[OK] intact" : "[FAIL] BROKEN"}
              </span>{" "}
              checked={chain.checked} purged={chain.purged ?? 0}
            </p>
            <p className="mono">
              {chain.head
                ? `head seq=${chain.head.seq} hash=${chain.head.link_hash}`
                : "head: empty"}
            </p>
            {chain.broken && (
              <p className="mono text-danger" role="alert">
                CRITICAL: broken at seq={chain.broken.seq} ({chain.broken.kind})
              </p>
            )}
          </div>
        )}
      </StatusBox>
    </section>
  );
}

export default function App() {
  const [view, setView] = useState<ViewId>("dashboard");
  const [draftBaseUrl, setDraftBaseUrl] = useState("");
  const [draftBoundary, setDraftBoundary] = useState("");
  const [draftToken, setDraftToken] = useState("");
  const [session, setSession] = useState<SessionConfig | null>(null);
  const [connectError, setConnectError] = useState<string | null>(null);

  const [summary, setSummary] = useState<LoadState<BoundarySummary>>({ kind: "idle" });
  const [engagements, setEngagements] = useState<LoadState<EngagementItem[]>>({ kind: "idle" });
  const [selectedEng, setSelectedEng] = useState<EngagementItem | null>(null);
  const [projects, setProjects] = useState<LoadState<ProjectItem[]>>({ kind: "idle" });
  const [selectedProjectId, setSelectedProjectId] = useState<string | null>(null);
  const [snapshots, setSnapshots] = useState<SnapshotItem[]>([]);
  const [measures, setMeasures] = useState<MeasureItem[]>([]);

  const [findings, setFindings] = useState<LoadState<FindingItem[]>>({ kind: "idle" });
  const [nextCursor, setNextCursor] = useState<string | null>(null);
  const [cursorStack, setCursorStack] = useState<string[]>([]);
  const [filterStatus, setFilterStatus] = useState("");
  const [filterSort, setFilterSort] = useState("priority");
  const [selectedFinding, setSelectedFinding] = useState<LoadState<FindingDetail>>({ kind: "idle" });
  const [reachability, setReachability] = useState<ReachabilityVerdict[]>([]);

  const [reviewQueue, setReviewQueue] = useState<LoadState<FindingItem[]>>({ kind: "idle" });
  const [auditState, setAuditState] = useState<LoadState<ChainStatus>>({ kind: "idle" });
  const [syncState, setSyncState] = useState<LoadState<SyncStatus>>({ kind: "idle" });
  const [evidenceState, setEvidenceState] = useState<LoadState<ChainStatus>>({ kind: "idle" });
  const [slaState, setSlaState] = useState<LoadState<{ items: SlaItem[]; risk_acceptances: RiskAcceptanceItem[] }>>({
    kind: "idle",
  });
  const [claimsState, setClaimsState] = useState<LoadState<ClaimItem[]>>({ kind: "idle" });
  const [reportsState, setReportsState] = useState<LoadState<ReportItem[]>>({ kind: "idle" });

  const [incidentEngId, setIncidentEngId] = useState("");
  const [incidentsState, setIncidentsState] = useState<LoadState<IncidentsResponse>>({ kind: "idle" });
  const [selectedIncident, setSelectedIncident] = useState<IncidentItem | null>(null);
  const [incidentEvents, setIncidentEvents] = useState<LoadState<IncidentEventItem[]>>({ kind: "idle" });

  const [agentsState, setAgentsState] = useState<LoadState<AgentItem[]>>({ kind: "idle" });
  const [rolloutsState, setRolloutsState] = useState<LoadState<RolloutPlanItem[]>>({ kind: "idle" });

  const detailAbortRef = useRef<AbortController | null>(null);

  const resetAllData = useCallback(() => {
    detailAbortRef.current?.abort();
    setSummary({ kind: "idle" });
    setEngagements({ kind: "idle" });
    setSelectedEng(null);
    setProjects({ kind: "idle" });
    setSelectedProjectId(null);
    setSnapshots([]);
    setMeasures([]);
    setFindings({ kind: "idle" });
    setNextCursor(null);
    setCursorStack([]);
    setSelectedFinding({ kind: "idle" });
    setReachability([]);
    setReviewQueue({ kind: "idle" });
    setAuditState({ kind: "idle" });
    setSyncState({ kind: "idle" });
    setEvidenceState({ kind: "idle" });
    setSlaState({ kind: "idle" });
    setClaimsState({ kind: "idle" });
    setReportsState({ kind: "idle" });
    setIncidentEngId("");
    setIncidentsState({ kind: "idle" });
    setSelectedIncident(null);
    setIncidentEvents({ kind: "idle" });
    setAgentsState({ kind: "idle" });
    setRolloutsState({ kind: "idle" });
  }, []);

  useEffect(() => {
    function onKeyDown(e: KeyboardEvent) {
      if (e.key === "Escape") {
        setSelectedFinding({ kind: "idle" });
        setReachability([]);
        setSelectedEng(null);
        setSelectedProjectId(null);
        setSelectedIncident(null);
        setIncidentEvents({ kind: "idle" });
      }
    }
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, []);

  const loadView = useCallback(
    async (
      s: SessionConfig,
      activeView: ViewId,
      signal: AbortSignal,
      opts?: { cursor?: string; status?: string; sort?: string; engagementId?: string },
    ) => {
      try {
        if (activeView === "dashboard") {
          setSummary({ kind: "loading" });
          const data = await api.summary(s, signal);
          if (!signal.aborted) setSummary({ kind: "ready", data });
        } else if (activeView === "engagements") {
          setEngagements({ kind: "loading" });
          const data = await api.engagements(s, signal);
          if (!signal.aborted) {
            setEngagements({ kind: "ready", data: data.items });
            setSelectedEng(null);
          }
        } else if (activeView === "projects") {
          setProjects({ kind: "loading" });
          const data = await api.projects(s, signal);
          if (!signal.aborted) {
            setProjects({ kind: "ready", data: data.items });
            setSelectedProjectId(null);
            setSnapshots([]);
            setMeasures([]);
          }
        } else if (activeView === "findings") {
          setFindings({ kind: "loading" });
          const data = await api.findings(
            s,
            {
              status: opts?.status || undefined,
              sort: opts?.sort ?? filterSort,
              cursor: opts?.cursor,
              limit: 25,
            },
            signal,
          );
          if (!signal.aborted) {
            setFindings({ kind: "ready", data: data.items });
            setNextCursor(data.next_cursor);
          }
        } else if (activeView === "review-queue") {
          setReviewQueue({ kind: "loading" });
          const data = await api.reviewQueue(s, signal);
          if (!signal.aborted) setReviewQueue({ kind: "ready", data: data.items });
        } else if (activeView === "custody") {
          setAuditState({ kind: "loading" });
          setSyncState({ kind: "loading" });
          setEngagements({ kind: "loading" });
          setEvidenceState({ kind: "loading" });
          const [auditRes, syncRes, engRes] = await Promise.allSettled([
            api.auditStatus(s, signal),
            api.syncStatus(s, signal),
            api.engagements(s, signal),
          ]);
          if (signal.aborted) return;
          if (auditRes.status === "fulfilled") setAuditState({ kind: "ready", data: auditRes.value });
          else if (!isAbortError(auditRes.reason)) setAuditState(mapError(auditRes.reason));

          if (syncRes.status === "fulfilled") setSyncState({ kind: "ready", data: syncRes.value });
          else if (!isAbortError(syncRes.reason)) setSyncState(mapError(syncRes.reason));

          if (engRes.status === "fulfilled") {
            setEngagements({ kind: "ready", data: engRes.value.items });
            const first = engRes.value.items[0];
            if (first) {
              try {
                const ev = await api.evidenceStatus(s, first.id, signal);
                if (!signal.aborted) setEvidenceState({ kind: "ready", data: ev });
              } catch (err) {
                if (!signal.aborted && !isAbortError(err)) setEvidenceState(mapError(err));
              }
            } else {
              setEvidenceState({ kind: "idle" });
            }
          } else if (!isAbortError(engRes.reason)) {
            const mapped = mapError(engRes.reason);
            setEngagements(mapped);
            setEvidenceState(mapped);
          }
        } else if (activeView === "sla") {
          setSlaState({ kind: "loading" });
          const data = await api.sla(s, signal);
          if (!signal.aborted) setSlaState({ kind: "ready", data });
        } else if (activeView === "claims") {
          setClaimsState({ kind: "loading" });
          const data = await api.claims(s, signal);
          if (!signal.aborted) setClaimsState({ kind: "ready", data: data.items });
        } else if (activeView === "incidents") {
          setEngagements({ kind: "loading" });
          setIncidentsState({ kind: "loading" });
          setSelectedIncident(null);
          setIncidentEvents({ kind: "idle" });
          const engData = await api.engagements(s, signal);
          if (signal.aborted) return;
          setEngagements({ kind: "ready", data: engData.items });
          const targetEng = opts?.engagementId || engData.items[0]?.id || "";
          setIncidentEngId(targetEng);
          if (!targetEng) {
            setIncidentsState({ kind: "ready", data: { items: [], dlq_count: 0 } });
            return;
          }
          const incData = await api.incidents(s, targetEng, signal);
          if (!signal.aborted) setIncidentsState({ kind: "ready", data: incData });
        } else if (activeView === "fleet") {
          setAgentsState({ kind: "loading" });
          setRolloutsState({ kind: "loading" });
          const [agentsRes, rolloutsRes] = await Promise.allSettled([
            api.fleetAgents(s, signal),
            api.fleetRollouts(s, signal),
          ]);
          if (signal.aborted) return;
          if (agentsRes.status === "fulfilled") {
            setAgentsState({ kind: "ready", data: agentsRes.value.items });
          } else if (!isAbortError(agentsRes.reason)) {
            setAgentsState(mapError(agentsRes.reason));
          }
          if (rolloutsRes.status === "fulfilled") {
            setRolloutsState({ kind: "ready", data: rolloutsRes.value.items });
          } else if (!isAbortError(rolloutsRes.reason)) {
            setRolloutsState(mapError(rolloutsRes.reason));
          }
        } else if (activeView === "reports") {
          setReportsState({ kind: "loading" });
          const data = await api.reports(s, signal);
          if (!signal.aborted) setReportsState({ kind: "ready", data: data.items });
        }
      } catch (err) {
        if (signal.aborted || isAbortError(err)) return;
        const mapped = mapError(err);
        if (activeView === "dashboard") setSummary(mapped);
        else if (activeView === "engagements") setEngagements(mapped);
        else if (activeView === "projects") setProjects(mapped);
        else if (activeView === "findings") setFindings(mapped);
        else if (activeView === "review-queue") setReviewQueue(mapped);
        else if (activeView === "sla") setSlaState(mapped);
        else if (activeView === "claims") setClaimsState(mapped);
        else if (activeView === "incidents") setIncidentsState(mapped);
        else if (activeView === "reports") setReportsState(mapped);
      }
    },
    [filterSort],
  );

  useEffect(() => {
    if (!session) return;
    const controller = new AbortController();
    void loadView(session, view, controller.signal, {
      status: filterStatus,
      sort: filterSort,
      engagementId: incidentEngId || undefined,
    });
    return () => controller.abort();
  }, [session, view, filterStatus, filterSort, incidentEngId, loadView]);

  function onConnect(e: FormEvent) {
    e.preventDefault();
    const bnd = draftBoundary.trim();
    if (!bnd) return;
    setConnectError(null);
    const trimmedBase = draftBaseUrl.trim();
    if (trimmedBase.length > 0) {
      try {
        const parsed = new URL(trimmedBase);
        const h = parsed.hostname;
        const loopback = h === "127.0.0.1" || h === "localhost" || h === "[::1]" || h === "::1";
        if (parsed.protocol !== "https:" && !(parsed.protocol === "http:" && loopback)) {
          setConnectError("Server URL must use https:// (or http:// on loopback).");
          return;
        }
        if (parsed.username || parsed.password) {
          setConnectError("Server URL must not embed credentials.");
          return;
        }
      } catch {
        setConnectError("Server URL is invalid.");
        return;
      }
    }
    resetAllData();
    setSession({
      baseUrl: trimmedBase,
      boundaryId: bnd,
      bearerToken: draftToken,
    });
  }

  function onDisconnect() {
    resetAllData();
    setSession(null);
    setDraftToken("");
    setConnectError(null);
  }

  async function openFinding(id: string) {
    if (!session) return;
    detailAbortRef.current?.abort();
    const controller = new AbortController();
    detailAbortRef.current = controller;
    setSelectedFinding({ kind: "loading" });
    setReachability([]);
    try {
      const [detail, rch] = await Promise.all([
        api.findingDetail(session, id, controller.signal),
        api.reachability(session, id, controller.signal),
      ]);
      if (!controller.signal.aborted) {
        setSelectedFinding({ kind: "ready", data: detail });
        setReachability(rch.verdicts);
      }
    } catch (err) {
      if (!controller.signal.aborted && !isAbortError(err)) {
        setSelectedFinding(mapError(err));
      }
    }
  }

  async function openProject(id: string) {
    if (!session) return;
    detailAbortRef.current?.abort();
    const controller = new AbortController();
    detailAbortRef.current = controller;
    setSelectedProjectId(id);
    try {
      const [snaps, meas] = await Promise.all([
        api.projectSnapshots(session, id, controller.signal),
        api.projectMeasures(session, id, undefined, controller.signal),
      ]);
      if (!controller.signal.aborted) {
        setSnapshots(snaps.items);
        setMeasures(meas.items);
      }
    } catch {
      if (!controller.signal.aborted) {
        setSnapshots([]);
        setMeasures([]);
      }
    }
  }

  async function openEngagement(id: string) {
    if (!session) return;
    detailAbortRef.current?.abort();
    const controller = new AbortController();
    detailAbortRef.current = controller;
    try {
      const detail = await api.engagementDetail(session, id, controller.signal);
      if (controller.signal.aborted) return;
      setSelectedEng(detail);
      setEvidenceState({ kind: "loading" });
      const ev = await api.evidenceStatus(session, id, controller.signal);
      if (!controller.signal.aborted) setEvidenceState({ kind: "ready", data: ev });
    } catch (err) {
      if (!controller.signal.aborted && !isAbortError(err)) setEvidenceState(mapError(err));
    }
  }

  async function openIncident(inc: IncidentItem) {
    if (!session) return;
    detailAbortRef.current?.abort();
    const controller = new AbortController();
    detailAbortRef.current = controller;
    setSelectedIncident(inc);
    setIncidentEvents({ kind: "loading" });
    try {
      const ev = await api.incidentEvents(session, inc.id, controller.signal);
      if (!controller.signal.aborted) setIncidentEvents({ kind: "ready", data: ev.items });
    } catch (err) {
      if (!controller.signal.aborted && !isAbortError(err)) setIncidentEvents(mapError(err));
    }
  }

  function paginateFindings(cursor?: string) {
    if (!session) return;
    detailAbortRef.current?.abort();
    const controller = new AbortController();
    detailAbortRef.current = controller;
    void loadView(session, "findings", controller.signal, {
      cursor,
      status: filterStatus,
      sort: filterSort,
    });
  }

  return (
    <div className="shell">
      <a className="skip-link" href="#main-content">
        Skip to main content
      </a>
      <aside className="sidebar" aria-label="Primary navigation">
        <div className="brand">
          <strong>Corroborant</strong>
          <span className="badge-readonly">Read-Only Console</span>
        </div>
        <nav aria-label="Sections" className="nav-list">
          {NAV_ITEMS.map((item) => (
            <button
              key={item.id}
              type="button"
              className="nav-btn"
              aria-current={view === item.id ? "page" : undefined}
              onClick={() => setView(item.id)}
            >
              {item.label}
            </button>
          ))}
        </nav>
      </aside>

      <div className="main-col">
        <header className="topbar">
          <form onSubmit={onConnect} className="controls-row" aria-label="Boundary session">
            <label className="field">
              <span>Server URL (optional)</span>
              <input
                type="url"
                placeholder="same origin"
                value={draftBaseUrl}
                onChange={(e) => setDraftBaseUrl(e.target.value)}
              />
            </label>
            <label className="field">
              <span>Boundary ID</span>
              <input
                type="text"
                required
                placeholder="bnd-…"
                value={draftBoundary}
                onChange={(e) => setDraftBoundary(e.target.value)}
              />
            </label>
            <label className="field">
              <span>OIDC Bearer Token</span>
              <input
                type="password"
                autoComplete="off"
                placeholder="JWT (in memory only)"
                value={draftToken}
                onChange={(e) => setDraftToken(e.target.value)}
              />
            </label>
            <div className="topbar-actions">
              <button type="submit" className="btn btn-primary">
                Connect
              </button>
              {session && (
                <button type="button" className="btn btn-ghost" onClick={onDisconnect}>
                  Disconnect
                </button>
              )}
            </div>
          </form>
          {connectError && (
            <p className="text-danger" role="alert">
              {connectError}
            </p>
          )}
        </header>

        <main id="main-content" className="content" tabIndex={-1}>
          <h1>{NAV_ITEMS.find((n) => n.id === view)?.label}</h1>

          {view === "dashboard" && (
            <StatusBox state={summary}>
              {(d) => (
                <>
                  <div className="grid-cards">
                    <div className="card">
                      <div className="kpi-label">Engagements</div>
                      <div className="kpi-value">{d.engagements}</div>
                    </div>
                    <div className="card">
                      <div className="kpi-label">Total Findings</div>
                      <div className="kpi-value">{d.total_findings}</div>
                    </div>
                    <div className="card">
                      <div className="kpi-label">Review Queue</div>
                      <div className="kpi-value">{d.review_queue}</div>
                    </div>
                    <div className="card">
                      <div className="kpi-label">Active Legal Holds</div>
                      <div className="kpi-value">{d.active_legal_holds}</div>
                    </div>
                  </div>
                  <div className="detail-grid">
                    <section className="card" aria-label="Findings by triage status">
                      <h2>By Triage Status</h2>
                      <ul>
                        {Object.entries(d.findings_by_status).map(([k, v]) => (
                          <li key={k}>
                            <span className="pill">{k}</span>: {v}
                          </li>
                        ))}
                      </ul>
                    </section>
                    <section className="card" aria-label="Findings by remediation status">
                      <h2>By Remediation Status</h2>
                      <ul>
                        {Object.entries(d.findings_by_remediation).map(([k, v]) => (
                          <li key={k}>
                            <span className="pill">{k}</span>: {v}
                          </li>
                        ))}
                      </ul>
                    </section>
                  </div>
                  <section className="card">
                    <h2>Synchronization Head</h2>
                    <p className="mono">
                      {d.sync_head
                        ? `seq=${d.sync_head.seq} hash=${d.sync_head.hash}`
                        : "No synced events recorded."}
                    </p>
                  </section>
                </>
              )}
            </StatusBox>
          )}

          {view === "engagements" && (
            <StatusBox
              state={engagements}
              emptyCheck={(items) => items.length === 0}
              emptyText="No engagements in this boundary."
            >
              {(items) => (
                <>
                  <div className="table-wrap">
                    <table>
                      <thead>
                        <tr>
                          <th scope="col">ID</th>
                          <th scope="col">Slug</th>
                          <th scope="col">Status</th>
                          <th scope="col">Version</th>
                          <th scope="col">Action</th>
                        </tr>
                      </thead>
                      <tbody>
                        {items.map((eng) => (
                          <tr key={eng.id}>
                            <td className="mono">{eng.id}</td>
                            <td>{eng.slug}</td>
                            <td>
                              <span className="pill">{eng.status}</span>
                            </td>
                            <td>v{eng.version}</td>
                            <td>
                              <button type="button" className="btn" onClick={() => void openEngagement(eng.id)}>
                                Inspect
                              </button>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                  {selectedEng && (
                    <section className="card" aria-label="Selected engagement coverage">
                      <div className="detail-header">
                        <h2>{selectedEng.slug} — Scan Runs &amp; Coverage Disclosure</h2>
                        <button type="button" className="btn btn-ghost" onClick={() => setSelectedEng(null)}>
                          Close
                        </button>
                      </div>
                      <div className="table-wrap">
                        <table>
                          <thead>
                            <tr>
                              <th scope="col">Ordinal</th>
                              <th scope="col">Run ID</th>
                              <th scope="col">Target</th>
                              <th scope="col">Status</th>
                              <th scope="col">Coverage</th>
                            </tr>
                          </thead>
                          <tbody>
                            {(selectedEng.scan_runs ?? []).map((r) => (
                              <tr key={r.id}>
                                <td>#{r.ordinal}</td>
                                <td className="mono">{r.id}</td>
                                <td>{r.target}</td>
                                <td>{r.status}</td>
                                <td>
                                  <span
                                    className={`pill ${r.coverage_status === "complete" ? "pill-ok" : "pill-warn"}`}
                                  >
                                    {r.coverage_status === "complete" ? "[OK] complete" : `[WARN] ${r.coverage_status ?? "unknown"}`}
                                  </span>
                                </td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    </section>
                  )}
                </>
              )}
            </StatusBox>
          )}

          {view === "projects" && (
            <StatusBox
              state={projects}
              emptyCheck={(items) => items.length === 0}
              emptyText="No projects registered in this boundary."
            >
              {(items) => (
                <>
                  <div className="table-wrap">
                    <table>
                      <thead>
                        <tr>
                          <th scope="col">ID</th>
                          <th scope="col">Slug</th>
                          <th scope="col">Display Name</th>
                          <th scope="col">Branch</th>
                          <th scope="col">History</th>
                        </tr>
                      </thead>
                      <tbody>
                        {items.map((p) => (
                          <tr key={p.id}>
                            <td className="mono">{p.id}</td>
                            <td>{p.slug}</td>
                            <td>{p.display_name}</td>
                            <td>{p.default_branch}</td>
                            <td>
                              <button type="button" className="btn" onClick={() => void openProject(p.id)}>
                                View Snapshots
                              </button>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                  {selectedProjectId !== null && (
                    <section className="card" aria-label="Project quality history">
                      <div className="detail-header">
                        <h2>Quality History</h2>
                        <button
                          type="button"
                          className="btn btn-ghost"
                          onClick={() => {
                            setSelectedProjectId(null);
                            setSnapshots([]);
                            setMeasures([]);
                          }}
                        >
                          Close
                        </button>
                      </div>
                      {snapshots.length === 0 ? (
                        <p className="state-box" role="status">
                          No snapshots recorded yet.
                        </p>
                      ) : (
                        <div className="table-wrap">
                          <table>
                            <thead>
                              <tr>
                                <th scope="col">Branch</th>
                                <th scope="col">Commit</th>
                                <th scope="col">Kind</th>
                                <th scope="col">Rating</th>
                                <th scope="col">SBOM Quality (Info)</th>
                                <th scope="col">Coverage</th>
                              </tr>
                            </thead>
                            <tbody>
                              {snapshots.map((s) => (
                                <tr key={s.id}>
                                  <td>{s.branch}</td>
                                  <td className="mono">{s.commit_sha}</td>
                                  <td>{s.kind}</td>
                                  <td>{s.rating}</td>
                                  <td>{s.sbom_quality_score}/100</td>
                                  <td>{s.coverage_status}</td>
                                </tr>
                              ))}
                            </tbody>
                          </table>
                        </div>
                      )}
                      {measures.length > 0 && (
                        <>
                          <h3>Latest Quality Measures</h3>
                          <ul>
                            {measures.map((m) => (
                              <li key={`${m.snapshot}-${m.metric_key}`} className="mono">
                                {m.metric_key}: {m.metric_value}
                              </li>
                            ))}
                          </ul>
                        </>
                      )}
                    </section>
                  )}
                </>
              )}
            </StatusBox>
          )}

          {view === "findings" && (
            <>
              <div className="controls-row">
                <label className="field">
                  <span>Filter Status</span>
                  <select
                    value={filterStatus}
                    onChange={(e) => {
                      setCursorStack([]);
                      setFilterStatus(e.target.value);
                    }}
                  >
                    <option value="">All</option>
                    <option value="new">new</option>
                    <option value="triaging">triaging</option>
                    <option value="confirmed">confirmed</option>
                    <option value="remediated">remediated</option>
                    <option value="accepted-not-a-problem">accepted-not-a-problem</option>
                    <option value="not-reproduced">not-reproduced</option>
                    <option value="reopened">reopened</option>
                  </select>
                </label>
                <label className="field">
                  <span>Sort</span>
                  <select
                    value={filterSort}
                    onChange={(e) => {
                      setCursorStack([]);
                      setFilterSort(e.target.value);
                    }}
                  >
                    <option value="priority">Priority</option>
                    <option value="status">Status</option>
                    <option value="id">ID</option>
                  </select>
                </label>
              </div>
              <StatusBox
                state={findings}
                emptyCheck={(items) => items.length === 0}
                emptyText="No findings match the current filter."
              >
                {(items) => (
                  <>
                    <div className="table-wrap">
                      <table>
                        <thead>
                          <tr>
                            <th scope="col">ID</th>
                            <th scope="col">Kind</th>
                            <th scope="col">Status</th>
                            <th scope="col">Remediation</th>
                            <th scope="col">Priority</th>
                            <th scope="col">Publishable</th>
                            <th scope="col">Details</th>
                          </tr>
                        </thead>
                        <tbody>
                          {items.map((f) => (
                            <tr key={f.id}>
                              <td className="mono">{f.id}</td>
                              <td>{f.kind}</td>
                              <td>
                                <span className="pill">{f.status}</span>
                              </td>
                              <td>{f.remediation_status}</td>
                              <td>{f.priority_score}</td>
                              <td>{f.publishable ? "[YES] yes" : "[NO] no"}</td>
                              <td>
                                <button type="button" className="btn" onClick={() => void openFinding(f.id)}>
                                  Inspect
                                </button>
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                    <div className="controls-row">
                      <button
                        type="button"
                        className="btn"
                        disabled={cursorStack.length === 0 || !session}
                        onClick={() => {
                          const copy = [...cursorStack];
                          copy.pop();
                          const prev = copy[copy.length - 1];
                          setCursorStack(copy);
                          paginateFindings(prev);
                        }}
                      >
                        Previous
                      </button>
                      <button
                        type="button"
                        className="btn"
                        disabled={!nextCursor || !session}
                        onClick={() => {
                          if (!nextCursor) return;
                          setCursorStack([...cursorStack, nextCursor]);
                          paginateFindings(nextCursor);
                        }}
                      >
                        Next Page
                      </button>
                    </div>
                  </>
                )}
              </StatusBox>

              {selectedFinding.kind !== "idle" && (
                <section className="card" aria-label="Finding detail">
                  <div className="detail-header">
                    <h2>Finding Detail</h2>
                    <button
                      type="button"
                      className="btn btn-ghost"
                      onClick={() => {
                        setSelectedFinding({ kind: "idle" });
                        setReachability([]);
                      }}
                    >
                      Close
                    </button>
                  </div>
                  <StatusBox state={selectedFinding}>
                    {(detail) => (
                      <div className="detail-grid">
                        <div>
                          <p className="mono">{detail.finding.id}</p>
                          <p>
                            Key: <code className="mono">{detail.finding.dedup_key}</code>
                          </p>
                          <p>
                            Status: <strong>{detail.finding.status}</strong> / Remediation:{" "}
                            <strong>{detail.finding.remediation_status}</strong> / Reopens:{" "}
                            <strong>{detail.finding.reopen_count}</strong>
                          </p>
                          <h3>Reachability Explanation</h3>
                          {reachability.length === 0 ? (
                            <p>No reachability verdict recorded (treated as unknown).</p>
                          ) : (
                            <ul>
                              {reachability.map((v) => (
                                <li key={v.id} className="mono">
                                  {v.status} ({v.undecided_reason ?? "decided"}) — {v.purl}
                                </li>
                              ))}
                            </ul>
                          )}
                          <h3>Retests</h3>
                          {detail.retests.length === 0 ? (
                            <p>No retests recorded.</p>
                          ) : (
                            <ul>
                              {detail.retests.map((rt) => (
                                <li key={rt.id} className="mono">
                                  {rt.outcome} by {rt.actor} ({rt.recorded_at})
                                  {rt.confidence_bps !== null ? ` [${rt.confidence_bps} bps]` : ""}
                                  {rt.note ? ` — ${rt.note}` : ""}
                                </li>
                              ))}
                            </ul>
                          )}
                        </div>
                        <div>
                          <h3>Triage History</h3>
                          <ul>
                            {detail.history.map((h) => (
                              <li key={h.seq} className="mono">
                                #{h.seq} v{h.version} {h.event_kind} ({h.from_status ?? "-"} → {h.to_status ?? "-"})
                              </li>
                            ))}
                          </ul>
                          <h3>Assignments</h3>
                          {detail.assignments.length === 0 ? (
                            <p>No assignment changes recorded.</p>
                          ) : (
                            <ul>
                              {detail.assignments.map((a) => (
                                <li key={a.seq} className="mono">
                                  #{a.seq} {a.assignee ?? "unassigned"} (by {a.assigned_by} at {a.assigned_at})
                                </li>
                              ))}
                            </ul>
                          )}
                          <h3>Comments</h3>
                          {detail.comments.length === 0 ? (
                            <p>No comments.</p>
                          ) : (
                            <ul>
                              {detail.comments.map((c) => (
                                <li key={c.id}>
                                  {c.author}: {c.body}
                                </li>
                              ))}
                            </ul>
                          )}
                        </div>
                      </div>
                    )}
                  </StatusBox>
                </section>
              )}
            </>
          )}

          {view === "review-queue" && (
            <StatusBox
              state={reviewQueue}
              emptyCheck={(items) => items.length === 0}
              emptyText="Review queue is empty."
            >
              {(items) => (
                <div className="table-wrap">
                  <table>
                    <thead>
                      <tr>
                        <th scope="col">ID</th>
                        <th scope="col">Kind</th>
                        <th scope="col">Status</th>
                        <th scope="col">Priority</th>
                        <th scope="col">Machine Proposed</th>
                      </tr>
                    </thead>
                    <tbody>
                      {items.map((f) => (
                        <tr key={f.id}>
                          <td className="mono">{f.id}</td>
                          <td>{f.kind}</td>
                          <td>{f.status}</td>
                          <td>{f.priority_score}</td>
                          <td>{f.proposed_by_machine ? "yes" : "no"}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </StatusBox>
          )}

          {view === "custody" && (
            <div className="detail-grid">
              <ChainCard title="Audit Chain" state={auditState} />
              <ChainCard title="Evidence Chain" state={evidenceState} />
              <section className="card" aria-label="Sync status">
                <h2>Sync Status</h2>
                <StatusBox state={syncState}>
                  {(s) => (
                    <p className="mono">
                      {s.head ? `seq=${s.head.seq} event_hash=${s.head.event_hash}` : "no events synced"}
                    </p>
                  )}
                </StatusBox>
              </section>
            </div>
          )}

          {view === "sla" && (
            <StatusBox
              state={slaState}
              emptyCheck={(d) => d.items.length === 0 && d.risk_acceptances.length === 0}
              emptyText="No SLA states or risk acceptances recorded."
            >
              {(d) => (
                <>
                  <div className="table-wrap">
                    <table>
                      <thead>
                        <tr>
                          <th scope="col">Finding</th>
                          <th scope="col">Score</th>
                          <th scope="col">Tier</th>
                          <th scope="col">Anchored</th>
                          <th scope="col">Deadline</th>
                        </tr>
                      </thead>
                      <tbody>
                        {d.items.map((s) => (
                          <tr key={s.finding}>
                            <td className="mono">{s.finding}</td>
                            <td>{s.score}</td>
                            <td>
                              <span className="pill">{s.tier}</span>
                            </td>
                            <td className="mono">{s.anchor_detected_at}</td>
                            <td className="mono">{s.deadline_at}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                  {d.risk_acceptances.length > 0 && (
                    <section className="card">
                      <h2>Risk Acceptances</h2>
                      <ul>
                        {d.risk_acceptances.map((r) => (
                          <li key={r.id} className="mono">
                            {r.finding} — owner={r.owner} expires={r.expires_at}{" "}
                            {r.expired_at ? "(expired)" : "(active)"}
                          </li>
                        ))}
                      </ul>
                    </section>
                  )}
                </>
              )}
            </StatusBox>
          )}

          {view === "claims" && (
            <StatusBox
              state={claimsState}
              emptyCheck={(items) => items.length === 0}
              emptyText="No analytical claims recorded."
            >
              {(items) => (
                <div className="table-wrap">
                  <table>
                    <thead>
                      <tr>
                        <th scope="col">ID</th>
                        <th scope="col">Kind</th>
                        <th scope="col">Class</th>
                        <th scope="col">Status</th>
                        <th scope="col">Machine Proposed</th>
                        <th scope="col">Verdicts</th>
                      </tr>
                    </thead>
                    <tbody>
                      {items.map((c) => (
                        <tr key={c.id}>
                          <td className="mono">{c.id}</td>
                          <td>{c.kind}</td>
                          <td>{c.claim_class}</td>
                          <td>
                            <span className="pill">{c.status}</span>
                          </td>
                          <td>{c.proposer_is_machine ? "yes" : "no"}</td>
                          <td>
                            {c.verdicts.length === 0 ? (
                              "0"
                            ) : (
                              <ul className="verdict-list">
                                {c.verdicts.map((v) => (
                                  <li key={v.seq} className="mono">
                                    #{v.seq} {v.decision} ({v.confidence_bps}/{v.applied_threshold_bps} bps) by{" "}
                                    {v.verifier} — {v.rationale}
                                  </li>
                                ))}
                              </ul>
                            )}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </StatusBox>
          )}

          {view === "incidents" && (
            <>
              {engagements.kind === "ready" && engagements.data.length > 0 && (
                <div className="controls-row">
                  <label className="field">
                    <span>Engagement</span>
                    <select
                      value={incidentEngId}
                      onChange={(e) => {
                        setIncidentEngId(e.target.value);
                      }}
                    >
                      {engagements.data.map((eng) => (
                        <option key={eng.id} value={eng.id}>
                          {eng.slug} ({eng.id})
                        </option>
                      ))}
                    </select>
                  </label>
                </div>
              )}
              <StatusBox
                state={incidentsState}
                emptyCheck={(d) => d.items.length === 0 && d.dlq_count === 0}
                emptyText="No incidents or quarantined detections recorded for this engagement."
              >
                {(d) => (
                  <>
                    <div className="grid-cards">
                      <div className="card">
                        <div className="kpi-label">Incidents</div>
                        <div className="kpi-value">{d.items.length}</div>
                      </div>
                      <div className="card">
                        <div className="kpi-label">Correlation DLQ</div>
                        <div className="kpi-value">{d.dlq_count}</div>
                      </div>
                    </div>
                    {d.items.length > 0 && (
                      <div className="table-wrap">
                        <table>
                          <thead>
                            <tr>
                              <th scope="col">ID</th>
                              <th scope="col">Correlation Key</th>
                              <th scope="col">State</th>
                              <th scope="col">Risk</th>
                              <th scope="col">Detections</th>
                              <th scope="col">Reopens</th>
                              <th scope="col">Timeline</th>
                            </tr>
                          </thead>
                          <tbody>
                            {d.items.map((inc) => (
                              <tr key={inc.id}>
                                <td className="mono">{inc.id}</td>
                                <td className="mono">{inc.correlation_key}</td>
                                <td>
                                  <span className="pill">{inc.state}</span>
                                </td>
                                <td>{inc.risk}</td>
                                <td>{inc.detection_count}</td>
                                <td>{inc.reopen_count}</td>
                                <td>
                                  <button type="button" className="btn" onClick={() => void openIncident(inc)}>
                                    Events
                                  </button>
                                </td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    )}
                    {selectedIncident && (
                      <section className="card" aria-label="Incident timeline">
                        <div className="detail-header">
                          <h2>Timeline — {selectedIncident.id}</h2>
                          <button
                            type="button"
                            className="btn btn-ghost"
                            onClick={() => {
                              setSelectedIncident(null);
                              setIncidentEvents({ kind: "idle" });
                            }}
                          >
                            Close
                          </button>
                        </div>
                        <StatusBox
                          state={incidentEvents}
                          emptyCheck={(evs) => evs.length === 0}
                          emptyText="No incident transitions recorded."
                        >
                          {(evs) => (
                            <ul>
                              {evs.map((ev) => (
                                <li key={ev.seq} className="mono">
                                  #{ev.seq} {ev.event_kind} ({ev.from_state ?? "-"} → {ev.to_state}) at {ev.occurred_at}
                                </li>
                              ))}
                            </ul>
                          )}
                        </StatusBox>
                      </section>
                    )}
                  </>
                )}
              </StatusBox>
            </>
          )}

          {view === "fleet" && (
            <div className="detail-grid">
              <section className="card" aria-label="Fleet agents">
                <h2>Enrolled Agents</h2>
                <StatusBox
                  state={agentsState}
                  emptyCheck={(items) => items.length === 0}
                  emptyText="No agents enrolled in this boundary."
                >
                  {(items) => (
                    <div className="table-wrap">
                      <table>
                        <thead>
                          <tr>
                            <th scope="col">ID</th>
                            <th scope="col">Group</th>
                            <th scope="col">Version</th>
                            <th scope="col">Status</th>
                            <th scope="col">Health</th>
                          </tr>
                        </thead>
                        <tbody>
                          {items.map((a) => (
                            <tr key={a.id}>
                              <td className="mono">{a.id}</td>
                              <td>{a.agent_group}</td>
                              <td className="mono">{a.version}</td>
                              <td>
                                <span className="pill">{a.status}</span>
                              </td>
                              <td>
                                <span className={`pill ${a.healthy ? "pill-ok" : "pill-danger"}`}>
                                  {a.healthy ? "[OK] healthy" : "[FAIL] unhealthy"}
                                </span>
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  )}
                </StatusBox>
              </section>
              <section className="card" aria-label="Rollout plans">
                <h2>Rollout Plans</h2>
                <StatusBox
                  state={rolloutsState}
                  emptyCheck={(items) => items.length === 0}
                  emptyText="No rollout plans defined."
                >
                  {(items) => (
                    <div className="table-wrap">
                      <table>
                        <thead>
                          <tr>
                            <th scope="col">ID</th>
                            <th scope="col">Target</th>
                            <th scope="col">Floor</th>
                            <th scope="col">State</th>
                            <th scope="col">Reason</th>
                          </tr>
                        </thead>
                        <tbody>
                          {items.map((p) => (
                            <tr key={p.id}>
                              <td className="mono">{p.id}</td>
                              <td className="mono">{p.target_version}</td>
                              <td className="mono">{p.version_floor}</td>
                              <td>
                                <span
                                  className={`pill ${
                                    p.state === "halted"
                                      ? "pill-danger"
                                      : p.state === "promoted"
                                        ? "pill-ok"
                                        : "pill-warn"
                                  }`}
                                >
                                  {p.state}
                                </span>
                              </td>
                              <td>{p.halt_reason ?? "—"}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  )}
                </StatusBox>
              </section>
            </div>
          )}

          {view === "reports" && (
            <StatusBox
              state={reportsState}
              emptyCheck={(items) => items.length === 0}
              emptyText="No rendered reports recorded."
            >
              {(items) => (
                <div className="table-wrap">
                  <table>
                    <thead>
                      <tr>
                        <th scope="col">ID</th>
                        <th scope="col">Format</th>
                        <th scope="col">Locale / TZ</th>
                        <th scope="col">Findings</th>
                        <th scope="col">Exhibits</th>
                        <th scope="col">SHA-256</th>
                      </tr>
                    </thead>
                    <tbody>
                      {items.map((r) => (
                        <tr key={r.id}>
                          <td className="mono">{r.id}</td>
                          <td>{r.format}</td>
                          <td>
                            {r.locale} ({r.tz_offset})
                          </td>
                          <td>{r.finding_count}</td>
                          <td>{r.exhibit_count}</td>
                          <td className="mono">{r.content_sha256}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </StatusBox>
          )}
        </main>
      </div>
    </div>
  );
}
