export interface BoundarySummary {
  boundary: string;
  engagements: number;
  total_findings: number;
  review_queue: number;
  findings_by_status: Record<string, number>;
  findings_by_remediation: Record<string, number>;
  active_legal_holds: number;
  sync_head: { seq: number; hash: string } | null;
}

export interface ScanRunItem {
  id: string;
  ordinal: number;
  target: string;
  status: string;
  admitted_at: string;
  finished_at: string | null;
  coverage_status: string | null;
}

export interface EngagementItem {
  id: string;
  slug: string;
  status: string;
  version: number;
  policy_sha256: string;
  created_at: string;
  archived_at: string | null;
  scan_runs?: ScanRunItem[];
}

export interface ProjectItem {
  id: string;
  slug: string;
  display_name: string;
  repo_url: string | null;
  default_branch: string;
  created_at: string;
  archived_at: string | null;
}

export interface SnapshotItem {
  id: string;
  project: string;
  branch: string;
  commit_sha: string;
  kind: string;
  rating: string;
  sbom_quality_score: number;
  coverage_status: string;
  summary_jcs: string;
  created_at: string;
}

export interface MeasureItem {
  snapshot: string;
  metric_key: string;
  metric_value: number;
  rating: string | null;
}

export interface FindingItem {
  id: string;
  engagement: string;
  dedup_key: string;
  kind: string;
  class: string;
  status: string;
  remediation_status: string;
  reopen_count: number;
  assignee: string | null;
  proposed_by: string | null;
  proposed_by_machine: boolean;
  confirmed_by: string | null;
  confirmed_confidence_bps: number | null;
  priority_score: number;
  publishable: boolean;
  first_seen_run: string;
  last_seen_run: string;
  version: number;
  updated_at: string | null;
}

export interface FindingHistoryItem {
  seq: number;
  version: number;
  actor: string;
  event_kind: string;
  from_status: string | null;
  to_status: string | null;
  detail_jcs: string;
  at: string;
}

export interface FindingCommentItem {
  id: string;
  author: string;
  body: string;
  created_at: string;
}

export interface FindingRetestItem {
  id: string;
  actor: string;
  outcome: string;
  confidence_bps: number | null;
  evidence_seq: number | null;
  note: string | null;
  recorded_at: string;
}

export interface FindingDetail {
  finding: FindingItem;
  history: FindingHistoryItem[];
  comments: FindingCommentItem[];
  retests: FindingRetestItem[];
  assignments: { seq: number; assignee: string | null; assigned_by: string; assigned_at: string }[];
}

export interface ReachabilityVerdict {
  id: string;
  finding: string;
  purl: string;
  status: string;
  undecided_reason: string | null;
  evidence_sha256: string | null;
  cache_key_sha256: string;
  supersedes_id: string | null;
  withdrawn_reason: string | null;
  recorded_by: string;
  recorded_at: string;
}

export interface ChainStatus {
  intact: boolean;
  checked: number;
  purged?: number;
  head: { seq: number; link_hash: string } | null;
  broken: { seq: number; kind: string } | null;
}

export interface SlaItem {
  finding: string;
  score: number;
  tier: string;
  anchor_detected_at: string;
  deadline_at: string;
  overridden_by: string | null;
  override_reason: string | null;
  updated_at: string;
}

export interface RiskAcceptanceItem {
  id: string;
  finding: string;
  owner: string;
  reason: string;
  compensating_control: string;
  accepted_at: string;
  expires_at: string;
  expired_at: string | null;
}

export interface SyncStatus {
  boundary: string;
  head: { seq: number; event_hash: string } | null;
}

export interface ReportItem {
  id: string;
  engagement: string;
  format: string;
  locale: string;
  tz_offset: string;
  content_sha256: string;
  finding_count: number;
  exhibit_count: number;
  rendered_by: string;
  rendered_at: string;
}

export interface ClaimItem {
  id: string;
  engagement: string;
  kind: string;
  claim_class: string;
  payload_jcs: string;
  proposer: string;
  proposer_is_machine: boolean;
  status: string;
  created_at: string;
  verdicts: {
    seq: number;
    verifier: string;
    decision: string;
    confidence_bps: number;
    applied_threshold_bps: number;
    rationale: string;
    decided_at: string;
  }[];
}

export interface AgentItem {
  id: string;
  agent_group: string;
  version: string;
  status: string;
  healthy: boolean;
}

export interface RolloutPlanItem {
  id: string;
  target_version: string;
  version_floor: string;
  state: string;
  halt_reason: string | null;
}

export interface IncidentItem {
  id: string;
  correlation_key: string;
  state: string;
  disposition: string;
  risk: string;
  detection_count: number;
  reopen_count: number;
}

export interface IncidentEventItem {
  seq: number;
  event_kind: string;
  from_state: string | null;
  to_state: string;
  occurred_at: string;
}

export interface IncidentsResponse {
  items: IncidentItem[];
  dlq_count: number;
}
