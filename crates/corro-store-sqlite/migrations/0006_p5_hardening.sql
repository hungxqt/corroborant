-- Forward-only Phase P5 hardening migration (SQLite): hot-path indexes for large-table
-- queries (`audit_link`, `finding_suppression`, `finding_mention`, `correlation_dlq`,
-- `cloud_posture_result`, `sync_run`, `advisory_revision`, `governance_approval`,
-- `incident_projection`, `job`, `licence_finding`, `secret_fingerprint`,
-- `rendered_report`, `campaign_delta`, `campaign_signoff`).
-- Migrations 0001_p0.sql through 0005_p4.sql remain strictly untouched.

CREATE INDEX IF NOT EXISTS idx_audit_link_action_subject
    ON audit_link (boundary_id, action, subject, seq);

CREATE INDEX IF NOT EXISTS idx_finding_suppression_finding
    ON finding_suppression (boundary_id, finding_id, revoked_at);

CREATE INDEX IF NOT EXISTS idx_finding_mention_finding
    ON finding_mention (boundary_id, finding_id);

CREATE INDEX IF NOT EXISTS idx_correlation_dlq_eng
    ON correlation_dlq (boundary_id, engagement_id, recorded_at);

CREATE INDEX IF NOT EXISTS idx_cloud_posture_result_eng
    ON cloud_posture_result (boundary_id, engagement_id);

CREATE INDEX IF NOT EXISTS idx_sync_run_source_started
    ON sync_run (boundary_id, source_id, started_at, id);

CREATE INDEX IF NOT EXISTS idx_advisory_revision_source
    ON advisory_revision (boundary_id, source_id);

CREATE INDEX IF NOT EXISTS idx_gov_approval_proposal
    ON governance_approval (boundary_id, proposal_id);

CREATE INDEX IF NOT EXISTS idx_incident_proj_eng_seen
    ON incident_projection (boundary_id, engagement_id, first_seen_at, id);

CREATE INDEX IF NOT EXISTS idx_job_claim_kind
    ON job (kind, state, not_before, lease_expires_at, id);

CREATE INDEX IF NOT EXISTS idx_licence_finding_run
    ON licence_finding (boundary_id, scan_run_id);

CREATE INDEX IF NOT EXISTS idx_secret_fp_project
    ON secret_fingerprint (boundary_id, project_id);

CREATE INDEX IF NOT EXISTS idx_rendered_report_eng
    ON rendered_report (boundary_id, engagement_id);

CREATE INDEX IF NOT EXISTS idx_campaign_delta_cmp
    ON campaign_delta (boundary_id, campaign_id);

CREATE INDEX IF NOT EXISTS idx_campaign_signoff_cmp
    ON campaign_signoff (boundary_id, campaign_id);

-- Widen rollout_plan.state CHECK constraint to support manual 'paused' state (INV-77).
-- Zero foreign keys reference rollout_plan, so an atomic table rebuild preserves all rows.
CREATE TABLE rollout_plan_p5 (
    boundary_id        TEXT NOT NULL REFERENCES boundary (id),
    id                 TEXT NOT NULL,
    target_version     TEXT NOT NULL,
    version_floor      TEXT NOT NULL,
    canary_groups_jcs  TEXT NOT NULL,
    state              TEXT NOT NULL CHECK (state IN ('canary', 'paused', 'promoted', 'halted')),
    halt_reason        TEXT,
    created_by         TEXT NOT NULL,
    created_at         TEXT NOT NULL,
    updated_at         TEXT NOT NULL,
    PRIMARY KEY (boundary_id, id)
) STRICT;

INSERT INTO rollout_plan_p5 (
    boundary_id, id, target_version, version_floor, canary_groups_jcs,
    state, halt_reason, created_by, created_at, updated_at
)
SELECT
    boundary_id, id, target_version, version_floor, canary_groups_jcs,
    state, halt_reason, created_by, created_at, updated_at
FROM rollout_plan;

DROP TABLE rollout_plan;

ALTER TABLE rollout_plan_p5 RENAME TO rollout_plan;
