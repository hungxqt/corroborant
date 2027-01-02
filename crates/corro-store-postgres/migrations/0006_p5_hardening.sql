-- Forward-only Phase P5 hardening migration (PostgreSQL): hot-path indexes matching SQLite
-- 0006_p5_hardening.sql. Migrations 0001_p0.sql through 0005_p4.sql remain strictly untouched.
-- No new tables are added, so all 98 tenant tables continue enforcing ENABLE/FORCE RLS.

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
DO $$
DECLARE
    c record;
BEGIN
    FOR c IN
        SELECT conname
        FROM pg_constraint
        WHERE conrelid = 'rollout_plan'::regclass AND contype = 'c'
    LOOP
        EXECUTE format('ALTER TABLE rollout_plan DROP CONSTRAINT %I', c.conname);
    END LOOP;
END $$;

ALTER TABLE rollout_plan
    ADD CONSTRAINT rollout_plan_state_check
    CHECK (state IN ('canary', 'paused', 'promoted', 'halted'));
