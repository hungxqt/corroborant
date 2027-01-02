-- 0004_p3 (PostgreSQL): Phase P3 defensive governance workflow & offline
-- synthetic simulation tables with RLS (`INV-65..73`, `INV-83`, `INV-95`, `R-7`, `R-18`).
-- STRICTLY DEFENSIVE: zero offensive execution payloads, adapters, or targets.
-- Never alters 0001_p0.sql, 0002_p1.sql, or 0003_p2.sql.

CREATE TABLE governance_policy_entry (
    boundary_id       TEXT NOT NULL REFERENCES boundary (id),
    id                TEXT NOT NULL,
    code              TEXT NOT NULL,
    description       TEXT NOT NULL,
    read_only         BIGINT NOT NULL CHECK (read_only IN (0, 1)),
    disruption_level  TEXT NOT NULL CHECK (disruption_level IN ('none', 'low', 'medium', 'high')),
    reversible        BIGINT NOT NULL CHECK (reversible IN (0, 1)),
    prohibited        BIGINT NOT NULL DEFAULT 0 CHECK (prohibited IN (0, 1)),
    risk_class        TEXT NOT NULL CHECK (risk_class IN ('low', 'medium', 'high', 'prohibited')),
    created_at        TEXT NOT NULL,
    PRIMARY KEY (boundary_id, id),
    UNIQUE (boundary_id, code)
);

CREATE TABLE legal_template (
    boundary_id       TEXT NOT NULL REFERENCES boundary (id),
    id                TEXT NOT NULL,
    version           TEXT NOT NULL,
    content_sha256    TEXT NOT NULL,
    counsel_reviewed  BIGINT NOT NULL DEFAULT 0 CHECK (counsel_reviewed IN (0, 1)),
    counsel_ref       TEXT,
    revoked_at        TEXT,
    created_at        TEXT NOT NULL,
    PRIMARY KEY (boundary_id, id),
    UNIQUE (boundary_id, version)
);

CREATE TABLE legal_signoff (
    boundary_id    TEXT NOT NULL REFERENCES boundary (id),
    id             TEXT NOT NULL,
    template_id    TEXT NOT NULL,
    engagement_id  TEXT NOT NULL,
    signed_by      TEXT NOT NULL,
    signed_at      TEXT NOT NULL,
    expires_at     TEXT NOT NULL,
    PRIMARY KEY (boundary_id, id),
    FOREIGN KEY (boundary_id, template_id) REFERENCES legal_template (boundary_id, id),
    FOREIGN KEY (boundary_id, engagement_id) REFERENCES engagement (boundary_id, id)
);

CREATE TABLE clearance_record (
    boundary_id       TEXT NOT NULL REFERENCES boundary (id),
    id                TEXT NOT NULL,
    engagement_id     TEXT NOT NULL,
    level             TEXT NOT NULL CHECK (level IN ('lab', 'owned-production', 'third-party-or-cloud')),
    risk_cap          TEXT NOT NULL CHECK (risk_cap IN ('low', 'medium', 'high')),
    legal_signoff_id  TEXT,
    granted_by        TEXT NOT NULL,
    granted_at        TEXT NOT NULL,
    expires_at        TEXT NOT NULL,
    PRIMARY KEY (boundary_id, id),
    FOREIGN KEY (boundary_id, engagement_id) REFERENCES engagement (boundary_id, id)
);

CREATE TABLE governance_proposal (
    boundary_id            TEXT NOT NULL REFERENCES boundary (id),
    id                     TEXT NOT NULL,
    engagement_id          TEXT NOT NULL,
    policy_entry_id        TEXT NOT NULL,
    target_ref             TEXT NOT NULL,
    target_sha256          TEXT NOT NULL,
    risk_class             TEXT NOT NULL CHECK (risk_class IN ('low', 'medium', 'high', 'prohibited')),
    clearance_level        TEXT NOT NULL CHECK (clearance_level IN ('lab', 'owned-production', 'third-party-or-cloud')),
    window_start           TEXT NOT NULL,
    window_end             TEXT NOT NULL,
    roe_complete           BIGINT NOT NULL CHECK (roe_complete IN (0, 1)),
    status                 TEXT NOT NULL CHECK (status IN ('proposed', 'refused', 'approved', 'halted', 'completed')),
    refusal_code           TEXT,
    approval_evidence_seq  BIGINT,
    is_simulated           BIGINT NOT NULL DEFAULT 1 CHECK (is_simulated = 1),
    proposed_by            TEXT NOT NULL,
    created_at             TEXT NOT NULL,
    PRIMARY KEY (boundary_id, id),
    FOREIGN KEY (boundary_id, engagement_id) REFERENCES engagement (boundary_id, id),
    FOREIGN KEY (boundary_id, policy_entry_id) REFERENCES governance_policy_entry (boundary_id, id)
);

CREATE INDEX governance_proposal_by_engagement
    ON governance_proposal (boundary_id, engagement_id, created_at);

CREATE TABLE governance_approval (
    boundary_id      TEXT NOT NULL REFERENCES boundary (id),
    id               TEXT NOT NULL,
    proposal_id      TEXT NOT NULL,
    policy_entry_id  TEXT NOT NULL,
    target_sha256    TEXT NOT NULL,
    approver_id      TEXT NOT NULL,
    approver_role    TEXT NOT NULL,
    consumed         BIGINT NOT NULL DEFAULT 0 CHECK (consumed IN (0, 1)),
    evidence_seq     BIGINT,
    approved_at      TEXT NOT NULL,
    expires_at       TEXT NOT NULL,
    PRIMARY KEY (boundary_id, id),
    FOREIGN KEY (boundary_id, proposal_id) REFERENCES governance_proposal (boundary_id, id)
);

CREATE TABLE halt_event (
    boundary_id  TEXT NOT NULL REFERENCES boundary (id),
    id           TEXT NOT NULL,
    epoch        BIGINT NOT NULL CHECK (epoch >= 1),
    reason       TEXT NOT NULL,
    halted_by    TEXT NOT NULL,
    halted_at    TEXT NOT NULL,
    PRIMARY KEY (boundary_id, id),
    UNIQUE (boundary_id, epoch)
);

CREATE TABLE resume_authorization (
    boundary_id    TEXT NOT NULL REFERENCES boundary (id),
    id             TEXT NOT NULL,
    halt_event_id  TEXT NOT NULL,
    resume_epoch   BIGINT NOT NULL CHECK (resume_epoch >= 1),
    reason         TEXT NOT NULL,
    authorized_by  TEXT NOT NULL,
    authorized_at  TEXT NOT NULL,
    PRIMARY KEY (boundary_id, id),
    UNIQUE (boundary_id, resume_epoch),
    FOREIGN KEY (boundary_id, halt_event_id) REFERENCES halt_event (boundary_id, id)
);

CREATE TABLE simulation_run (
    boundary_id        TEXT NOT NULL REFERENCES boundary (id),
    id                 TEXT NOT NULL,
    engagement_id      TEXT NOT NULL,
    seed               BIGINT NOT NULL,
    is_simulated       BIGINT NOT NULL DEFAULT 1 CHECK (is_simulated = 1),
    event_count        BIGINT NOT NULL CHECK (event_count >= 0),
    halted             BIGINT NOT NULL DEFAULT 0 CHECK (halted IN (0, 1)),
    completed_at       TEXT,
    capture_content    TEXT,
    capture_sha256     TEXT,
    capture_purged_at  TEXT,
    summary_jcs        TEXT NOT NULL,
    created_at         TEXT NOT NULL,
    PRIMARY KEY (boundary_id, id),
    FOREIGN KEY (boundary_id, engagement_id) REFERENCES engagement (boundary_id, id)
);

CREATE TABLE simulation_event (
    boundary_id        TEXT NOT NULL REFERENCES boundary (id),
    id                 TEXT NOT NULL,
    simulation_run_id  TEXT NOT NULL,
    seq                BIGINT NOT NULL CHECK (seq >= 1),
    event_kind         TEXT NOT NULL,
    outcome            TEXT NOT NULL,
    refusal_code       TEXT,
    is_simulated       BIGINT NOT NULL DEFAULT 1 CHECK (is_simulated = 1),
    payload_jcs        TEXT NOT NULL,
    occurred_at        TEXT NOT NULL,
    PRIMARY KEY (boundary_id, id),
    UNIQUE (boundary_id, simulation_run_id, seq),
    FOREIGN KEY (boundary_id, simulation_run_id) REFERENCES simulation_run (boundary_id, id)
);

DO $$
DECLARE
    tbl TEXT;
BEGIN
    FOREACH tbl IN ARRAY ARRAY[
        'governance_policy_entry',
        'legal_template',
        'legal_signoff',
        'clearance_record',
        'governance_proposal',
        'governance_approval',
        'halt_event',
        'resume_authorization',
        'simulation_run',
        'simulation_event'
    ]
    LOOP
        EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', tbl);
        EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', tbl);
        EXECUTE format(
            'CREATE POLICY %I ON %I USING (boundary_id = NULLIF(current_setting(''app.boundary_id'', true), '''')) WITH CHECK (boundary_id = NULLIF(current_setting(''app.boundary_id'', true), ''''))',
            tbl || '_boundary_isolation',
            tbl
        );
    END LOOP;
END
$$;
