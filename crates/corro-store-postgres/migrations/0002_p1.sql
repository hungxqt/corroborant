-- 0002_p1 (PostgreSQL): Phase P1 forward-only schema additions with RLS (INV-95).
-- Mirrors crates/corro-store-sqlite/migrations/0002_p1.sql semantically (R-13).

ALTER TABLE finding ADD COLUMN class TEXT NOT NULL DEFAULT 'actionable-third-party';
ALTER TABLE finding ADD COLUMN remediation_status TEXT NOT NULL DEFAULT 'open';
ALTER TABLE finding ADD COLUMN reopen_count BIGINT NOT NULL DEFAULT 0 CHECK (reopen_count >= 0);
ALTER TABLE finding ADD COLUMN assignee_id TEXT;
ALTER TABLE finding ADD COLUMN proposed_by TEXT;
ALTER TABLE finding ADD COLUMN proposed_by_machine BIGINT NOT NULL DEFAULT 0 CHECK (proposed_by_machine IN (0, 1));
ALTER TABLE finding ADD COLUMN confirmed_by TEXT;
ALTER TABLE finding ADD COLUMN confirmed_confidence_bps BIGINT CHECK (confirmed_confidence_bps IS NULL OR (confirmed_confidence_bps BETWEEN 0 AND 10000));
ALTER TABLE finding ADD COLUMN priority_score BIGINT NOT NULL DEFAULT 1 CHECK (priority_score BETWEEN 1 AND 100);
ALTER TABLE finding ADD COLUMN updated_at TEXT;

CREATE TABLE finding_history (
    boundary_id  TEXT NOT NULL REFERENCES boundary (id),
    finding_id   TEXT NOT NULL,
    seq          BIGINT NOT NULL CHECK (seq >= 1),
    version      BIGINT NOT NULL CHECK (version >= 1),
    actor_id     TEXT NOT NULL,
    event_kind   TEXT NOT NULL,
    from_status  TEXT,
    to_status    TEXT,
    detail_jcs   TEXT NOT NULL,
    at           TEXT NOT NULL,
    PRIMARY KEY (boundary_id, finding_id, seq),
    FOREIGN KEY (boundary_id, finding_id) REFERENCES finding (boundary_id, id)
);

CREATE TABLE finding_comment (
    boundary_id  TEXT NOT NULL REFERENCES boundary (id),
    id           TEXT NOT NULL,
    finding_id   TEXT NOT NULL,
    author_id    TEXT NOT NULL,
    body         TEXT NOT NULL,
    created_at   TEXT NOT NULL,
    PRIMARY KEY (boundary_id, id),
    FOREIGN KEY (boundary_id, finding_id) REFERENCES finding (boundary_id, id)
);

CREATE INDEX finding_comment_by_finding
    ON finding_comment (boundary_id, finding_id, created_at, id);

CREATE TABLE finding_retest (
    boundary_id     TEXT NOT NULL REFERENCES boundary (id),
    id              TEXT NOT NULL,
    finding_id      TEXT NOT NULL,
    actor_id        TEXT NOT NULL,
    outcome         TEXT NOT NULL CHECK (outcome IN ('remediated', 'reproduced', 'not-reproduced')),
    confidence_bps  BIGINT CHECK (confidence_bps IS NULL OR (confidence_bps BETWEEN 0 AND 10000)),
    evidence_seq    BIGINT,
    note            TEXT,
    recorded_at     TEXT NOT NULL,
    PRIMARY KEY (boundary_id, id),
    FOREIGN KEY (boundary_id, finding_id) REFERENCES finding (boundary_id, id)
);

CREATE INDEX finding_retest_by_finding
    ON finding_retest (boundary_id, finding_id, recorded_at, id);

CREATE TABLE finding_assignment (
    boundary_id  TEXT NOT NULL REFERENCES boundary (id),
    finding_id   TEXT NOT NULL,
    seq          BIGINT NOT NULL CHECK (seq >= 1),
    assignee_id  TEXT,
    assigned_by  TEXT NOT NULL,
    assigned_at  TEXT NOT NULL,
    PRIMARY KEY (boundary_id, finding_id, seq),
    FOREIGN KEY (boundary_id, finding_id) REFERENCES finding (boundary_id, id)
);

-- P1.3: Team server OIDC identity links and boundary memberships.
CREATE TABLE oidc_link (
    boundary_id   TEXT NOT NULL REFERENCES boundary (id),
    id            TEXT NOT NULL,
    issuer        TEXT NOT NULL,
    subject       TEXT NOT NULL,
    principal_id  TEXT NOT NULL,
    linked_by     TEXT NOT NULL,
    created_at    TEXT NOT NULL,
    revoked_at    TEXT,
    PRIMARY KEY (boundary_id, id),
    UNIQUE (boundary_id, issuer, subject),
    FOREIGN KEY (boundary_id, principal_id) REFERENCES principal (boundary_id, id)
);

CREATE TABLE boundary_membership (
    boundary_id   TEXT NOT NULL REFERENCES boundary (id),
    principal_id  TEXT NOT NULL,
    status        TEXT NOT NULL CHECK (status IN ('active', 'removed')),
    added_by      TEXT NOT NULL,
    created_at    TEXT NOT NULL,
    removed_at    TEXT,
    PRIMARY KEY (boundary_id, principal_id),
    FOREIGN KEY (boundary_id, principal_id) REFERENCES principal (boundary_id, id)
);

-- P1.4: Signed append-only synchronization event log and cursors.
CREATE TABLE sync_event (
    boundary_id     TEXT NOT NULL REFERENCES boundary (id),
    seq             BIGINT NOT NULL CHECK (seq >= 1),
    event_id        TEXT NOT NULL,
    prev_hash       TEXT NOT NULL,
    event_hash      TEXT NOT NULL,
    schema_version  BIGINT NOT NULL CHECK (schema_version >= 1),
    kind            TEXT NOT NULL,
    payload_jcs     TEXT NOT NULL,
    signer_fp       TEXT NOT NULL,
    signature       BYTEA NOT NULL,
    created_at      TEXT NOT NULL,
    tsa_token_der   BYTEA,
    PRIMARY KEY (boundary_id, seq),
    UNIQUE (boundary_id, event_id)
);

CREATE TABLE sync_cursor (
    boundary_id      TEXT NOT NULL REFERENCES boundary (id),
    peer_id          TEXT NOT NULL,
    last_seq         BIGINT NOT NULL CHECK (last_seq >= 0),
    last_event_hash  TEXT NOT NULL,
    updated_at       TEXT NOT NULL,
    PRIMARY KEY (boundary_id, peer_id)
);

-- P1.5: Long-lived projects, immutable snapshots, quality profiles/measures,
-- redacted secret fingerprints, licence findings, external SBOM imports and
-- keep-and-flag suppressions (INV-30..INV-36).
CREATE TABLE project (
    boundary_id     TEXT NOT NULL REFERENCES boundary (id),
    id              TEXT NOT NULL,
    slug            TEXT NOT NULL,
    display_name    TEXT NOT NULL,
    repo_url        TEXT,
    default_branch  TEXT NOT NULL DEFAULT 'main',
    created_at      TEXT NOT NULL,
    archived_at     TEXT,
    PRIMARY KEY (boundary_id, id),
    UNIQUE (boundary_id, slug)
);

CREATE TABLE quality_profile (
    boundary_id   TEXT NOT NULL REFERENCES boundary (id),
    id            TEXT NOT NULL,
    name          TEXT NOT NULL,
    rules_jcs     TEXT NOT NULL,
    rules_sha256  TEXT NOT NULL,
    created_at    TEXT NOT NULL,
    PRIMARY KEY (boundary_id, id),
    UNIQUE (boundary_id, name)
);

CREATE TABLE project_snapshot (
    boundary_id          TEXT NOT NULL REFERENCES boundary (id),
    id                   TEXT NOT NULL,
    project_id           TEXT NOT NULL,
    branch               TEXT NOT NULL,
    commit_sha           TEXT NOT NULL,
    kind                 TEXT NOT NULL CHECK (kind IN ('full-baseline', 'changed-lines')),
    quality_profile_id   TEXT,
    rating               TEXT NOT NULL CHECK (rating IN ('A', 'B', 'C', 'D', 'E')),
    sbom_quality_score   BIGINT NOT NULL DEFAULT 0 CHECK (sbom_quality_score BETWEEN 0 AND 100),
    coverage_status      TEXT NOT NULL CHECK (coverage_status IN ('complete', 'partial')),
    summary_jcs          TEXT NOT NULL,
    created_at           TEXT NOT NULL,
    PRIMARY KEY (boundary_id, id),
    FOREIGN KEY (boundary_id, project_id) REFERENCES project (boundary_id, id)
);

CREATE INDEX project_snapshot_by_branch
    ON project_snapshot (boundary_id, project_id, branch, created_at, id);

CREATE TABLE quality_measure (
    boundary_id  TEXT NOT NULL REFERENCES boundary (id),
    snapshot_id  TEXT NOT NULL,
    metric_key   TEXT NOT NULL,
    metric_value BIGINT NOT NULL,
    rating       TEXT,
    PRIMARY KEY (boundary_id, snapshot_id, metric_key),
    FOREIGN KEY (boundary_id, snapshot_id) REFERENCES project_snapshot (boundary_id, id)
);

CREATE TABLE secret_fingerprint (
    boundary_id         TEXT NOT NULL REFERENCES boundary (id),
    id                  TEXT NOT NULL,
    project_id          TEXT,
    engagement_id       TEXT,
    rule_id             TEXT NOT NULL,
    fingerprint_sha256  TEXT NOT NULL,
    rel_path            TEXT NOT NULL,
    line_no             BIGINT NOT NULL CHECK (line_no >= 1),
    redacted_preview    TEXT NOT NULL,
    detected_at         TEXT NOT NULL,
    PRIMARY KEY (boundary_id, id)
);

CREATE INDEX secret_fingerprint_by_fp
    ON secret_fingerprint (boundary_id, fingerprint_sha256);

CREATE TABLE licence_finding (
    boundary_id     TEXT NOT NULL REFERENCES boundary (id),
    id              TEXT NOT NULL,
    scan_run_id     TEXT NOT NULL,
    purl            TEXT NOT NULL,
    spdx_licence    TEXT NOT NULL,
    risk_category   TEXT NOT NULL,
    source_path     TEXT NOT NULL,
    PRIMARY KEY (boundary_id, id)
);

CREATE TABLE sbom_import (
    boundary_id         TEXT NOT NULL REFERENCES boundary (id),
    id                  TEXT NOT NULL,
    project_id          TEXT,
    format              TEXT NOT NULL,
    spec_version        TEXT NOT NULL,
    doc_sha256          TEXT NOT NULL,
    component_count     BIGINT NOT NULL CHECK (component_count >= 0),
    sbom_quality_score  BIGINT NOT NULL CHECK (sbom_quality_score BETWEEN 0 AND 100),
    imported_at         TEXT NOT NULL,
    PRIMARY KEY (boundary_id, id)
);

CREATE TABLE finding_suppression (
    boundary_id  TEXT NOT NULL REFERENCES boundary (id),
    id           TEXT NOT NULL,
    finding_id   TEXT NOT NULL,
    reason       TEXT NOT NULL,
    created_by   TEXT NOT NULL,
    created_at   TEXT NOT NULL,
    expires_at   TEXT,
    revoked_at   TEXT,
    PRIMARY KEY (boundary_id, id),
    FOREIGN KEY (boundary_id, finding_id) REFERENCES finding (boundary_id, id)
);

-- P1.6: Dependency reachability verdicts (append-only supersession) and cache.
CREATE TABLE reachability_verdict (
    boundary_id         TEXT NOT NULL REFERENCES boundary (id),
    id                  TEXT NOT NULL,
    finding_id          TEXT NOT NULL,
    purl                TEXT NOT NULL,
    status              TEXT NOT NULL CHECK (status IN ('reachable', 'not-reachable', 'undecided', 'withdrawn')),
    undecided_reason    TEXT,
    evidence_sha256     TEXT,
    cache_key_sha256    TEXT NOT NULL,
    supersedes_id       TEXT,
    withdrawn_reason    TEXT,
    recorded_by         TEXT NOT NULL,
    recorded_at         TEXT NOT NULL,
    PRIMARY KEY (boundary_id, id),
    FOREIGN KEY (boundary_id, finding_id) REFERENCES finding (boundary_id, id)
);

CREATE INDEX reachability_verdict_by_finding
    ON reachability_verdict (boundary_id, finding_id, recorded_at, id);

CREATE TABLE reachability_cache (
    boundary_id      TEXT NOT NULL REFERENCES boundary (id),
    cache_key_sha256 TEXT NOT NULL,
    status           TEXT NOT NULL CHECK (status IN ('reachable', 'not-reachable', 'undecided')),
    undecided_reason TEXT,
    detail_jcs       TEXT NOT NULL,
    engine_version   TEXT NOT NULL,
    computed_at      TEXT NOT NULL,
    PRIMARY KEY (boundary_id, cache_key_sha256)
);

-- P1.7: Bounded AI claims, independent verdicts, and confidence-bar audit trail.
CREATE TABLE claim (
    boundary_id          TEXT NOT NULL REFERENCES boundary (id),
    id                   TEXT NOT NULL,
    engagement_id        TEXT NOT NULL,
    kind                 TEXT NOT NULL,
    claim_class          TEXT NOT NULL CHECK (claim_class IN ('standard', 'proof', 'deterministic-proof')),
    payload_jcs          TEXT NOT NULL,
    proposer_id          TEXT NOT NULL,
    proposer_is_machine  BIGINT NOT NULL CHECK (proposer_is_machine IN (0, 1)),
    status               TEXT NOT NULL CHECK (status IN ('proposed', 'verified', 'rejected', 'confirmed')),
    created_at           TEXT NOT NULL,
    PRIMARY KEY (boundary_id, id),
    FOREIGN KEY (boundary_id, engagement_id) REFERENCES engagement (boundary_id, id)
);

CREATE INDEX claim_by_engagement
    ON claim (boundary_id, engagement_id, created_at, id);

CREATE TABLE claim_verdict (
    boundary_id            TEXT NOT NULL REFERENCES boundary (id),
    claim_id               TEXT NOT NULL,
    seq                    BIGINT NOT NULL CHECK (seq >= 1),
    verifier_id            TEXT NOT NULL,
    decision               TEXT NOT NULL CHECK (decision IN ('verified', 'rejected', 'confirmed')),
    confidence_bps         BIGINT NOT NULL CHECK (confidence_bps BETWEEN 0 AND 10000),
    applied_threshold_bps  BIGINT NOT NULL CHECK (applied_threshold_bps BETWEEN 0 AND 9900),
    rationale              TEXT NOT NULL,
    decided_at             TEXT NOT NULL,
    PRIMARY KEY (boundary_id, claim_id, seq),
    FOREIGN KEY (boundary_id, claim_id) REFERENCES claim (boundary_id, id)
);

CREATE TABLE confidence_bar_audit (
    boundary_id        TEXT NOT NULL REFERENCES boundary (id),
    seq                BIGINT NOT NULL CHECK (seq >= 1),
    standard_bps       BIGINT NOT NULL CHECK (standard_bps BETWEEN 7500 AND 9900),
    proof_bps          BIGINT NOT NULL CHECK (proof_bps BETWEEN 9500 AND 9900),
    deterministic_bps  BIGINT NOT NULL CHECK (deterministic_bps = 9900),
    changed_by         TEXT NOT NULL,
    reason             TEXT NOT NULL,
    changed_at         TEXT NOT NULL,
    PRIMARY KEY (boundary_id, seq)
);

-- P1.8: Deterministic SLA state, self-expiring risk acceptances, and rendered reports.
CREATE TABLE sla_state (
    boundary_id         TEXT NOT NULL REFERENCES boundary (id),
    finding_id          TEXT NOT NULL,
    score               BIGINT NOT NULL CHECK (score BETWEEN 0 AND 100),
    tier                TEXT NOT NULL CHECK (tier IN ('critical', 'high', 'medium', 'low')),
    anchor_detected_at  TEXT NOT NULL,
    deadline_at         TEXT NOT NULL,
    overridden_by       TEXT,
    override_reason     TEXT,
    updated_at          TEXT NOT NULL,
    PRIMARY KEY (boundary_id, finding_id),
    FOREIGN KEY (boundary_id, finding_id) REFERENCES finding (boundary_id, id)
);

CREATE TABLE risk_acceptance (
    boundary_id           TEXT NOT NULL REFERENCES boundary (id),
    id                    TEXT NOT NULL,
    finding_id            TEXT NOT NULL,
    owner_id              TEXT NOT NULL,
    reason                TEXT NOT NULL,
    compensating_control  TEXT NOT NULL,
    accepted_at           TEXT NOT NULL,
    expires_at            TEXT NOT NULL,
    expired_at            TEXT,
    PRIMARY KEY (boundary_id, id),
    FOREIGN KEY (boundary_id, finding_id) REFERENCES finding (boundary_id, id)
);

CREATE INDEX risk_acceptance_by_finding
    ON risk_acceptance (boundary_id, finding_id, accepted_at, id);

CREATE TABLE rendered_report (
    boundary_id     TEXT NOT NULL REFERENCES boundary (id),
    id              TEXT NOT NULL,
    engagement_id   TEXT NOT NULL,
    format          TEXT NOT NULL CHECK (format IN ('html', 'md', 'json')),
    locale          TEXT NOT NULL,
    tz_offset       TEXT NOT NULL,
    content_sha256  TEXT NOT NULL,
    finding_count   BIGINT NOT NULL CHECK (finding_count >= 0),
    exhibit_count   BIGINT NOT NULL CHECK (exhibit_count >= 0),
    rendered_by     TEXT NOT NULL,
    rendered_at     TEXT NOT NULL,
    PRIMARY KEY (boundary_id, id),
    FOREIGN KEY (boundary_id, engagement_id) REFERENCES engagement (boundary_id, id)
);

DO $$
DECLARE
    tbl TEXT;
BEGIN
    FOREACH tbl IN ARRAY ARRAY[
        'finding_history',
        'finding_comment',
        'finding_retest',
        'finding_assignment',
        'oidc_link',
        'boundary_membership',
        'sync_event',
        'sync_cursor',
        'project',
        'quality_profile',
        'project_snapshot',
        'quality_measure',
        'secret_fingerprint',
        'licence_finding',
        'sbom_import',
        'finding_suppression',
        'reachability_verdict',
        'reachability_cache',
        'claim',
        'claim_verdict',
        'confidence_bar_audit',
        'sla_state',
        'risk_acceptance',
        'rendered_report'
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
