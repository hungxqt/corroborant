-- 0001_p0 (PostgreSQL): P0 schema with Row-Level Security on every tenant table (INV-95).
-- Mirrors crates/corro-store-sqlite/migrations/0001_p0.sql semantically (R-13).
-- Unset or empty app.boundary_id evaluates to NULL and denies all reads and writes.

CREATE TABLE boundary (
    id              TEXT NOT NULL PRIMARY KEY,
    kind            TEXT NOT NULL CHECK (kind IN ('local', 'team')),
    install_key_fp  TEXT NOT NULL,
    created_at      TEXT NOT NULL
);

CREATE TABLE principal (
    boundary_id   TEXT NOT NULL REFERENCES boundary (id),
    id            TEXT NOT NULL,
    kind          TEXT NOT NULL CHECK (kind IN ('human', 'machine', 'deployment-operator')),
    display_name  TEXT NOT NULL,
    created_at    TEXT NOT NULL,
    PRIMARY KEY (boundary_id, id)
);

CREATE TABLE credential (
    boundary_id   TEXT NOT NULL REFERENCES boundary (id),
    key_sha256    TEXT NOT NULL,
    principal_id  TEXT NOT NULL,
    kind          TEXT NOT NULL CHECK (kind IN ('local-key', 'bootstrap-local')),
    created_at    TEXT NOT NULL,
    revoked_at    TEXT,
    PRIMARY KEY (boundary_id, key_sha256),
    FOREIGN KEY (boundary_id, principal_id) REFERENCES principal (boundary_id, id)
);

CREATE TABLE role_binding (
    boundary_id   TEXT NOT NULL REFERENCES boundary (id),
    principal_id  TEXT NOT NULL,
    role          TEXT NOT NULL CHECK (role IN ('administrator', 'analyst', 'reviewer', 'viewer')),
    PRIMARY KEY (boundary_id, principal_id, role),
    FOREIGN KEY (boundary_id, principal_id) REFERENCES principal (boundary_id, id)
);

CREATE TABLE aup_acceptance (
    boundary_id   TEXT NOT NULL REFERENCES boundary (id),
    principal_id  TEXT NOT NULL,
    aup_version   TEXT NOT NULL,
    aup_sha256    TEXT NOT NULL,
    accepted_at   TEXT NOT NULL,
    PRIMARY KEY (boundary_id, principal_id, aup_version),
    FOREIGN KEY (boundary_id, principal_id) REFERENCES principal (boundary_id, id)
);

CREATE TABLE engagement (
    boundary_id    TEXT NOT NULL REFERENCES boundary (id),
    id             TEXT NOT NULL,
    slug           TEXT NOT NULL,
    status         TEXT NOT NULL CHECK (status IN ('draft', 'active', 'completed', 'archived')),
    version        BIGINT NOT NULL CHECK (version >= 1),
    policy_jcs     TEXT NOT NULL,
    policy_sha256  TEXT NOT NULL,
    created_at     TEXT NOT NULL,
    archived_at    TEXT,
    PRIMARY KEY (boundary_id, id),
    UNIQUE (boundary_id, slug)
);

CREATE TABLE scan_run (
    boundary_id          TEXT NOT NULL REFERENCES boundary (id),
    id                   TEXT NOT NULL,
    engagement_id        TEXT NOT NULL,
    ordinal              BIGINT NOT NULL CHECK (ordinal >= 1),
    target               TEXT NOT NULL,
    status               TEXT NOT NULL CHECK (status IN ('running', 'completed', 'failed')),
    admitted_at          TEXT NOT NULL,
    finished_at          TEXT,
    run_manifest_sha256  TEXT,
    coverage_status      TEXT CHECK (coverage_status IN ('complete', 'partial')),
    PRIMARY KEY (boundary_id, id),
    UNIQUE (boundary_id, engagement_id, ordinal),
    FOREIGN KEY (boundary_id, engagement_id) REFERENCES engagement (boundary_id, id)
);

CREATE TABLE producer_manifest (
    boundary_id   TEXT NOT NULL REFERENCES boundary (id),
    scan_run_id   TEXT NOT NULL,
    producer      TEXT NOT NULL,
    manifest_jcs  TEXT NOT NULL,
    sha256        TEXT NOT NULL,
    PRIMARY KEY (boundary_id, scan_run_id, producer),
    FOREIGN KEY (boundary_id, scan_run_id) REFERENCES scan_run (boundary_id, id)
);

CREATE TABLE component (
    boundary_id       TEXT NOT NULL REFERENCES boundary (id),
    scan_run_id       TEXT NOT NULL,
    purl              TEXT NOT NULL,
    ecosystem         TEXT NOT NULL,
    name              TEXT NOT NULL,
    version           TEXT,
    checksum          TEXT,
    scope             TEXT,
    source_paths_jcs  TEXT NOT NULL,
    PRIMARY KEY (boundary_id, scan_run_id, purl),
    FOREIGN KEY (boundary_id, scan_run_id) REFERENCES scan_run (boundary_id, id)
);

CREATE TABLE component_edge (
    boundary_id  TEXT NOT NULL REFERENCES boundary (id),
    scan_run_id  TEXT NOT NULL,
    parent       TEXT NOT NULL,
    child        TEXT NOT NULL,
    PRIMARY KEY (boundary_id, scan_run_id, parent, child),
    FOREIGN KEY (boundary_id, scan_run_id) REFERENCES scan_run (boundary_id, id)
);

CREATE TABLE coverage_entry (
    boundary_id  TEXT NOT NULL REFERENCES boundary (id),
    scan_run_id  TEXT NOT NULL,
    dimension    TEXT NOT NULL,
    subject      TEXT NOT NULL,
    reason       TEXT NOT NULL,
    status       TEXT NOT NULL,
    PRIMARY KEY (boundary_id, scan_run_id, dimension, subject, reason),
    FOREIGN KEY (boundary_id, scan_run_id) REFERENCES scan_run (boundary_id, id)
);

CREATE TABLE advisory_source (
    boundary_id  TEXT NOT NULL REFERENCES boundary (id),
    id           TEXT NOT NULL,
    kind         TEXT NOT NULL CHECK (kind IN ('osv', 'kev', 'epss')),
    ecosystem    TEXT,
    state        TEXT NOT NULL CHECK (state IN ('live', 'disabled', 'archived')),
    PRIMARY KEY (boundary_id, id)
);

CREATE TABLE sync_run (
    boundary_id   TEXT NOT NULL REFERENCES boundary (id),
    id            TEXT NOT NULL,
    source_id     TEXT NOT NULL,
    input_sha256  TEXT NOT NULL,
    status        TEXT NOT NULL CHECK (status IN ('complete', 'partial', 'failed')),
    processed     BIGINT NOT NULL CHECK (processed >= 0),
    skipped       BIGINT NOT NULL CHECK (skipped >= 0),
    quarantined   BIGINT NOT NULL CHECK (quarantined >= 0),
    unattached    BIGINT NOT NULL CHECK (unattached >= 0),
    started_at    TEXT NOT NULL,
    finished_at   TEXT,
    PRIMARY KEY (boundary_id, id),
    FOREIGN KEY (boundary_id, source_id) REFERENCES advisory_source (boundary_id, id)
);

CREATE TABLE advisory_revision (
    boundary_id  TEXT NOT NULL REFERENCES boundary (id),
    advisory_id  TEXT NOT NULL,
    modified     TEXT NOT NULL,
    source_id    TEXT NOT NULL,
    doc_sha256   TEXT NOT NULL,
    doc_jcs      TEXT NOT NULL,
    sync_run_id  TEXT NOT NULL,
    PRIMARY KEY (boundary_id, advisory_id, modified),
    FOREIGN KEY (boundary_id, source_id) REFERENCES advisory_source (boundary_id, id),
    FOREIGN KEY (boundary_id, sync_run_id) REFERENCES sync_run (boundary_id, id)
);

CREATE TABLE advisory_affected (
    boundary_id   TEXT NOT NULL REFERENCES boundary (id),
    advisory_id   TEXT NOT NULL,
    doc_sha256    TEXT NOT NULL,
    ecosystem     TEXT NOT NULL,
    package       TEXT NOT NULL,
    ranges_jcs    TEXT NOT NULL,
    versions_jcs  TEXT NOT NULL,
    PRIMARY KEY (boundary_id, advisory_id, doc_sha256, ecosystem, package)
);

CREATE INDEX advisory_affected_by_package
    ON advisory_affected (boundary_id, ecosystem, package);

CREATE TABLE advisory_alias (
    boundary_id  TEXT NOT NULL REFERENCES boundary (id),
    advisory_id  TEXT NOT NULL,
    alias        TEXT NOT NULL,
    PRIMARY KEY (boundary_id, advisory_id, alias)
);

CREATE TABLE kev_entry (
    boundary_id      TEXT NOT NULL REFERENCES boundary (id),
    cve_id           TEXT NOT NULL,
    date_added       TEXT NOT NULL,
    catalog_version  TEXT NOT NULL,
    source_id        TEXT NOT NULL,
    removed_in       TEXT CHECK (removed_in IS NULL OR removed_in > catalog_version),
    PRIMARY KEY (boundary_id, cve_id),
    FOREIGN KEY (boundary_id, source_id) REFERENCES advisory_source (boundary_id, id)
);

CREATE TABLE epss_score (
    boundary_id     TEXT NOT NULL REFERENCES boundary (id),
    cve_id          TEXT NOT NULL,
    score_pcm       BIGINT NOT NULL CHECK (score_pcm BETWEEN 0 AND 100000),
    percentile_pcm  BIGINT NOT NULL CHECK (percentile_pcm BETWEEN 0 AND 100000),
    score_date      TEXT NOT NULL,
    model_version   TEXT NOT NULL,
    source_id       TEXT NOT NULL,
    PRIMARY KEY (boundary_id, cve_id),
    FOREIGN KEY (boundary_id, source_id) REFERENCES advisory_source (boundary_id, id)
);

CREATE TABLE vuln_match (
    boundary_id           TEXT NOT NULL REFERENCES boundary (id),
    scan_run_id           TEXT NOT NULL,
    dedup_key             TEXT NOT NULL,
    winner_id             TEXT NOT NULL,
    withheld_aliases_jcs  TEXT NOT NULL,
    purl                  TEXT NOT NULL,
    status                TEXT NOT NULL CHECK (status IN ('affected', 'undecided')),
    PRIMARY KEY (boundary_id, scan_run_id, dedup_key),
    FOREIGN KEY (boundary_id, scan_run_id) REFERENCES scan_run (boundary_id, id)
);

CREATE TABLE finding (
    boundary_id     TEXT NOT NULL REFERENCES boundary (id),
    id              TEXT NOT NULL,
    engagement_id   TEXT NOT NULL,
    dedup_key       TEXT NOT NULL,
    kind            TEXT NOT NULL,
    status          TEXT NOT NULL,
    first_seen_run  TEXT NOT NULL,
    last_seen_run   TEXT NOT NULL,
    version         BIGINT NOT NULL CHECK (version >= 1),
    PRIMARY KEY (boundary_id, id),
    UNIQUE (boundary_id, engagement_id, dedup_key),
    FOREIGN KEY (boundary_id, engagement_id) REFERENCES engagement (boundary_id, id),
    FOREIGN KEY (boundary_id, first_seen_run) REFERENCES scan_run (boundary_id, id),
    FOREIGN KEY (boundary_id, last_seen_run) REFERENCES scan_run (boundary_id, id)
);

CREATE TABLE ranking_run (
    boundary_id            TEXT NOT NULL REFERENCES boundary (id),
    scan_run_id            TEXT NOT NULL,
    policy_id              TEXT NOT NULL,
    policy_version         BIGINT NOT NULL,
    policy_sha256          TEXT NOT NULL,
    ordering_coverage_jcs  TEXT NOT NULL,
    PRIMARY KEY (boundary_id, scan_run_id),
    FOREIGN KEY (boundary_id, scan_run_id) REFERENCES scan_run (boundary_id, id)
);

CREATE TABLE ranking (
    boundary_id      TEXT NOT NULL REFERENCES boundary (id),
    scan_run_id      TEXT NOT NULL,
    finding_id       TEXT NOT NULL,
    position         BIGINT NOT NULL CHECK (position >= 1),
    tier             BIGINT NOT NULL CHECK (tier BETWEEN 1 AND 4),
    explanation_jcs  TEXT NOT NULL,
    PRIMARY KEY (boundary_id, scan_run_id, finding_id),
    UNIQUE (boundary_id, scan_run_id, position),
    FOREIGN KEY (boundary_id, scan_run_id) REFERENCES ranking_run (boundary_id, scan_run_id),
    FOREIGN KEY (boundary_id, finding_id) REFERENCES finding (boundary_id, id)
);

CREATE TABLE blob (
    boundary_id      TEXT NOT NULL REFERENCES boundary (id),
    blake3           TEXT NOT NULL,
    sha256           TEXT NOT NULL,
    size             BIGINT NOT NULL CHECK (size >= 0),
    content          BYTEA,
    retention_class  TEXT NOT NULL,
    created_at       TEXT NOT NULL,
    purged_at        TEXT,
    PRIMARY KEY (boundary_id, blake3),
    CHECK ((content IS NULL) = (purged_at IS NOT NULL))
);

CREATE INDEX blob_by_retention ON blob (boundary_id, retention_class, created_at);

CREATE TABLE evidence_link (
    boundary_id      TEXT NOT NULL REFERENCES boundary (id),
    engagement_id    TEXT NOT NULL,
    seq              BIGINT NOT NULL CHECK (seq >= 1),
    prev             TEXT NOT NULL,
    content_sha256   TEXT NOT NULL,
    content_blake3   TEXT NOT NULL,
    content_type     TEXT NOT NULL,
    size             BIGINT NOT NULL CHECK (size >= 0),
    captured_at      TEXT NOT NULL,
    producer         TEXT NOT NULL,
    retention_class  TEXT NOT NULL,
    idempotency_key  TEXT NOT NULL,
    link_hash        TEXT NOT NULL,
    PRIMARY KEY (boundary_id, engagement_id, seq),
    UNIQUE (boundary_id, engagement_id, idempotency_key),
    FOREIGN KEY (boundary_id, engagement_id) REFERENCES engagement (boundary_id, id)
);

CREATE INDEX evidence_link_by_content ON evidence_link (boundary_id, content_blake3);

CREATE TABLE evidence_checkpoint (
    boundary_id    TEXT NOT NULL REFERENCES boundary (id),
    engagement_id  TEXT NOT NULL,
    seq            BIGINT NOT NULL CHECK (seq >= 1),
    link_hash      TEXT NOT NULL,
    signer_fp      TEXT NOT NULL,
    signature      BYTEA NOT NULL,
    created_at     TEXT NOT NULL,
    PRIMARY KEY (boundary_id, engagement_id, seq),
    FOREIGN KEY (boundary_id, engagement_id) REFERENCES engagement (boundary_id, id)
);

CREATE TABLE audit_link (
    boundary_id  TEXT NOT NULL REFERENCES boundary (id),
    seq          BIGINT NOT NULL CHECK (seq >= 1),
    prev         TEXT NOT NULL,
    at           TEXT NOT NULL,
    actor        TEXT NOT NULL,
    action       TEXT NOT NULL,
    subject      TEXT NOT NULL,
    outcome      TEXT NOT NULL CHECK (outcome IN ('allowed', 'refused', 'recorded')),
    reason       TEXT,
    details_jcs  TEXT NOT NULL,
    link_hash    TEXT NOT NULL,
    PRIMARY KEY (boundary_id, seq)
);

CREATE TABLE job (
    boundary_id       TEXT NOT NULL REFERENCES boundary (id),
    id                TEXT NOT NULL,
    kind              TEXT NOT NULL CHECK (kind IN ('scan', 'catalogue-import', 'purge')),
    idempotency_key   TEXT NOT NULL,
    state             TEXT NOT NULL CHECK (state IN ('queued', 'leased', 'succeeded', 'failed')),
    payload_jcs       TEXT NOT NULL,
    lease_owner       TEXT,
    lease_expires_at  TEXT,
    fencing_token     BIGINT NOT NULL CHECK (fencing_token >= 0),
    attempts          BIGINT NOT NULL CHECK (attempts >= 0),
    not_before        TEXT NOT NULL,
    result_jcs        TEXT,
    PRIMARY KEY (boundary_id, id)
);

CREATE INDEX job_by_claim_order ON job (state, not_before, id);

CREATE TABLE retention_policy (
    boundary_id  TEXT NOT NULL REFERENCES boundary (id),
    id           TEXT NOT NULL,
    policy_jcs   TEXT NOT NULL,
    sha256       TEXT NOT NULL,
    signature    BYTEA NOT NULL,
    approved_by  TEXT NOT NULL,
    loaded_at    TEXT NOT NULL,
    PRIMARY KEY (boundary_id, id)
);

CREATE TABLE legal_hold (
    boundary_id   TEXT NOT NULL REFERENCES boundary (id),
    id            TEXT NOT NULL,
    subject_kind  TEXT NOT NULL,
    subject_id    TEXT NOT NULL,
    placed_by     TEXT NOT NULL,
    reason        TEXT NOT NULL,
    placed_at     TEXT NOT NULL,
    released_at   TEXT,
    PRIMARY KEY (boundary_id, id)
);

-- Enable and force Row-Level Security on every table (INV-95).
ALTER TABLE boundary ENABLE ROW LEVEL SECURITY;
ALTER TABLE boundary FORCE ROW LEVEL SECURITY;
CREATE POLICY boundary_isolation ON boundary
    USING (id = NULLIF(current_setting('app.boundary_id', true), ''))
    WITH CHECK (id = NULLIF(current_setting('app.boundary_id', true), ''));

DO $$
DECLARE
    tbl TEXT;
BEGIN
    FOREACH tbl IN ARRAY ARRAY[
        'principal',
        'credential',
        'role_binding',
        'aup_acceptance',
        'engagement',
        'scan_run',
        'producer_manifest',
        'component',
        'component_edge',
        'coverage_entry',
        'advisory_source',
        'sync_run',
        'advisory_revision',
        'advisory_affected',
        'advisory_alias',
        'kev_entry',
        'epss_score',
        'vuln_match',
        'finding',
        'ranking_run',
        'ranking',
        'blob',
        'evidence_link',
        'evidence_checkpoint',
        'audit_link',
        'job',
        'retention_policy',
        'legal_hold'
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

-- Narrow SECURITY DEFINER job claim function so workers can claim across boundaries
-- without granting broad cross-tenant reads to the application role (INV-95, INV-105).
-- Owned by the migrator role; BYPASSRLS is NOT granted to the application role.
CREATE POLICY job_queue_dispatch_select ON job
    FOR SELECT
    TO CURRENT_USER
    USING (true);
CREATE POLICY job_queue_dispatch_update ON job
    FOR UPDATE
    TO CURRENT_USER
    USING (true)
    WITH CHECK (true);

CREATE OR REPLACE FUNCTION corro_claim_job(
    p_worker TEXT,
    p_kinds TEXT[],
    p_lease_expires_at TEXT,
    p_now TEXT
)
RETURNS TABLE (
    boundary_id TEXT,
    id TEXT,
    kind TEXT,
    payload_jcs TEXT,
    fencing_token BIGINT,
    attempts BIGINT,
    lease_expires_at TEXT
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
BEGIN
    RETURN QUERY
    WITH next_job AS (
        SELECT j.boundary_id, j.id
        FROM job j
        WHERE j.kind = ANY (p_kinds)
          AND j.not_before <= p_now
          AND (
              j.state = 'queued'
              OR (j.state = 'leased' AND j.lease_expires_at <= p_now)
          )
        ORDER BY j.not_before, j.id
        LIMIT 1
        FOR UPDATE SKIP LOCKED
    )
    UPDATE job AS target
    SET state = 'leased',
        lease_owner = p_worker,
        lease_expires_at = p_lease_expires_at,
        fencing_token = target.fencing_token + 1,
        attempts = target.attempts + 1
    FROM next_job
    WHERE target.boundary_id = next_job.boundary_id
      AND target.id = next_job.id
    RETURNING
        target.boundary_id,
        target.id,
        target.kind,
        target.payload_jcs,
        target.fencing_token,
        target.attempts,
        target.lease_expires_at;
END;
$$;

REVOKE ALL ON FUNCTION corro_claim_job(TEXT, TEXT[], TEXT, TEXT) FROM PUBLIC;
