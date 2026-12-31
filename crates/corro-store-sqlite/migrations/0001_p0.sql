-- 0001_p0: the P0 schema. Consolidated until the first release (0.1.0);
-- after that, schema changes are new files only (forward-only).
-- Every table carries boundary_id; every store call filters on it (INV-95).
-- Text columns hold canonical forms: identifiers, `sha256:`/`blake3:` digests,
-- RFC 3339 timestamps with six fractional digits, and canonical JSON (`*_jcs`).

CREATE TABLE boundary (
    id              TEXT NOT NULL PRIMARY KEY,
    kind            TEXT NOT NULL CHECK (kind IN ('local')),
    install_key_fp  TEXT NOT NULL,
    created_at      TEXT NOT NULL
) STRICT;

CREATE TABLE principal (
    boundary_id   TEXT NOT NULL REFERENCES boundary (id),
    id            TEXT NOT NULL,
    kind          TEXT NOT NULL CHECK (kind IN ('human', 'machine', 'deployment-operator')),
    display_name  TEXT NOT NULL,
    created_at    TEXT NOT NULL,
    PRIMARY KEY (boundary_id, id)
) STRICT;

CREATE TABLE credential (
    boundary_id   TEXT NOT NULL REFERENCES boundary (id),
    key_sha256    TEXT NOT NULL,
    principal_id  TEXT NOT NULL,
    kind          TEXT NOT NULL CHECK (kind IN ('local-key', 'bootstrap-local')),
    created_at    TEXT NOT NULL,
    revoked_at    TEXT,
    PRIMARY KEY (boundary_id, key_sha256),
    FOREIGN KEY (boundary_id, principal_id) REFERENCES principal (boundary_id, id)
) STRICT;

CREATE TABLE role_binding (
    boundary_id   TEXT NOT NULL REFERENCES boundary (id),
    principal_id  TEXT NOT NULL,
    role          TEXT NOT NULL CHECK (role IN ('administrator', 'analyst', 'reviewer', 'viewer')),
    PRIMARY KEY (boundary_id, principal_id, role),
    FOREIGN KEY (boundary_id, principal_id) REFERENCES principal (boundary_id, id)
) STRICT;

CREATE TABLE aup_acceptance (
    boundary_id   TEXT NOT NULL REFERENCES boundary (id),
    principal_id  TEXT NOT NULL,
    aup_version   TEXT NOT NULL,
    aup_sha256    TEXT NOT NULL,
    accepted_at   TEXT NOT NULL,
    PRIMARY KEY (boundary_id, principal_id, aup_version),
    FOREIGN KEY (boundary_id, principal_id) REFERENCES principal (boundary_id, id)
) STRICT;

CREATE TABLE engagement (
    boundary_id    TEXT NOT NULL REFERENCES boundary (id),
    id             TEXT NOT NULL,
    slug           TEXT NOT NULL,
    status         TEXT NOT NULL CHECK (status IN ('draft', 'active', 'completed', 'archived')),
    version        INTEGER NOT NULL CHECK (version >= 1),
    policy_jcs     TEXT NOT NULL,
    policy_sha256  TEXT NOT NULL,
    created_at     TEXT NOT NULL,
    archived_at    TEXT,
    PRIMARY KEY (boundary_id, id),
    UNIQUE (boundary_id, slug)
) STRICT;

CREATE TABLE scan_run (
    boundary_id          TEXT NOT NULL REFERENCES boundary (id),
    id                   TEXT NOT NULL,
    engagement_id        TEXT NOT NULL,
    ordinal              INTEGER NOT NULL CHECK (ordinal >= 1),
    target               TEXT NOT NULL,
    status               TEXT NOT NULL CHECK (status IN ('running', 'completed', 'failed')),
    admitted_at          TEXT NOT NULL,
    finished_at          TEXT,
    run_manifest_sha256  TEXT,
    coverage_status      TEXT CHECK (coverage_status IN ('complete', 'partial')),
    PRIMARY KEY (boundary_id, id),
    UNIQUE (boundary_id, engagement_id, ordinal),
    FOREIGN KEY (boundary_id, engagement_id) REFERENCES engagement (boundary_id, id)
) STRICT;

CREATE TABLE producer_manifest (
    boundary_id   TEXT NOT NULL REFERENCES boundary (id),
    scan_run_id   TEXT NOT NULL,
    producer      TEXT NOT NULL,
    manifest_jcs  TEXT NOT NULL,
    sha256        TEXT NOT NULL,
    PRIMARY KEY (boundary_id, scan_run_id, producer),
    FOREIGN KEY (boundary_id, scan_run_id) REFERENCES scan_run (boundary_id, id)
) STRICT;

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
) STRICT;

CREATE TABLE component_edge (
    boundary_id  TEXT NOT NULL REFERENCES boundary (id),
    scan_run_id  TEXT NOT NULL,
    parent       TEXT NOT NULL,
    child        TEXT NOT NULL,
    PRIMARY KEY (boundary_id, scan_run_id, parent, child),
    FOREIGN KEY (boundary_id, scan_run_id) REFERENCES scan_run (boundary_id, id)
) STRICT;

CREATE TABLE coverage_entry (
    boundary_id  TEXT NOT NULL REFERENCES boundary (id),
    scan_run_id  TEXT NOT NULL,
    dimension    TEXT NOT NULL,
    subject      TEXT NOT NULL,
    reason       TEXT NOT NULL,
    status       TEXT NOT NULL,
    PRIMARY KEY (boundary_id, scan_run_id, dimension, subject, reason),
    FOREIGN KEY (boundary_id, scan_run_id) REFERENCES scan_run (boundary_id, id)
) STRICT;

CREATE TABLE advisory_source (
    boundary_id  TEXT NOT NULL REFERENCES boundary (id),
    id           TEXT NOT NULL,
    kind         TEXT NOT NULL CHECK (kind IN ('osv', 'kev', 'epss')),
    ecosystem    TEXT,
    state        TEXT NOT NULL CHECK (state IN ('live', 'disabled', 'archived')),
    PRIMARY KEY (boundary_id, id)
) STRICT;

CREATE TABLE sync_run (
    boundary_id   TEXT NOT NULL REFERENCES boundary (id),
    id            TEXT NOT NULL,
    source_id     TEXT NOT NULL,
    input_sha256  TEXT NOT NULL,
    status        TEXT NOT NULL CHECK (status IN ('complete', 'partial', 'failed')),
    processed     INTEGER NOT NULL CHECK (processed >= 0),
    skipped       INTEGER NOT NULL CHECK (skipped >= 0),
    quarantined   INTEGER NOT NULL CHECK (quarantined >= 0),
    unattached    INTEGER NOT NULL CHECK (unattached >= 0),
    started_at    TEXT NOT NULL,
    finished_at   TEXT,
    PRIMARY KEY (boundary_id, id),
    FOREIGN KEY (boundary_id, source_id) REFERENCES advisory_source (boundary_id, id)
) STRICT;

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
) STRICT;

CREATE TABLE advisory_affected (
    boundary_id   TEXT NOT NULL REFERENCES boundary (id),
    advisory_id   TEXT NOT NULL,
    doc_sha256    TEXT NOT NULL,
    ecosystem     TEXT NOT NULL,
    package       TEXT NOT NULL,
    ranges_jcs    TEXT NOT NULL,
    versions_jcs  TEXT NOT NULL,
    PRIMARY KEY (boundary_id, advisory_id, doc_sha256, ecosystem, package)
) STRICT;

CREATE INDEX advisory_affected_by_package
    ON advisory_affected (boundary_id, ecosystem, package);

CREATE TABLE advisory_alias (
    boundary_id  TEXT NOT NULL REFERENCES boundary (id),
    advisory_id  TEXT NOT NULL,
    alias        TEXT NOT NULL,
    PRIMARY KEY (boundary_id, advisory_id, alias)
) STRICT;

CREATE TABLE kev_entry (
    boundary_id      TEXT NOT NULL REFERENCES boundary (id),
    cve_id           TEXT NOT NULL,
    date_added       TEXT NOT NULL,
    catalog_version  TEXT NOT NULL,
    source_id        TEXT NOT NULL,
    -- The catalogue version that no longer lists the CVE; NULL while listed.
    removed_in       TEXT CHECK (removed_in IS NULL OR removed_in > catalog_version),
    PRIMARY KEY (boundary_id, cve_id),
    FOREIGN KEY (boundary_id, source_id) REFERENCES advisory_source (boundary_id, id)
) STRICT;

CREATE TABLE epss_score (
    boundary_id     TEXT NOT NULL REFERENCES boundary (id),
    cve_id          TEXT NOT NULL,
    score_pcm       INTEGER NOT NULL CHECK (score_pcm BETWEEN 0 AND 100000),
    percentile_pcm  INTEGER NOT NULL CHECK (percentile_pcm BETWEEN 0 AND 100000),
    score_date      TEXT NOT NULL,
    model_version   TEXT NOT NULL,
    source_id       TEXT NOT NULL,
    PRIMARY KEY (boundary_id, cve_id),
    FOREIGN KEY (boundary_id, source_id) REFERENCES advisory_source (boundary_id, id)
) STRICT;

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
) STRICT;

CREATE TABLE finding (
    boundary_id     TEXT NOT NULL REFERENCES boundary (id),
    id              TEXT NOT NULL,
    engagement_id   TEXT NOT NULL,
    dedup_key       TEXT NOT NULL,
    kind            TEXT NOT NULL,
    status          TEXT NOT NULL,
    first_seen_run  TEXT NOT NULL,
    last_seen_run   TEXT NOT NULL,
    version         INTEGER NOT NULL CHECK (version >= 1),
    PRIMARY KEY (boundary_id, id),
    UNIQUE (boundary_id, engagement_id, dedup_key),
    FOREIGN KEY (boundary_id, engagement_id) REFERENCES engagement (boundary_id, id),
    FOREIGN KEY (boundary_id, first_seen_run) REFERENCES scan_run (boundary_id, id),
    FOREIGN KEY (boundary_id, last_seen_run) REFERENCES scan_run (boundary_id, id)
) STRICT;

CREATE TABLE ranking_run (
    boundary_id            TEXT NOT NULL REFERENCES boundary (id),
    scan_run_id            TEXT NOT NULL,
    policy_id              TEXT NOT NULL,
    policy_version         INTEGER NOT NULL,
    policy_sha256          TEXT NOT NULL,
    ordering_coverage_jcs  TEXT NOT NULL,
    PRIMARY KEY (boundary_id, scan_run_id),
    FOREIGN KEY (boundary_id, scan_run_id) REFERENCES scan_run (boundary_id, id)
) STRICT;

CREATE TABLE ranking (
    boundary_id      TEXT NOT NULL REFERENCES boundary (id),
    scan_run_id      TEXT NOT NULL,
    finding_id       TEXT NOT NULL,
    position         INTEGER NOT NULL CHECK (position >= 1),
    tier             INTEGER NOT NULL CHECK (tier BETWEEN 1 AND 4),
    explanation_jcs  TEXT NOT NULL,
    PRIMARY KEY (boundary_id, scan_run_id, finding_id),
    UNIQUE (boundary_id, scan_run_id, position),
    FOREIGN KEY (boundary_id, scan_run_id) REFERENCES ranking_run (boundary_id, scan_run_id),
    FOREIGN KEY (boundary_id, finding_id) REFERENCES finding (boundary_id, id)
) STRICT;

CREATE TABLE blob (
    boundary_id      TEXT NOT NULL REFERENCES boundary (id),
    blake3           TEXT NOT NULL,
    sha256           TEXT NOT NULL,
    size             INTEGER NOT NULL CHECK (size >= 0),
    content          BLOB,
    retention_class  TEXT NOT NULL,
    created_at       TEXT NOT NULL,
    purged_at        TEXT,
    PRIMARY KEY (boundary_id, blake3),
    CHECK ((content IS NULL) = (purged_at IS NOT NULL))
) STRICT;

CREATE INDEX blob_by_retention ON blob (boundary_id, retention_class, created_at);

CREATE TABLE evidence_link (
    boundary_id      TEXT NOT NULL REFERENCES boundary (id),
    engagement_id    TEXT NOT NULL,
    seq              INTEGER NOT NULL CHECK (seq >= 1),
    prev             TEXT NOT NULL,
    content_sha256   TEXT NOT NULL,
    content_blake3   TEXT NOT NULL,
    content_type     TEXT NOT NULL,
    size             INTEGER NOT NULL CHECK (size >= 0),
    captured_at      TEXT NOT NULL,
    producer         TEXT NOT NULL,
    retention_class  TEXT NOT NULL,
    idempotency_key  TEXT NOT NULL,
    link_hash        TEXT NOT NULL,
    PRIMARY KEY (boundary_id, engagement_id, seq),
    UNIQUE (boundary_id, engagement_id, idempotency_key),
    FOREIGN KEY (boundary_id, engagement_id) REFERENCES engagement (boundary_id, id)
) STRICT;

CREATE INDEX evidence_link_by_content ON evidence_link (boundary_id, content_blake3);

CREATE TABLE evidence_checkpoint (
    boundary_id    TEXT NOT NULL REFERENCES boundary (id),
    engagement_id  TEXT NOT NULL,
    seq            INTEGER NOT NULL CHECK (seq >= 1),
    link_hash      TEXT NOT NULL,
    signer_fp      TEXT NOT NULL,
    signature      BLOB NOT NULL,
    created_at     TEXT NOT NULL,
    PRIMARY KEY (boundary_id, engagement_id, seq),
    FOREIGN KEY (boundary_id, engagement_id) REFERENCES engagement (boundary_id, id)
) STRICT;

CREATE TABLE audit_link (
    boundary_id  TEXT NOT NULL REFERENCES boundary (id),
    seq          INTEGER NOT NULL CHECK (seq >= 1),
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
) STRICT;

CREATE TABLE job (
    boundary_id       TEXT NOT NULL REFERENCES boundary (id),
    id                TEXT NOT NULL,
    kind              TEXT NOT NULL CHECK (kind IN ('scan', 'catalogue-import', 'purge')),
    idempotency_key   TEXT NOT NULL,
    state             TEXT NOT NULL CHECK (state IN ('queued', 'leased', 'succeeded', 'failed')),
    payload_jcs       TEXT NOT NULL,
    lease_owner       TEXT,
    lease_expires_at  TEXT,
    fencing_token     INTEGER NOT NULL CHECK (fencing_token >= 0),
    attempts          INTEGER NOT NULL CHECK (attempts >= 0),
    not_before        TEXT NOT NULL,
    result_jcs        TEXT,
    PRIMARY KEY (boundary_id, id)
) STRICT;

CREATE INDEX job_by_claim_order ON job (state, not_before, id);

CREATE TABLE retention_policy (
    boundary_id  TEXT NOT NULL REFERENCES boundary (id),
    id           TEXT NOT NULL,
    policy_jcs   TEXT NOT NULL,
    sha256       TEXT NOT NULL,
    signature    BLOB NOT NULL,
    approved_by  TEXT NOT NULL,
    loaded_at    TEXT NOT NULL,
    PRIMARY KEY (boundary_id, id)
) STRICT;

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
) STRICT;
