-- 0005_p4 (PostgreSQL): Phase P4 fleet agent, runtime detection & incidents,
-- governed defensive response, read-only cloud posture, and data governance
-- with ENABLE/FORCE ROW LEVEL SECURITY (`INV-75..84`, `INV-92`, `INV-95`, `INV-104`, `R-7`).
-- Never alters 0001_p0.sql, 0002_p1.sql, 0003_p2.sql, or 0004_p3.sql.

CREATE TABLE agent_enrollment_token (
    boundary_id        TEXT NOT NULL REFERENCES boundary (id),
    id                 TEXT NOT NULL,
    token_sha256       TEXT NOT NULL,
    agent_group        TEXT NOT NULL,
    expires_at         TEXT NOT NULL,
    consumed_at        TEXT,
    consumed_by_agent  TEXT,
    created_by         TEXT NOT NULL,
    created_at         TEXT NOT NULL,
    PRIMARY KEY (boundary_id, id),
    UNIQUE (boundary_id, token_sha256)
);

CREATE TABLE agent_record (
    boundary_id        TEXT NOT NULL REFERENCES boundary (id),
    id                 TEXT NOT NULL,
    agent_group        TEXT NOT NULL,
    version            TEXT NOT NULL,
    cert_serial        TEXT NOT NULL,
    cert_fingerprint   TEXT NOT NULL,
    public_key_hex     TEXT NOT NULL,
    status             TEXT NOT NULL CHECK (status IN ('active', 'revoked', 'stale')),
    last_heartbeat_at  TEXT NOT NULL,
    healthy            BIGINT NOT NULL DEFAULT 1 CHECK (healthy IN (0, 1)),
    health_reason      TEXT,
    enrolled_at        TEXT NOT NULL,
    revoked_at         TEXT,
    PRIMARY KEY (boundary_id, id),
    UNIQUE (boundary_id, cert_serial),
    UNIQUE (boundary_id, cert_fingerprint)
);

CREATE TABLE agent_cert_revocation (
    boundary_id       TEXT NOT NULL REFERENCES boundary (id),
    id                TEXT NOT NULL,
    agent_id          TEXT NOT NULL,
    cert_serial       TEXT NOT NULL,
    cert_fingerprint  TEXT NOT NULL,
    reason            TEXT NOT NULL,
    revoked_by        TEXT NOT NULL,
    revoked_at        TEXT NOT NULL,
    PRIMARY KEY (boundary_id, id),
    UNIQUE (boundary_id, cert_serial),
    FOREIGN KEY (boundary_id, agent_id) REFERENCES agent_record (boundary_id, id)
);

CREATE TABLE agent_telemetry (
    boundary_id     TEXT NOT NULL REFERENCES boundary (id),
    id              TEXT NOT NULL,
    agent_id        TEXT NOT NULL,
    seq             BIGINT NOT NULL CHECK (seq >= 1),
    payload_jcs     TEXT NOT NULL,
    payload_sha256  TEXT NOT NULL,
    signature_hex   TEXT NOT NULL,
    occurred_at     TEXT NOT NULL,
    received_at     TEXT NOT NULL,
    PRIMARY KEY (boundary_id, id),
    UNIQUE (boundary_id, agent_id, seq),
    FOREIGN KEY (boundary_id, agent_id) REFERENCES agent_record (boundary_id, id)
);

CREATE TABLE update_manifest (
    boundary_id        TEXT NOT NULL REFERENCES boundary (id),
    id                 TEXT NOT NULL,
    version            TEXT NOT NULL,
    key_id             TEXT NOT NULL,
    previous_key_id    TEXT,
    artifact_sha256    TEXT NOT NULL,
    payload_jcs        TEXT NOT NULL,
    signature_hex      TEXT NOT NULL,
    signer_pubkey_hex  TEXT NOT NULL,
    created_at         TEXT NOT NULL,
    PRIMARY KEY (boundary_id, id),
    UNIQUE (boundary_id, version)
);

CREATE TABLE rollout_plan (
    boundary_id        TEXT NOT NULL REFERENCES boundary (id),
    id                 TEXT NOT NULL,
    target_version     TEXT NOT NULL,
    version_floor      TEXT NOT NULL,
    canary_groups_jcs  TEXT NOT NULL,
    state              TEXT NOT NULL CHECK (state IN ('canary', 'promoted', 'halted')),
    halt_reason        TEXT,
    created_by         TEXT NOT NULL,
    created_at         TEXT NOT NULL,
    updated_at         TEXT NOT NULL,
    PRIMARY KEY (boundary_id, id)
);

CREATE TABLE detection_record (
    boundary_id      TEXT NOT NULL REFERENCES boundary (id),
    id               TEXT NOT NULL,
    engagement_id    TEXT NOT NULL,
    agent_id         TEXT,
    source_event_id  TEXT NOT NULL,
    event_kind       TEXT NOT NULL,
    severity         TEXT NOT NULL CHECK (severity IN ('info', 'low', 'medium', 'high', 'critical')),
    payload_jcs      TEXT NOT NULL,
    payload_sha256   TEXT NOT NULL,
    evidence_seq     BIGINT NOT NULL CHECK (evidence_seq >= 1),
    occurred_at      TEXT NOT NULL,
    received_at      TEXT NOT NULL,
    PRIMARY KEY (boundary_id, id),
    UNIQUE (boundary_id, engagement_id, source_event_id),
    FOREIGN KEY (boundary_id, engagement_id) REFERENCES engagement (boundary_id, id)
);

CREATE INDEX detection_record_by_eng_received
    ON detection_record (boundary_id, engagement_id, received_at, id);

CREATE TABLE correlation_checkpoint (
    boundary_id        TEXT NOT NULL REFERENCES boundary (id),
    id                 TEXT NOT NULL,
    engagement_id      TEXT NOT NULL,
    last_received_at   TEXT NOT NULL,
    last_detection_id  TEXT NOT NULL,
    processed_count    BIGINT NOT NULL CHECK (processed_count >= 0),
    dlq_count          BIGINT NOT NULL CHECK (dlq_count >= 0),
    updated_at         TEXT NOT NULL,
    PRIMARY KEY (boundary_id, id),
    UNIQUE (boundary_id, engagement_id),
    FOREIGN KEY (boundary_id, engagement_id) REFERENCES engagement (boundary_id, id)
);

CREATE TABLE correlation_dlq (
    boundary_id    TEXT NOT NULL REFERENCES boundary (id),
    id             TEXT NOT NULL,
    engagement_id  TEXT NOT NULL,
    detection_id   TEXT NOT NULL,
    reason         TEXT NOT NULL,
    raw_sha256     TEXT NOT NULL,
    recorded_at    TEXT NOT NULL,
    PRIMARY KEY (boundary_id, id),
    UNIQUE (boundary_id, detection_id),
    FOREIGN KEY (boundary_id, engagement_id) REFERENCES engagement (boundary_id, id)
);

CREATE TABLE incident_projection (
    boundary_id      TEXT NOT NULL REFERENCES boundary (id),
    id               TEXT NOT NULL,
    engagement_id    TEXT NOT NULL,
    correlation_key  TEXT NOT NULL,
    state            TEXT NOT NULL CHECK (state IN (
        'reported', 'acknowledged', 'under-investigation', 'contained',
        'eradicated', 'recovered', 'closed'
    )),
    disposition      TEXT NOT NULL DEFAULT 'open',
    risk             TEXT NOT NULL CHECK (risk IN ('info', 'low', 'medium', 'high', 'critical')),
    reopen_count     BIGINT NOT NULL DEFAULT 0 CHECK (reopen_count >= 0),
    detection_count  BIGINT NOT NULL DEFAULT 0 CHECK (detection_count >= 0),
    version          BIGINT NOT NULL DEFAULT 1 CHECK (version >= 1),
    first_seen_at    TEXT NOT NULL,
    last_event_at    TEXT NOT NULL,
    updated_at       TEXT NOT NULL,
    PRIMARY KEY (boundary_id, id),
    UNIQUE (boundary_id, engagement_id, correlation_key),
    FOREIGN KEY (boundary_id, engagement_id) REFERENCES engagement (boundary_id, id)
);

CREATE TABLE incident_event (
    boundary_id    TEXT NOT NULL REFERENCES boundary (id),
    id             TEXT NOT NULL,
    incident_id    TEXT NOT NULL,
    engagement_id  TEXT NOT NULL,
    seq            BIGINT NOT NULL CHECK (seq >= 1),
    event_kind     TEXT NOT NULL,
    from_state     TEXT,
    to_state       TEXT NOT NULL,
    detection_id   TEXT,
    actor_id       TEXT NOT NULL,
    detail_jcs     TEXT NOT NULL,
    occurred_at    TEXT NOT NULL,
    PRIMARY KEY (boundary_id, id),
    UNIQUE (boundary_id, incident_id, seq),
    FOREIGN KEY (boundary_id, incident_id) REFERENCES incident_projection (boundary_id, id)
);

CREATE TABLE response_operation (
    boundary_id            TEXT NOT NULL REFERENCES boundary (id),
    id                     TEXT NOT NULL,
    engagement_id          TEXT NOT NULL,
    incident_id            TEXT,
    action_kind            TEXT NOT NULL CHECK (action_kind IN (
        'isolate-network-fixture',
        'quarantine-artifact-fixture',
        'stop-process-fixture'
    )),
    target_ref             TEXT NOT NULL,
    reversal_kind          TEXT NOT NULL CHECK (reversal_kind IN (
        'restore-network-fixture',
        'restore-artifact-fixture',
        'restart-process-fixture'
    )),
    reversal_jcs           TEXT NOT NULL,
    blast_radius           TEXT NOT NULL CHECK (blast_radius IN ('single-fixture', 'service-group-fixture')),
    reversibility          TEXT NOT NULL CHECK (reversibility IN ('reversible', 'partially-reversible')),
    idempotency_key        TEXT NOT NULL,
    state                  TEXT NOT NULL CHECK (state IN (
        'proposed', 'approved', 'applied', 'verified', 'failed',
        'rolled-back', 'manual-intervention-required'
    )),
    halt_epoch_at_approve  BIGINT NOT NULL DEFAULT 0 CHECK (halt_epoch_at_approve >= 0),
    proposed_by            TEXT NOT NULL,
    approved_by            TEXT,
    applied_at             TEXT,
    verified_at            TEXT,
    verified_by            TEXT,
    outcome_detail         TEXT,
    created_at             TEXT NOT NULL,
    updated_at             TEXT NOT NULL,
    PRIMARY KEY (boundary_id, id),
    UNIQUE (boundary_id, idempotency_key),
    FOREIGN KEY (boundary_id, engagement_id) REFERENCES engagement (boundary_id, id)
);

CREATE TABLE response_journal (
    boundary_id   TEXT NOT NULL REFERENCES boundary (id),
    id            TEXT NOT NULL,
    operation_id  TEXT NOT NULL,
    seq           BIGINT NOT NULL CHECK (seq >= 1),
    step_kind     TEXT NOT NULL,
    state         TEXT NOT NULL,
    detail_jcs    TEXT NOT NULL,
    actor_id      TEXT NOT NULL,
    recorded_at   TEXT NOT NULL,
    PRIMARY KEY (boundary_id, id),
    UNIQUE (boundary_id, operation_id, seq),
    FOREIGN KEY (boundary_id, operation_id) REFERENCES response_operation (boundary_id, id)
);

CREATE TABLE response_halt_fence (
    boundary_id  TEXT NOT NULL REFERENCES boundary (id),
    id           TEXT NOT NULL,
    epoch        BIGINT NOT NULL CHECK (epoch >= 1),
    halted       BIGINT NOT NULL CHECK (halted IN (0, 1)),
    reason       TEXT NOT NULL,
    advanced_by  TEXT NOT NULL,
    advanced_at  TEXT NOT NULL,
    PRIMARY KEY (boundary_id, id),
    UNIQUE (boundary_id, epoch)
);

CREATE TABLE cloud_snapshot (
    boundary_id      TEXT NOT NULL REFERENCES boundary (id),
    id               TEXT NOT NULL,
    engagement_id    TEXT NOT NULL,
    provider         TEXT NOT NULL,
    operation_name   TEXT NOT NULL CHECK (operation_name IN (
        'read_iam_policies',
        'read_storage_encryption',
        'read_network_exposure',
        'read_logging_status'
    )),
    snapshot_sha256  TEXT NOT NULL,
    coverage_status  TEXT NOT NULL CHECK (coverage_status IN ('complete', 'partial', 'unknown')),
    captured_at      TEXT NOT NULL,
    imported_by      TEXT NOT NULL,
    created_at       TEXT NOT NULL,
    PRIMARY KEY (boundary_id, id),
    FOREIGN KEY (boundary_id, engagement_id) REFERENCES engagement (boundary_id, id)
);

CREATE TABLE cloud_posture_result (
    boundary_id    TEXT NOT NULL REFERENCES boundary (id),
    id             TEXT NOT NULL,
    snapshot_id    TEXT NOT NULL,
    engagement_id  TEXT NOT NULL,
    rule_id        TEXT NOT NULL,
    resource_ref   TEXT NOT NULL,
    status         TEXT NOT NULL CHECK (status IN ('pass', 'fail', 'unknown')),
    severity       TEXT NOT NULL CHECK (severity IN ('info', 'low', 'medium', 'high', 'critical')),
    detail_jcs     TEXT NOT NULL,
    recorded_at    TEXT NOT NULL,
    PRIMARY KEY (boundary_id, id),
    UNIQUE (boundary_id, snapshot_id, rule_id, resource_ref),
    FOREIGN KEY (boundary_id, snapshot_id) REFERENCES cloud_snapshot (boundary_id, id)
);

CREATE TABLE erasure_record (
    boundary_id   TEXT NOT NULL REFERENCES boundary (id),
    id            TEXT NOT NULL,
    subject_kind  TEXT NOT NULL,
    subject_id    TEXT NOT NULL,
    scope         TEXT NOT NULL,
    state         TEXT NOT NULL CHECK (state IN ('pending', 'completed', 'blocked-hold', 'failed')),
    rows_erased   BIGINT NOT NULL DEFAULT 0 CHECK (rows_erased >= 0),
    attempts      BIGINT NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    last_error    TEXT,
    requested_by  TEXT NOT NULL,
    requested_at  TEXT NOT NULL,
    completed_at  TEXT,
    PRIMARY KEY (boundary_id, id)
);

CREATE TABLE data_export_job (
    boundary_id    TEXT NOT NULL REFERENCES boundary (id),
    id             TEXT NOT NULL,
    subject_kind   TEXT NOT NULL,
    subject_id     TEXT NOT NULL,
    export_sha256  TEXT NOT NULL,
    row_count      BIGINT NOT NULL CHECK (row_count >= 0),
    requested_by   TEXT NOT NULL,
    requested_at   TEXT NOT NULL,
    PRIMARY KEY (boundary_id, id)
);

CREATE TABLE chain_tombstone (
    boundary_id          TEXT NOT NULL REFERENCES boundary (id),
    id                   TEXT NOT NULL,
    chain_kind           TEXT NOT NULL CHECK (chain_kind IN ('evidence', 'audit')),
    engagement_id        TEXT,
    expired_through_seq  BIGINT NOT NULL CHECK (expired_through_seq >= 1),
    tip_hash             TEXT NOT NULL,
    cutoff_at            TEXT NOT NULL,
    signer_key_hex       TEXT NOT NULL,
    signature_hex        TEXT NOT NULL,
    created_at           TEXT NOT NULL,
    PRIMARY KEY (boundary_id, id)
);

CREATE TABLE expiry_checkpoint (
    boundary_id      TEXT NOT NULL REFERENCES boundary (id),
    id               TEXT NOT NULL,
    tombstone_id     TEXT NOT NULL,
    chain_kind       TEXT NOT NULL CHECK (chain_kind IN ('evidence', 'audit')),
    engagement_id    TEXT,
    checkpoint_seq   BIGINT NOT NULL CHECK (checkpoint_seq >= 1),
    checkpoint_hash  TEXT NOT NULL,
    signer_key_hex   TEXT NOT NULL,
    signature_hex    TEXT NOT NULL,
    created_at       TEXT NOT NULL,
    PRIMARY KEY (boundary_id, id),
    FOREIGN KEY (boundary_id, tombstone_id) REFERENCES chain_tombstone (boundary_id, id)
);

DO $$
DECLARE
    tbl TEXT;
BEGIN
    FOREACH tbl IN ARRAY ARRAY[
        'agent_enrollment_token',
        'agent_record',
        'agent_cert_revocation',
        'agent_telemetry',
        'update_manifest',
        'rollout_plan',
        'detection_record',
        'correlation_checkpoint',
        'correlation_dlq',
        'incident_projection',
        'incident_event',
        'response_operation',
        'response_journal',
        'response_halt_fence',
        'cloud_snapshot',
        'cloud_posture_result',
        'erasure_record',
        'data_export_job',
        'chain_tombstone',
        'expiry_checkpoint'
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
