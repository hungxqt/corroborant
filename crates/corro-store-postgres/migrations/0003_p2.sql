-- 0003_p2 (PostgreSQL): Phase P2 forward-only schema additions with RLS (INV-95, R-13).
-- Never alters 0001_p0.sql or 0002_p1.sql.

CREATE TABLE advisory_retraction (
    boundary_id   TEXT NOT NULL REFERENCES boundary (id),
    id            TEXT NOT NULL,
    advisory_id   TEXT NOT NULL,
    source_id     TEXT NOT NULL,
    revision      TEXT NOT NULL,
    signer_fp     TEXT NOT NULL,
    signature     BYTEA NOT NULL,
    reason        TEXT NOT NULL,
    retracted_at  TEXT NOT NULL,
    PRIMARY KEY (boundary_id, id)
);

CREATE INDEX advisory_retraction_by_advisory
    ON advisory_retraction (boundary_id, advisory_id, retracted_at);

CREATE TABLE advisory_hit (
    boundary_id    TEXT NOT NULL REFERENCES boundary (id),
    id             TEXT NOT NULL,
    advisory_id    TEXT NOT NULL,
    purl           TEXT NOT NULL,
    asset_ref      TEXT NOT NULL,
    status         TEXT NOT NULL CHECK (status IN ('present', 'absent', 'retracted')),
    first_seen_at  TEXT NOT NULL,
    last_seen_at   TEXT NOT NULL,
    retracted_at   TEXT,
    PRIMARY KEY (boundary_id, id),
    UNIQUE (boundary_id, advisory_id, purl, asset_ref)
);

CREATE INDEX advisory_hit_by_status
    ON advisory_hit (boundary_id, status, last_seen_at);

CREATE TABLE sync_schedule (
    boundary_id       TEXT NOT NULL REFERENCES boundary (id),
    source_id         TEXT NOT NULL,
    interval_seconds  BIGINT NOT NULL CHECK (interval_seconds >= 60),
    next_run_at       TEXT NOT NULL,
    last_run_at       TEXT,
    enabled           BIGINT NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
    PRIMARY KEY (boundary_id, source_id)
);

CREATE TABLE campaign (
    boundary_id  TEXT NOT NULL REFERENCES boundary (id),
    id           TEXT NOT NULL,
    slug         TEXT NOT NULL,
    status       TEXT NOT NULL CHECK (status IN ('open', 'completed', 'archived')),
    created_at   TEXT NOT NULL,
    updated_at   TEXT NOT NULL,
    PRIMARY KEY (boundary_id, id),
    UNIQUE (boundary_id, slug)
);

CREATE TABLE campaign_engagement (
    boundary_id    TEXT NOT NULL REFERENCES boundary (id),
    campaign_id    TEXT NOT NULL,
    engagement_id  TEXT NOT NULL,
    role           TEXT NOT NULL CHECK (role IN ('baseline', 'retest')),
    PRIMARY KEY (boundary_id, campaign_id, engagement_id),
    FOREIGN KEY (boundary_id, campaign_id) REFERENCES campaign (boundary_id, id),
    FOREIGN KEY (boundary_id, engagement_id) REFERENCES engagement (boundary_id, id)
);

CREATE TABLE campaign_snapshot (
    boundary_id      TEXT NOT NULL REFERENCES boundary (id),
    id               TEXT NOT NULL,
    campaign_id      TEXT NOT NULL,
    engagement_id    TEXT NOT NULL,
    scan_run_id      TEXT NOT NULL,
    state            TEXT NOT NULL CHECK (state IN ('final', 'replaced')),
    coverage_status  TEXT NOT NULL CHECK (coverage_status IN ('complete', 'partial')),
    content_jcs      TEXT NOT NULL,
    content_sha256   TEXT NOT NULL,
    sealed_at        TEXT NOT NULL,
    PRIMARY KEY (boundary_id, id),
    FOREIGN KEY (boundary_id, campaign_id) REFERENCES campaign (boundary_id, id),
    FOREIGN KEY (boundary_id, engagement_id) REFERENCES engagement (boundary_id, id),
    FOREIGN KEY (boundary_id, scan_run_id) REFERENCES scan_run (boundary_id, id)
);

CREATE INDEX campaign_snapshot_by_campaign
    ON campaign_snapshot (boundary_id, campaign_id, sealed_at, id);

CREATE TABLE campaign_delta (
    boundary_id         TEXT NOT NULL REFERENCES boundary (id),
    id                  TEXT NOT NULL,
    campaign_id         TEXT NOT NULL,
    from_snapshot_id    TEXT NOT NULL,
    to_snapshot_id      TEXT NOT NULL,
    fixed_count         BIGINT NOT NULL CHECK (fixed_count >= 0),
    remaining_count     BIGINT NOT NULL CHECK (remaining_count >= 0),
    new_count           BIGINT NOT NULL CHECK (new_count >= 0),
    inconclusive_count  BIGINT NOT NULL CHECK (inconclusive_count >= 0),
    delta_jcs           TEXT NOT NULL,
    computed_at         TEXT NOT NULL,
    PRIMARY KEY (boundary_id, id),
    FOREIGN KEY (boundary_id, campaign_id) REFERENCES campaign (boundary_id, id)
);

CREATE TABLE campaign_signoff (
    boundary_id      TEXT NOT NULL REFERENCES boundary (id),
    id               TEXT NOT NULL,
    campaign_id      TEXT NOT NULL,
    snapshot_id      TEXT NOT NULL,
    status           TEXT NOT NULL CHECK (status IN ('drafting', 'in-force', 'replaced')),
    signed_by        TEXT NOT NULL,
    override_reason  TEXT,
    supersedes_id    TEXT,
    signed_at        TEXT NOT NULL,
    PRIMARY KEY (boundary_id, id),
    FOREIGN KEY (boundary_id, campaign_id) REFERENCES campaign (boundary_id, id),
    FOREIGN KEY (boundary_id, snapshot_id) REFERENCES campaign_snapshot (boundary_id, id)
);

CREATE TABLE finding_mention (
    boundary_id             TEXT NOT NULL REFERENCES boundary (id),
    id                      TEXT NOT NULL,
    finding_id              TEXT NOT NULL,
    comment_id              TEXT NOT NULL,
    mentioned_principal_id  TEXT NOT NULL,
    created_at              TEXT NOT NULL,
    PRIMARY KEY (boundary_id, id),
    FOREIGN KEY (boundary_id, finding_id) REFERENCES finding (boundary_id, id),
    FOREIGN KEY (boundary_id, comment_id) REFERENCES finding_comment (boundary_id, id),
    FOREIGN KEY (boundary_id, mentioned_principal_id) REFERENCES principal (boundary_id, id)
);

CREATE TABLE outbox_event (
    boundary_id      TEXT NOT NULL REFERENCES boundary (id),
    id               TEXT NOT NULL,
    idempotency_key  TEXT NOT NULL,
    schema_version   BIGINT NOT NULL CHECK (schema_version >= 1),
    event_kind       TEXT NOT NULL,
    payload_jcs      TEXT NOT NULL,
    mandatory_alert  BIGINT NOT NULL DEFAULT 0 CHECK (mandatory_alert IN (0, 1)),
    state            TEXT NOT NULL CHECK (state IN ('pending', 'delivered', 'failed')),
    attempts         BIGINT NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    next_attempt_at  TEXT NOT NULL,
    last_error       TEXT,
    created_at       TEXT NOT NULL,
    delivered_at     TEXT,
    PRIMARY KEY (boundary_id, id),
    UNIQUE (boundary_id, idempotency_key)
);

CREATE INDEX outbox_event_by_state
    ON outbox_event (boundary_id, state, next_attempt_at, id);

CREATE TABLE notification_rule (
    boundary_id  TEXT NOT NULL REFERENCES boundary (id),
    id           TEXT NOT NULL,
    event_kind   TEXT NOT NULL,
    channel_url  TEXT NOT NULL,
    enabled      BIGINT NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
    created_at   TEXT NOT NULL,
    PRIMARY KEY (boundary_id, id),
    UNIQUE (boundary_id, event_kind, channel_url)
);

CREATE TABLE publish_destination (
    boundary_id   TEXT NOT NULL REFERENCES boundary (id),
    id            TEXT NOT NULL,
    name          TEXT NOT NULL,
    kind          TEXT NOT NULL,
    endpoint_url  TEXT NOT NULL,
    enabled       BIGINT NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
    created_by    TEXT NOT NULL,
    created_at    TEXT NOT NULL,
    PRIMARY KEY (boundary_id, id),
    UNIQUE (boundary_id, name)
);

CREATE TABLE remote_write_journal (
    boundary_id      TEXT NOT NULL REFERENCES boundary (id),
    id               TEXT NOT NULL,
    destination_id   TEXT NOT NULL,
    idempotency_key  TEXT NOT NULL,
    payload_jcs      TEXT NOT NULL,
    payload_sha256   TEXT NOT NULL,
    state            TEXT NOT NULL CHECK (state IN ('queued', 'sending', 'confirmed', 'rejected', 'unknown')),
    remote_ref       TEXT,
    attempts         BIGINT NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    last_error       TEXT,
    updated_at       TEXT NOT NULL,
    PRIMARY KEY (boundary_id, id),
    UNIQUE (boundary_id, idempotency_key),
    FOREIGN KEY (boundary_id, destination_id) REFERENCES publish_destination (boundary_id, id)
);

CREATE TABLE leader_lease (
    boundary_id    TEXT NOT NULL REFERENCES boundary (id),
    lease_name     TEXT NOT NULL,
    holder_id      TEXT NOT NULL,
    fencing_token  BIGINT NOT NULL CHECK (fencing_token >= 1),
    expires_at     TEXT NOT NULL,
    updated_at     TEXT NOT NULL,
    PRIMARY KEY (boundary_id, lease_name)
);

CREATE TABLE scheduler_cursor (
    boundary_id        TEXT NOT NULL REFERENCES boundary (id),
    last_dispatched    TEXT NOT NULL,
    dispatch_count     BIGINT NOT NULL DEFAULT 0 CHECK (dispatch_count >= 0),
    PRIMARY KEY (boundary_id)
);

DO $$
DECLARE
    tbl TEXT;
BEGIN
    FOREACH tbl IN ARRAY ARRAY[
        'advisory_retraction',
        'advisory_hit',
        'sync_schedule',
        'campaign',
        'campaign_engagement',
        'campaign_snapshot',
        'campaign_delta',
        'campaign_signoff',
        'finding_mention',
        'outbox_event',
        'notification_rule',
        'publish_destination',
        'remote_write_journal',
        'leader_lease',
        'scheduler_cursor'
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
