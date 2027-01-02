-- 0003_p2 (SQLite STRICT): Phase P2 forward-only schema additions (R-13).
-- Never alters 0001_p0.sql or 0002_p1.sql.

-- P2.1: Advisory intelligence (CSAF, signed retractions, hits isolated from findings, schedules).
CREATE TABLE advisory_retraction (
    boundary_id   TEXT NOT NULL REFERENCES boundary (id),
    id            TEXT NOT NULL,
    advisory_id   TEXT NOT NULL,
    source_id     TEXT NOT NULL,
    revision      TEXT NOT NULL,
    signer_fp     TEXT NOT NULL,
    signature     BLOB NOT NULL,
    reason        TEXT NOT NULL,
    retracted_at  TEXT NOT NULL,
    PRIMARY KEY (boundary_id, id)
) STRICT;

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
) STRICT;

CREATE INDEX advisory_hit_by_status
    ON advisory_hit (boundary_id, status, last_seen_at);

CREATE TABLE sync_schedule (
    boundary_id       TEXT NOT NULL REFERENCES boundary (id),
    source_id         TEXT NOT NULL,
    interval_seconds  INTEGER NOT NULL CHECK (interval_seconds >= 60),
    next_run_at       TEXT NOT NULL,
    last_run_at       TEXT,
    enabled           INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
    PRIMARY KEY (boundary_id, source_id)
) STRICT;

-- P2.2: Re-test campaigns, immutable snapshots, deltas, and governed sign-off.
CREATE TABLE campaign (
    boundary_id  TEXT NOT NULL REFERENCES boundary (id),
    id           TEXT NOT NULL,
    slug         TEXT NOT NULL,
    status       TEXT NOT NULL CHECK (status IN ('open', 'completed', 'archived')),
    created_at   TEXT NOT NULL,
    updated_at   TEXT NOT NULL,
    PRIMARY KEY (boundary_id, id),
    UNIQUE (boundary_id, slug)
) STRICT;

CREATE TABLE campaign_engagement (
    boundary_id    TEXT NOT NULL REFERENCES boundary (id),
    campaign_id    TEXT NOT NULL,
    engagement_id  TEXT NOT NULL,
    role           TEXT NOT NULL CHECK (role IN ('baseline', 'retest')),
    PRIMARY KEY (boundary_id, campaign_id, engagement_id),
    FOREIGN KEY (boundary_id, campaign_id) REFERENCES campaign (boundary_id, id),
    FOREIGN KEY (boundary_id, engagement_id) REFERENCES engagement (boundary_id, id)
) STRICT;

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
) STRICT;

CREATE INDEX campaign_snapshot_by_campaign
    ON campaign_snapshot (boundary_id, campaign_id, sealed_at, id);

CREATE TABLE campaign_delta (
    boundary_id         TEXT NOT NULL REFERENCES boundary (id),
    id                  TEXT NOT NULL,
    campaign_id         TEXT NOT NULL,
    from_snapshot_id    TEXT NOT NULL,
    to_snapshot_id      TEXT NOT NULL,
    fixed_count         INTEGER NOT NULL CHECK (fixed_count >= 0),
    remaining_count     INTEGER NOT NULL CHECK (remaining_count >= 0),
    new_count           INTEGER NOT NULL CHECK (new_count >= 0),
    inconclusive_count  INTEGER NOT NULL CHECK (inconclusive_count >= 0),
    delta_jcs           TEXT NOT NULL,
    computed_at         TEXT NOT NULL,
    PRIMARY KEY (boundary_id, id),
    FOREIGN KEY (boundary_id, campaign_id) REFERENCES campaign (boundary_id, id)
) STRICT;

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
) STRICT;

-- P2.3: Atomic bounded human mentions, transactional outbox, notification rules,
-- publish destinations, and durable remote-write journal.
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
) STRICT;

CREATE TABLE outbox_event (
    boundary_id      TEXT NOT NULL REFERENCES boundary (id),
    id               TEXT NOT NULL,
    idempotency_key  TEXT NOT NULL,
    schema_version   INTEGER NOT NULL CHECK (schema_version >= 1),
    event_kind       TEXT NOT NULL,
    payload_jcs      TEXT NOT NULL,
    mandatory_alert  INTEGER NOT NULL DEFAULT 0 CHECK (mandatory_alert IN (0, 1)),
    state            TEXT NOT NULL CHECK (state IN ('pending', 'delivered', 'failed')),
    attempts         INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    next_attempt_at  TEXT NOT NULL,
    last_error       TEXT,
    created_at       TEXT NOT NULL,
    delivered_at     TEXT,
    PRIMARY KEY (boundary_id, id),
    UNIQUE (boundary_id, idempotency_key)
) STRICT;

CREATE INDEX outbox_event_by_state
    ON outbox_event (boundary_id, state, next_attempt_at, id);

CREATE TABLE notification_rule (
    boundary_id  TEXT NOT NULL REFERENCES boundary (id),
    id           TEXT NOT NULL,
    event_kind   TEXT NOT NULL,
    channel_url  TEXT NOT NULL,
    enabled      INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
    created_at   TEXT NOT NULL,
    PRIMARY KEY (boundary_id, id),
    UNIQUE (boundary_id, event_kind, channel_url)
) STRICT;

CREATE TABLE publish_destination (
    boundary_id   TEXT NOT NULL REFERENCES boundary (id),
    id            TEXT NOT NULL,
    name          TEXT NOT NULL,
    kind          TEXT NOT NULL,
    endpoint_url  TEXT NOT NULL,
    enabled       INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
    created_by    TEXT NOT NULL,
    created_at    TEXT NOT NULL,
    PRIMARY KEY (boundary_id, id),
    UNIQUE (boundary_id, name)
) STRICT;

CREATE TABLE remote_write_journal (
    boundary_id      TEXT NOT NULL REFERENCES boundary (id),
    id               TEXT NOT NULL,
    destination_id   TEXT NOT NULL,
    idempotency_key  TEXT NOT NULL,
    payload_jcs      TEXT NOT NULL,
    payload_sha256   TEXT NOT NULL,
    state            TEXT NOT NULL CHECK (state IN ('queued', 'sending', 'confirmed', 'rejected', 'unknown')),
    remote_ref       TEXT,
    attempts         INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    last_error       TEXT,
    updated_at       TEXT NOT NULL,
    PRIMARY KEY (boundary_id, id),
    UNIQUE (boundary_id, idempotency_key),
    FOREIGN KEY (boundary_id, destination_id) REFERENCES publish_destination (boundary_id, id)
) STRICT;

-- P2.4: Per-boundary leader leases and fair scheduler cursors.
CREATE TABLE leader_lease (
    boundary_id    TEXT NOT NULL REFERENCES boundary (id),
    lease_name     TEXT NOT NULL,
    holder_id      TEXT NOT NULL,
    fencing_token  INTEGER NOT NULL CHECK (fencing_token >= 1),
    expires_at     TEXT NOT NULL,
    updated_at     TEXT NOT NULL,
    PRIMARY KEY (boundary_id, lease_name)
) STRICT;

CREATE TABLE scheduler_cursor (
    boundary_id        TEXT NOT NULL REFERENCES boundary (id),
    last_dispatched    TEXT NOT NULL,
    dispatch_count     INTEGER NOT NULL DEFAULT 0 CHECK (dispatch_count >= 0),
    PRIMARY KEY (boundary_id)
) STRICT;
