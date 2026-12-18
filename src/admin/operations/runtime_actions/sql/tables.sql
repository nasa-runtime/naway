CREATE TABLE naway_runtime_schema (
    singleton BOOLEAN PRIMARY KEY CHECK (singleton),
    shape JSONB NOT NULL
);

CREATE TABLE naway_runtime_fence (
    singleton BOOLEAN PRIMARY KEY CHECK (singleton),
    cluster_id TEXT COLLATE "C" NOT NULL,
    store_id TEXT COLLATE "C" NOT NULL CHECK (store_id ~ '^[0-9a-f]{64}$'),
    watermark BIGINT NOT NULL DEFAULT 0 CHECK (watermark >= 0),
    UNIQUE (cluster_id, store_id)
);

CREATE TABLE naway_runtime_parents (
    cluster_id TEXT COLLATE "C" NOT NULL,
    operation_id TEXT COLLATE "C" NOT NULL CHECK (operation_id ~ '^[0-9a-f]{32}$'),
    store_id TEXT COLLATE "C" NOT NULL,
    scope TEXT COLLATE "C" NOT NULL CHECK (
        scope = 'platform' OR (octet_length(scope) BETWEEN 11 AND 128
            AND scope ~ '^workspace\.[A-Za-z0-9._-]+$')
    ),
    principal TEXT COLLATE "C" NOT NULL CHECK (
        octet_length(principal) BETWEEN 1 AND 128 AND principal ~ '^[A-Za-z0-9._-]+$'
    ),
    client_key TEXT COLLATE "C" NOT NULL CHECK (octet_length(client_key) BETWEEN 1 AND 128),
    request_digest BYTEA NOT NULL CHECK (octet_length(request_digest) = 32),
    condition_sha256 TEXT COLLATE "C" NOT NULL CHECK (condition_sha256 ~ '^[0-9a-f]{64}$'),
    ingress_authority BYTEA NOT NULL CHECK (octet_length(ingress_authority) = 32),
    action_kind TEXT NOT NULL CHECK (action_kind IN ('connections', 'blacklist', 'interface_disable', 'cache_invalidate')),
    frozen BYTEA NOT NULL CHECK (octet_length(frozen) BETWEEN 2 AND 262144),
    frozen_digest BYTEA NOT NULL CHECK (
        octet_length(frozen_digest) = 32 AND frozen_digest = pg_catalog.sha256(frozen)
    ),
    target_count SMALLINT NOT NULL CHECK (target_count BETWEEN 1 AND 128),
    created_at_ms BIGINT NOT NULL CHECK (created_at_ms > 0),
    deadline_at_ms BIGINT NOT NULL CHECK (
        deadline_at_ms > created_at_ms AND deadline_at_ms - created_at_ms BETWEEN 1000 AND 300000
    ),
    expires_at_ms BIGINT CHECK (expires_at_ms > created_at_ms),
    execute_after_ms BIGINT NOT NULL CHECK (execute_after_ms >= created_at_ms AND execute_after_ms < deadline_at_ms),
    updated_at_ms BIGINT NOT NULL CHECK (updated_at_ms >= created_at_ms),
    state TEXT NOT NULL DEFAULT 'running' CHECK (state IN ('running', 'settling', 'unknown', 'complete')),
    cancel_requested BOOLEAN NOT NULL DEFAULT FALSE,
    queued BOOLEAN NOT NULL DEFAULT FALSE,
    event_sequence BIGINT NOT NULL DEFAULT 0 CHECK (event_sequence BETWEEN 0 AND 4096),
    event_id TEXT COLLATE "C" CHECK (event_id ~ '^[0-9a-f]{32}$'),
    next_at_ms BIGINT NOT NULL CHECK (next_at_ms >= created_at_ms),
    target_cursor SMALLINT NOT NULL DEFAULT 0 CHECK (target_cursor BETWEEN 0 AND 127),
    owner BYTEA CHECK (octet_length(owner) = 16),
    fence BIGINT NOT NULL DEFAULT 0 CHECK (fence >= 0),
    leased_at_ms BIGINT NOT NULL DEFAULT 0,
    lease_until_ms BIGINT NOT NULL DEFAULT 0,
    PRIMARY KEY (cluster_id, operation_id),
    UNIQUE (cluster_id, scope, principal, client_key),
    FOREIGN KEY (cluster_id, store_id) REFERENCES naway_runtime_fence(cluster_id, store_id),
    CHECK ((event_sequence = 0 AND event_id IS NULL AND NOT queued)
        OR (event_sequence > 0 AND event_id IS NOT NULL)),
    CHECK ((owner IS NULL AND fence = 0 AND leased_at_ms = 0 AND lease_until_ms = 0)
        OR (owner IS NOT NULL AND fence > 0 AND leased_at_ms > 0 AND lease_until_ms - leased_at_ms = 30000))
);
CREATE INDEX naway_runtime_parent_due ON naway_runtime_parents(cluster_id, next_at_ms, operation_id)
    WHERE state IN ('running', 'settling') AND NOT queued;
CREATE INDEX naway_runtime_parent_scope ON naway_runtime_parents(cluster_id, scope, operation_id);

CREATE TABLE naway_runtime_targets (
    cluster_id TEXT COLLATE "C" NOT NULL,
    operation_id TEXT COLLATE "C" NOT NULL,
    target_index SMALLINT NOT NULL CHECK (target_index BETWEEN 0 AND 127),
    node_id TEXT COLLATE "C" NOT NULL CHECK (
        octet_length(node_id) BETWEEN 1 AND 64 AND node_id ~ '^[A-Za-z0-9._-]+$'
    ),
    original_boot_id TEXT COLLATE "C" CHECK (
        octet_length(original_boot_id) BETWEEN 1 AND 64 AND original_boot_id ~ '^[A-Za-z0-9._-]+$'
    ),
    initial_outcome TEXT NOT NULL CHECK (initial_outcome IN ('available', 'unsupported', 'unavailable')),
    intent_digest BYTEA CHECK (octet_length(intent_digest) = 32),
    prepare_sent_at_ms BIGINT CHECK (prepare_sent_at_ms > 0),
    execute_sent_at_ms BIGINT CHECK (execute_sent_at_ms > 0),
    cancel_sent_at_ms BIGINT CHECK (cancel_sent_at_ms > 0),
    release_sent_at_ms BIGINT CHECK (release_sent_at_ms > 0),
    wire_sequence BIGINT NOT NULL DEFAULT 0 CHECK (wire_sequence BETWEEN 0 AND 4096),
    wire_phase TEXT CHECK (wire_phase IN ('prepare', 'execute', 'query', 'cancel', 'release')),
    report_sequence BIGINT NOT NULL DEFAULT 0 CHECK (report_sequence BETWEEN 0 AND wire_sequence),
    report_phase TEXT CHECK (report_phase IN ('prepare', 'execute', 'query', 'cancel', 'release')),
    prepare_report BYTEA CHECK (octet_length(prepare_report) BETWEEN 2 AND 16384),
    last_stage TEXT CHECK (last_stage IN ('unseen', 'prepared', 'entered', 'completed', 'rejected', 'closed')),
    last_report BYTEA CHECK (octet_length(last_report) BETWEEN 2 AND 16384),
    terminal_kind TEXT CHECK (terminal_kind IN ('completed', 'rejected', 'no_execute_closed')),
    terminal_report BYTEA CHECK (octet_length(terminal_report) BETWEEN 2 AND 16384),
    last_error TEXT CHECK (last_error IN ('unavailable', 'permission_changed', 'condition_changed', 'expired', 'outcome_unknown')),
    settled BOOLEAN NOT NULL DEFAULT FALSE,
    released BOOLEAN NOT NULL DEFAULT FALSE,
    query_attempts SMALLINT NOT NULL DEFAULT 0 CHECK (query_attempts BETWEEN 0 AND 5),
    recovery_only BOOLEAN NOT NULL DEFAULT FALSE,
    next_at_ms BIGINT NOT NULL CHECK (next_at_ms > 0),
    source_owner BYTEA CHECK (octet_length(source_owner) = 16),
    source_fence BIGINT NOT NULL DEFAULT 0 CHECK (source_fence >= 0),
    updated_at_ms BIGINT NOT NULL CHECK (updated_at_ms > 0),
    PRIMARY KEY (cluster_id, operation_id, target_index),
    UNIQUE (cluster_id, operation_id, node_id),
    FOREIGN KEY (cluster_id, operation_id) REFERENCES naway_runtime_parents(cluster_id, operation_id),
    CHECK ((initial_outcome = 'available' AND intent_digest IS NOT NULL)
        OR (initial_outcome <> 'available' AND intent_digest IS NULL AND settled AND released)),
    CHECK ((terminal_kind IS NULL) = (terminal_report IS NULL)),
    CHECK ((source_owner IS NULL AND source_fence = 0) OR (source_owner IS NOT NULL AND source_fence > 0)),
    CHECK (NOT released OR settled),
    CHECK (NOT settled OR initial_outcome <> 'available' OR terminal_report IS NOT NULL),
    CHECK (execute_sent_at_ms IS NULL OR prepare_sent_at_ms IS NOT NULL),
    CHECK (release_sent_at_ms IS NULL OR settled)
);

CREATE TABLE naway_runtime_exclusions (
    cluster_id TEXT COLLATE "C" NOT NULL,
    exclusion_key TEXT COLLATE "C" NOT NULL CHECK (
        (exclusion_key ~ '^node:[A-Za-z0-9._-]+$' AND octet_length(exclusion_key) BETWEEN 6 AND 69)
        OR exclusion_key ~ '^group:[0-9a-f]{64}$'
    ),
    operation_id TEXT COLLATE "C" NOT NULL,
    PRIMARY KEY (cluster_id, exclusion_key),
    FOREIGN KEY (cluster_id, operation_id) REFERENCES naway_runtime_parents(cluster_id, operation_id)
);

