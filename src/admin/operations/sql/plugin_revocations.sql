-- 头行锁把全域日志、域内序号和本次审计意图放在同一提交边界。清理普通提案不会删除这些事实。
CREATE TABLE naway_plugin_revocation_heads (
    cluster_id TEXT COLLATE "C" PRIMARY KEY,
    source_id TEXT COLLATE "C" NOT NULL UNIQUE CHECK (source_id ~ '^[a-f0-9]{32}$'),
    watermark BIGINT NOT NULL CHECK (watermark BETWEEN 0 AND 4096),
    digest TEXT COLLATE "C" NOT NULL CHECK (digest ~ '^sha256:[a-f0-9]{64}$')
);

CREATE TABLE naway_plugin_revocations (
    cluster_id TEXT COLLATE "C" NOT NULL REFERENCES naway_plugin_revocation_heads(cluster_id),
    position BIGINT NOT NULL CHECK (position BETWEEN 1 AND 4096),
    domain_digest TEXT COLLATE "C" NOT NULL CHECK (domain_digest ~ '^sha256:[a-f0-9]{64}$'),
    domain_sequence BIGINT NOT NULL CHECK (domain_sequence BETWEEN 1 AND position),
    target_digest TEXT COLLATE "C" NOT NULL CHECK (target_digest ~ '^sha256:[a-f0-9]{64}$'),
    digest TEXT COLLATE "C" NOT NULL CHECK (digest ~ '^sha256:[a-f0-9]{64}$'),
    operation_id TEXT COLLATE "C" NOT NULL CHECK (operation_id ~ '^sha256:[a-f0-9]{64}$'),
    command BYTEA NOT NULL CHECK (octet_length(command) BETWEEN 1 AND 8192),
    committed_ms BIGINT NOT NULL CHECK (committed_ms > 0),
    target_count INTEGER NOT NULL CHECK (target_count BETWEEN 1 AND 4096),
    PRIMARY KEY (cluster_id, position),
    UNIQUE (cluster_id, operation_id),
    UNIQUE (cluster_id, domain_digest, domain_sequence)
);

-- 每个原目标都留在分母中，阻断、落盘和资源退出不能靠一条心跳相互代替。
CREATE TABLE naway_plugin_revocation_targets (
    cluster_id TEXT COLLATE "C" NOT NULL,
    position BIGINT NOT NULL,
    node_id TEXT COLLATE "C" NOT NULL CHECK (octet_length(node_id) BETWEEN 1 AND 128),
    detected_ms BIGINT CHECK (detected_ms > 0),
    blocked_ms BIGINT CHECK (blocked_ms > 0),
    confirmed_ms BIGINT CHECK (confirmed_ms > 0),
    reclaimed_ms BIGINT CHECK (reclaimed_ms > 0),
    PRIMARY KEY (cluster_id, position, node_id),
    FOREIGN KEY (cluster_id, position) REFERENCES naway_plugin_revocations(cluster_id, position),
    CHECK ((blocked_ms IS NULL) = (detected_ms IS NULL)),
    CHECK (confirmed_ms IS NULL OR blocked_ms IS NOT NULL),
    CHECK (reclaimed_ms IS NULL OR confirmed_ms IS NOT NULL)
);

CREATE INDEX naway_plugin_revocation_pending ON naway_plugin_revocation_targets(cluster_id, node_id, position)
    WHERE reclaimed_ms IS NULL;

-- 节点最后一次获准的有效期单独保留。超过期限也不能推断该节点已经完成持久阻断。
CREATE TABLE naway_plugin_revocation_leases (
    cluster_id TEXT COLLATE "C" NOT NULL REFERENCES naway_plugin_revocation_heads(cluster_id),
    node_id TEXT COLLATE "C" NOT NULL CHECK (octet_length(node_id) BETWEEN 1 AND 128),
    boot_id TEXT COLLATE "C" NOT NULL CHECK (octet_length(boot_id) BETWEEN 1 AND 128),
    position BIGINT NOT NULL CHECK (position BETWEEN 0 AND 4096),
    checked_ms BIGINT NOT NULL CHECK (checked_ms > 0),
    expires_ms BIGINT NOT NULL CHECK (expires_ms >= checked_ms),
    PRIMARY KEY (cluster_id, node_id)
);

CREATE TABLE naway_plugin_revocation_audit (
    cluster_id TEXT COLLATE "C" NOT NULL,
    position BIGINT NOT NULL,
    destination TEXT COLLATE "C" NOT NULL CHECK (destination ~ '^sha256:[a-f0-9]{64}$'),
    claimed_until_ms BIGINT NOT NULL DEFAULT 0 CHECK (claimed_until_ms >= 0),
    claim_id TEXT COLLATE "C" CHECK (claim_id ~ '^[a-f0-9]{32}$'),
    delivered_ms BIGINT CHECK (delivered_ms > 0),
    PRIMARY KEY (cluster_id, position),
    FOREIGN KEY (cluster_id, position) REFERENCES naway_plugin_revocations(cluster_id, position)
);

CREATE INDEX naway_plugin_revocation_outbox ON naway_plugin_revocation_audit(cluster_id, destination, position)
    WHERE delivered_ms IS NULL;

CREATE TABLE naway_plugin_revocation_schema (
    singleton BOOLEAN PRIMARY KEY CHECK (singleton),
    shape JSONB NOT NULL
);

-- 业务作用：保护每个域的连续撤权记录，防止并发写入跳过尚未确认的旧操作。
-- 参数说明: 无。
-- 返回：仅允许持有当前集群头行锁的连续追加，禁止替换或删除已成立的撤权。
CREATE FUNCTION naway_plugin_revocation_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path FROM CURRENT AS $$
DECLARE
    current_position BIGINT;
    previous BIGINT;
BEGIN
    IF TG_OP <> 'INSERT' THEN
        RAISE EXCEPTION 'plugin revocation history is immutable';
    END IF;
    SELECT watermark INTO STRICT current_position FROM naway_plugin_revocation_heads
        WHERE cluster_id = NEW.cluster_id FOR UPDATE;
    SELECT COALESCE(MAX(domain_sequence), 0) INTO previous FROM naway_plugin_revocations
        WHERE cluster_id = NEW.cluster_id AND domain_digest = NEW.domain_digest;
    IF NEW.position <> current_position + 1 OR NEW.domain_sequence <> previous + 1 THEN
        RAISE EXCEPTION 'plugin revocation sequence differs';
    END IF;
    RETURN NEW;
END $$;

CREATE TRIGGER naway_plugin_revocation_append
    BEFORE INSERT OR UPDATE OR DELETE ON naway_plugin_revocations
    FOR EACH ROW EXECUTE FUNCTION naway_plugin_revocation_guard();
