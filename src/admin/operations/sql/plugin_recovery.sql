-- 恢复提案只引用原有执行，不登记第二组投递占位。复核绑定全部原节点和完整工作流证据。
CREATE TABLE naway_plugin_recoveries (
    cluster_id TEXT COLLATE "C" NOT NULL,
    operation_id TEXT COLLATE "C" NOT NULL,
    recovery_id TEXT COLLATE "C" NOT NULL CHECK (recovery_id ~ '^[a-f0-9]{32}$'),
    scope TEXT COLLATE "C" NOT NULL,
    creator TEXT COLLATE "C" NOT NULL CHECK (octet_length(creator) BETWEEN 1 AND 128),
    reviewer TEXT COLLATE "C" CHECK (octet_length(reviewer) BETWEEN 1 AND 128 AND reviewer <> creator),
    reason_digest TEXT COLLATE "C" NOT NULL CHECK (reason_digest ~ '^[a-f0-9]{64}$'),
    review_sha256 TEXT COLLATE "C" NOT NULL CHECK (review_sha256 ~ '^[a-f0-9]{64}$'),
    workflow_sha256 TEXT COLLATE "C" NOT NULL CHECK (workflow_sha256 ~ '^[a-f0-9]{64}$'),
    evidence BYTEA NOT NULL CHECK (octet_length(evidence) BETWEEN 1 AND 524288),
    created_at_ms BIGINT NOT NULL CHECK (created_at_ms > 0),
    expires_at_ms BIGINT NOT NULL CHECK (expires_at_ms > created_at_ms AND expires_at_ms - created_at_ms <= 900000),
    approved_at_ms BIGINT CHECK (approved_at_ms >= created_at_ms AND approved_at_ms < expires_at_ms),
    state TEXT NOT NULL CHECK (state IN ('proposed', 'approved', 'superseded', 'closed_blocked')),
    PRIMARY KEY (cluster_id, operation_id, recovery_id),
    FOREIGN KEY (cluster_id, operation_id) REFERENCES naway_delivery_executions(cluster_id, operation_id),
    CHECK ((reviewer IS NULL) = (approved_at_ms IS NULL)),
    CHECK (state = 'superseded' OR ((state = 'proposed') = (reviewer IS NULL)))
);
CREATE UNIQUE INDEX naway_plugin_recovery_waiting ON naway_plugin_recoveries(cluster_id, operation_id)
    WHERE state = 'proposed';
CREATE UNIQUE INDEX naway_plugin_recovery_authorized ON naway_plugin_recoveries(cluster_id, operation_id)
    WHERE state IN ('approved', 'closed_blocked');

-- 原工作流的暂停和这里的永久停发同事务生效。复核到期只能续审，不能解除停发。
CREATE TABLE naway_plugin_stops (
    cluster_id TEXT COLLATE "C" NOT NULL,
    operation_id TEXT COLLATE "C" NOT NULL,
    recovery_id TEXT COLLATE "C" NOT NULL,
    workflow_sha256 TEXT COLLATE "C" NOT NULL CHECK (workflow_sha256 ~ '^[a-f0-9]{64}$'),
    instance_version BIGINT NOT NULL CHECK (instance_version > 0),
    control_version BIGINT NOT NULL CHECK (control_version > 0),
    PRIMARY KEY (cluster_id, operation_id),
    UNIQUE (operation_id),
    FOREIGN KEY (cluster_id, operation_id, recovery_id)
        REFERENCES naway_plugin_recoveries(cluster_id, operation_id, recovery_id)
);

CREATE TABLE naway_plugin_closed_nodes (
    cluster_id TEXT COLLATE "C" NOT NULL,
    operation_id TEXT COLLATE "C" NOT NULL,
    node_id TEXT COLLATE "C" NOT NULL,
    recovery_id TEXT COLLATE "C" NOT NULL,
    intent_digest BYTEA NOT NULL CHECK (octet_length(intent_digest) = 32),
    node_epoch NUMERIC(20,0) NOT NULL CHECK (node_epoch BETWEEN 1 AND 18446744073709551615),
    fence BIGINT NOT NULL CHECK (fence > 0),
    receipt BYTEA NOT NULL CHECK (octet_length(receipt) BETWEEN 1 AND 4096),
    confirmed_at_ms BIGINT NOT NULL CHECK (confirmed_at_ms > 0),
    PRIMARY KEY (cluster_id, operation_id, node_id),
    FOREIGN KEY (cluster_id, operation_id) REFERENCES naway_plugin_stops(cluster_id, operation_id),
    FOREIGN KEY (cluster_id, operation_id, node_id)
        REFERENCES naway_delivery_targets(cluster_id, operation_id, node_id),
    FOREIGN KEY (cluster_id, operation_id, recovery_id)
        REFERENCES naway_plugin_recoveries(cluster_id, operation_id, recovery_id)
);
CREATE TABLE naway_plugin_recovery_schema (
    singleton BOOLEAN PRIMARY KEY CHECK (singleton),
    shape JSONB NOT NULL
);

-- 业务作用：保持原审阅、停发与逐节点收据不可撤销，禁止跨操作或未核对全部节点的封闭。
-- 参数说明: 无。
-- 返回：只允许原提案的单向复核、同目标留证和完整封闭，缺失、过期或矛盾事实终止事务。
CREATE FUNCTION naway_plugin_recovery_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path FROM CURRENT AS $$
BEGIN
    IF TG_OP IN ('TRUNCATE','DELETE') THEN
        RAISE EXCEPTION 'plugin recovery is retained';
    END IF;
    IF TG_TABLE_NAME = 'naway_plugin_recoveries' THEN
        IF TG_OP = 'INSERT' THEN
            IF NEW.state <> 'proposed' OR NOT EXISTS (
                SELECT 1 FROM naway_delivery_executions e
                WHERE e.cluster_id = NEW.cluster_id AND e.operation_id = NEW.operation_id
                    AND e.scope = NEW.scope AND e.domain = 'gateway' AND e.state <> 'complete'
            ) THEN
                RAISE EXCEPTION 'plugin recovery requires pending execution';
            END IF;
            RETURN NEW;
        END IF;
        IF (to_jsonb(NEW) - ARRAY['state','reviewer','approved_at_ms'])
            IS DISTINCT FROM (to_jsonb(OLD) - ARRAY['state','reviewer','approved_at_ms'])
            OR NOT ((OLD.state = 'proposed' AND NEW.state IN ('approved','superseded'))
                OR (OLD.state = 'approved' AND NEW.state IN ('superseded','closed_blocked')))
            OR (NEW.state <> 'approved' AND ROW(OLD.reviewer,OLD.approved_at_ms)
                IS DISTINCT FROM ROW(NEW.reviewer,NEW.approved_at_ms))
            OR (NEW.state = 'approved' AND NEW.expires_at_ms <= floor(extract(epoch FROM clock_timestamp())*1000)::bigint)
        THEN
            RAISE EXCEPTION 'plugin recovery transition differs';
        END IF;
        IF NEW.state = 'closed_blocked' AND NOT EXISTS (
            SELECT 1 FROM naway_delivery_executions e WHERE e.cluster_id = NEW.cluster_id
                AND e.operation_id = NEW.operation_id AND e.state = 'complete'
                AND e.target_count = (SELECT count(*) FROM naway_plugin_closed_nodes n
                    WHERE n.cluster_id = NEW.cluster_id AND n.operation_id = NEW.operation_id)
        ) THEN
            RAISE EXCEPTION 'plugin closure receipts incomplete';
        END IF;
        RETURN NEW;
    END IF;
    IF TG_OP <> 'INSERT' OR NOT EXISTS (
        SELECT 1 FROM naway_plugin_recoveries r
        WHERE r.cluster_id = NEW.cluster_id AND r.operation_id = NEW.operation_id
            AND r.recovery_id = NEW.recovery_id AND r.state = 'approved'
            AND r.expires_at_ms > floor(extract(epoch FROM clock_timestamp())*1000)::bigint
    ) THEN
        RAISE EXCEPTION 'plugin closure authority unavailable';
    END IF;
    IF TG_TABLE_NAME = 'naway_plugin_stops' THEN
        -- 单独的管理员暂停没有封闭权，原实例版本和首次双人批准必须一起匹配。
        IF NOT EXISTS (
            SELECT 1 FROM saga_instance i JOIN naway_plugin_recoveries r
                ON r.cluster_id = i.tenant_id AND r.operation_id = i.saga_id
            WHERE i.saga_id = NEW.operation_id AND i.tenant_id = NEW.cluster_id
                AND i.version = NEW.instance_version AND i.control_version = NEW.control_version
                AND i.control_state = 'PAUSED' AND r.recovery_id = NEW.recovery_id
                AND r.workflow_sha256 = NEW.workflow_sha256
        ) THEN
            RAISE EXCEPTION 'plugin workflow stop differs';
        END IF;
    ELSE
        -- 每个处置必须仍持原槽的新水位，旧租约不能替后续投递确认。
        IF NOT EXISTS (
            SELECT 1 FROM naway_delivery_targets t JOIN naway_delivery_slots s
                USING (cluster_id, operation_id, node_id)
            WHERE t.cluster_id = NEW.cluster_id AND t.operation_id = NEW.operation_id
                AND t.node_id = NEW.node_id AND t.intent_digest = NEW.intent_digest
                AND t.node_epoch = NEW.node_epoch AND NOT t.released AND s.fence = NEW.fence
                AND s.expires_at_ms > floor(extract(epoch FROM clock_timestamp())*1000)::bigint
        ) THEN
            RAISE EXCEPTION 'plugin closure target differs';
        END IF;
    END IF;
    RETURN NEW;
END;
$$;

-- 业务作用：在独立复核停发后阻止原实例、步骤与尝试发生任何推进，包括旧执行器的迟到结果。
-- 参数说明: 无。
-- 返回：非封闭工作流保持原行为。原实例已永久停发时，连解除暂停或换名都要拒绝。
CREATE FUNCTION naway_plugin_freeze_saga() RETURNS trigger
LANGUAGE plpgsql SET search_path FROM CURRENT AS $$
BEGIN
    IF TG_OP = 'TRUNCATE' THEN
        IF EXISTS (SELECT FROM naway_plugin_stops) THEN
            RAISE EXCEPTION 'stopped plugin workflow retained';
        END IF;
        RETURN NULL;
    END IF;
    IF TG_OP <> 'INSERT' AND EXISTS (SELECT FROM naway_plugin_stops WHERE operation_id = OLD.saga_id) THEN
        RAISE EXCEPTION 'plugin workflow permanently stopped';
    END IF;
    IF TG_OP = 'DELETE' THEN
        RETURN OLD;
    END IF;
    IF EXISTS (SELECT FROM naway_plugin_stops WHERE operation_id = NEW.saga_id) THEN
        RAISE EXCEPTION 'plugin workflow permanently stopped';
    END IF;
    RETURN NEW;
END;
$$;

-- 业务作用：封闭工作流的目标结果只能保留原事实，每次退还须有同一原目标的持久关闭证据。
-- 参数说明: 无。
-- 返回：未停发的操作沿用原投递规则，已停发的执行只能逐目标关闭并最终归还容量。
CREATE FUNCTION naway_plugin_freeze_delivery() RETURNS trigger
LANGUAGE plpgsql SET search_path FROM CURRENT AS $$
BEGIN
    IF NOT EXISTS (SELECT FROM naway_plugin_stops s
        WHERE s.cluster_id = OLD.cluster_id AND s.operation_id = OLD.operation_id) THEN
        RETURN NEW;
    END IF;
    IF TG_TABLE_NAME = 'naway_delivery_targets' THEN
        IF OLD.released OR NOT NEW.released OR (to_jsonb(NEW) - 'released') IS DISTINCT FROM (to_jsonb(OLD) - 'released')
            OR NOT EXISTS (SELECT FROM naway_plugin_closed_nodes c
                WHERE c.cluster_id = OLD.cluster_id AND c.operation_id = OLD.operation_id
                    AND c.node_id = OLD.node_id AND c.intent_digest = OLD.intent_digest
                    AND c.node_epoch = OLD.node_epoch) THEN
            RAISE EXCEPTION 'plugin target closure evidence required';
        END IF;
    ELSIF NOT ((OLD.state IN ('running','halted') AND NEW.state = 'releasing')
        OR (OLD.state = 'releasing' AND NEW.state = 'complete' AND OLD.target_count = (
            SELECT count(*) FROM naway_plugin_closed_nodes c
            WHERE c.cluster_id = OLD.cluster_id AND c.operation_id = OLD.operation_id
        ))) THEN
        RAISE EXCEPTION 'plugin execution is permanently stopped';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER naway_plugin_freeze_execution BEFORE UPDATE ON naway_delivery_executions
    FOR EACH ROW EXECUTE FUNCTION naway_plugin_freeze_delivery();
CREATE TRIGGER naway_plugin_freeze_target BEFORE UPDATE ON naway_delivery_targets
    FOR EACH ROW EXECUTE FUNCTION naway_plugin_freeze_delivery();

CREATE TRIGGER naway_plugin_recoveries_guard BEFORE INSERT OR UPDATE OR DELETE ON naway_plugin_recoveries
    FOR EACH ROW EXECUTE FUNCTION naway_plugin_recovery_guard();
CREATE TRIGGER naway_plugin_recoveries_retain BEFORE TRUNCATE ON naway_plugin_recoveries
    FOR EACH STATEMENT EXECUTE FUNCTION naway_plugin_recovery_guard();
CREATE TRIGGER naway_plugin_stops_guard BEFORE INSERT OR UPDATE OR DELETE ON naway_plugin_stops
    FOR EACH ROW EXECUTE FUNCTION naway_plugin_recovery_guard();
CREATE TRIGGER naway_plugin_stops_retain BEFORE TRUNCATE ON naway_plugin_stops
    FOR EACH STATEMENT EXECUTE FUNCTION naway_plugin_recovery_guard();
CREATE TRIGGER naway_plugin_closed_nodes_guard BEFORE INSERT OR UPDATE OR DELETE ON naway_plugin_closed_nodes
    FOR EACH ROW EXECUTE FUNCTION naway_plugin_recovery_guard();
CREATE TRIGGER naway_plugin_closed_nodes_retain BEFORE TRUNCATE ON naway_plugin_closed_nodes
    FOR EACH STATEMENT EXECUTE FUNCTION naway_plugin_recovery_guard();

CREATE TRIGGER naway_plugin_freeze_saga_instance BEFORE INSERT OR UPDATE OR DELETE ON saga_instance
    FOR EACH ROW EXECUTE FUNCTION naway_plugin_freeze_saga();
CREATE TRIGGER naway_plugin_retain_saga_instance BEFORE TRUNCATE ON saga_instance
    FOR EACH STATEMENT EXECUTE FUNCTION naway_plugin_freeze_saga();
CREATE TRIGGER naway_plugin_freeze_saga_step BEFORE INSERT OR UPDATE OR DELETE ON saga_step
    FOR EACH ROW EXECUTE FUNCTION naway_plugin_freeze_saga();
CREATE TRIGGER naway_plugin_retain_saga_step BEFORE TRUNCATE ON saga_step
    FOR EACH STATEMENT EXECUTE FUNCTION naway_plugin_freeze_saga();
CREATE TRIGGER naway_plugin_freeze_saga_step_attempt BEFORE INSERT OR UPDATE OR DELETE ON saga_step_attempt
    FOR EACH ROW EXECUTE FUNCTION naway_plugin_freeze_saga();
CREATE TRIGGER naway_plugin_retain_saga_step_attempt BEFORE TRUNCATE ON saga_step_attempt
    FOR EACH STATEMENT EXECUTE FUNCTION naway_plugin_freeze_saga();
