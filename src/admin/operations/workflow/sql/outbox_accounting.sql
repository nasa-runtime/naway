CREATE TABLE naway_outbox_accounting_schema (
    singleton BOOLEAN PRIMARY KEY CHECK (singleton),
    shape JSONB NOT NULL
);

-- 业务作用：共享事件和配额必须在同一事务后保持一致，未启用计数的旧写入者不能绕过总上限。
-- 参数说明: 无。
-- 返回：原唯一集群、明确初始化且不超过十六个待确认事件时继续，其它提交拒绝。
CREATE FUNCTION naway_outbox_accounting_verify() RETURNS TRIGGER
LANGUAGE plpgsql SET search_path FROM CURRENT AS $$
DECLARE
    tenant TEXT;
    bound TEXT;
    usage BIGINT;
    pending BIGINT;
    initialized BOOLEAN;
BEGIN
    IF TG_TABLE_NAME = 'outbox_event' THEN
        tenant := CASE WHEN TG_OP = 'DELETE' THEN OLD.tenant ELSE NEW.tenant END;
    ELSE
        tenant := CASE WHEN TG_OP = 'DELETE' THEN OLD.tenant_id ELSE NEW.tenant_id END;
    END IF;
    SELECT cluster_id INTO bound FROM naway_operation_namespace WHERE singleton;
    IF bound IS NULL OR tenant IS DISTINCT FROM bound THEN
        RAISE EXCEPTION 'operations outbox namespace differs' USING ERRCODE = 'PNQ01';
    END IF;
    -- 发送、确认与清理都竞争同一账本行；等待之后再数实际待确认集合，旧快照不能各自漏计。
    SELECT q.in_flight, q.initialized INTO usage, initialized FROM outbox_tenant_quota AS q
        WHERE q.tenant_id = tenant FOR UPDATE;
    IF NOT FOUND OR NOT initialized OR usage NOT BETWEEN 0 AND 16
        OR (SELECT count(*) FROM outbox_tenant_quota) <> 1 THEN
        RAISE EXCEPTION 'operations outbox quota authority unavailable' USING ERRCODE = 'PNQ01';
    END IF;
    IF EXISTS (SELECT 1 FROM outbox_event WHERE outbox_event.tenant <> bound OR aggregate_type NOT IN ('saga', 'naway.runtime-actions')) THEN
        RAISE EXCEPTION 'operations outbox producer differs' USING ERRCODE = 'PNQ01';
    END IF;
    SELECT count(*) INTO pending FROM outbox_event WHERE outbox_event.tenant = bound AND NOT dispatched AND NOT dead;
    -- NASA append和ACK在事务内先后改变两行；延迟到提交复验，不能要求中间语句已经计数相等。
    IF usage <> pending THEN
        RAISE EXCEPTION 'operations outbox quota differs from pending events' USING ERRCODE = 'PNQ01';
    END IF;
    RETURN NULL;
END;
$$;

CREATE CONSTRAINT TRIGGER naway_outbox_accounting_events AFTER INSERT OR UPDATE OR DELETE ON outbox_event
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION naway_outbox_accounting_verify();
CREATE CONSTRAINT TRIGGER naway_outbox_accounting_quota AFTER INSERT OR UPDATE OR DELETE ON outbox_tenant_quota
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION naway_outbox_accounting_verify();

-- 业务作用：待确认事件与永久计数不能被整表清空，完整终态只允许沿明确保留事务逐项删除。
-- 参数说明: 无。
-- 返回：始终拒绝TRUNCATE，不改变原事件或配额。
CREATE FUNCTION naway_outbox_accounting_truncate() RETURNS TRIGGER
LANGUAGE plpgsql SET search_path FROM CURRENT AS $$
BEGIN
    RAISE EXCEPTION 'operations outbox accounting cannot be truncated' USING ERRCODE = 'PNQ01';
END;
$$;
CREATE TRIGGER naway_outbox_accounting_events_truncate BEFORE TRUNCATE ON outbox_event
    FOR EACH STATEMENT EXECUTE FUNCTION naway_outbox_accounting_truncate();
CREATE TRIGGER naway_outbox_accounting_quota_truncate BEFORE TRUNCATE ON outbox_tenant_quota
    FOR EACH STATEMENT EXECUTE FUNCTION naway_outbox_accounting_truncate();
