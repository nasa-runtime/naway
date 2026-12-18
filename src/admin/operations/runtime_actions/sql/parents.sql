-- 业务作用：父操作首次受理在同一永久锁内裁决容量和完整原文，接管不能改写原分母或期限。
-- 参数说明: 无；OLD和NEW为原父操作，冻结JSON只由严格业务模型产生。
-- 返回：合法首次创建、当前租约下的单向进度和已安全关闭记录的清理继续，其余写入拒绝。
CREATE FUNCTION naway_runtime_preserve_parent() RETURNS TRIGGER
LANGUAGE plpgsql SET search_path FROM CURRENT AS $$
DECLARE
    document JSONB;
    observed BIGINT;
    expected_after BIGINT;
    initial_queue BOOLEAN;
BEGIN
    IF TG_OP = 'TRUNCATE' THEN
        RAISE EXCEPTION 'runtime parents cannot be truncated' USING ERRCODE = 'PNR01';
    END IF;
    IF TG_OP = 'DELETE' THEN
        IF OLD.state <> 'complete' OR OLD.queued OR EXISTS (
            SELECT 1 FROM naway_runtime_exclusions WHERE cluster_id = OLD.cluster_id AND operation_id = OLD.operation_id
        ) THEN
            RAISE EXCEPTION 'runtime parent is retained' USING ERRCODE = 'PNR01';
        END IF;
        RETURN OLD;
    END IF;
    observed := floor(extract(epoch FROM clock_timestamp()) * 1000)::bigint;
    IF TG_OP = 'INSERT' THEN
        -- 所有创建先写同一永久行，旧隔离快照也不能各自通过容量和命名空间检查。
        UPDATE naway_runtime_fence SET watermark = watermark
            WHERE singleton AND cluster_id = NEW.cluster_id AND store_id = NEW.store_id;
        IF NOT FOUND THEN
            RAISE EXCEPTION 'runtime parent namespace unavailable' USING ERRCODE = 'PNR01';
        END IF;
        IF (SELECT count(*) FROM naway_runtime_parents) >= 1024
            OR (SELECT count(*) FROM naway_runtime_parents WHERE state <> 'complete') >= 16
            OR (SELECT count(*) FROM naway_runtime_parents WHERE scope = NEW.scope) >= 256 THEN
            RAISE EXCEPTION 'runtime parent capacity exhausted' USING ERRCODE = 'PNR02';
        END IF;
        document := convert_from(NEW.frozen, 'UTF8')::jsonb;
        expected_after := NEW.created_at_ms;
        IF document #>> '{action,kind}' = 'connections' AND document #>> '{action,selector,by}' = 'stale' THEN
            expected_after := NEW.created_at_ms + (document #>> '{action,selector,grace_ms}')::bigint;
        END IF;
        IF document ->> 'schema' IS DISTINCT FROM '1'
            OR document ->> 'cluster' IS DISTINCT FROM NEW.cluster_id
            OR document ->> 'execution_store' IS DISTINCT FROM NEW.store_id
            OR document ->> 'operation_id' IS DISTINCT FROM NEW.operation_id
            OR document ->> 'scope' IS DISTINCT FROM NEW.scope
            OR document ->> 'principal' IS DISTINCT FROM NEW.principal
            OR document ->> 'condition_sha256' IS DISTINCT FROM NEW.condition_sha256
            OR document -> 'ingress_authority' IS DISTINCT FROM (
                SELECT jsonb_agg(get_byte(NEW.ingress_authority, position) ORDER BY position)
                    FROM generate_series(0, 31) AS position
            )
            OR document #>> '{action,kind}' IS DISTINCT FROM NEW.action_kind
            OR (document ->> 'target_count')::integer IS DISTINCT FROM NEW.target_count
            OR jsonb_array_length(document -> 'targets') IS DISTINCT FROM NEW.target_count
            OR (document ->> 'created_at_ms')::bigint IS DISTINCT FROM NEW.created_at_ms
            OR (document ->> 'deadline_at_ms')::bigint IS DISTINCT FROM NEW.deadline_at_ms
            OR (document ->> 'expires_at_ms')::bigint IS DISTINCT FROM NEW.expires_at_ms
            OR NEW.execute_after_ms <> expected_after
            OR NEW.state <> 'running' OR NEW.cancel_requested OR NEW.queued
            OR NEW.event_sequence <> 0 OR NEW.event_id IS NOT NULL OR NEW.owner IS NOT NULL
            OR NEW.fence <> 0 OR NEW.leased_at_ms <> 0 OR NEW.lease_until_ms <> 0
            OR NEW.updated_at_ms <> NEW.created_at_ms OR NEW.next_at_ms <> NEW.created_at_ms THEN
            RAISE EXCEPTION 'runtime parent frozen admission differs' USING ERRCODE = 'PNR01';
        END IF;
        RETURN NEW;
    END IF;
    IF ROW(NEW.cluster_id, NEW.operation_id, NEW.store_id, NEW.scope, NEW.principal, NEW.client_key,
        NEW.request_digest, NEW.condition_sha256, NEW.ingress_authority, NEW.action_kind,
        NEW.frozen, NEW.frozen_digest, NEW.target_count, NEW.created_at_ms, NEW.deadline_at_ms,
        NEW.expires_at_ms, NEW.execute_after_ms)
        IS DISTINCT FROM ROW(OLD.cluster_id, OLD.operation_id, OLD.store_id, OLD.scope, OLD.principal, OLD.client_key,
        OLD.request_digest, OLD.condition_sha256, OLD.ingress_authority, OLD.action_kind,
        OLD.frozen, OLD.frozen_digest, OLD.target_count, OLD.created_at_ms, OLD.deadline_at_ms,
        OLD.expires_at_ms, OLD.execute_after_ms)
        OR NEW.updated_at_ms < OLD.updated_at_ms OR (OLD.cancel_requested AND NOT NEW.cancel_requested)
        OR (OLD.state = 'complete' AND NEW IS DISTINCT FROM OLD)
        OR NEW.target_cursor >= NEW.target_count THEN
        RAISE EXCEPTION 'runtime parent immutable intent differs' USING ERRCODE = 'PNR01';
    END IF;
    initial_queue := OLD.event_sequence = 0 AND NEW.event_sequence = 1 AND NEW.queued
        AND OLD.owner IS NULL AND NEW.owner IS NULL AND NEW.fence = 0
        AND NEW.leased_at_ms = 0 AND NEW.lease_until_ms = 0
        AND NEW.state = OLD.state AND NEW.state = 'running'
        AND NOT NEW.cancel_requested AND NEW.target_cursor = OLD.target_cursor
        AND NEW.updated_at_ms = OLD.updated_at_ms AND NEW.next_at_ms = OLD.next_at_ms;
    -- 首次队列与父操作、全目标、排他和NASA Outbox同事务提交，不借此取得任何节点发送权。
    -- 之后的新owner必须从永久水位取得更高fence；旧owner不能仅延长截止而复活签发权。
    IF NEW.fence <> OLD.fence OR NEW.owner IS DISTINCT FROM OLD.owner
        OR NEW.leased_at_ms <> OLD.leased_at_ms OR NEW.lease_until_ms <> OLD.lease_until_ms THEN
        IF NEW.owner IS NULL OR NEW.fence <= OLD.fence OR NOT EXISTS (
            SELECT 1 FROM naway_runtime_fence WHERE singleton AND cluster_id = NEW.cluster_id
                AND store_id = NEW.store_id AND watermark = NEW.fence
        ) OR (OLD.owner IS NOT NULL AND OLD.owner <> NEW.owner AND OLD.lease_until_ms > observed) THEN
            RAISE EXCEPTION 'runtime parent lease differs' USING ERRCODE = 'PNR03';
        END IF;
    ELSIF NOT initial_queue AND NEW IS DISTINCT FROM OLD AND (NEW.owner IS NULL OR NEW.lease_until_ms <= observed) THEN
        RAISE EXCEPTION 'runtime parent lease expired' USING ERRCODE = 'PNR03';
    END IF;
    IF NEW.event_sequence <> OLD.event_sequence OR NEW.event_id IS DISTINCT FROM OLD.event_id THEN
        IF OLD.queued OR NEW.event_sequence <> OLD.event_sequence + 1 OR NEW.event_id IS NOT DISTINCT FROM OLD.event_id OR NOT NEW.queued THEN
            RAISE EXCEPTION 'runtime parent event successor differs' USING ERRCODE = 'PNR04';
        END IF;
    END IF;
    IF NEW.state IN ('settling', 'complete') AND EXISTS (
        SELECT 1 FROM naway_runtime_targets WHERE cluster_id = NEW.cluster_id
            AND operation_id = NEW.operation_id AND NOT settled
    ) THEN
        RAISE EXCEPTION 'runtime unresolved effects are retained' USING ERRCODE = 'PNR04';
    END IF;
    IF NEW.state = 'complete' AND (NEW.queued OR EXISTS (
        SELECT 1 FROM naway_runtime_targets WHERE cluster_id = NEW.cluster_id AND operation_id = NEW.operation_id AND NOT released
    ) OR EXISTS (
        SELECT 1 FROM naway_runtime_exclusions WHERE cluster_id = NEW.cluster_id AND operation_id = NEW.operation_id
    )) THEN
        RAISE EXCEPTION 'runtime target exclusions are retained' USING ERRCODE = 'PNR04';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER naway_runtime_parent_change BEFORE INSERT OR UPDATE OR DELETE ON naway_runtime_parents
    FOR EACH ROW EXECUTE FUNCTION naway_runtime_preserve_parent();
CREATE TRIGGER naway_runtime_parent_truncate BEFORE TRUNCATE ON naway_runtime_parents
    FOR EACH STATEMENT EXECUTE FUNCTION naway_runtime_preserve_parent();

