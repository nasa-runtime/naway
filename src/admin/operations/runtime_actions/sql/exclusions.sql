-- 业务作用：原节点及共享域占位属于整个未释放操作，租约到期不能让另一操作覆盖未知效果。
-- 参数说明: 无；OLD和NEW为实际节点或共享域的精确排他键。
-- 返回：首次完整受理的固定排他键，或全目标已关闭后的删除继续，其它替换、清空和越域占位拒绝。
CREATE FUNCTION naway_runtime_preserve_exclusion() RETURNS TRIGGER
LANGUAGE plpgsql SET search_path FROM CURRENT AS $$
DECLARE
    parent naway_runtime_parents%ROWTYPE;
    document JSONB;
BEGIN
    IF TG_OP IN ('UPDATE', 'TRUNCATE') THEN
        RAISE EXCEPTION 'runtime exclusion cannot be replaced' USING ERRCODE = 'PNR04';
    END IF;
    IF TG_OP = 'DELETE' THEN
        SELECT * INTO STRICT parent FROM naway_runtime_parents
            WHERE cluster_id = OLD.cluster_id AND operation_id = OLD.operation_id FOR UPDATE;
        -- 原代际未关闭时不能只因业务已知完成而释放共享域，避免旧观察与新的原收据混淆。
        IF parent.state NOT IN ('settling', 'complete') OR EXISTS (
            SELECT 1 FROM naway_runtime_targets WHERE cluster_id = OLD.cluster_id
                AND operation_id = OLD.operation_id AND NOT released
        ) THEN
            RAISE EXCEPTION 'runtime exclusion is retained' USING ERRCODE = 'PNR04';
        END IF;
        RETURN OLD;
    END IF;
    SELECT * INTO STRICT parent FROM naway_runtime_parents
        WHERE cluster_id = NEW.cluster_id AND operation_id = NEW.operation_id FOR UPDATE;
    IF parent.state <> 'running' OR parent.event_sequence <> 0 OR parent.owner IS NOT NULL THEN
        RAISE EXCEPTION 'runtime exclusion admission differs' USING ERRCODE = 'PNR04';
    END IF;
    document := convert_from(parent.frozen, 'UTF8')::jsonb;
    IF NOT EXISTS (
        SELECT 1 FROM jsonb_array_elements(document -> 'targets') AS member
        WHERE member -> 'effect' <> 'null'::jsonb AND (
            NEW.exclusion_key = 'node:' || (member #>> '{member,node_id}')
            OR (member #>> '{effect,by}' IN ('shared_writer', 'shared_observer')
                AND NEW.exclusion_key = 'group:' || (member #>> '{effect,group}'))
        )
    ) THEN
        RAISE EXCEPTION 'runtime exclusion differs from frozen roster' USING ERRCODE = 'PNR04';
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER naway_runtime_exclusion_change BEFORE INSERT OR UPDATE OR DELETE ON naway_runtime_exclusions
    FOR EACH ROW EXECUTE FUNCTION naway_runtime_preserve_exclusion();
CREATE TRIGGER naway_runtime_exclusion_truncate BEFORE TRUNCATE ON naway_runtime_exclusions
    FOR EACH STATEMENT EXECUTE FUNCTION naway_runtime_preserve_exclusion();

-- 业务作用：提交时复验父操作的全部原目标与精确排他键，不允许只提交在线子集或半完成队列。
-- 参数说明: 无；触发器来自首次父操作或目标删除，等待同一事务完成后复验。
-- 返回：完整父操作或同事务已安全清除的终态继续，缺目标、漏排他或首次Outbox缺失拒绝提交。
CREATE FUNCTION naway_runtime_verify_roster() RETURNS TRIGGER
LANGUAGE plpgsql SET search_path FROM CURRENT AS $$
DECLARE
    parent naway_runtime_parents%ROWTYPE;
    operation_cluster TEXT;
    operation_key TEXT;
    document JSONB;
BEGIN
    IF TG_OP = 'DELETE' THEN
        operation_cluster := OLD.cluster_id;
        operation_key := OLD.operation_id;
    ELSE
        operation_cluster := NEW.cluster_id;
        operation_key := NEW.operation_id;
    END IF;
    SELECT * INTO parent FROM naway_runtime_parents WHERE cluster_id = operation_cluster AND operation_id = operation_key;
    IF NOT FOUND THEN
        RETURN NULL;
    END IF;
    IF (SELECT count(*) FROM naway_runtime_targets WHERE cluster_id = operation_cluster AND operation_id = operation_key) <> parent.target_count THEN
        RAISE EXCEPTION 'runtime original denominator is incomplete' USING ERRCODE = 'PNR04';
    END IF;
    document := convert_from(parent.frozen, 'UTF8')::jsonb;
    IF parent.state <> 'complete' AND EXISTS (
        WITH expected AS (
            SELECT 'node:' || (member #>> '{member,node_id}') AS key
                FROM jsonb_array_elements(document -> 'targets') AS member WHERE member -> 'effect' <> 'null'::jsonb
            UNION
            SELECT 'group:' || (member #>> '{effect,group}') AS key
                FROM jsonb_array_elements(document -> 'targets') AS member WHERE member #>> '{effect,by}' IN ('shared_writer', 'shared_observer')
        ), actual AS (
            SELECT exclusion_key AS key FROM naway_runtime_exclusions WHERE cluster_id = operation_cluster AND operation_id = operation_key
        )
        (SELECT key FROM expected EXCEPT SELECT key FROM actual)
        UNION ALL
        (SELECT key FROM actual EXCEPT SELECT key FROM expected)
    ) THEN
        RAISE EXCEPTION 'runtime original exclusions are incomplete' USING ERRCODE = 'PNR04';
    END IF;
    IF TG_TABLE_NAME = 'naway_runtime_parents' AND TG_OP = 'INSERT' AND (
        parent.event_sequence <> 1 OR NOT parent.queued OR parent.fence <> 0 OR parent.owner IS NOT NULL OR NOT EXISTS (
            SELECT 1 FROM outbox_event WHERE tenant = parent.cluster_id AND aggregate_type = 'naway.runtime-actions'
                AND aggregate_id = parent.operation_id AND event_id = parent.event_id AND event_type = 'runtime-drive'
                AND convert_from(payload, 'UTF8')::jsonb = jsonb_build_object('schema', 1, 'operation_id', parent.operation_id, 'sequence', '1')
        )
    ) THEN
        RAISE EXCEPTION 'runtime first outbox admission is incomplete' USING ERRCODE = 'PNR04';
    END IF;
    RETURN NULL;
END;
$$;
CREATE CONSTRAINT TRIGGER naway_runtime_parent_roster AFTER INSERT ON naway_runtime_parents
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION naway_runtime_verify_roster();
CREATE CONSTRAINT TRIGGER naway_runtime_target_roster AFTER DELETE ON naway_runtime_targets
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION naway_runtime_verify_roster();

