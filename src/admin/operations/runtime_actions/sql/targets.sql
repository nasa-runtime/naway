-- 业务作用：节点发送记录先于网络生效，原Prepare/Execute标记及稳定报告不得清除或重新解释。
-- 参数说明: 无；OLD和NEW为原父操作固定位置的真实节点责任。
-- 返回：原租约下的首次发送或同轮事实更新继续；未知Execute重发、迟到回执、改写cohort和提前释放拒绝。
CREATE FUNCTION naway_runtime_preserve_target() RETURNS TRIGGER
LANGUAGE plpgsql SET search_path FROM CURRENT AS $$
DECLARE
    parent naway_runtime_parents%ROWTYPE;
    document JSONB;
    member JSONB;
    report JSONB;
    expected_digest JSONB;
    initial_kind TEXT;
    observed BIGINT;
BEGIN
    IF TG_OP = 'TRUNCATE' THEN
        RAISE EXCEPTION 'runtime targets cannot be truncated' USING ERRCODE = 'PNR04';
    END IF;
    IF TG_OP = 'DELETE' THEN
        IF NOT OLD.released OR NOT EXISTS (
            SELECT 1 FROM naway_runtime_parents WHERE cluster_id = OLD.cluster_id
                AND operation_id = OLD.operation_id AND state = 'complete'
        ) THEN
            RAISE EXCEPTION 'runtime target is retained' USING ERRCODE = 'PNR04';
        END IF;
        RETURN OLD;
    END IF;
    SELECT * INTO STRICT parent FROM naway_runtime_parents
        WHERE cluster_id = NEW.cluster_id AND operation_id = NEW.operation_id FOR UPDATE;
    IF TG_OP = 'INSERT' THEN
        document := convert_from(parent.frozen, 'UTF8')::jsonb;
        member := document -> 'targets' -> NEW.target_index;
        initial_kind := CASE WHEN member #>> '{member,assessment,by}' = 'unavailable' THEN 'unavailable'
            ELSE member #>> '{member,assessment,evidence,outcome,by}' END;
        IF parent.event_sequence <> 0 OR parent.owner IS NOT NULL OR NEW.target_index >= parent.target_count
            OR NEW.node_id IS DISTINCT FROM member #>> '{member,node_id}'
            OR NEW.original_boot_id IS DISTINCT FROM member #>> '{member,boot_id}'
            OR NEW.initial_outcome IS DISTINCT FROM initial_kind
            OR (NEW.intent_digest IS NOT NULL) IS DISTINCT FROM (member -> 'effect' <> 'null'::jsonb)
            OR NEW.prepare_sent_at_ms IS NOT NULL OR NEW.execute_sent_at_ms IS NOT NULL
            OR NEW.cancel_sent_at_ms IS NOT NULL OR NEW.release_sent_at_ms IS NOT NULL
            OR NEW.wire_sequence <> 0 OR NEW.wire_phase IS NOT NULL
            OR NEW.report_sequence <> 0 OR NEW.report_phase IS NOT NULL
            OR NEW.prepare_report IS NOT NULL OR NEW.last_report IS NOT NULL OR NEW.last_stage IS NOT NULL
            OR NEW.terminal_report IS NOT NULL OR NEW.terminal_kind IS NOT NULL
            OR NEW.settled IS DISTINCT FROM (NEW.initial_outcome <> 'available')
            OR NEW.released IS DISTINCT FROM NEW.settled OR NEW.query_attempts <> 0 OR NEW.recovery_only
            OR NEW.source_owner IS NOT NULL OR NEW.source_fence <> 0 OR NEW.last_error IS NOT NULL
            OR NEW.updated_at_ms <> parent.created_at_ms OR NEW.next_at_ms <> parent.created_at_ms THEN
            RAISE EXCEPTION 'runtime target frozen admission differs' USING ERRCODE = 'PNR04';
        END IF;
        RETURN NEW;
    END IF;
    IF NEW IS NOT DISTINCT FROM OLD THEN
        RETURN NEW;
    END IF;
    observed := floor(extract(epoch FROM clock_timestamp()) * 1000)::bigint;
    IF ROW(NEW.cluster_id, NEW.operation_id, NEW.target_index, NEW.node_id, NEW.original_boot_id, NEW.initial_outcome, NEW.intent_digest)
        IS DISTINCT FROM ROW(OLD.cluster_id, OLD.operation_id, OLD.target_index, OLD.node_id, OLD.original_boot_id, OLD.initial_outcome, OLD.intent_digest)
        OR OLD.initial_outcome <> 'available' OR parent.state = 'complete'
        OR NEW.source_owner IS DISTINCT FROM parent.owner OR NEW.source_fence <> parent.fence
        OR parent.owner IS NULL OR parent.lease_until_ms <= observed
        OR NEW.source_fence < OLD.source_fence OR NEW.updated_at_ms < OLD.updated_at_ms
        OR (OLD.settled AND NOT NEW.settled) OR (OLD.released AND NOT NEW.released)
        OR (OLD.recovery_only AND NOT NEW.recovery_only)
        OR (OLD.prepare_sent_at_ms IS NOT NULL AND NEW.prepare_sent_at_ms IS DISTINCT FROM OLD.prepare_sent_at_ms)
        OR (OLD.execute_sent_at_ms IS NOT NULL AND NEW.execute_sent_at_ms IS DISTINCT FROM OLD.execute_sent_at_ms)
        OR (OLD.cancel_sent_at_ms IS NOT NULL AND NEW.cancel_sent_at_ms IS DISTINCT FROM OLD.cancel_sent_at_ms)
        OR (OLD.release_sent_at_ms IS NOT NULL AND NEW.release_sent_at_ms IS DISTINCT FROM OLD.release_sent_at_ms)
        OR (OLD.prepare_report IS NOT NULL AND NEW.prepare_report IS DISTINCT FROM OLD.prepare_report)
        OR (OLD.terminal_report IS NOT NULL AND ROW(NEW.terminal_kind, NEW.terminal_report) IS DISTINCT FROM ROW(OLD.terminal_kind, OLD.terminal_report)) THEN
        RAISE EXCEPTION 'runtime target successor differs' USING ERRCODE = 'PNR04';
    END IF;
    IF (NEW.query_attempts < OLD.query_attempts OR NEW.recovery_only IS DISTINCT FROM OLD.recovery_only)
        AND (NOT NEW.recovery_only OR NEW.query_attempts <> 0 OR parent.state <> 'unknown'
            OR NEW.wire_sequence <> OLD.wire_sequence
            OR ROW(NEW.report_sequence, NEW.report_phase, NEW.last_stage, NEW.last_report, NEW.prepare_report, NEW.terminal_kind, NEW.terminal_report, NEW.settled, NEW.released)
                IS DISTINCT FROM ROW(OLD.report_sequence, OLD.report_phase, OLD.last_stage, OLD.last_report, OLD.prepare_report, OLD.terminal_kind, OLD.terminal_report, OLD.settled, OLD.released)) THEN
        RAISE EXCEPTION 'runtime query recovery differs' USING ERRCODE = 'PNR04';
    END IF;
    IF NEW.wire_sequence <> OLD.wire_sequence THEN
        -- 发送事务只记录一个当前事件；重复Outbox必须退场再排查询事件，不能在同序号改作第二次发送。
        IF NEW.wire_sequence <= OLD.wire_sequence OR NEW.wire_sequence <> parent.event_sequence OR NOT parent.queued
            OR NEW.wire_phase IS NULL OR NEW.report_sequence <> OLD.report_sequence
            OR ROW(NEW.report_phase, NEW.last_stage, NEW.last_report, NEW.prepare_report, NEW.terminal_kind, NEW.terminal_report, NEW.settled, NEW.released)
                IS DISTINCT FROM ROW(OLD.report_phase, OLD.last_stage, OLD.last_report, OLD.prepare_report, OLD.terminal_kind, OLD.terminal_report, OLD.settled, OLD.released) THEN
            RAISE EXCEPTION 'runtime send record must precede wire' USING ERRCODE = 'PNR04';
        END IF;
        IF NEW.wire_phase = 'prepare' AND (OLD.wire_sequence <> 0 OR OLD.prepare_sent_at_ms IS NOT NULL
            OR OLD.cancel_sent_at_ms IS NOT NULL OR parent.cancel_requested OR OLD.recovery_only
            OR observed < parent.created_at_ms OR observed >= parent.deadline_at_ms
            OR (parent.expires_at_ms IS NOT NULL AND observed >= parent.expires_at_ms) OR NEW.prepare_sent_at_ms IS NULL) THEN
            RAISE EXCEPTION 'runtime first preparation is unavailable' USING ERRCODE = 'PNR04';
        END IF;
        IF NEW.wire_phase = 'execute' AND (OLD.execute_sent_at_ms IS NOT NULL OR OLD.cancel_sent_at_ms IS NOT NULL
            OR OLD.prepare_report IS NULL OR OLD.last_stage IS DISTINCT FROM 'prepared'
            OR OLD.report_sequence <> OLD.wire_sequence OR OLD.report_phase IS DISTINCT FROM OLD.wire_phase
            OR OLD.recovery_only OR parent.cancel_requested OR NEW.execute_sent_at_ms IS NULL
            OR observed < parent.execute_after_ms OR observed >= parent.deadline_at_ms
            OR (parent.expires_at_ms IS NOT NULL AND observed >= parent.expires_at_ms)) THEN
            RAISE EXCEPTION 'runtime irreversible effect cannot be sent again' USING ERRCODE = 'PNR04';
        END IF;
        IF NEW.wire_phase = 'execute' THEN
            member := convert_from(parent.frozen, 'UTF8')::jsonb -> 'targets' -> NEW.target_index;
            -- 观察者只能沿原写者已知完成的收据继续，不能因本机准备成功而先于共享事实发布。
            IF member #>> '{effect,by}' = 'shared_observer' AND NOT EXISTS (
                SELECT 1 FROM naway_runtime_targets AS writer
                WHERE writer.cluster_id = NEW.cluster_id AND writer.operation_id = NEW.operation_id
                    AND writer.node_id = member #>> '{effect,writer}' AND writer.terminal_kind = 'completed'
            ) THEN
                RAISE EXCEPTION 'runtime original writer is not confirmed' USING ERRCODE = 'PNR04';
            END IF;
        END IF;
        IF NEW.wire_phase = 'query' AND NEW.query_attempts <> OLD.query_attempts + 1 THEN
            RAISE EXCEPTION 'runtime query budget differs' USING ERRCODE = 'PNR04';
        END IF;
        IF NEW.wire_phase <> 'query' AND NEW.query_attempts <> OLD.query_attempts THEN
            RAISE EXCEPTION 'runtime nonquery cannot change query budget' USING ERRCODE = 'PNR04';
        END IF;
        IF NEW.wire_phase = 'cancel' AND (OLD.settled OR NEW.cancel_sent_at_ms IS NULL) THEN
            RAISE EXCEPTION 'runtime cancellation barrier differs' USING ERRCODE = 'PNR04';
        END IF;
        IF NEW.wire_phase = 'release' AND (NOT OLD.settled OR OLD.terminal_report IS NULL OR NEW.release_sent_at_ms IS NULL) THEN
            RAISE EXCEPTION 'runtime closure lacks stable outcome' USING ERRCODE = 'PNR04';
        END IF;
    ELSIF NEW.wire_phase IS DISTINCT FROM OLD.wire_phase OR ROW(NEW.prepare_sent_at_ms, NEW.execute_sent_at_ms, NEW.cancel_sent_at_ms, NEW.release_sent_at_ms)
        IS DISTINCT FROM ROW(OLD.prepare_sent_at_ms, OLD.execute_sent_at_ms, OLD.cancel_sent_at_ms, OLD.release_sent_at_ms)
        OR NEW.query_attempts > OLD.query_attempts THEN
        RAISE EXCEPTION 'runtime wire history cannot change without a new event' USING ERRCODE = 'PNR04';
    END IF;
    IF (NEW.prepare_sent_at_ms IS DISTINCT FROM OLD.prepare_sent_at_ms AND NEW.wire_phase <> 'prepare')
        OR (NEW.execute_sent_at_ms IS DISTINCT FROM OLD.execute_sent_at_ms AND NEW.wire_phase <> 'execute')
        OR (NEW.cancel_sent_at_ms IS DISTINCT FROM OLD.cancel_sent_at_ms AND NEW.wire_phase <> 'cancel')
        OR (NEW.release_sent_at_ms IS DISTINCT FROM OLD.release_sent_at_ms AND NEW.wire_phase <> 'release') THEN
        RAISE EXCEPTION 'runtime phase marker differs from wire' USING ERRCODE = 'PNR04';
    END IF;
    IF ROW(NEW.report_sequence, NEW.report_phase, NEW.last_stage, NEW.last_report, NEW.prepare_report, NEW.terminal_kind, NEW.terminal_report, NEW.settled, NEW.released)
        IS DISTINCT FROM ROW(OLD.report_sequence, OLD.report_phase, OLD.last_stage, OLD.last_report, OLD.prepare_report, OLD.terminal_kind, OLD.terminal_report, OLD.settled, OLD.released) THEN
        IF NEW.report_sequence <= OLD.report_sequence OR NEW.report_sequence <> NEW.wire_sequence
            OR NEW.wire_sequence <> OLD.wire_sequence OR NEW.report_phase IS DISTINCT FROM NEW.wire_phase OR NEW.last_report IS NULL THEN
            RAISE EXCEPTION 'runtime report belongs to another delivery' USING ERRCODE = 'PNR04';
        END IF;
        expected_digest := (SELECT jsonb_agg(get_byte(NEW.intent_digest, position) ORDER BY position) FROM generate_series(0, 31) AS position);
        report := convert_from(NEW.last_report, 'UTF8')::jsonb;
        IF report ->> 'schema' IS DISTINCT FROM '1' OR report -> 'intent_sha256' IS DISTINCT FROM expected_digest
            OR report ->> 'stage' IS DISTINCT FROM NEW.last_stage
            OR (NEW.last_stage IN ('entered', 'completed') AND NEW.execute_sent_at_ms IS NULL)
            OR (NEW.last_stage = 'prepared' AND NEW.prepare_sent_at_ms IS NULL) THEN
            RAISE EXCEPTION 'runtime report contradicts durable sends' USING ERRCODE = 'PNR04';
        END IF;
        IF NEW.last_stage IN ('prepared', 'entered', 'completed') AND NEW.prepare_report IS NOT NULL
            AND report -> 'cohort_before' IS DISTINCT FROM (convert_from(NEW.prepare_report, 'UTF8')::jsonb -> 'cohort_before') THEN
            RAISE EXCEPTION 'runtime original connection cohort differs' USING ERRCODE = 'PNR04';
        END IF;
    END IF;
    IF NEW.prepare_report IS NOT NULL THEN
        report := convert_from(NEW.prepare_report, 'UTF8')::jsonb;
        IF NEW.prepare_sent_at_ms IS NULL OR report ->> 'stage' IS DISTINCT FROM 'prepared'
            OR (OLD.prepare_report IS NULL AND (NEW.last_stage IS DISTINCT FROM 'prepared' OR NEW.prepare_report IS DISTINCT FROM NEW.last_report)) THEN
            RAISE EXCEPTION 'runtime preparation evidence differs' USING ERRCODE = 'PNR04';
        END IF;
    END IF;
    IF NEW.terminal_report IS NOT NULL AND OLD.terminal_report IS NULL THEN
        IF NEW.terminal_report IS DISTINCT FROM NEW.last_report
            OR (NEW.terminal_kind = 'completed' AND NEW.last_stage IS DISTINCT FROM 'completed')
            OR (NEW.terminal_kind = 'rejected' AND NEW.last_stage IS DISTINCT FROM 'rejected')
            OR (NEW.terminal_kind = 'no_execute_closed' AND (NEW.last_stage IS DISTINCT FROM 'closed' OR NEW.execute_sent_at_ms IS NOT NULL)) THEN
            RAISE EXCEPTION 'runtime terminal effect is not proven' USING ERRCODE = 'PNR04';
        END IF;
    END IF;
    IF NEW.settled IS DISTINCT FROM (NEW.terminal_report IS NOT NULL)
        OR (NEW.last_stage IN ('completed', 'rejected') AND NEW.terminal_report IS DISTINCT FROM NEW.last_report)
        OR (NEW.terminal_report IS NOT NULL AND NEW.last_stage IS DISTINCT FROM 'closed' AND NEW.last_report IS DISTINCT FROM NEW.terminal_report)
        OR (NEW.released AND (NEW.last_stage IS DISTINCT FROM 'closed' OR NEW.terminal_report IS NULL)) THEN
        RAISE EXCEPTION 'runtime safe closure evidence differs' USING ERRCODE = 'PNR04';
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER naway_runtime_target_change BEFORE INSERT OR UPDATE OR DELETE ON naway_runtime_targets
    FOR EACH ROW EXECUTE FUNCTION naway_runtime_preserve_target();
CREATE TRIGGER naway_runtime_target_truncate BEFORE TRUNCATE ON naway_runtime_targets
    FOR EACH STATEMENT EXECUTE FUNCTION naway_runtime_preserve_target();
