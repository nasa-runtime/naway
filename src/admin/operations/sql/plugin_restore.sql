-- 独立补偿与封闭共享互斥、停发和原占位，结果必须匹配本次先经复核的用途。
ALTER TABLE naway_plugin_recoveries
    DROP CONSTRAINT naway_plugin_recoveries_state_check,
    ADD CONSTRAINT naway_plugin_recoveries_state_check
        CHECK (state IN ('proposed','approved','superseded','closed_blocked','restored')),
    ADD CONSTRAINT naway_plugin_recoveries_outcome_check
        CHECK (CASE COALESCE(convert_from(evidence,'UTF8')::jsonb->>'disposition','close_blocked')
            WHEN 'restore' THEN state <> 'closed_blocked'
            WHEN 'close_blocked' THEN state <> 'restored'
            ELSE FALSE END);

DROP INDEX naway_plugin_recovery_authorized;
CREATE UNIQUE INDEX naway_plugin_recovery_authorized ON naway_plugin_recoveries(cluster_id, operation_id)
    WHERE state IN ('approved','closed_blocked','restored');

CREATE OR REPLACE FUNCTION naway_plugin_recovery_guard() RETURNS trigger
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
                OR (OLD.state = 'approved' AND NEW.state IN ('superseded','closed_blocked','restored')))
            OR (NEW.state <> 'approved' AND ROW(OLD.reviewer,OLD.approved_at_ms)
                IS DISTINCT FROM ROW(NEW.reviewer,NEW.approved_at_ms))
            OR (NEW.state = 'approved' AND NEW.expires_at_ms <= floor(extract(epoch FROM clock_timestamp())*1000)::bigint)
        THEN
            RAISE EXCEPTION 'plugin recovery transition differs';
        END IF;
        IF NEW.state IN ('closed_blocked','restored') AND NOT EXISTS (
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
        -- 单独的管理员暂停没有处置权，原实例版本和首次双人批准必须一起匹配。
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
                AND EXISTS (
                    SELECT 1 FROM naway_plugin_recoveries r
                    WHERE r.cluster_id = NEW.cluster_id AND r.operation_id = NEW.operation_id
                        AND r.recovery_id = NEW.recovery_id
                        AND COALESCE(convert_from(r.evidence,'UTF8')::jsonb->>'disposition','close_blocked')
                            = COALESCE(convert_from(NEW.receipt,'UTF8')::jsonb#>>'{closed,approval,disposition}','close_blocked')
                )
                AND t.node_epoch = NEW.node_epoch AND NOT t.released AND s.fence = NEW.fence
                AND s.expires_at_ms > floor(extract(epoch FROM clock_timestamp())*1000)::bigint
        ) THEN
            RAISE EXCEPTION 'plugin closure target differs';
        END IF;
    END IF;
    RETURN NEW;
END;
$$;
