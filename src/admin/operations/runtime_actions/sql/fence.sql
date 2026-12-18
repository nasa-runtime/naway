-- 业务作用：独立永久运行态域只能登记一次，水位保留到所有操作释放之后。
-- 参数说明: 无；OLD和NEW是数据库持有行锁的永久执行域。
-- 返回：同集群首次登记或相同身份的单调水位后继继续，删除、换域、回退和跳号拒绝。
CREATE FUNCTION naway_runtime_preserve_fence() RETURNS TRIGGER
LANGUAGE plpgsql SET search_path FROM CURRENT AS $$
BEGIN
    IF TG_OP IN ('DELETE', 'TRUNCATE') THEN
        RAISE EXCEPTION 'runtime namespace cannot be removed' USING ERRCODE = 'PNR01';
    END IF;
    IF TG_OP = 'INSERT' THEN
        IF NEW.watermark <> 0 OR NOT EXISTS (
            SELECT 1 FROM naway_operation_namespace WHERE singleton AND cluster_id = NEW.cluster_id
        ) THEN
            RAISE EXCEPTION 'runtime namespace binding differs' USING ERRCODE = 'PNR01';
        END IF;
        RETURN NEW;
    END IF;
    IF ROW(NEW.singleton, NEW.cluster_id, NEW.store_id)
        IS DISTINCT FROM ROW(OLD.singleton, OLD.cluster_id, OLD.store_id)
        OR NEW.watermark < OLD.watermark OR NEW.watermark::numeric > OLD.watermark::numeric + 1 THEN
        RAISE EXCEPTION 'runtime namespace successor differs' USING ERRCODE = 'PNR01';
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER naway_runtime_fence_change BEFORE INSERT OR UPDATE OR DELETE ON naway_runtime_fence
    FOR EACH ROW EXECUTE FUNCTION naway_runtime_preserve_fence();
CREATE TRIGGER naway_runtime_fence_truncate BEFORE TRUNCATE ON naway_runtime_fence
    FOR EACH STATEMENT EXECUTE FUNCTION naway_runtime_preserve_fence();

