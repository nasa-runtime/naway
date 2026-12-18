-- 业务作用：为原父操作授予一次新的发送租约，明确提交和本机双时钟复验之前不得签发节点命令。
-- 参数说明：
-- - p_cluster：已绑定的原集群。
-- - p_operation：原父操作身份。
-- - p_digest：原冻结完整正文摘要。
-- - p_owner：当前进程随机owner，不跨进程复用。
-- 返回：新fence及数据库时刻与三十秒截止；活跃其它owner、未知原意图和水位耗尽拒绝。
CREATE FUNCTION naway_runtime_acquire(
    p_cluster TEXT, p_operation TEXT, p_digest BYTEA, p_owner BYTEA
) RETURNS TABLE(fence BIGINT, now_ms BIGINT, expires_at_ms BIGINT)
LANGUAGE plpgsql SET search_path FROM CURRENT AS $$
DECLARE
    previous BIGINT;
    granted BIGINT;
    observed BIGINT;
    parent naway_runtime_parents%ROWTYPE;
BEGIN
    IF p_owner IS NULL OR octet_length(p_owner) <> 16 OR p_digest IS NULL OR octet_length(p_digest) <> 32 THEN
        RAISE EXCEPTION 'runtime lease identity differs' USING ERRCODE = 'PNR01';
    END IF;
    UPDATE naway_runtime_fence SET watermark = watermark WHERE singleton AND cluster_id = p_cluster RETURNING watermark INTO previous;
    IF NOT FOUND OR previous = 9223372036854775807 THEN
        RAISE EXCEPTION 'runtime permanent fence unavailable' USING ERRCODE = 'PNR01';
    END IF;
    SELECT * INTO parent FROM naway_runtime_parents WHERE cluster_id = p_cluster AND operation_id = p_operation FOR UPDATE;
    IF NOT FOUND OR parent.frozen_digest <> p_digest OR parent.state = 'complete' THEN
        RAISE EXCEPTION 'runtime original parent differs' USING ERRCODE = 'PNR04';
    END IF;
    observed := floor(extract(epoch FROM clock_timestamp()) * 1000)::bigint;
    IF parent.owner IS NOT NULL AND parent.owner <> p_owner AND parent.lease_until_ms > observed THEN
        RAISE EXCEPTION 'runtime parent leased by another owner' USING ERRCODE = 'PNR03';
    END IF;
    granted := previous + 1;
    UPDATE naway_runtime_fence SET watermark = granted WHERE singleton AND cluster_id = p_cluster;
    UPDATE naway_runtime_parents SET owner = p_owner, fence = granted,
        leased_at_ms = observed, lease_until_ms = observed + 30000, updated_at_ms = greatest(updated_at_ms, observed)
        WHERE cluster_id = p_cluster AND operation_id = p_operation;
    RETURN QUERY SELECT granted, observed, observed + 30000;
END;
$$;
