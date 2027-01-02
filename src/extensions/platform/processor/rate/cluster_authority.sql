-- 状态与回执由同一 PostgreSQL 权威管理。只有事先批准的域与写入凭据可以接入。
CREATE TABLE IF NOT EXISTS public.naway_rate_authority_domain (
    authority_id TEXT NOT NULL CHECK (char_length(authority_id) BETWEEN 1 AND 128),
    domain_key TEXT NOT NULL CHECK (char_length(domain_key) BETWEEN 1 AND 128),
    state_contract TEXT NOT NULL CHECK (char_length(state_contract) BETWEEN 1 AND 128),
    grant_ref TEXT NOT NULL CHECK (char_length(grant_ref) BETWEEN 1 AND 128),
    writer_epoch BIGINT NOT NULL CHECK (writer_epoch > 0),
    grant_epoch BIGINT NOT NULL CHECK (grant_epoch > 0),
    grant_until TIMESTAMPTZ NOT NULL CHECK (isfinite(grant_until)),
    primary_started_at TIMESTAMPTZ NOT NULL,
    enabled BOOLEAN NOT NULL DEFAULT FALSE,
    committed_clock_ms BIGINT NOT NULL DEFAULT 0 CHECK (committed_clock_ms >= 0),
    state_version BIGINT NOT NULL DEFAULT 0 CHECK (state_version >= 0),
    state_sample_ms BIGINT,
    state_expires_ms BIGINT,
    state_bytes BYTEA,
    PRIMARY KEY (authority_id, domain_key),
    CHECK (
        (state_version = 0 AND state_sample_ms IS NULL AND state_expires_ms IS NULL AND state_bytes IS NULL) OR
        (state_sample_ms IS NOT NULL AND state_expires_ms IS NOT NULL AND state_bytes IS NOT NULL
         AND state_version > 0 AND state_sample_ms BETWEEN 0 AND committed_clock_ms
         AND state_sample_ms < state_expires_ms AND octet_length(state_bytes) BETWEEN 1 AND 65536)
    )
);

-- 已撤回的代不能重新取得写权，主库重启或额度合同变化需要明确处置原状态。
CREATE OR REPLACE FUNCTION public.naway_rate_authority_check_handoff()
RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.writer_epoch < OLD.writer_epoch OR NEW.grant_epoch < OLD.grant_epoch
       OR (NEW.primary_started_at IS DISTINCT FROM OLD.primary_started_at
           AND NEW.writer_epoch <= OLD.writer_epoch)
       OR ((NEW.grant_ref IS DISTINCT FROM OLD.grant_ref
            OR NEW.grant_until > OLD.grant_until
            OR (NEW.enabled AND NOT OLD.enabled))
           AND NEW.grant_epoch <= OLD.grant_epoch)
       OR (OLD.state_version > 0 AND NEW.state_contract IS DISTINCT FROM OLD.state_contract)
       OR NEW.state_version < OLD.state_version OR NEW.committed_clock_ms < OLD.committed_clock_ms
    THEN
        RAISE EXCEPTION 'rate authority handoff violates the existing ledger'
            USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$;

CREATE OR REPLACE TRIGGER naway_rate_authority_handoff
    BEFORE UPDATE ON public.naway_rate_authority_domain
    FOR EACH ROW EXECUTE FUNCTION public.naway_rate_authority_check_handoff();

-- 操作号保持在原计量权威内唯一，写者换代不能掩盖旧操作已经产生的裁决。
CREATE TABLE IF NOT EXISTS public.naway_rate_authority_operation (
    authority_id TEXT NOT NULL,
    domain_key TEXT NOT NULL,
    operation_id TEXT NOT NULL CHECK (char_length(operation_id) BETWEEN 1 AND 128),
    state_contract TEXT NOT NULL CHECK (char_length(state_contract) BETWEEN 1 AND 128),
    grant_ref TEXT NOT NULL CHECK (char_length(grant_ref) BETWEEN 1 AND 128),
    writer_epoch BIGINT NOT NULL CHECK (writer_epoch > 0),
    grant_epoch BIGINT NOT NULL CHECK (grant_epoch > 0),
    accepted_before_ms BIGINT NOT NULL CHECK (accepted_before_ms > 0),
    retain_until_ms BIGINT NOT NULL CHECK (retain_until_ms > accepted_before_ms),
    status TEXT NOT NULL CHECK (status IN ('pending', 'allowed', 'limited', 'not_applied')),
    state_version BIGINT,
    retry_at_ms BIGINT,
    PRIMARY KEY (authority_id, domain_key, operation_id),
    FOREIGN KEY (authority_id, domain_key)
        REFERENCES public.naway_rate_authority_domain (authority_id, domain_key),
    CHECK (
        (status IN ('pending', 'not_applied') AND state_version IS NULL AND retry_at_ms IS NULL) OR
        (status = 'allowed' AND state_version IS NOT NULL AND state_version > 0 AND retry_at_ms IS NULL) OR
        (status = 'limited' AND state_version IS NOT NULL AND state_version > 0
         AND (retry_at_ms IS NULL OR retry_at_ms > 0))
    )
);

CREATE INDEX IF NOT EXISTS naway_rate_authority_operation_expiry
    ON public.naway_rate_authority_operation (authority_id, domain_key, retain_until_ms);

CREATE INDEX IF NOT EXISTS naway_rate_authority_pending_deadline
    ON public.naway_rate_authority_operation (authority_id, domain_key, accepted_before_ms)
    WHERE status = 'pending';
