-- 每个原提案仅保留一份完整审阅。删除未执行的过期提案时同步清理，执行中的证明随原决定保留。
CREATE TABLE naway_plugin_reviews (
    cluster_id TEXT COLLATE "C" NOT NULL,
    proposal_id TEXT COLLATE "C" NOT NULL,
    change_digest BYTEA NOT NULL CHECK (octet_length(change_digest) = 32),
    review_digest BYTEA NOT NULL CHECK (octet_length(review_digest) = 32),
    evidence BYTEA NOT NULL CHECK (octet_length(evidence) BETWEEN 1 AND 4194304),
    issued_at_ms BIGINT NOT NULL CHECK (issued_at_ms >= 0),
    expires_at_ms BIGINT NOT NULL CHECK (expires_at_ms > issued_at_ms AND expires_at_ms - issued_at_ms <= 300000),
    approved_at_ms BIGINT CHECK (approved_at_ms >= issued_at_ms AND approved_at_ms < expires_at_ms),
    PRIMARY KEY (cluster_id, proposal_id),
    FOREIGN KEY (cluster_id, proposal_id) REFERENCES naway_operation_proposals(cluster_id, id) ON DELETE CASCADE
);

-- 审批时刻只能从未批准转为已批准，不能在确认摘要的同次写入中替换审阅依据。
CREATE FUNCTION naway_plugin_review_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF OLD.approved_at_ms IS NOT NULL OR
       ROW(OLD.cluster_id, OLD.proposal_id, OLD.change_digest)
         IS DISTINCT FROM ROW(NEW.cluster_id, NEW.proposal_id, NEW.change_digest) OR
       (NEW.approved_at_ms IS NOT NULL AND
         ROW(OLD.review_digest, OLD.evidence, OLD.issued_at_ms, OLD.expires_at_ms)
           IS DISTINCT FROM ROW(NEW.review_digest, NEW.evidence, NEW.issued_at_ms, NEW.expires_at_ms)) THEN
        RAISE EXCEPTION 'frozen plugin review cannot be modified';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER naway_plugin_review_immutable
    BEFORE UPDATE ON naway_plugin_reviews
    FOR EACH ROW EXECUTE FUNCTION naway_plugin_review_guard();

CREATE TABLE naway_plugin_review_schema (
    singleton BOOLEAN PRIMARY KEY CHECK (singleton),
    shape JSONB NOT NULL
);
