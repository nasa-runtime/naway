CREATE TABLE naway_plugin_rollouts (
    cluster_id TEXT COLLATE "C" NOT NULL,
    proposal_id TEXT COLLATE "C" NOT NULL,
    revision BIGINT NOT NULL CHECK (revision BETWEEN 1 AND 1024),
    review_digest BYTEA NOT NULL CHECK (octet_length(review_digest) = 32),
    batch_count SMALLINT NOT NULL CHECK (batch_count BETWEEN 2 AND 128),
    batch SMALLINT NOT NULL CHECK (batch BETWEEN 1 AND batch_count),
    action TEXT NOT NULL CHECK (action IN ('start', 'pause', 'resume', 'advance', 'freeze')),
    actor TEXT COLLATE "C" NOT NULL CHECK (octet_length(actor) BETWEEN 1 AND 128),
    operation_id TEXT COLLATE "C",
    created_at_ms BIGINT NOT NULL CHECK (created_at_ms > 0),
    PRIMARY KEY (cluster_id, proposal_id, revision),
    UNIQUE (cluster_id, operation_id),
    FOREIGN KEY (cluster_id, proposal_id) REFERENCES naway_plugin_reviews(cluster_id, proposal_id),
    FOREIGN KEY (cluster_id, operation_id) REFERENCES naway_operation_proposals(cluster_id, id),
    CHECK ((action IN ('start', 'advance')) = (operation_id IS NOT NULL)),
    CHECK (operation_id IS NULL OR operation_id <> proposal_id),
    CHECK ((revision = 1) = (action = 'start')),
    CHECK (action <> 'start' OR batch = 1)
);

CREATE UNIQUE INDEX naway_plugin_rollout_batch
    ON naway_plugin_rollouts(cluster_id, proposal_id, batch) WHERE operation_id IS NOT NULL;

-- 业务作用：将灰度控制事件绑定到原始审阅和连续的批次，已有命令不因暂停而被撤销。
-- 参数说明: 无。数据库按每次控制变更提供对应的提案和修订。
-- 返回：审批有效且状态转移连续时追加事件，乱序、跳批、改写或删除均回滚。
CREATE FUNCTION naway_plugin_rollout_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path FROM CURRENT AS $$
DECLARE
    previous naway_plugin_rollouts%ROWTYPE;
BEGIN
    IF TG_OP <> 'INSERT' THEN
        RAISE EXCEPTION 'plugin rollout history is immutable';
    END IF;
    -- 同一父提案的推进和暂停必须排队，等待期间发生的修订不能被旧决定覆盖。
    PERFORM 1 FROM naway_operation_proposals p JOIN naway_plugin_reviews r
        ON p.cluster_id = r.cluster_id AND p.id = r.proposal_id
        WHERE p.cluster_id = NEW.cluster_id AND p.id = NEW.proposal_id AND p.state = 'approved'
            AND p.candidate_digest = r.change_digest AND r.review_digest = NEW.review_digest
            AND r.approved_at_ms IS NOT NULL AND
            (NEW.action IN ('freeze', 'pause') OR NEW.created_at_ms < r.expires_at_ms)
        FOR UPDATE OF p;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'plugin rollout approval differs';
    END IF;
    SELECT * INTO previous FROM naway_plugin_rollouts
        WHERE cluster_id = NEW.cluster_id AND proposal_id = NEW.proposal_id ORDER BY revision DESC LIMIT 1;
    IF NOT FOUND THEN
        IF NEW.action <> 'start' THEN
            RAISE EXCEPTION 'plugin rollout start missing';
        END IF;
    ELSIF NEW.revision <> previous.revision + 1
       OR NEW.batch_count <> previous.batch_count
       OR NEW.review_digest <> previous.review_digest
       OR NEW.created_at_ms < previous.created_at_ms
       OR previous.action = 'freeze' OR previous.batch >= previous.batch_count
       OR (NEW.batch <> previous.batch + CASE WHEN NEW.action = 'advance' THEN 1 ELSE 0 END)
       OR (NEW.action <> 'freeze' AND (NEW.action = 'resume') <> (previous.action = 'pause')) THEN
        RAISE EXCEPTION 'plugin rollout revision differs';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER naway_plugin_rollout_append BEFORE INSERT OR UPDATE OR DELETE ON naway_plugin_rollouts
    FOR EACH ROW EXECUTE FUNCTION naway_plugin_rollout_guard();
CREATE TRIGGER naway_plugin_rollout_truncate BEFORE TRUNCATE ON naway_plugin_rollouts
    FOR EACH STATEMENT EXECUTE FUNCTION naway_plugin_rollout_guard();

CREATE TABLE naway_plugin_rollout_schema (
    singleton BOOLEAN PRIMARY KEY CHECK (singleton),
    shape JSONB NOT NULL
);
