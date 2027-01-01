-- 同一物理中心、命名空间、服务与通告地址只允许一个获准写者。
-- 保留未知尝试和未确认注销的占用，避免重复发布或晚到注销夺走现役实例。
CREATE TABLE naway_discovery_registration_writer (
    registration_key text PRIMARY KEY CHECK (length(registration_key) BETWEEN 1 AND 1024),
    writer_id text NOT NULL CHECK (length(writer_id) = 32),
    target_id text NOT NULL CHECK (length(target_id) BETWEEN 1 AND 128),
    reserved_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
