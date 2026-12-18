-- 旧记录的主体上限保持兼容；新请求仍由当前认证合同限定为 64 字节。
ALTER TABLE naway_runtime_parents DROP CONSTRAINT naway_runtime_parents_principal_check;
ALTER TABLE naway_runtime_parents ADD CONSTRAINT naway_runtime_parents_principal_check
    CHECK (octet_length(principal) BETWEEN 1 AND 128 AND principal ~ '^[A-Za-z0-9._@-]+$');

-- 工作区前缀属于传输范围，不能截短资源归属允许的原名称。
ALTER TABLE naway_runtime_parents DROP CONSTRAINT naway_runtime_parents_scope_check;
ALTER TABLE naway_runtime_parents ADD CONSTRAINT naway_runtime_parents_scope_check
    CHECK (scope = 'platform' OR (octet_length(scope) BETWEEN 11 AND 138
        AND scope ~ '^workspace\.[A-Za-z0-9._-]+$'));
