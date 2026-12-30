-- 主体窗口、工作区容量和操作回执采用同一 slot，所有类型与权限须在写入前确定。
local state_type = redis.call('TYPE', KEYS[1]).ok
local index_type = redis.call('TYPE', KEYS[2]).ok
local receipt_type = redis.call('TYPE', KEYS[3]).ok
if (state_type ~= 'none' and state_type ~= 'hash') or
   (index_type ~= 'none' and index_type ~= 'zset') or
   (receipt_type ~= 'none' and receipt_type ~= 'string') then
    return {-1}
end

local capacity = tonumber(ARGV[1])
local width = tonumber(ARGV[2])
local limit = tonumber(ARGV[3])
local cost = tonumber(ARGV[4])
local started = tonumber(ARGV[5])
local deadline = tonumber(ARGV[6])
local identity = ARGV[7]
local authority = ARGV[8]
local operation = ARGV[9]
if not capacity or capacity < 1 or capacity > 1000000 or
   not width or width < 100 or width > 86400000 or
   not limit or limit < 1 or limit > 1000000000 or
   not cost or cost < 1 or cost > 1000000 or
   not started or not deadline or deadline <= started or deadline - started > 5000 or
   not identity or #identity ~= 64 or (operation ~= 'lookup' and operation ~= 'submit') then
    return {-1}
end

-- 与计数在同一次原子调用中核对当前进程及复制代。切主、重启或可淘汰账本时一律等待重新确认。
local info = redis.call('INFO', 'server', 'replication', 'memory')
local server = string.match(info, '\nrun_id:(%x+)\r')
local replication = string.match(info, '\nmaster_replid:(%x+)\r')
if not server or not replication or server .. ':' .. replication ~= authority or
   not string.find(info, '\nrole:master\r', 1, true) or
   not string.find(info, '\nmaxmemory_policy:noeviction\r', 1, true) then
    return {-1}
end

local clock = redis.call('TIME')
local now = tonumber(clock[1]) * 1000 + math.floor(tonumber(clock[2]) / 1000)
local receipt = redis.call('GET', KEYS[3])
local receipt_expiry = tonumber(redis.call('ZSCORE', KEYS[2], KEYS[3]))
local state_expiry = tonumber(redis.call('ZSCORE', KEYS[2], KEYS[1]))
local window = math.floor(now / width) * width
local used = 0
if state_type == 'hash' then
    local fields = redis.call('HMGET', KEYS[1], 'width', 'window', 'used', 'clock')
    local previous = tonumber(fields[2])
    local count = tonumber(fields[3])
    local last = tonumber(fields[4])
    if not state_expiry or state_expiry ~= window + width or tonumber(fields[1]) ~= width or
       previous ~= window or not count or count < 1 or count > 1000000000 or
       count % 1 ~= 0 or not last or last < window or last > now then
        return {-1}
    end
    used = count
elseif state_expiry and state_expiry > now then
    return {-1}
end

-- 仅凭回执不能证明本窗口仍有对应扣减。计数回退、提前失效或索引丢失时禁止重用允许结论。
local keep = deadline + 60000
if receipt then
    if receipt_expiry ~= keep or keep <= now then
        return {-1}
    end
    local proof, result, original, total = string.match(receipt, '^(%x+):([01]):(%d+):(%d+)$')
    original = tonumber(original)
    total = tonumber(total)
    if proof ~= identity or not original or original > window or original % width ~= 0 or
       not total or total > 1000000000 or (original == window and total > used) or
       (result == '1' and (total < cost or total > limit)) or
       (result == '0' and total + cost <= limit) then
        return {-1}
    end
    return {tonumber(result)}
end
-- 缺少仍应存续的决策证据时停止准入。查不到不能解释成原操作从未发生。
if operation ~= 'submit' or now >= deadline or now < started - 1000 or
   (receipt_expiry and receipt_expiry > now) or not redis.acl_check_cmd then
    return {-1}
end

-- 允许与拒绝都要占用回执容量。禁止通过覆盖旧回执或删除有效状态腾出名额。
local allowed = (used + cost <= limit)
local need = (allowed and state_type == 'none') and 2 or 1
local active = redis.call('ZCARD', KEYS[2]) - redis.call('ZCOUNT', KEYS[2], '-inf', now)
if active + need > capacity then
    return {-1}
end
local result = allowed and 1 or 0
local evidence = identity .. ':' .. result .. ':' .. window .. ':' .. (allowed and used + cost or used)
local ending = window + width
local index_ttl = redis.call('PTTL', KEYS[2])
local ttl = math.max(keep, ending) - now + 1000

-- 脚本运行时错误没有回滚，先预检全部写权限。计数和回执共用后端时钟与绝对过期点。
if not redis.acl_check_cmd('ZREMRANGEBYSCORE', KEYS[2], '-inf', now) or
   not redis.acl_check_cmd('ZADD', KEYS[2], keep, KEYS[3]) or
   not redis.acl_check_cmd('SET', KEYS[3], evidence, 'PXAT', keep) or
   not redis.acl_check_cmd('PEXPIRE', KEYS[2], ttl) then
    return {-1}
end
if allowed and (not redis.acl_check_cmd('HSET', KEYS[1], 'width', width, 'window', window, 'used', used + cost, 'clock', now) or
   not redis.acl_check_cmd('PEXPIREAT', KEYS[1], ending) or
   not redis.acl_check_cmd('ZADD', KEYS[2], ending, KEYS[1])) then
    return {-1}
end

redis.call('ZREMRANGEBYSCORE', KEYS[2], '-inf', now)
if allowed then
    redis.call('HSET', KEYS[1], 'width', width, 'window', window, 'used', used + cost, 'clock', now)
    redis.call('PEXPIREAT', KEYS[1], ending)
    redis.call('ZADD', KEYS[2], ending, KEYS[1])
end
redis.call('SET', KEYS[3], evidence, 'PXAT', keep)
redis.call('ZADD', KEYS[2], keep, KEYS[3])
if index_ttl < ttl then
    redis.call('PEXPIRE', KEYS[2], ttl)
end
return {result}
