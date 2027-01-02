-- 读回、失效动作和持有者续租均以 Redis 当前事实为准。跨进程迟到的回填必须在公开实体前同时通过这些门。
if redis.call('GET', KEYS[2]) ~= ARGV[2] or redis.call('GET', KEYS[3]) ~= ARGV[1] or
   redis.call('PTTL', KEYS[4]) <= 0 or redis.call('HEXISTS', KEYS[4], ARGV[3]) == 0 or
   redis.call('HEXISTS', KEYS[4], 'naway:http-cache:published') == 1 then
    return -1
end

local ttl = tonumber(ARGV[4])
if KEYS[5] then
    local time = redis.call('TIME')
    local now = tonumber(time[1]) * 1000 + math.floor(tonumber(time[2]) / 1000)
    redis.call('ZREMRANGEBYSCORE', KEYS[5], '-inf', now)
    if not redis.call('ZSCORE', KEYS[5], KEYS[1]) and redis.call('ZCARD', KEYS[5]) >= tonumber(ARGV[5]) then
        return 0
    end
    -- 先为实体保留有期限的名额。脚本中断时最多留下会超期的占用，不公开无配额实体。
    redis.call('ZADD', KEYS[5], now + ttl, KEYS[1])
    if redis.call('PTTL', KEYS[5]) < ttl + 1000 then
        redis.call('PEXPIRE', KEYS[5], ttl + 1000)
    end
end

-- 同一持有者只有一次公开机会，重到命令不能延长可见时间。互斥锁仍由原守卫正常归还并唤醒等待者。
redis.call('HSET', KEYS[4], 'naway:http-cache:published', '1')
redis.call('SET', KEYS[1], ARGV[6], 'PX', ttl)
return 1
