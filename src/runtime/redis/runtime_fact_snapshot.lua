-- 只读取同一实际域的收据与完整事实，缺失或临时域不能伪造共享观察成功。
if redis.call('TYPE', KEYS[2]).ok ~= 'string' or redis.call('PTTL', KEYS[2]) ~= -1 then
    return redis.error_reply('runtime fact snapshot authority unavailable')
end
local control = redis.call('GETRANGE', KEYS[2], 0, 16384)
if #control > 16384 then
    return redis.error_reply('runtime fact snapshot control exceeds limit')
end
local kind = redis.call('TYPE', KEYS[1]).ok
if kind ~= 'none' and kind ~= 'hash' then
    return redis.error_reply('runtime fact snapshot type differs')
end
if redis.call('HLEN', KEYS[1]) > 100000 then
    return redis.error_reply('runtime fact snapshot key limit exceeded')
end
local keys = redis.call('HKEYS', KEYS[1])
local total = 0
for _, key in ipairs(keys) do
    if #key == 0 or #key > 1024 or string.find(key, '\0', 1, true) then
        return redis.error_reply('runtime fact snapshot key differs')
    end
    total = total + #key + redis.call('HSTRLEN', KEYS[1], key)
    if total > 16777216 then
        return redis.error_reply('runtime fact snapshot byte limit exceeded')
    end
end
-- 全部体积先复验再取值，读取不删除超大、过期或未知事实，也不刷新TTL。
local result = {control}
for _, key in ipairs(keys) do
    result[#result + 1] = key
    result[#result + 1] = redis.call('HGET', KEYS[1], key)
end
return result
