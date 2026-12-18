-- 完整原控制正文必须仍然存在且永久保存，失效域和晚到旧请求不能覆盖当前权威。
local control_type = redis.call('TYPE', KEYS[2]).ok
if control_type ~= 'string' then
    return redis.error_reply('runtime fact control type differs')
end
if redis.call('PTTL', KEYS[2]) ~= -1 then
    return redis.error_reply('runtime fact control must be permanent')
end
local original = redis.call('GETRANGE', KEYS[2], 0, 16384)
if #original > 16384 or original ~= ARGV[1] then
    return 0
end
local data_type = redis.call('TYPE', KEYS[1]).ok
if data_type ~= 'none' and data_type ~= 'hash' then
    return redis.error_reply('runtime fact data type differs')
end
local count = tonumber(ARGV[3])
if not count or count < 1 or count > 2 or count ~= math.floor(count)
    or #ARGV ~= 3 + count * 3 or #ARGV[2] > 16384 then
    return redis.error_reply('runtime fact mutation shape differs')
end
local changes = {}
local seen = {}
local size = redis.call('HLEN', KEYS[1])
local total = 0
for index = 1, count do
    local offset = 4 + (index - 1) * 3
    local key = ARGV[offset]
    local kind = ARGV[offset + 1]
    local hex = ARGV[offset + 2]
    if #key == 0 or #key > 1024 or string.find(key, '\0', 1, true) or seen[key]
        or (kind ~= 'put' and kind ~= 'delete')
        or #hex % 2 ~= 0 or string.find(hex, '[^0-9a-f]')
        or (kind == 'delete' and #hex ~= 0) then
        return redis.error_reply('runtime fact mutation encoding differs')
    end
    seen[key] = true
    total = total + #hex / 2
    if total > 16777216 then
        return redis.error_reply('runtime fact mutation exceeds limit')
    end
    local exists = redis.call('HEXISTS', KEYS[1], key)
    if kind == 'put' and exists == 0 then
        size = size + 1
    elseif kind == 'delete' and exists == 1 then
        size = size - 1
    end
    -- 所有参数和解码必须先完成，Lua运行时错误不会回滚已经发出的Redis写命令。
    -- 业务作用：还原已验证的原始事实字节，二进制内容不能经过JSON或字符集转换。
    -- 参数说明：
    -- - pair：一个原始字节对应的两位小写十六进制。
    -- 返回：唯一原字节；进入此步骤前已完整验证编码。
    local value = string.gsub(hex, '..', function(pair)
        return string.char(tonumber(pair, 16))
    end)
    changes[index] = {key, kind, value}
end
if size > 100000 then
    return redis.error_reply('runtime fact collection exceeds limit')
end
-- 业务事实与原收据在同一脚本中提交，调用方不能把一次未知网络响应解释成可安全重放。
for _, change in ipairs(changes) do
    if change[2] == 'put' then
        redis.call('HSET', KEYS[1], change[1], change[3])
    else
        redis.call('HDEL', KEYS[1], change[1])
    end
end
redis.call('SET', KEYS[2], ARGV[2])
return 1
