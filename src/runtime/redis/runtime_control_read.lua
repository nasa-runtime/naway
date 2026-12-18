-- 共享条件只读取已经初始化的域，不能借查询建立或续期写入权威。
local kind = redis.call('TYPE', KEYS[1]).ok
if kind == 'none' then
    return {}
end
if kind ~= 'string' then
    return redis.error_reply('runtime authority type differs')
end
-- 临时域可能在受理后消失，不能用它授予后续共享写入或观察责任。
if redis.call('PTTL', KEYS[1]) ~= -1 then
    return redis.error_reply('runtime authority must be permanent')
end
local value = redis.call('GETRANGE', KEYS[1], 0, 16384)
if #value > 16384 then
    return redis.error_reply('runtime authority exceeds limit')
end
return {value}
