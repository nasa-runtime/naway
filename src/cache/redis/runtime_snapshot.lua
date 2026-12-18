-- 受管条件与观察只读实际永久域和完整代号，不通过查询初始化或续期任何键。
if #KEYS ~= 3 or #ARGV ~= 0 then
    return redis.error_reply('invalid runtime cache snapshot request')
end
local control_type = redis.call('TYPE', KEYS[1]).ok
if control_type == 'none' then
    return {}
end
if control_type ~= 'string' or redis.call('PTTL', KEYS[1]) ~= -1 then
    return redis.error_reply('runtime cache permanent control required')
end
local control = redis.call('GETRANGE', KEYS[1], 0, 16384)
if #control > 16384 then
    return redis.error_reply('runtime cache control exceeds limit')
end
for index = 2, 3 do
    local kind = redis.call('TYPE', KEYS[index]).ok
    if kind ~= 'none' and kind ~= 'string' then
        return redis.error_reply('runtime cache generation type differs')
    end
end
if redis.call('STRLEN', KEYS[2]) > 19 or redis.call('STRLEN', KEYS[3]) > 32 then
    return redis.error_reply('runtime cache generation exceeds limit')
end
local sequence = redis.call('GET', KEYS[2])
local epoch = redis.call('GET', KEYS[3])
if sequence and (not string.match(sequence, '^%d+$') or
   (#sequence > 1 and string.sub(sequence, 1, 1) == '0') or
   (#sequence == 19 and sequence > '9223372036854775807')) then
    return redis.error_reply('runtime cache sequence invalid')
end
if epoch and (#epoch ~= 32 or not string.match(epoch, '^[0-9a-f]+$')) then
    return redis.error_reply('runtime cache epoch invalid')
end
return {control, epoch or false, sequence or false}
