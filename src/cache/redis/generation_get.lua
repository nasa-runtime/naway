-- 域和计数的缺失都表示原权威已退场，重新生成域使尚未过期或迟到回填的旧实体保持不可达。
local ttl = tonumber(ARGV[1])
local proposed_epoch = ARGV[2]
local operation = ARGV[3]
if not ttl or ttl < 1 or ttl > 1209600000 or
   string.len(proposed_epoch) ~= 32 or not string.match(proposed_epoch, '^[0-9a-f]+$') or
   (operation ~= 'read' and operation ~= 'advance') then
    return redis.error_reply('invalid cache generation request')
end
if redis.call('STRLEN', KEYS[1]) > 19 or redis.call('STRLEN', KEYS[2]) > 32 then
    return redis.error_reply('cache generation exceeds bounds')
end
local sequence = redis.call('GET', KEYS[1])
local epoch = redis.call('GET', KEYS[2])
if not sequence or not epoch then
    sequence = '0'
    epoch = proposed_epoch
    redis.call('SET', KEYS[1], sequence, 'PX', ARGV[1])
    redis.call('SET', KEYS[2], epoch, 'PX', ARGV[1])
end
if string.len(epoch) ~= 32 or not string.match(epoch, '^[0-9a-f]+$') or
   not string.match(sequence, '^%d+$') or
   (string.len(sequence) > 1 and string.sub(sequence, 1, 1) == '0') or
   string.len(sequence) > 19 or
   (string.len(sequence) == 19 and sequence > '9223372036854775807') then
    return redis.error_reply('invalid cache generation state')
end
if operation == 'advance' then
    -- INCR负责原生整数溢出门；随后GET返回完整文本，不经Lua浮点转换。
    redis.call('INCR', KEYS[1])
    sequence = redis.call('GET', KEYS[1])
end
redis.call('PEXPIRE', KEYS[1], ARGV[1])
redis.call('PEXPIRE', KEYS[2], ARGV[1])
return {epoch, sequence}
