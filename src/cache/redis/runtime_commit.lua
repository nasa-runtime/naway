-- 原控制正文与两个代号键共同比较，所有可预见拒绝都发生在首个写入之前。
if #KEYS ~= 3 or #ARGV ~= 7 or #ARGV[1] > 16384 or #ARGV[2] > 16384 then
    return redis.error_reply('invalid runtime cache commit request')
end
if redis.call('TYPE', KEYS[1]).ok ~= 'string' or redis.call('PTTL', KEYS[1]) ~= -1 then
    return redis.error_reply('runtime cache permanent control required')
end
if redis.call('STRLEN', KEYS[1]) > 16384 then
    return redis.error_reply('runtime cache control exceeds limit')
end
if redis.call('GET', KEYS[1]) ~= ARGV[1] then
    return 0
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
if (epoch or '') ~= ARGV[3] or (sequence or '') ~= ARGV[4] then
    return 0
end
if sequence and (not string.match(sequence, '^%d+$') or
   (#sequence > 1 and string.sub(sequence, 1, 1) == '0') or
   (#sequence == 19 and sequence > '9223372036854775807')) then
    return redis.error_reply('runtime cache sequence invalid')
end
if epoch and (#epoch ~= 32 or not string.match(epoch, '^[0-9a-f]+$')) then
    return redis.error_reply('runtime cache epoch invalid')
end
local ttl = tonumber(ARGV[7])
if not string.match(ARGV[7], '^%d+$') or not ttl or ttl < 1 or ttl > 1209600000 or ttl ~= math.floor(ttl) or
   #ARGV[5] ~= 32 or not string.match(ARGV[5], '^[0-9a-f]+$') then
    return redis.error_reply('runtime cache next state invalid')
end
local next_sequence = '1'
if epoch and sequence then
    if epoch ~= ARGV[5] or sequence == '9223372036854775807' then
        return redis.error_reply('runtime cache generation exhausted or rebound')
    end
    -- 最多十九位逐字符进位，不能经Lua浮点数丢失大于2^53的精确计数。
    local carry = 1
    local digits = {}
    for index = #sequence, 1, -1 do
        local digit = string.byte(sequence, index) - 48 + carry
        if digit == 10 then
            digits[index] = '0'
        else
            digits[index] = string.char(digit + 48)
            carry = 0
        end
    end
    next_sequence = (carry == 1 and '1' or '') .. table.concat(digits)
elseif epoch == ARGV[5] then
    return redis.error_reply('runtime cache retired epoch reused')
end
if next_sequence ~= ARGV[6] then
    return redis.error_reply('runtime cache exact next sequence differs')
end
local valid, control = pcall(cjson.decode, ARGV[2])
if not valid or type(control) ~= 'table' or type(control.receipt) ~= 'table' or
   type(control.receipt.effect) ~= 'table' or control.receipt.effect.by ~= 'cache' or
   control.receipt.effect.epoch ~= ARGV[5] or control.receipt.effect.generation ~= ARGV[6] then
    return redis.error_reply('runtime cache receipt generation differs')
end
-- 原生代号与原操作收据在同一个同槽决定中发布，不能先推进后另行补写证明。
redis.call('SET', KEYS[2], ARGV[6], 'PX', ARGV[7])
redis.call('SET', KEYS[3], ARGV[5], 'PX', ARGV[7])
redis.call('SET', KEYS[1], ARGV[2])
return 1
