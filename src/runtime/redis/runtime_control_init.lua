-- 离线维护只创建缺失的永久域，已有事实权威和任何收据都不能被重新绑定。
if #KEYS ~= 1 or #ARGV ~= 1 or #ARGV[1] == 0 or #ARGV[1] > 16384 then
    return redis.error_reply('runtime authority initialization arguments differ')
end
if redis.call('EXISTS', KEYS[1]) ~= 0 then
    return 0
end
redis.call('SET', KEYS[1], ARGV[1])
return 1
