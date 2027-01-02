//! 共享缓存只在 Redis 同一次原子决定中接纳当前失效代、有效持有者和工作区容量。

use super::{data_redis_key, generation_redis_key};
use crate::control::ownership::state::Budget;
use anyhow::{bail, Context, Result};
use nasa::redis::{LockGuard, RedisClient, RedisCommand};
use std::time::Duration;

/// 业务作用：把完整公共表示交付给当前共享失效域，只允许原持有者在有效租期内写入一次。
/// 参数说明:
/// - `client`：发放本次缓存锁的同一个 Redis 连接实例。
/// - `prefix`：启用受保护回填的独立共享缓存命名空间。
/// - `storage_key`：宿主按作用域、随机域、失效计数与表示摘要冻结的缓存键。
/// - `owner`：原回源请求持有的完整 Redis 锁键与租约身份。
/// - `value`：通过响应缓存约束后的完整编码表示。
/// - `ttl`：表示剩余的硬保留期。
/// - `budget`：冻结路由所属的工作区远端容量。
///
/// 返回：写入被当前权威确认时为 true；失权或容量已满返回 false，后端故障或未知传播错误。
pub(super) async fn store(
    client: &RedisClient,
    prefix: &str,
    storage_key: &str,
    owner: &LockGuard,
    value: &[u8],
    ttl: Duration,
    budget: Option<&Budget>,
) -> Result<bool> {
    let mut fields = storage_key.splitn(4, ':');
    let [Some(scope), Some(epoch), Some(sequence), Some(_)] =
        [fields.next(), fields.next(), fields.next(), fields.next()]
    else {
        bail!("fenced HTTP cache key lacks its shared generation");
    };
    let authority = generation_redis_key(prefix, scope);
    let epoch_key = format!("{authority}:epoch");
    let original = data_redis_key(prefix, storage_key);
    let (data, index, limit) = if let Some(budget) = budget {
        let (data, index) = budget.redis_keys(&client.config().namespace, "http-cache", &original);
        (data, Some(index), budget.remote_scope().1)
    } else {
        (original, None, 0)
    };
    let mut command = RedisCommand::new();
    command
        .arg("EVAL")
        .arg(include_str!("../redis/fenced_fill.lua"))
        .arg(if index.is_some() {
            5
        } else {
            4
        })
        .arg(data)
        .arg(authority)
        .arg(epoch_key)
        .arg(owner.lock_key());
    if let Some(index) = index {
        command.arg(index);
    }
    // 代号保留十进制文本，确保超过 Lua 精确整数范围的计数也不会发生近似相等。
    command
        .arg(epoch)
        .arg(sequence)
        .arg(owner.holder())
        .arg(ttl.as_millis().clamp(1, i64::MAX as u128) as u64)
        .arg(limit)
        .arg(value);
    let outcome = client
        .execute_raw::<i64>(&command)
        .await
        .context("atomically publish fenced HTTP cache entry")?;
    Ok(outcome == 1)
}
