//! 失效域和计数共同定位表示，权威键回收后不能重新使用旧域的初始计数。

use anyhow::{ensure, Result};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Generation {
    pub(super) epoch: String,
    pub(super) sequence: u64,
}

/// 连续失效域读取也保留独立快照身份，None→Some→None不能复活较早在途读取。
pub(super) struct Current {
    pub(super) value: Option<Generation>,
}

impl Generation {
    /// 业务作用：限制共享缓存权威的完整身份，畸形域或无法由Redis原子推进的计数不得进入数据键。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：随机域为固定小写十六进制且计数处于原生有符号整数范围时成功，否则拒绝。
    pub(super) fn validate(&self) -> Result<()> {
        ensure!(
            self.epoch.len() == 32
                && self
                    .epoch
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
                && self.sequence <= i64::MAX as u64,
            "invalid HTTP cache generation identity"
        );
        Ok(())
    }
}

/// 业务作用：在同一Redis原子动作中读取或推进完整代号，任一权威键缺失都建立新的随机域。
///
/// 参数说明：
/// - `client`：当前已冻结后端代的真实Redis客户端。
/// - `key`：带固定scope hash tag的代号键。
/// - `advance`：明确PURGE时推进一次，普通读取只续期且不增加计数。
///
/// 返回：精确bulk string解码的完整代号；熵源、坏值、溢出或网络错误均拒绝，不回退到旧域0。
#[cfg(feature = "redis-runtime")]
pub(super) async fn load(
    client: &nasa::redis::RedisClient,
    key: &str,
    advance: bool,
) -> Result<Generation> {
    use anyhow::Context as _;

    let mut random = [0u8; 16];
    getrandom::getrandom(&mut random)
        .map_err(|_| anyhow::anyhow!("HTTP cache generation entropy unavailable"))?;
    let epoch: String = random.iter().map(|byte| format!("{byte:02x}")).collect();
    let epoch_key = format!("{key}:epoch");
    let ttl = super::CACHE_GENERATION_TTL.as_millis().to_string();
    let operation = if advance {
        "advance"
    } else {
        "read"
    };
    // 域、计数与续期共用一个hash slot和原子决定，不能在两个独立GET之间拼接不同代际。
    let parts: Vec<String> = client
        .eval(
            include_str!("../redis/generation_get.lua"),
            &[key, &epoch_key],
            &[&ttl, &epoch, operation],
        )
        .await
        .context("read or advance HTTP cache generation")?;
    ensure!(parts.len() == 2, "HTTP cache generation response differs");
    let mut parts = parts.into_iter();
    let epoch = parts.next().expect("validated generation response length");
    let sequence = parts.next().expect("validated generation response length");
    let value = Generation {
        epoch,
        sequence: sequence.parse()?,
    };
    ensure!(
        value.sequence.to_string() == sequence,
        "HTTP cache generation number is not canonical"
    );
    value.validate()?;
    Ok(value)
}
