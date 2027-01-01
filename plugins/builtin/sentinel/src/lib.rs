//! 随发行版注册的本地连续令牌桶。配置和算法均由插件持有。
use anyhow::{ensure, Context, Result};
use naway_plugin::rate::{Descriptor, Proposal, RatePolicy, Verdict};
use serde_json::{json, Value};

pub const RATE: Descriptor = Descriptor {
    id: "naway.sentinel",
    api: 1,
    entry: "rate",
    format: "sentinel.continuous.v1",
    implementation: include_bytes!("lib.rs"),
    schema: || {
        json!({
            "type":"object","additionalProperties":false,"required":["rate"],
            "properties":{
                "rate":{"type":"string","minLength":1,"maxLength":32},
                "behavior":{"type":"string","enum":["reject"]},
                "burst":{"type":"integer","minimum":0,"maximum":4294967295_u32}
            }
        })
    },
    prepare: Bucket::prepare,
};

// 一个令牌等于 window 个单位，每毫秒补 limit 个单位。状态保留不足一枚令牌的部分。
struct Bucket {
    limit: u64,
    window: u64,
    capacity: u64,
}
impl Bucket {
    /// 业务作用: 把已批准的速率和突发容量编译为确定的补充单位。
    ///
    /// 参数说明:
    /// - `config`：该策略专属的有效参数投影。
    ///
    /// 返回: 返回独立令牌桶算法。未知单位、非法速率或容量溢出时拒绝。
    fn prepare(config: &Value) -> Result<Box<dyn RatePolicy>> {
        let raw = config["rate"].as_str().context("missing rate")?.trim();
        let (n, window) = match raw.split_once('/') {
            None => (raw, 1000),
            Some((n, suffix)) => (
                n.strip_suffix('r').unwrap_or(n),
                match suffix {
                    "s" => 1000,
                    "m" | "min" => 60000,
                    "h" => 3600000,
                    _ => anyhow::bail!("unsupported rate unit"),
                },
            ),
        };
        let limit = n.parse::<u32>().context("invalid rate")? as u64;
        ensure!(limit > 0, "rate must be positive");
        let burst = config["burst"].as_u64().unwrap_or(0);
        let capacity = (limit + burst)
            .checked_mul(window)
            .context("rate capacity overflow")?;
        Ok(Box::new(Self {
            limit,
            window,
            capacity,
        }))
    }
}
impl RatePolicy for Bucket {
    /// 业务作用: 给账本提供完整令牌余额和参数快照的固定长度。
    ///
    /// 参数说明: 无。
    ///
    /// 返回: 返回能够表示一份连续桶状态的字节数。
    fn state_bytes(&self) -> usize {
        40
    }
    /// 业务作用: 限制账本只能在空桶按原参数已经可以补满时遗忘状态。
    ///
    /// 参数说明: 无。
    ///
    /// 返回: 返回自然补满到初始容量所需的毫秒上界。
    fn idle_ms(&self) -> u64 {
        self.capacity.div_ceil(self.limit)
    }
    /// 业务作用: 限制空桶给出的客户端等待提示。
    ///
    /// 参数说明: 无。
    ///
    /// 返回: 返回补充一个令牌所需的最长毫秒数。
    fn max_retry_ms(&self) -> u32 {
        self.window.div_ceil(self.limit) as u32
    }
    /// 业务作用: 基于宿主采样计算余额、拒绝提示与候选状态。
    ///
    /// 参数说明:
    /// - `now`：本次账本快照的单调毫秒时间。
    /// - `state`：已有桶的余额与计算参数，首次创建时为空。
    ///
    /// 返回: 返回待宿主原子提交的状态和裁决。旧状态结构、顺序或数值不合法时拒绝。
    fn propose(&self, now: u64, state: Option<&[u8]>) -> Result<Proposal> {
        let units = if let Some(raw) = state {
            let bytes = <&[u8; 40]>::try_from(raw)?;
            let last = u64::from_le_bytes(bytes[..8].try_into()?);
            let remaining = u64::from_le_bytes(bytes[8..16].try_into()?);
            let old_window = u64::from_le_bytes(bytes[16..24].try_into()?);
            let old_limit = u64::from_le_bytes(bytes[24..32].try_into()?);
            let old_capacity = u64::from_le_bytes(bytes[32..].try_into()?);
            ensure!(
                now >= last && old_window > 0 && old_limit > 0 && remaining <= old_capacity,
                "invalid bucket state"
            );
            if (old_window, old_limit, old_capacity) == (self.window, self.limit, self.capacity) {
                remaining
                    .saturating_add((now - last).saturating_mul(self.limit))
                    .min(self.capacity)
            } else {
                // 改速率或容量时只换算已有余额，向下取整。不把不明所属的跨代间隔按新速率补发。
                (u128::from(remaining) * u128::from(self.window) / u128::from(old_window))
                    .min(u128::from(self.capacity)) as u64
            }
        } else {
            self.capacity
        };
        let (remaining, verdict) = if units >= self.window {
            (units - self.window, Verdict::Allow)
        } else {
            (
                units,
                Verdict::Limited {
                    retry_ms: Some((self.window - units).div_ceil(self.limit) as u32),
                },
            )
        };
        let mut state = Vec::with_capacity(self.state_bytes());
        state.extend_from_slice(&now.to_le_bytes());
        state.extend_from_slice(&remaining.to_le_bytes());
        state.extend_from_slice(&self.window.to_le_bytes());
        state.extend_from_slice(&self.limit.to_le_bytes());
        state.extend_from_slice(&self.capacity.to_le_bytes());
        Ok(Proposal {
            state,
            verdict,
            valid_before_ms: None,
        })
    }
}
