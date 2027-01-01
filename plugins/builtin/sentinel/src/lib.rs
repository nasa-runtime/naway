//! 随发行版注册的本地流量保护策略，配置与决策算法由插件持有。
mod circuit;
use anyhow::{ensure, Context, Result};
pub use circuit::CIRCUIT;
mod fallback;
pub use fallback::FALLBACK;
use naway_plugin::rate::{
    ConcurrencyDescriptor, Descriptor, Proposal, QueueDescriptor, QueueSchedule, RatePolicy,
    Verdict,
};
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

pub const QUEUE: QueueDescriptor = QueueDescriptor {
    id: "naway.sentinel",
    api: 1,
    entry: "queue",
    implementation: include_bytes!("lib.rs"),
    schema: || {
        json!({
            "type": "object",
            "additionalProperties": false,
            "required": ["rate", "behavior", "max_queue", "max_wait_ms"],
            "properties": {
                "rate": {"type": "string", "minLength": 1, "maxLength": 32},
                "behavior": {"type": "string", "enum": ["queue"]},
                "max_queue": {"type": "integer", "minimum": 1, "maximum": 4096},
                "max_wait_ms": {"type": "integer", "minimum": 1, "maximum": 60000}
            }
        })
    },
    prepare: prepare_queue,
};

pub const CONCURRENCY: ConcurrencyDescriptor = ConcurrencyDescriptor {
    id: "naway.sentinel",
    api: 1,
    entry: "concurrency",
    implementation: include_bytes!("lib.rs"),
    schema: || {
        json!({
            "type": "object",
            "additionalProperties": false,
            "required": ["limit"],
            "properties": {"limit": {"type": "integer", "minimum": 1, "maximum": 256}}
        })
    },
    prepare: prepare_concurrency,
};

/// 业务作用: 从批准的本机规则提取并发上限，实际占用始终由宿主登记。
///
/// 参数说明:
/// - `config`：规则的有效参数。
///
/// 返回: 返回正的并发上限。缺失、零值与超过有限容量的声明均阻断准备。
fn prepare_concurrency(config: &Value) -> Result<u64> {
    let limit = config["limit"]
        .as_u64()
        .context("missing concurrency limit")?;
    ensure!((1..=256).contains(&limit), "invalid concurrency limit");
    Ok(limit)
}

/// 业务作用: 将匀速规则转换为保守微秒间隔，等待实体仍由宿主管理。
///
/// 参数说明:
/// - `config`：已获准的速率、队列容量与最长等待。
///
/// 返回: 返回固定调度参数。非法单位、空队列或无限等待阻止准备。
fn prepare_queue(config: &Value) -> Result<QueueSchedule> {
    let (limit, window_ms) = parse_rate(config)?;
    let max_pending = config["max_queue"]
        .as_u64()
        .context("missing queue capacity")?;
    let max_wait_ms = config["max_wait_ms"]
        .as_u64()
        .context("missing queue wait")?;
    ensure!(
        config["behavior"] == "queue"
            && (1..=4096).contains(&max_pending)
            && (1..=60_000).contains(&max_wait_ms),
        "invalid queue policy"
    );
    Ok(QueueSchedule {
        min_gap_us: (window_ms * 1000).div_ceil(limit).max(1),
        max_pending: max_pending as usize,
        max_wait_ms,
    })
}

/// 业务作用: 统一解析网关路由策略批准的速率及时间单位。
///
/// 参数说明:
/// - `config`：包含速率声明的策略投影。
///
/// 返回: 返回每窗口的正请求数和窗口毫秒数，非法速率阻止准备。
fn parse_rate(config: &Value) -> Result<(u64, u64)> {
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
    let limit = u64::from(n.parse::<u32>().context("invalid rate")?);
    ensure!(limit > 0, "rate must be positive");
    Ok((limit, window))
}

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
        let (limit, window) = parse_rate(config)?;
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
