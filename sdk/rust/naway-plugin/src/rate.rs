//! 受管速率计算只接收只读状态，不取得时钟、账本写权或网络句柄。
use anyhow::Result;
use serde_json::Value;

pub struct Descriptor {
    pub id: &'static str,
    pub api: u32,
    pub entry: &'static str,
    pub format: &'static str,
    pub implementation: &'static [u8],
    pub schema: fn() -> Value,
    pub prepare: fn(&Value) -> Result<Box<dyn RatePolicy>>,
}

/// 已注册的只读匀速策略。宿主掌握队列、计时和领取权。
pub struct QueueDescriptor {
    pub id: &'static str,
    pub api: u32,
    pub entry: &'static str,
    pub implementation: &'static [u8],
    pub schema: fn() -> Value,
    pub prepare: fn(&Value) -> Result<QueueSchedule>,
}

/// 向宿主声明并发上限的发行入口。算法不持有实际许可。
pub struct ConcurrencyDescriptor {
    pub id: &'static str,
    pub api: u32,
    pub entry: &'static str,
    pub implementation: &'static [u8],
    pub schema: fn() -> Value,
    pub prepare: fn(&Value) -> Result<u64>,
}

/// 由策略计算的固定间隔与等待上限。
#[derive(Clone, Copy)]
pub struct QueueSchedule {
    pub min_gap_us: u64,
    pub max_pending: usize,
    pub max_wait_ms: u64,
}

pub struct Proposal {
    pub state: Vec<u8>,
    pub verdict: Verdict,
    pub valid_before_ms: Option<u64>,
}

#[derive(Clone, Copy, Debug)]
pub enum Verdict {
    Allow,
    Limited {
        retry_ms: Option<u32>,
    },
}

pub trait RatePolicy: Send + Sync {
    /// 业务作用: 向宿主声明算法单键状态的最大编码长度。
    ///
    /// 参数说明: 无。
    ///
    /// 返回: 返回容量检查需要的字节上界。
    fn state_bytes(&self) -> usize;
    /// 业务作用: 声明空闲后可以安全用初始状态替代现有状态的时间。
    ///
    /// 参数说明: 无。
    ///
    /// 返回: 返回账本回收前必须保留状态的最短毫秒数。
    fn idle_ms(&self) -> u64;
    /// 业务作用: 声明算法可提供的最大等待提示。
    ///
    /// 参数说明: 无。
    ///
    /// 返回: 返回用于审核域上限的毫秒值。
    fn max_retry_ms(&self) -> u32;
    /// 业务作用: 在只读输入上计算本次受管计量的提案。
    ///
    /// 参数说明:
    /// - `now_ms`：宿主提供的权威采样时间，单位为毫秒。
    /// - `state`：当前键的已提交编码，首次创建时为空。
    ///
    /// 返回: 返回新状态与裁决。错误时不允许宿主消费本次结果。
    fn propose(&self, now_ms: u64, state: Option<&[u8]>) -> Result<Proposal>;
}
