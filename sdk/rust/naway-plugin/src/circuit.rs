//! 本机熔断插件由最终上游事实作判断，许可、统计窗口和保护态由宿主持有。

use anyhow::Result;
use serde_json::Value;

/// 同一内置提供者的申请与结算入口，共享一个策略实例及配置契约。
pub struct Descriptor {
    pub id: &'static str,
    pub api: u32,
    pub acquire: &'static str,
    pub record: &'static str,
    pub implementation: &'static [u8],
    pub schema: fn() -> Value,
    pub prepare: fn(&Value) -> Result<Box<dyn Policy>>,
}

/// 已冻结的真实上游响应头样本。
#[derive(Clone, Copy, Debug)]
pub struct Outcome {
    pub status: u16,
    pub elapsed: std::time::Duration,
}

/// 同代纯计算策略，调用时不能接触网关请求、传输或状态存储。
pub trait Policy: Send + Sync {
    /// 业务作用: 定义保留已结算样本的时间，用于宿主分配同一滚动窗口。
    /// 参数说明: 无。
    /// 返回: 有界的正窗口毫秒数。
    fn window_ms(&self) -> u64;

    /// 业务作用: 在开启或探测失败后为上游保留恢复时间。
    /// 参数说明: 无。
    /// 返回: 有界的正冷却毫秒数。
    fn cooldown_ms(&self) -> u64;

    /// 业务作用: 定义一个上游响应对当前条件是否为负样本。
    /// 参数说明:
    /// - `outcome`：真实响应头状态与提交后经过的时间。
    ///
    /// 返回: 应计入当前统计的负样本时为真。
    fn negative(&self, outcome: Outcome) -> bool;

    /// 业务作用: 根据已结算窗口决定是否停止新的上游请求。
    /// 参数说明:
    /// - `total`：窗口内全部已完成样本数。
    /// - `negative`：同一窗口内的负样本数。
    ///
    /// 返回: 已达到保护条件时为真。
    fn trip(&self, total: usize, negative: usize) -> bool;

    /// 业务作用: 验证唯一试探请求是否证明上游已经恢复。
    /// 参数说明:
    /// - `outcome`：本次试探的真实响应头事实。
    ///
    /// 返回: 可以恢复普通接流时为真。
    fn probe_succeeded(&self, outcome: Outcome) -> bool;
}
