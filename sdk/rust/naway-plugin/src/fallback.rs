//! 降级插件只在宿主证实的条件内选择预先获准的响应标识。

use anyhow::Result;
use serde_json::Value;

/// 宿主证实且允许选择降级表示的业务事实。
#[derive(Clone, Copy)]
pub enum Reason {
    CircuitOpen,
    UpstreamStatus(u16),
}

/// 纯选择策略，不能构造响应、读取请求字段或触发新的业务调用。
pub trait Policy: Send + Sync {
    /// 业务作用: 使用实际保护原因查找预审批的响应标识。
    ///
    /// 参数说明:
    /// - `reason`：本次请求的开路或已结算上游状态。
    ///
    /// 返回: 命中时返回须由宿主重新核验的标识；未配置则继续交付原结果。
    fn select(&self, reason: Reason) -> Option<&str>;
}

/// 发行版批准的降级选择入口及其配置合同。
pub struct Descriptor {
    pub id: &'static str,
    pub api: u32,
    pub entry: &'static str,
    pub implementation: &'static [u8],
    pub schema: fn() -> Value,
    pub prepare: fn(&Value) -> Result<Box<dyn Policy>>,
}
