//! 本机运行态动作将已校验参数交给原生执行体。

pub(crate) use crate::control::runtime_actions::input::{Action, Inputs, Kind, MAX_GRACE_MS};
use serde_json::json;

impl Inputs {
    /// 业务作用：在原生执行时刻确定动态事实的TTL，不让正文解析或审批等待提前消耗有效期。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：同一原生字段合同的JSON正文；撤销类动作没有待写声明。
    pub(crate) fn native_value(&self) -> Option<String> {
        let mut value = self.value.clone()?;
        if let Some(ttl) = self.ttl_ms {
            let ttl = ttl.min(i64::MAX as u64) as i64;
            value["expire_at_unix_ms"] = json!(super::super::unix_now_ms().saturating_add(ttl));
        }
        Some(value.to_string())
    }
}
