//! 完整实体策略只在宿主持有整份表示时运行，用同一次调用的许可约束结果。

use super::{Call, RequestRejected};
use bytes::Bytes;
use http::{request::Parts, HeaderMap};

pub(crate) enum EntityActionError {
    Denied,
    Invalid,
}

impl Call {
    /// 业务作用: 在聚合之前按已命中的方法与实体方向确定单次输入硬门。
    ///
    /// 参数说明:
    /// - `phase`：当前准备执行的完整实体阶段。
    ///
    /// 返回: 实际参与此方法的入口中最严格的输入上限。无入口时保留原流。
    pub(crate) fn entity_limit(&self, phase: &str) -> Option<usize> {
        let enabled = if phase == "request_body" {
            self.plan.request_entity()
        } else {
            self.plan.response_entity()
        };
        if !enabled {
            return None;
        }
        self.plan
            .steps
            .iter()
            .filter(|step| {
                step.binding.binding.phase == phase
                    && step.binding.methods.contains(self.method.as_str())
            })
            .map(|step| step.binding.grant.limits.max_input_bytes)
            .min()
    }

    /// 业务作用: 在同一逻辑请求内完成全部实体处理，提交前保持正文与普通头彼此独立。
    ///
    /// 参数说明:
    /// - `phase`：当前准备执行的完整实体阶段。
    /// - `original`：宿主已经完整且有界收集的原始字节。
    ///
    /// 返回: 已核验的最终字节。明确拒绝、失权或协议失败均丢弃暂存表示。
    pub(crate) async fn execute_entity(
        &mut self,
        phase: &str,
        original: Bytes,
    ) -> Result<Bytes, EntityActionError> {
        self.body = Some(original);
        let result = self.phase(phase, None, &mut HeaderMap::new()).await;
        let staged = self.body.take().ok_or(EntityActionError::Invalid)?;
        result.map_err(|error| {
            if error.is::<RequestRejected>() {
                EntityActionError::Denied
            } else {
                EntityActionError::Invalid
            }
        })?;
        Ok(staged)
    }

    /// 业务作用: 把已参与正文决策的授权带入受保护传输复验，不让撤权后的派生字节进入上游。
    ///
    /// 参数说明:
    /// - `parts`：仍归属本次请求的发送视图。
    ///
    /// 返回: 存在发送许可时更新其复验集合；无插件身份保护时沿用普通发送合同。
    pub(crate) fn include_entity_permissions(&self, parts: &mut Parts) {
        #[cfg(feature = "plugin-processor")]
        self.include_send_permissions(parts);
        #[cfg(not(feature = "plugin-processor"))]
        let _ = parts;
    }
}
