//! 每次回源尝试借用同一次请求的属性，在独立副本中执行逐次字段策略。

use super::{AttemptFacts, Call};
use anyhow::{ensure, Result};
use http::HeaderMap;
use std::sync::Arc;

#[derive(Clone)]
pub(in crate::extensions::platform) struct BeforeAttempt(Arc<Call>);

impl BeforeAttempt {
    /// 业务作用: 在请求级入口结束后冻结属性和授权位置，重试与并发尝试都从同一原值开始。
    ///
    /// 参数说明:
    /// - `call`：已完成请求级字段和主体裁决的运行上下文。
    ///
    /// 返回: 不含可变尝试状态的执行依据。
    pub(in crate::extensions::platform) fn new(call: &Call) -> Self {
        Self(Arc::new(call.clone()))
    }

    /// 业务作用: 只处理本次选址后的普通字段，并把使用过的许可交给后续签名与同步交付门复验。
    ///
    /// 参数说明:
    /// - `ordinal`：宿主统计的业务尝试编号，从 1 开始。
    /// - `trace`：本次尝试的可选诊断位置。
    /// - `headers`：独立的上游请求头副本。
    ///
    /// 返回: 处理成功后的完整许可使用集合。失权、预算耗尽或协议错误时不允许交付。
    pub(in crate::extensions::platform) async fn write(
        &self,
        ordinal: usize,
        trace: Option<u32>,
        headers: &mut HeaderMap,
    ) -> Result<Vec<bool>> {
        let ordinal = u32::try_from(ordinal)?;
        ensure!(ordinal != 0, "attempt ordinal missing");
        let mut call = self.0.as_ref().clone();
        call.attempt = Some(AttemptFacts {
            ordinal,
            trace,
        });
        call.phase("before_attempt", None, headers).await?;
        Ok(call.used)
    }
}
