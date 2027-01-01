//! 已授权的 Edge 动作只允许被进一步拒绝，永远不能替换租户、目标或待投递消息。

use super::{Call, RequestRejected};
use futures::{stream::FuturesUnordered, StreamExt};
use http::{HeaderMap, StatusCode};
use naway_plugin::headers::EdgeView;

pub(crate) struct EdgePermit(Call);

impl EdgePermit {
    /// 业务作用: 对已完成身份和范围检查的操作执行附加策略，订阅时将许可延续到会话结束。
    ///
    /// 参数说明:
    /// - `call`：由命中路由固定的请求执行视图，没有插件时保留原生路径。
    /// - `phase`：宿主根据精确方法确认的订阅、群发或单推动作。
    /// - `tenant`：已验证身份所属的租户。
    /// - `scope`：宿主批准的频道或单推目标。
    /// - `bytes`：发布消息剥离 gRPC 长度前缀后的字节数，订阅不读取载荷。
    ///
    /// 返回: 未绑定该动作时无附加许可。拒绝映射为 403，授权或执行异常映射为 503，均不得投递。
    pub(crate) async fn check(
        call: Option<&Call>,
        phase: &str,
        tenant: &str,
        scope: &str,
        bytes: Option<usize>,
    ) -> Result<Option<Self>, StatusCode> {
        let Some(call) = call.filter(|call| {
            call.plan
                .steps
                .iter()
                .any(|step| step.binding.binding.phase == phase)
        }) else {
            return Ok(None);
        };
        let mut call = call.clone();
        call.edge = Some(EdgeView {
            scope: scope.to_owned(),
            tenant: Some(tenant.to_owned()),
            bytes: bytes.map(|size| size as u64),
        });
        call.phase(phase, None, &mut HeaderMap::new())
            .await
            .map_err(|error| {
                if error.is::<RequestRejected>() {
                    StatusCode::FORBIDDEN
                } else {
                    StatusCode::SERVICE_UNAVAILABLE
                }
            })?;
        call.edge = None;
        let permit = Self(call);
        if !permit.valid() {
            // 失权优先于成功答复，尚未开始的登记或投递没有补偿资格。
            return Err(StatusCode::SERVICE_UNAVAILABLE);
        }
        Ok(Some(permit))
    }

    /// 业务作用: 在异步领取单会话令牌之后、登记订阅之前再次验证原许可。
    /// 参数说明: 无。
    /// 返回: 只有所有已参与裁决的授权仍然有效才允许产生新副作用。
    pub(crate) fn valid(&self) -> bool {
        self.0.lease.validate(&self.0.used).is_ok()
    }

    /// 业务作用: 将已通过的原发布授权传给只可收紧本地扇出的宿主阶段。
    ///
    /// 参数说明: 无。
    ///
    /// 返回: 原会话许可和已运行的业务步骤集合，派发时与独立扇出许可一起复验。
    #[cfg(feature = "plugin-processor")]
    pub(in crate::extensions::platform) fn fanout_permissions(
        &self,
    ) -> (std::sync::Arc<super::super::lifecycle::Lease>, Vec<bool>) {
        (self.0.lease.clone(), self.0.used.clone())
    }

    /// 业务作用: 持有订阅许可期间响应紧急撤权，避免无新消息时继续保留过期会话。
    /// 参数说明: 无。
    /// 返回: 任一参与授权被撤销时完成，旧代正常排空不会主动切断会话。
    pub(crate) async fn revoked(self) {
        let mut waiting = FuturesUnordered::new();
        for (slot, used) in self.0.lease.slots.iter().zip(&self.0.used) {
            if let Some(slot) = slot.as_ref().filter(|_| *used) {
                waiting.push(slot.revoked());
            }
        }
        waiting.next().await;
    }
}
