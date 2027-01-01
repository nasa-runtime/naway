//! 公开入口标签只存活一次匹配。子路由只能从宿主已经复核过的集合中选择。
use super::{Call, Plan, RequestRejected, Trace};
use crate::extensions::platform::Catalog;
use http::{request::Parts, StatusCode};
use serde_json::json;
use std::sync::Arc;

/// 显式拒绝与执行故障分别向调用方返回固定状态。
fn status(error: anyhow::Error) -> StatusCode {
    if error.is::<RequestRejected>() {
        StatusCode::FORBIDDEN
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    }
}

impl Call {
    /// 从当前请求快照获取阶段租约，禁用引用和其它方法均不触发回调。
    fn routing(
        plan: &Arc<Plan>,
        parts: &Parts,
        id: &str,
        version: u64,
    ) -> Result<Option<Box<Self>>, StatusCode> {
        if !plan
            .steps
            .iter()
            .any(|s| s.binding.methods.contains(parts.method.as_str()))
        {
            return Ok(None);
        }
        let lease = plan
            .generation
            .acquire(plan, &parts.method)
            .map_err(status)?;
        Ok(Some(Box::new(Self::with_lease(
            plan,
            parts.method.clone(),
            id,
            version,
            lease,
            parts.extensions.get::<Trace>().cloned().unwrap_or_default(),
        ))))
    }
}

impl Catalog {
    /// 只投影获准的公开头。插件不能写入原请求、路由保留头、工作区或认证事实。
    pub(crate) async fn enter(
        &self,
        proxy: &str,
        parts: &mut Parts,
        id: &str,
        version: u64,
        early: bool,
    ) -> Result<Option<String>, StatusCode> {
        let Some((plan, groups)) = self.ingress.get(proxy) else {
            return Ok(None);
        };
        let Some(mut call) = Call::routing(plan, parts, id, version)? else {
            return Ok(None);
        };
        if early {
            return Err(StatusCode::TOO_EARLY);
        }
        call.event = Some(json!({"phase":"ingress","method":parts.method.as_str()}));
        call.phase("ingress", None, &mut parts.headers)
            .await
            .map_err(status)?;
        let label = call.choice.take();
        call.event(
            "before_route",
            json!({"method":parts.method.as_str(),"label":label,"candidates":groups}),
        )
        .await
        .map_err(status)
    }
}

impl Plan {
    /// 仅将命中父保护及宿主条件的直接子节点交给选择器。未选择时沿用首个匹配。
    pub(crate) async fn choose_child(
        self: &Arc<Self>,
        parts: &Parts,
        id: &str,
        version: u64,
        candidates: &[&str],
        authenticated: bool,
    ) -> Result<Option<String>, StatusCode> {
        let Some(mut call) = Call::routing(self, parts, id, version)? else {
            return Ok(None);
        };
        call.event(
            "select_route",
            json!({"authenticated":authenticated,"candidates":candidates}),
        )
        .await
        .map_err(status)
    }
}
