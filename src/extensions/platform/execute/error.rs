//! 只有宿主归类且尚未提交的错误可以映射为符号错误响应。

use super::{Call, Plan, Trace};
use crate::io::resp::{full_body, BoxBody};
use http::{header, HeaderMap, HeaderValue, Method, Response};
use naway_plugin::headers::{ErrorKind, ErrorView};
use std::sync::Arc;

pub(crate) struct ErrorScope {
    call: Option<Box<Call>>,
}

impl ErrorScope {
    /// 业务作用: 在匹配时冻结映射授权，直到宿主确认本次请求存在可映射错误。
    ///
    /// 参数说明:
    /// - `plan`：实际路由的插件执行计划。
    /// - `method`：宿主确认的 HTTP 方法。
    /// - `request`：内部请求标识。
    /// - `generation`：请求持有的配置快照代。
    /// - `trace`：本请求可用的插件观察范围。
    ///
    /// 返回: 路由没有绑定映射器时跳过。映射许可失效时仍保留受管错误的保护事实。
    pub(crate) fn start(
        plan: &Arc<Plan>,
        method: &Method,
        request: &str,
        generation: u64,
        trace: Trace,
    ) -> Option<Self> {
        if !plan.on_error
            || !plan.steps.iter().any(|step| {
                step.binding.binding.phase == "on_error"
                    && step.binding.methods.contains(method.as_str())
            })
        {
            return None;
        }
        let call = plan
            .generation
            .acquire_error(plan, method)
            .ok()
            .map(|lease| {
                Box::new(Call {
                    trace,
                    request: request.to_owned(),
                    generation,
                    plan: plan.clone(),
                    lease: Arc::new(lease),
                    used: vec![false; plan.steps.len()],
                    method: method.clone(),
                    outputs: vec![Default::default(); plan.steps.len()],
                    attempt: None,
                    candidates: Vec::new(),
                    selected: None,
                    event: None,
                    choice: None,
                    udp: None,
                    edge: None,
                    sse: None,
                    ws: None,
                    result: None,
                    stop_retry: false,
                    retry_vote: None,
                    cache: None,
                    #[cfg(feature = "plugin-processor")]
                    cache_fill_slot: None,
                    local: None,
                    error: None,
                    error_code: None,
                    body: None,
                    frame: None,
                })
            });
        Some(Self {
            call,
        })
    }

    /// 业务作用: 只为由宿主产生的错误登记映射资格，不根据上游状态码猜测故障原因。
    ///
    /// 参数说明:
    /// - `response`：宿主已生成的错误响应。
    /// - `kind`：确认失败的宿主分类。
    ///
    /// 返回: 持有内部分类标记的同一响应。
    pub(crate) fn classified(
        mut response: Response<BoxBody>,
        kind: ErrorKind,
    ) -> Response<BoxBody> {
        response.extensions_mut().insert(kind);
        response
    }

    /// 业务作用: 保留控制面的明确拒绝与依赖不可用，阻止错误页将它们重定向为业务成功。
    ///
    /// 参数说明:
    /// - `response`：尚未经过错误页处理的响应。
    ///
    /// 返回: 当前错误属于必须保留的保护决策时为真。
    pub(crate) fn protects(response: &Response<BoxBody>) -> bool {
        matches!(
            response.extensions().get::<ErrorKind>(),
            Some(
                ErrorKind::AuthenticationRequired
                    | ErrorKind::AccessDenied
                    | ErrorKind::QuotaExhausted
                    | ErrorKind::RateLimited
                    | ErrorKind::QueueLimited
                    | ErrorKind::ConcurrencyLimited
                    | ErrorKind::CircuitOpen
                    | ErrorKind::OperationAlreadyClaimed
                    | ErrorKind::OperationConflict
                    | ErrorKind::PolicyUnavailable
            )
        )
    }

    /// 业务作用: 只消费一次符合条件的错误。映射失败时保留宿主原响应。
    ///
    /// 参数说明:
    /// - `scope`：尚未消费的路由映射许可。
    /// - `response`：错误页策略处理后仍待交付的响应。
    ///
    /// 返回: 取得获准的符号错误码才更换表示，原状态和必要的响应头继续有效。
    pub(crate) async fn apply(scope: &mut Option<Self>, response: &mut Response<BoxBody>) {
        let Some(kind) = response.extensions_mut().remove::<ErrorKind>() else {
            return;
        };
        if !(response.status().is_client_error() || response.status().is_server_error()) {
            return;
        }
        let Some(mut call) = scope.take().and_then(|scope| scope.call) else {
            return;
        };
        call.error = Some(ErrorView {
            kind,
            status: response.status().as_u16(),
        });
        if call
            .phase("on_error", None, &mut HeaderMap::new())
            .await
            .is_err()
        {
            return;
        }
        let Some(code) = call.error_code else {
            return;
        };
        // 提交通知前复验本次用过的权限。失去映射许可不会恢复路由或移除认证挑战。
        let Ok(_gate) = call.lease.validate(&call.used) else {
            return;
        };
        let Ok(body) = serde_json::to_vec(&serde_json::json!({"code": code})) else {
            return;
        };
        let headers = response.headers_mut();
        // 原实体的编码、长度和校验信息不能用于新正文，认证与重试提示仍属于原错误。
        for field in [
            "content-length",
            "content-encoding",
            "content-range",
            "digest",
            "content-digest",
            "repr-digest",
            "etag",
            "last-modified",
        ] {
            headers.remove(field);
        }
        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        *response.body_mut() = full_body(body.into());
    }
}
