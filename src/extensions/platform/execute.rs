//! 请求独占的属性与阶段提交。宿主保留业务消息，只向入口投递已授权的视图。

use super::lifecycle::{Granted, Lease};
use super::model::FailureMode;
use super::supervision::Fault;
use super::trace::Trace;
use super::{MatchedTarget, Plan, Step, MAX_HEADER_BYTES};
use anyhow::{ensure, Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use bytes::Bytes;
use http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use naway_plugin::headers::{
    decode_body, Action, AttemptResultView, ErrorView, FrameView, LifecycleView, Reply,
    TerminalView, View,
};
use std::collections::BTreeMap;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

#[cfg(feature = "plugin-processor")]
mod attempt;
#[cfg(feature = "plugin-processor")]
pub(super) use attempt::{AttemptHooks, SourceScope};
pub(super) mod cache;
pub(super) mod complete;
pub(super) mod connection;
#[cfg(feature = "grpc-edge")]
pub(super) mod edge;
#[cfg(any(feature = "lua-scripts", all(unix, feature = "wasm-plugins")))]
pub(super) mod entity;
pub(super) mod error;
#[cfg(feature = "lua-scripts")]
pub(super) mod notices;
mod routing;
#[cfg(any(feature = "lua-scripts", all(unix, feature = "wasm-plugins")))]
pub(super) mod stream;
pub(super) mod udp;
pub(super) mod websocket;

#[derive(Clone, Copy)]
struct AttemptFacts {
    ordinal: u32,
    trace: Option<u32>,
}

#[derive(Default)]
pub(super) struct InputFacts<'a> {
    pub(super) principal: Option<&'a serde_json::Value>,
    pub(super) target: Option<(&'a MatchedTarget, &'a str)>,
    pub(super) attempt: Option<u32>,
    pub(super) candidates: &'a [naway_plugin::headers::Candidate],
    pub(super) terminal: Option<TerminalView>,
    pub(super) rpc: Option<naway_plugin::headers::RpcView>,
    pub(super) event: Option<serde_json::Value>,
    pub(super) udp: Option<naway_plugin::headers::UdpView>,
    pub(super) edge: Option<naway_plugin::headers::EdgeView>,
    pub(super) sse: Option<naway_plugin::headers::SseView>,
    pub(super) ws: Option<naway_plugin::headers::WebSocketView>,
    pub(super) result: Option<AttemptResultView>,
    pub(super) error: Option<ErrorView>,
    pub(super) lifecycle: Option<LifecycleView>,
    pub(super) body: Option<&'a [u8]>,
    pub(super) frame: Option<FrameView>,
}

/// 仅在路由有启用入口时创建，跨同一请求的上游重试保留输出，不进连接或共享缓存。
#[derive(Clone)]
pub(crate) struct Call {
    trace: Trace,
    request: String,
    generation: u64,
    plan: Arc<Plan>,
    lease: Arc<Lease>,
    used: Vec<bool>,
    method: Method,
    outputs: Vec<BTreeMap<String, String>>,
    attempt: Option<AttemptFacts>,
    candidates: Vec<naway_plugin::headers::Candidate>,
    selected: Option<usize>,
    event: Option<serde_json::Value>,
    choice: Option<String>,
    udp: Option<naway_plugin::headers::UdpView>,
    edge: Option<naway_plugin::headers::EdgeView>,
    sse: Option<naway_plugin::headers::SseView>,
    ws: Option<naway_plugin::headers::WebSocketView>,
    result: Option<AttemptResultView>,
    stop_retry: bool,
    retry_vote: Option<naway_plugin::headers::RetryVote>,
    cache: Option<cache::Decision>,
    #[cfg(feature = "plugin-processor")]
    cache_fill_slot: Option<Arc<tokio::sync::OwnedSemaphorePermit>>,
    local: Option<Box<naway_plugin::headers::LocalResponse>>,
    error: Option<ErrorView>,
    error_code: Option<String>,
    body: Option<Bytes>,
    frame: Option<FrameView>,
}

/// 普通 HTTP 只传递许可，绝不借用认证主体。每个重试副本在其各自的传输就绪后再检查一次。
#[cfg(any(
    feature = "lua-scripts",
    all(unix, feature = "wasm-plugins"),
    feature = "plugin-processor"
))]
#[derive(Clone)]
pub(crate) struct HeaderPermit {
    pub(super) lease: Arc<Lease>,
    pub(super) send: Arc<[bool]>,
}

#[cfg(any(
    feature = "lua-scripts",
    all(unix, feature = "wasm-plugins"),
    feature = "plugin-processor"
))]
impl HeaderPermit {
    #[cfg(feature = "plugin-processor")]
    /// 业务作用: 确认匿名和头部链携带本次受管准入计划的全部必要授权。
    ///
    /// 参数说明:
    /// - `plan`：当前回源必须受其约束的路由计划。
    ///
    /// 返回: 同一计划的全部速率、排队和并发义务均完成时返回真。
    pub(crate) fn covers_rates(&self, plan: &Arc<Plan>) -> bool {
        self.lease.covers_rates(plan, &self.send)
    }

    #[cfg(feature = "plugin-processor")]
    /// 业务作用: 识别需要走可复验传输入口的受管速率请求。
    ///
    /// 参数说明: 无。
    ///
    /// 返回: 所属计划包含速率操作时返回真。
    pub(crate) fn rate_limited(&self) -> bool {
        self.lease.plan.rate_limited()
    }

    /// 业务作用: 检查即将交付的 HTTP 请求是否持有一次前台缓存回填批准。
    ///
    /// 参数说明: 无。
    ///
    /// 返回: 当前发送属于同代受管缓存回源时为真。
    #[cfg(feature = "plugin-processor")]
    pub(crate) fn fills_cache(&self) -> bool {
        self.lease.plan.cache_fill_used(&self.send)
    }

    pub(crate) async fn closed(&self) {
        use futures::{stream::FuturesUnordered, StreamExt};
        let mut events = FuturesUnordered::new();
        for (slot, needed) in self.lease.slots.iter().zip(self.send.iter()) {
            if *needed {
                let Some(slot) = slot else {
                    return;
                };
                events.push(slot.revoked());
            }
        }
        events.next().await;
    }

    pub(crate) fn commit<T>(
        &self,
        valid: impl FnOnce() -> bool,
        send: impl FnOnce() -> T,
    ) -> Result<T> {
        let _gate = self.lease.validate_submission(&self.send)?;
        ensure!(valid(), "upstream identity expired");
        Ok(send())
    }
}

#[derive(Debug)]
struct RequestRejected;

impl std::fmt::Display for RequestRejected {
    /// 业务作用: 将路由门禁拒绝映射为固定宿主结果。
    ///
    /// 参数说明:
    /// - `out`：错误信息接收端。
    ///
    /// 返回: 写入固定错误描述，省略路由参数及业务输出。
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.write_str("plugin request denied")
    }
}

impl std::error::Error for RequestRejected {}

impl Call {
    /// 业务作用: 将完成响应插件后的实际授权保留到最终签封位置。
    ///
    /// 参数说明: 无。
    ///
    /// 返回: 签封计划存在时返回独立的同代持有者，未启用时返回空。
    #[cfg(feature = "plugin-processor")]
    pub(crate) fn response_seal_permit(&self) -> Option<super::ResponseSealPermit> {
        super::processor::seals::Permit::capture(&self.lease, &self.used, &self.trace)
    }

    /// 业务作用: 把父请求已使用的权限交给同一代子请求授权入口。
    ///
    /// 参数说明: 无。
    ///
    /// 返回: 路由启用子目标保护时返回复验上下文，否则为空。
    #[cfg(feature = "plugin-processor")]
    pub(crate) fn subrequest_permit(&self) -> Option<super::SubrequestPermit> {
        super::processor::subrequests::ContextPermit::capture(&self.lease, &self.used, &self.trace)
    }

    /// 业务作用: 将原请求的许可交给额度预留的终态生命周期。
    ///
    /// 参数说明: 无。
    ///
    /// 返回: 当前和受管结算绑定均满足时返回凭据，否则为空。
    #[cfg(feature = "plugin-processor")]
    pub(crate) fn usage_settlement_permit(&self) -> Option<super::UsageSettlementPermit> {
        super::processor::settlements::Permit::capture(&self.lease, &self.used, &self.trace)
    }

    /// 业务作用: 以已取得的同代许可初始化一次请求或会话，隔离每次调用的输出、状态和执行痕迹。
    ///
    /// 参数说明:
    /// - `plan`：当前请求或监听器已批准的不可变入口。
    /// - `method`：真实 HTTP 方法或监听器的协议名。
    /// - `request_id`：宿主生成的关联标识。
    /// - `generation`：命中快照的配置版本。
    /// - `lease`：已按方法和入口用途取得的同代执行许可。
    /// - `trace`：当前请求独占的跟踪上下文。
    ///
    /// 返回: 尚未执行任何入口的隔离上下文，不能复用其它会话的临时状态。
    fn with_lease(
        plan: &Arc<Plan>,
        method: Method,
        request_id: &str,
        generation: u64,
        lease: Lease,
        trace: Trace,
    ) -> Self {
        Self {
            trace,
            request: request_id.to_owned(),
            generation,
            plan: plan.clone(),
            lease: Arc::new(lease),
            used: vec![false; plan.steps.len()],
            method,
            outputs: vec![BTreeMap::new(); plan.steps.len()],
            attempt: None,
            candidates: Vec::new(),
            selected: None,
            choice: None,
            event: None,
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
        }
    }

    /// 业务作用：固定路由与方法，先完成请求阶段，再把同一组属性留给最终响应。
    ///
    /// 参数说明:
    /// - `plan`：与本次请求快照同代的执行计划。
    /// - `parts`：命中路由的请求头部和转发扩展，裁决失败时不得发送。
    /// - `request_id`：宿主分配的单次请求关联。
    /// - `snapshot`：执行计划所属的快照，提供同代账户服务观察。
    /// - `proxy`：当前网关持有的健康权威。
    /// - `limiter`：本节点受管的计数后端，仅集群额度使用。
    ///
    /// 返回：请求专属上下文；必需入口或输入检查失败时不允许转发。
    pub(crate) async fn begin(
        plan: &Arc<Plan>,
        parts: &mut http::request::Parts,
        request_id: &str,
        snapshot: &crate::config::GatewaySnapshot,
        proxy: &crate::proxy::GatewayProxy,
        limiter: &dyn crate::runtime::state::RateLimiter,
    ) -> Result<Self, StatusCode> {
        let generation = snapshot.version;
        let trace = parts.extensions.get::<Trace>().cloned().unwrap_or_default();
        trace.enter();
        // 在任何插件投影之前取得同代租约，防止旧连接在换代后重新占用已经回收的进程槽。
        let lease = plan
            .generation
            .acquire_selected(plan, &parts.method, Some(parts.uri.path()), None)
            .map_err(|_| {
                trace.span("lease", None, None).finish("unavailable");
                StatusCode::SERVICE_UNAVAILABLE
            })?;
        let mut call = Self::with_lease(
            plan,
            parts.method.clone(),
            request_id,
            generation,
            lease,
            trace,
        );
        if plan.matched_target.is_some() {
            // 仅向命中路由绑定投递固定坐标。门禁拒绝时不执行认证、准入或业务回源。
            call.phase("route_matched", None, &mut parts.headers)
                .await
                .map_err(|error| {
                    if error.is::<RequestRejected>() {
                        StatusCode::FORBIDDEN
                    } else {
                        StatusCode::SERVICE_UNAVAILABLE
                    }
                })?;
        }
        #[cfg(feature = "plugin-processor")]
        let principal = if plan.protection.is_some() {
            // 决策先于普通头投影，原始凭据与客户端自报的身份不能流入后续步骤。
            super::processor::authorize(
                plan,
                &call.lease,
                &mut call.used,
                parts,
                request_id,
                super::processor::Runtime {
                    proxy,
                    snapshot,
                    limiter,
                },
            )
            .await?
        } else {
            None
        };
        #[cfg(not(feature = "plugin-processor"))]
        let principal = {
            let _ = (proxy, limiter);
            None
        };
        #[cfg(feature = "plugin-processor")]
        if plan.rate_limited() {
            Box::pin(super::processor::rate::admit(
                &call.lease,
                &mut call.used,
                parts,
                request_id,
                generation,
            ))
            .await?;
        }
        call.phase_with_identity(
            "request_headers",
            None,
            &mut parts.headers,
            principal.as_ref(),
        )
        .await
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        #[cfg(feature = "plugin-processor")]
        if let Some(policy) = &plan.protection {
            parts
                .extensions
                .get_mut::<super::SendGuard>()
                .ok_or(StatusCode::SERVICE_UNAVAILABLE)?
                .take_exports(policy, &mut parts.headers)?;
        }
        #[cfg(feature = "plugin-processor")]
        {
            // 在请求头、正文和逐次发送共用的许可集合里锁定必需的选址授权，后续副本不得将其移除。
            if let Some(position) = plan
                .steps
                .iter()
                .position(|step| step.binding.contract.select_upstream)
            {
                call.used[position] = true;
            }
        }
        #[cfg(any(
            feature = "lua-scripts",
            all(unix, feature = "wasm-plugins"),
            feature = "plugin-processor"
        ))]
        call.include_send_permissions(parts);
        if plan.websocket() {
            Box::pin(call.websocket_offer(parts)).await?;
        }
        Ok(call)
    }

    /// 业务作用: 在全部请求检查结束后冻结写入实体并取得持久的唯一执行资格。
    ///
    /// 参数说明:
    /// - `parts`：经过认证、授权和请求插件处理后的头部和真实身份。
    /// - `body`：待冻结的最终请求实体，取得资格后仍沿用同一表示。
    /// - `deadline`：从请求入口计算的最迟受理时刻。
    ///
    /// 返回: 无声明时为空，取得时返回当前请求独占的守卫；拒绝会停止并发准入与实际发送。
    #[cfg(feature = "plugin-processor")]
    pub(crate) fn claim_operation<'a>(
        &'a mut self,
        parts: &'a mut http::request::Parts,
        body: &'a mut Option<crate::io::resp::BoxBody>,
        deadline: std::time::Instant,
    ) -> futures::future::BoxFuture<'a, super::processor::claims::ClaimResult> {
        Box::pin(async move {
            let permit = super::processor::claims::claim(
                &self.lease,
                &mut self.used,
                parts,
                body,
                &self.trace,
                deadline,
            )
            .await?;
            if permit.is_some() {
                self.include_send_permissions(parts);
            }
            Ok(permit)
        })
    }

    /// 业务作用: 将宿主已取得的并发租约加入本次请求，并更新实际发送需要的授权集合。
    ///
    /// 参数说明:
    /// - `parts`：承载原请求发送资格的元数据。
    /// - `deadline`：原始请求能够继续受理的最晚时刻。
    ///
    /// 返回: 返回供响应体持有的租约。任一取得失败时禁止继续发送。
    #[cfg(feature = "plugin-processor")]
    pub(crate) fn acquire_concurrency(
        &mut self,
        parts: &mut http::request::Parts,
        deadline: std::time::Instant,
    ) -> Result<Vec<crate::runtime::state::LocalConnLease>, StatusCode> {
        let holds = super::processor::rate::acquire_concurrency(
            &self.lease,
            &mut self.used,
            parts,
            deadline,
        )?;
        if !holds.is_empty() {
            self.include_send_permissions(parts);
        }
        Ok(holds)
    }

    /// 业务作用: 仅在确定走普通直连时取得熔断许可并更新发送掩码。
    /// 参数说明:
    /// - `parts`：原请求的同代发送元数据。
    /// - `deadline`：还能取得受管保护资源的最迟时刻。
    ///
    /// 返回: 取得后由当前请求持有唯一结算守卫；没有规则时返回空。
    #[cfg(feature = "plugin-processor")]
    pub(crate) fn acquire_circuit(
        &mut self,
        parts: &mut http::request::Parts,
        deadline: std::time::Instant,
    ) -> Result<Option<super::processor::circuit::Permit>, super::CircuitRejected> {
        let permit =
            super::processor::circuit::acquire(&self.lease, &mut self.used, parts, deadline)?;
        if permit.is_some() {
            self.include_send_permissions(parts);
        }
        Ok(permit)
    }

    /// 业务作用: 按原请求的明确开路或已结算失败选择预审批的本机降级响应。
    ///
    /// 参数说明:
    /// - `reason`：受管请求提供的原始保护结果。
    ///
    /// 返回: 能由当前授权交付时返回选择的表示，否则保留原响应。
    #[cfg(feature = "plugin-processor")]
    pub(crate) fn select_fallback(
        &mut self,
        reason: naway_plugin::fallback::Reason,
    ) -> Option<http::Response<crate::io::resp::BoxBody>> {
        super::processor::fallback::select(&self.lease, &mut self.used, &self.trace, reason)
    }

    /// 业务作用: 固定在发送前使用过的请求阶段权限，签名及协议交付前再次核对。
    ///
    /// 参数说明:
    /// - `parts`：携带本次受保护发送许可的请求视图。
    ///
    /// 返回: 使用最新的完整许可集合和逐次执行基础。
    #[cfg(any(
        feature = "lua-scripts",
        all(unix, feature = "wasm-plugins"),
        feature = "plugin-processor"
    ))]
    fn include_send_permissions(&self, parts: &mut http::request::Parts) {
        #[cfg(feature = "plugin-processor")]
        if let Some(guard) = parts.extensions.get_mut::<super::SendGuard>() {
            guard.include_headers(&self.used);
            if self.plan.before_attempt
                || self.plan.attempt_result
                || self.plan.selects_upstream()
                || self.plan.decides_retry()
            {
                guard.attempt_hooks = Some(AttemptHooks::new(self));
            }
            return;
        }
        #[cfg(feature = "plugin-processor")]
        let cache_fill = self.plan.cache_fill_used(&self.used);
        #[cfg(not(feature = "plugin-processor"))]
        let cache_fill = false;
        let protected = self
            .plan
            .steps
            .iter()
            .zip(&self.lease.slots)
            .any(|(step, slot)| {
                slot.is_some()
                    && matches!(
                        step.binding.binding.phase.as_str(),
                        "request_headers"
                            | "response_headers"
                            | "rate_limit"
                            | "queue_schedule"
                            | "concurrency_acquire"
                            | "circuit_acquire"
                    )
            });
        if (protected || cache_fill)
            && !self.plan.websocket()
            && !self.plan.grpc()
            && !self.plan.edge()
            && !self.plan.local_handler()
            && self.method != Method::CONNECT
        {
            parts.extensions.insert(HeaderPermit {
                lease: self.lease.clone(),
                send: self.lease.send_permissions(&self.used),
            });
        }
    }

    /// 业务作用：只在最终响应进入发送流程之前执行一次响应阶段，使用同次请求产生的输出。
    ///
    /// 参数说明:
    /// - `status`：完成业务转发与本地处理后的状态。
    /// - `headers`：交给客户端前的响应头。
    ///
    /// 返回：所有必需入口完成时采用整组变更，失败时由调用方结束原响应。
    pub(crate) async fn finish(
        &mut self,
        status: StatusCode,
        headers: &mut HeaderMap,
    ) -> Result<()> {
        self.phase("response_headers", Some(status), headers).await
    }

    /// 业务作用: 所有必需保护通过后，调用本地终端并在授予的表示范围内生成唯一业务响应。
    /// 参数说明: 无。
    /// 返回: 通过终端授权与内容核验的响应，缺少结果、失权或动作无效时失败。
    pub(crate) async fn handle(&mut self) -> Result<http::Response<crate::io::resp::BoxBody>> {
        self.phase("handle", None, &mut HeaderMap::new()).await?;
        // 业务结果在最终许可复验前不可见，失权后也不允许改走远端。
        let _gate = self.lease.validate(&self.used)?;
        let local = self.local.take().context("local response unavailable")?;
        Ok(http::Response::builder()
            .status(local.status)
            .header(http::header::CONTENT_TYPE, local.content_type)
            .header(http::header::CONTENT_LENGTH, local.body.len())
            .body(crate::io::resp::full_body(Bytes::from(local.body)))?)
    }

    /// 业务作用：按顺序投影、调用和校验每一步，只允许已通过的暂存结果提供给同阶段后续入口。
    ///
    /// 参数说明:
    /// - `phase`：宿主当前已到达的业务阶段，决定可见事实和可提交动作。
    /// - `status`：仅响应阶段存在的实际状态。
    /// - `headers`：当前方向的独立头部或尾部，非字段阶段使用空映射。
    ///
    /// 返回：整阶段成功才发布暂存字段，任何拒绝都不会把部分修改交给上游或客户端。
    async fn phase(
        &mut self,
        phase: &str,
        status: Option<StatusCode>,
        headers: &mut HeaderMap,
    ) -> Result<()> {
        self.phase_with_identity(phase, status, headers, None).await
    }

    // 只有 15 的调用者能借到主体。整阶段结束后销毁原始 JSON，不带到重试或响应。
    async fn phase_with_identity(
        &mut self,
        phase: &str,
        status: Option<StatusCode>,
        headers: &mut HeaderMap,
        principal: Option<&(serde_json::Value, std::time::Instant)>,
    ) -> Result<()> {
        let mut staged: Option<HeaderMap> = None;
        let mut writes = HeaderWrites::default();
        let attempt = self.attempt.and_then(|facts| facts.trace);
        for (position, step) in self.plan.steps.iter().enumerate() {
            let entry = &step.binding;
            if entry.binding.phase != phase {
                continue;
            }
            // 条件未命中时不读取头、不序列化也不占用执行器。必需步骤不能被配置为有条件。
            let selected = match entry.select(self.method.as_str(), None, status) {
                super::Selection::Matched => true,
                // 15 的条件在租约签发时冻结，后续转发重写不能改变选择。
                super::Selection::NeedsPath => self.lease.slots[position].is_some(),
                super::Selection::NeedsStatus => anyhow::bail!("response status missing"),
                _ => false,
            };
            if !selected {
                self.trace
                    .span("binding", Some(position), attempt)
                    .finish("condition_not_matched");
                step.metrics.skipped.fetch_add(1, Ordering::Relaxed);
                ensure!(
                    !self.plan.required.contains(&entry.binding.id),
                    "required method not covered"
                );
                continue;
            }
            // 撤权先于任何数据投影，失败开放也无权把数据交给已撤销的入口。
            if entry.blocked() {
                self.trace
                    .span("binding", Some(position), attempt)
                    .finish("revoked");
                step.metrics.denied.fetch_add(1, Ordering::Relaxed);
                anyhow::bail!("plugin grant revoked");
            }
            self.used[position] = true;
            let context = super::diagnostics::Context {
                request: &self.request,
                generation: self.generation,
                position,
                attempt,
            };
            let event = self.trace.span("binding", Some(position), attempt);
            let slot = self.lease.slots[position]
                .as_ref()
                .context("plugin slot unavailable")?;
            let mut deadline =
                std::time::Instant::now() + Duration::from_millis(entry.binding.timeout_ms);
            if entry.contract.principal.is_some() {
                let (_, expires) = principal.context("missing authenticated identity")?;
                deadline = deadline.min(*expires);
                ensure!(std::time::Instant::now() < deadline, "expired identity");
            }
            let input = {
                // 同一同步边界保护授权读取和受限字段复制，异步调用不持有发布读锁。
                let _gate = self.lease.validate(&self.used).inspect_err(|_| {
                    event.finish("revoked");
                    step.metrics.denied.fetch_add(1, Ordering::Relaxed);
                })?;
                step.project(
                    status,
                    staged.as_ref().unwrap_or(headers),
                    &self.outputs,
                    InputFacts {
                        principal: principal.map(|(data, _)| data),
                        target: self
                            .plan
                            .matched_target
                            .as_ref()
                            .map(|target| (target, self.method.as_str())),
                        attempt: self.attempt.map(|facts| facts.ordinal),
                        candidates: &self.candidates,
                        event: self.event.clone(),
                        udp: self.udp,
                        edge: self.edge.clone(),
                        sse: self.sse.clone(),
                        ws: self.ws.clone(),
                        rpc: if entry.contract.grpc_start {
                            self.plan.grpc_method.as_ref().map(|method| {
                                naway_plugin::headers::RpcView::Start {
                                    method: method.clone(),
                                }
                            })
                        } else {
                            None
                        },
                        result: self.result,
                        error: self.error,
                        body: self.body.as_deref(),
                        frame: self.frame,
                        ..InputFacts::default()
                    },
                )
                .and_then(|view| step.payload(view, context))
                .inspect_err(|_| {
                    event.finish("projection_failed");
                    step.metrics.denied.fetch_add(1, Ordering::Relaxed);
                })?
            };
            ensure!(
                entry.contract.principal.is_none() || std::time::Instant::now() < deadline,
                "expired identity"
            );
            step.metrics.calls.fetch_add(1, Ordering::Relaxed);
            #[cfg(feature = "admin-grpc")]
            let trial = step.metrics.recent.start();
            let outcome = tokio::select! {
                biased;
                _ = slot.revoked() => {
                    event.finish("revoked");
                    // 撤权优先于同一轮到达的正常回包，取消工作租约，禁止按可选依赖故障继续。
                    step.metrics.denied.fetch_add(1, Ordering::Relaxed);
                    anyhow::bail!("plugin grant revoked");
                }
                result = tokio::time::timeout_at(
                    deadline.into(),
                    step.dispatch(slot, input, &event,deadline),
                ) => result.unwrap_or(Err(Fault::Timeout)),
            };
            // 已完成的插件结果在宿主验证和应用前仍可能遇到更高优先级的撤权。
            let _gate = self.lease.validate(&self.used).inspect_err(|_| {
                event.finish("revoked");
                step.metrics.denied.fetch_add(1, Ordering::Relaxed);
            })?;
            let (reply, extra) = match outcome {
                Ok(reply) => reply,
                Err(fault) => {
                    event.finish(fault.name());
                    step.metrics.errors.fetch_add(1, Ordering::Relaxed);
                    step.metrics.faults.record(fault);
                    step.runtime(fault, context);
                    // 进程退出、协议故障与失权不能作为普通依赖失败跳过，只有显式可选入口允许继续。
                    if entry.binding.failure_mode == FailureMode::Open && fault.recoverable() {
                        continue;
                    }
                    anyhow::bail!(fault.name());
                }
            };
            step.diagnostics(&reply, context);
            let Action {
                choice,
                selected_upstream,
                local_response,
                set_headers,
                set_trailers,
                outputs,
                field_errors: _,
                reject,
                stop_retry,
                retry,
                error_code,
                skip_cache,
                cache_partition,
                cache_ttl_ms,
                body_base64,
            } = reply.action;
            if reject {
                event.finish("denied");
                step.metrics.denied.fetch_add(1, Ordering::Relaxed);
                #[cfg(feature = "admin-grpc")]
                trial.deny();
                return Err(RequestRejected.into());
            }
            if let Some(choice) = choice {
                // 入口和预读只能生成当前请求或连接内标签，其余选择必须属于本次宿主提供的候选。
                if self.choice.is_some()
                    || (!matches!(phase, "ingress" | "stream_preread")
                        && !self
                            .event
                            .as_ref()
                            .and_then(|e| e["candidates"].as_array())
                            .is_some_and(|list| list.iter().any(|item| item == &choice)))
                {
                    event.finish("invalid_selection");
                    step.metrics.errors.fetch_add(1, Ordering::Relaxed);
                    anyhow::bail!("invalid event choice")
                }
                self.choice = Some(choice);
            }
            if let Some(handle) = selected_upstream {
                // 进程返回值不可信。只从本次请求副本的有序表取索引，未知句柄不能回落到默认负载均衡。
                self.selected = self
                    .candidates
                    .iter()
                    .position(|node| node.handle == handle);
                if self.selected.is_none() {
                    event.finish("invalid_selection");
                    step.metrics.errors.fetch_add(1, Ordering::Relaxed);
                    anyhow::bail!("candidate not in current attempt");
                }
            }
            if let Some(response) = local_response {
                self.local = Some(Box::new(response));
            }
            if matches!(phase, "cache_lookup" | "cache_store") {
                // 每阶段只有一个缓存入口，动作暂存至整阶段授权复验通过。
                self.cache = Some(cache::Decision {
                    skip: skip_cache,
                    partition: cache_partition,
                    ttl_ms: cache_ttl_ms,
                });
            }
            if let Some(body) = body_base64 {
                // 正文仍属于本请求的暂存副本，全部步骤成功之前不能向业务端或客户端发布。
                self.body = Some(Bytes::from(decode_body(&body)?));
            }
            if matches!(phase, "request_trailers" | "response_trailers") {
                stage_trailers(headers, &mut staged, set_trailers)?;
            } else {
                writes.claim(step, &set_headers)?;
                stage_groups(headers, &mut staged, set_headers, extra)?;
            }
            self.outputs[position] = outputs;
            self.stop_retry |= stop_retry;
            if let Some(vote) = retry {
                self.retry_vote = Some(vote);
            }
            if let Some(code) = error_code {
                self.error_code = Some(code);
            }
            event.finish(
                if stop_retry || matches!(retry, Some(naway_plugin::headers::RetryVote::Stop)) {
                    "stop_retry"
                } else {
                    "continued"
                },
            );
            #[cfg(feature = "admin-grpc")]
            trial.pass();
            step.metrics.continued.fetch_add(1, Ordering::Relaxed);
        }
        // 响应阶段没有新入口时也须重新核对请求阶段的许可，不能交付已撤权的派生结果。
        let _gate = self.lease.validate(&self.used)?;
        if let Some(staged) = staged {
            *headers = staged;
        }
        Ok(())
    }
}

/// 业务作用: 在入口写入后重验尾部独立容量，禁止多步修改累积越过实体读取上限。
///
/// 参数说明:
/// - `fields`：本方向已完整读取的尾部。
/// - `staged`：尚未对外提交的字段副本。
/// - `changes`：本入口已按写授权核验的字段。
///
/// 返回: 全部字段符合数量与字节上限时成功，否则调用方丢弃暂存结果。
pub(super) fn stage_trailers(
    fields: &HeaderMap,
    staged: &mut Option<HeaderMap>,
    changes: BTreeMap<String, String>,
) -> Result<()> {
    stage_headers(fields, staged, changes)?;
    let target = staged.as_ref().unwrap_or(fields);
    ensure!(
        target.len() <= 128
            && target
                .iter()
                .map(|(name, value)| name.as_str().len() + value.len())
                .sum::<usize>()
                <= 8192,
        "plugin trailer capacity"
    );
    Ok(())
}

/// 按实际动作复核每个写槽。保存合同里的规范名，不复制头值或客户端字段。
#[derive(Default)]
pub(super) struct HeaderWrites<'a>(std::collections::BTreeSet<&'a str>);

impl<'a> HeaderWrites<'a> {
    pub(super) fn claim(
        &mut self,
        step: &'a Step,
        changes: &BTreeMap<String, String>,
    ) -> Result<()> {
        for name in changes.keys() {
            let approved = step
                .binding
                .contract
                .write_headers
                .get(name)
                .context("unapproved header writer")?;
            ensure!(
                self.0.insert(approved.as_str()),
                "duplicate header mutation"
            );
        }
        Ok(())
    }
}

/// 业务作用：按同一头部预算暂存当前入口的修改，后继入口读取暂存值，整阶段成功后才提交。
///
/// 参数说明:
/// - `headers`：进入阶段时不可变的头部。
/// - `staged`：仅属于这一次请求或合成样本的暂存副本。
/// - `changes`：通过入口返回合同检查的头部写入。
///
/// 返回：全部写入且总量合规时成功。失败时调用方必须丢弃本阶段暂存副本。
pub(super) fn stage_headers(
    headers: &HeaderMap,
    staged: &mut Option<HeaderMap>,
    changes: BTreeMap<String, String>,
) -> Result<()> {
    stage_groups(headers, staged, changes, BTreeMap::new())
}

pub(super) fn stage_groups(
    headers: &HeaderMap,
    staged: &mut Option<HeaderMap>,
    changes: BTreeMap<String, String>,
    mut extra: BTreeMap<String, Vec<String>>,
) -> Result<()> {
    if changes.is_empty() {
        ensure!(extra.is_empty(), "unattached header values");
        return Ok(());
    }
    let target = staged.get_or_insert_with(|| headers.clone());
    for (name, value) in changes {
        let key = HeaderName::from_bytes(name.as_bytes())?;
        target.try_insert(key.clone(), HeaderValue::from_str(&value)?)?;
        if let Some(values) = extra.remove(&name) {
            for item in values {
                target.try_append(key.clone(), HeaderValue::from_str(&item)?)?;
            }
        }
    }
    ensure!(extra.is_empty(), "unattached header values");
    ensure!(
        target
            .iter()
            .map(|(key, value)| key.as_str().len() + value.as_bytes().len() + 4)
            .sum::<usize>()
            <= MAX_HEADER_BYTES,
        "plugin header capacity"
    );
    Ok(())
}

enum Payload {
    Local(Vec<u8>),
    #[cfg(feature = "plugin-processor")]
    Headers(Box<naway_processor::v1::HeaderInvocation>),
}

impl Step {
    fn payload(&self, view: View, _context: super::diagnostics::Context<'_>) -> Result<Payload> {
        #[cfg(feature = "plugin-processor")]
        if let Some(headers) = &self.binding.remote_headers {
            return Ok(Payload::Headers(Box::new(headers.project(
                &self.binding,
                view,
                _context,
            )?)));
        }
        self.encode_local(view).map(Payload::Local)
    }
    async fn dispatch(
        &self,
        slot: &Granted,
        input: Payload,
        event: &super::trace::Span,
        _deadline: std::time::Instant,
    ) -> Result<(Reply, BTreeMap<String, Vec<String>>), Fault> {
        match input {
            Payload::Local(bytes) => self.invoke(slot, &bytes, event).await.and_then(|reply| {
                self.check_delay(&reply.action)?;
                Ok((reply, BTreeMap::new()))
            }),
            #[cfg(feature = "plugin-processor")]
            Payload::Headers(request) => {
                // RPC 的传输状态只在实际命中远端入口后创建，避免扩大所有本地阶段的任务栈。
                let remote = self
                    .binding
                    .remote_headers
                    .as_ref()
                    .ok_or(Fault::Unavailable)?;
                let call: futures::future::BoxFuture<'_, _> =
                    Box::pin(remote.invoke(&self.binding, slot, *request, event, _deadline));
                call.await
            }
        }
    }

    pub(super) fn check_delay(&self, action: &Action) -> Result<(), Fault> {
        if let Some(naway_plugin::headers::RetryVote::Delay(ms)) = action.retry {
            if self
                .binding
                .grant
                .max_retry_delay_ms
                .is_none_or(|limit| ms > limit)
            {
                return Err(Fault::InvalidReply);
            }
        }
        Ok(())
    }

    pub(super) fn encode(
        &self,
        status: Option<StatusCode>,
        headers: &HeaderMap,
        outputs: &[BTreeMap<String, String>],
        facts: InputFacts<'_>,
    ) -> Result<Vec<u8>> {
        self.encode_local(self.project(status, headers, outputs, facts)?)
    }

    /// 业务作用：按编译期已批准的字段与依赖构造视图，既不暴露未选中的头，也不回退到客户端字段。
    ///
    /// 参数说明:
    /// - `status`：本次响应状态，必须获得单独读取许可。
    /// - `headers`：本阶段当前的已验证字段。
    /// - `outputs`：前驱在本请求内提交的具名结果。
    /// - `facts`：宿主按阶段冻结的路由、尝试与终态事实。
    ///
    /// 返回：按入口预算编码的完整视图；头部非法、输入缺失或超限均在外呼前拒绝。
    pub(super) fn project(
        &self,
        status: Option<StatusCode>,
        headers: &HeaderMap,
        outputs: &[BTreeMap<String, String>],
        facts: InputFacts<'_>,
    ) -> Result<View> {
        let entry = &self.binding;
        let max = entry.grant.limits.max_input_bytes;
        let mut remaining = max;
        let mut view = View {
            principal: entry
                .contract
                .principal
                .as_ref()
                .map(|read| read.project(facts.principal.context("no principal input")?))
                .transpose()?,
            status: status
                .filter(|_| entry.contract.read_status)
                .map(|code| code.as_u16()),
            config: entry.config.clone(),
            inputs: BTreeMap::new(),
            headers: BTreeMap::new(),
            trailers_base64: BTreeMap::new(),
            target: BTreeMap::new(),
            attempt: facts.attempt.filter(|_| entry.contract.read_attempt),
            candidates: if entry.contract.select_upstream {
                facts.candidates.to_vec()
            } else {
                Vec::new()
            },
            event: facts.event.map(|mut data| {
                if !entry.contract.prefix {
                    data.as_object_mut()
                        .expect("host event")
                        .remove("prefix_base64");
                }
                data
            }),
            udp: facts.udp,
            edge: facts.edge.filter(|_| entry.contract.edge).map(|mut edge| {
                // 只允许在当前动作内查看有效目标，租户名和净载荷长度均须独立读取授权。
                if !entry.contract.edge_tenant {
                    edge.tenant = None;
                }
                if !entry.contract.edge_size {
                    edge.bytes = None;
                }
                edge
            }),
            sse: facts
                .sse
                .filter(|_| entry.contract.sse_event || entry.contract.stream_end),
            ws: facts.ws,
            rpc: facts
                .rpc
                .filter(|_| entry.contract.grpc_start || entry.contract.grpc_end),
            terminal: facts.terminal.filter(|_| entry.contract.read_terminal),
            result: facts.result.filter(|_| entry.contract.read_result),
            error: facts.error.filter(|_| entry.contract.read_error),
            lifecycle: facts.lifecycle.filter(|_| entry.contract.read_lifecycle),
            frame: facts.frame.filter(|_| entry.contract.read_frame),
            body_base64: facts
                .body
                .filter(|_| entry.contract.read_body)
                .map(|body| STANDARD.encode(body)),
        };
        if !entry.contract.read_target.is_empty() {
            let (target, method) = facts.target.context("missing matched route facts")?;
            for field in &entry.contract.read_target {
                let value = match field.as_str() {
                    "workspace" => target.workspace.as_str(),
                    "proxy" => target.proxy.as_str(),
                    "route" => target.route.as_str(),
                    "method" => method,
                    _ => anyhow::bail!("unknown matched route fact"),
                };
                view.target.insert(field.clone(), value.to_owned());
            }
        }
        for name in &entry.contract.read_headers {
            let mut group = Vec::new();
            for value in headers.get_all(name) {
                ensure!(group.len() < 32, "too many values");
                remaining = remaining
                    .checked_sub(value.as_bytes().len())
                    .context("header budget")?;
                group.push(std::str::from_utf8(value.as_bytes())?.to_owned());
            }
            if !group.is_empty() {
                view.headers.insert(name.clone(), group);
            }
        }
        for name in &entry.contract.read_trailers {
            let mut group = Vec::new();
            for value in headers.get_all(name) {
                ensure!(group.len() < 32, "too many trailer values");
                remaining = remaining
                    .checked_sub(value.as_bytes().len())
                    .context("trailer budget")?;
                group.push(STANDARD.encode(value.as_bytes()));
            }
            if !group.is_empty() {
                view.trailers_base64.insert(name.clone(), group);
            }
        }
        for (name, (index, slot)) in &self.inputs {
            let value = outputs
                .get(*index)
                .and_then(|fields| fields.get(slot))
                .context("required input missing")?;
            view.inputs.insert(name.clone(), value.clone());
        }
        entry.contract.validate_input(&view)?;
        Ok(view)
    }
    /// 业务作用：按本地执行入口的协议分隔业务投影与宿主诊断提示。
    /// 参数说明:
    /// - `view`：已裁剪到入口许可的单次调用视图。
    ///
    /// 返回：独立核对投影和通道预算后的帧内容，超限时停止投递。
    pub(super) fn encode_local(&self, view: View) -> Result<Vec<u8>> {
        let entry = &self.binding;
        let max = entry.grant.limits.max_input_bytes;
        let bytes = serde_json::to_vec(&view)?;
        ensure!(bytes.len() <= max, "plugin view exceeds budget");
        #[cfg(any(feature = "lua-scripts", all(unix, feature = "wasm-plugins")))]
        if !entry.contract.diagnostics.is_empty() {
            // 过滤提示属于宿主控制信息，不能挤占已经确认的业务输入预算。
            let call = naway_plugin::worker_wire::ScopedInvocation {
                view,
                levels: super::diagnostics::levels()
                    .into_iter()
                    .map(str::to_owned)
                    .collect(),
            };
            let frame = serde_json::to_vec(&call)?;
            ensure!(
                frame.len() <= naway_plugin::worker_wire::FRAME_LIMIT,
                "plugin call exceeds frame limit"
            );
            return Ok(frame);
        }
        Ok(bytes)
    }

    /// 业务作用：只允许准备完成的执行器接单，宿主独立验证整份动作。
    ///
    /// 参数说明:
    /// - `slot`：请求进入时取得的跨代执行器与授权计量。
    /// - `input`：已通过当前入口数据预算与授权的调用消息。
    /// - `event`：当前绑定的观察位置，只有执行槽和实际工作池均可用才标记投递。
    ///
    /// 返回：合法动作与单独的诊断；无执行器、通道故障或无权输出均失败。
    async fn invoke(
        &self,
        slot: &Granted,
        input: &[u8],
        event: &super::trace::Span,
    ) -> Result<Reply, Fault> {
        // 绑定专用池之外再获取共享上限，任务取消和超时均随借用自动释放。
        let _permit = slot.permit()?;
        #[cfg(any(feature = "lua-scripts", all(unix, feature = "wasm-plugins")))]
        {
            let entry = &self.binding;
            let worker = slot.channels.worker.load_full().ok_or(Fault::Unavailable)?;
            event.dispatched();
            worker
                .invoke(input, entry.grant.limits.max_output_bytes)
                .await
        }
        #[cfg(not(any(feature = "lua-scripts", all(unix, feature = "wasm-plugins"))))]
        {
            let _ = (input, event);
            Err(Fault::Unavailable)
        }
    }
}
