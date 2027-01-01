//! OpenTelemetry 传播、请求 span 与可原子换代的遥测运行时。
//!
//! 数据面只在 request head 上解析/写入传播头，不读取也不缓存 body。Span 完成后交给 SDK 的
//! bounded `BatchSpanProcessor` 或显式三信号独立队列；collector 变慢或失联不会反压代理请求。W3C 是权威格式，B3
//! 仅用于兼容提取/附加传播。

#[cfg(feature = "telemetry-otlp")]
pub(crate) mod otlp;
#[cfg(feature = "telemetry-otlp")]
pub(crate) mod sampling;
#[cfg(feature = "telemetry-otlp")]
pub(crate) mod tap;

use std::cell::Cell;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use anyhow::{bail, Context as _, Result};
use arc_swap::ArcSwap;
use bytes::BytesMut;
use http::header::{HeaderName, HeaderValue};
use http::HeaderMap;
use opentelemetry::propagation::{Extractor, Injector, TextMapPropagator};
use opentelemetry::trace::{
    SpanBuilder, SpanContext, SpanId, SpanKind, Status, TraceContextExt, TraceFlags, TraceId,
    TraceState, Tracer, TracerProvider as _,
};
use opentelemetry::{Context, KeyValue};
use opentelemetry_otlp::{Protocol, WithExportConfig};
use opentelemetry_sdk::propagation::TraceContextPropagator;
use opentelemetry_sdk::trace::{
    BatchConfigBuilder, BatchSpanProcessor, Sampler, SdkTracer, SdkTracerProvider,
};
use opentelemetry_sdk::Resource;

use crate::config::model::TelemetryCfg;

const TRACEPARENT: HeaderName = HeaderName::from_static("traceparent");
const TRACESTATE: HeaderName = HeaderName::from_static("tracestate");
const B3: HeaderName = HeaderName::from_static("b3");
const X_B3_TRACE_ID: HeaderName = HeaderName::from_static("x-b3-traceid");
const X_B3_SPAN_ID: HeaderName = HeaderName::from_static("x-b3-spanid");
const X_B3_SAMPLED: HeaderName = HeaderName::from_static("x-b3-sampled");
const X_B3_FLAGS: HeaderName = HeaderName::from_static("x-b3-flags");
const X_B3_PARENT_SPAN_ID: HeaderName = HeaderName::from_static("x-b3-parentspanid");
const LOWER_HEX: &[u8; 16] = b"0123456789abcdef";

/// 业务作用: 将宿主会重新生成的追踪传播字段与稳定业务请求表示区分开。
///
/// 参数说明:
/// - `name`：需要判定是否属于传播协议的 HTTP 字段。
///
/// 返回: W3C 或 B3 追踪传播字段时为真。
#[cfg(feature = "plugin-processor")]
pub(crate) fn is_propagation_field(name: &HeaderName) -> bool {
    [
        &TRACEPARENT,
        &TRACESTATE,
        &B3,
        &X_B3_TRACE_ID,
        &X_B3_SPAN_ID,
        &X_B3_SAMPLED,
        &X_B3_FLAGS,
        &X_B3_PARENT_SPAN_ID,
    ]
    .contains(&name)
}

static FAST_ID_THREAD_SEQUENCE: AtomicU64 = AtomicU64::new(1);

thread_local! {
    /// telemetry 关闭态只需要 W3C 唯一 ID，不需要密码学不可预测性。每个 worker 从一次性 OS
    /// 随机进程种子派生独立 SplitMix64 状态，之后无锁、无 syscall；避免关闭 tracing 后仍为
    /// 每个 server/client span 进入 OTel SDK sampler/allocator。
    static FAST_ID_STATE: Cell<u64> = Cell::new(initial_fast_id_state());
}

#[derive(Clone)]
struct FastPropagationContext {
    trace_id: TraceId,
    trace_flags: TraceFlags,
    trace_state: Option<HeaderValue>,
}

/// 业务作用：在构建快照阶段验证遥测预算，坏配置整轮拒绝。
///
/// 参数说明：
/// - `cfg`：是候选遥测配置。
///
/// 返回：预算与地址合法时成功，否则不创建出口。
pub fn validate_config(cfg: &TelemetryCfg) -> Result<()> {
    if !cfg.sample_ratio.is_finite() || !(0.0..=1.0).contains(&cfg.sample_ratio) {
        bail!("telemetry.sample_ratio must be within 0.0..=1.0");
    }
    if cfg.queue_size == 0 {
        bail!("telemetry.queue_size must be > 0");
    }
    if cfg.batch_size == 0 || cfg.batch_size > cfg.queue_size {
        bail!("telemetry.batch_size must be within 1..=queue_size");
    }
    if cfg.scheduled_delay_ms == 0 {
        bail!("telemetry.scheduled_delay_ms must be > 0");
    }
    if cfg.export_timeout_ms == 0 {
        bail!("telemetry.export_timeout_ms must be > 0");
    }
    if cfg.service_name.trim().is_empty() {
        bail!("telemetry.service_name must not be empty");
    }
    if let Some(multi) = &cfg.multi_signal {
        anyhow::ensure!(
            cfg.service_name.len() <= 128,
            "telemetry.service_name exceeds 128 bytes"
        );
        crate::config::telemetry::validate(multi, &cfg.endpoint)?;
    }
    if cfg.enabled {
        let uri: http::Uri = cfg
            .endpoint
            .parse()
            .context("telemetry.endpoint must be a valid URI")?;
        if !matches!(uri.scheme_str(), Some("http" | "https")) || uri.authority().is_none() {
            bail!("telemetry.endpoint must be an absolute http/https URI");
        }
    }
    Ok(())
}

/// 业务作用：比较完整遥测配置，变化时预构建新代再原子替换。
///
/// 参数说明：
/// - `cfg`：是已完成校验的配置。
///
/// 返回：包含所有出口预算的确定性签名，不向外部响应暴露。
pub fn config_signature(cfg: &TelemetryCfg) -> String {
    serde_json::to_string(cfg).expect("validated telemetry configuration is serializable")
}

/// 进程级 OTel provider/tracer。
///
/// 启用导出时由 SDK tracer 维护完整 span/parent/sampler 语义；`enabled=false` 时仍保留一个
/// AlwaysOff provider 供全局 tracing layer 初始化，但每个请求走轻量传播路径，不再构造 SDK
/// span。轻量路径继续校验/继承受信 W3C/B3 上下文并生成非零关联 ID，因此关闭导出不会破坏
/// request/client span 关联，也不会把 SDK sampler 与上下文分配留在数据面热路径。
pub struct TelemetryRuntime {
    provider: SdkTracerProvider,
    tracer: SdkTracer,
    log: arc_swap::ArcSwapOption<super::logging::scoped::Output>,
    propagator: TraceContextPropagator,
    b3_compat: bool,
    /// 是否真正记录/导出 span；关闭态仍创建合法上下文以维持 W3C/B3 传播，但不构造属性。
    recording: bool,
    #[cfg(feature = "telemetry-otlp")]
    otlp: Option<Arc<otlp::OtlpRuntime>>,
    #[cfg(feature = "telemetry-otlp")]
    sampling_policy: sampling::Policy,
}

/// 对数据面保持稳定地址的 telemetry 代际句柄。
pub struct SwappableTelemetryRuntime {
    active: ArcSwap<TelemetryRuntime>,
    #[cfg(feature = "telemetry-otlp")]
    metric_source: OnceLock<otlp::MetricSource>,
    #[cfg(feature = "telemetry-otlp")]
    metric_owner: OnceLock<std::sync::Weak<crate::observability::metrics::Metrics>>,
    #[cfg(feature = "telemetry-otlp")]
    pub(crate) tap: Arc<tap::Registry>,
}

impl TelemetryRuntime {
    /// 业务作用：预构建独立出口与有界 processor，网络不可用不阻止代理启动。
    ///
    /// 参数说明：
    /// - `cfg`：决定本代采样和出口预算。
    ///
    /// 返回：本地配置、线程或 TLS 装配失败时报错；成功后由发布方持有代际 owner。
    pub fn build(cfg: &TelemetryCfg) -> Result<Arc<Self>> {
        validate_config(cfg)?;
        let recording = cfg.enabled
            && cfg
                .multi_signal
                .as_ref()
                .is_none_or(|multi| multi.traces.enabled);
        #[cfg(feature = "telemetry-otlp")]
        let otlp = cfg
            .multi_signal
            .as_ref()
            .map(|_| otlp::OtlpRuntime::build(cfg))
            .transpose()?;
        let sampler = Sampler::ParentBased(Box::new(if recording {
            Sampler::TraceIdRatioBased(cfg.sample_ratio)
        } else {
            Sampler::AlwaysOff
        }));
        let resource = Resource::builder()
            .with_service_name(cfg.service_name.clone())
            .with_attribute(KeyValue::new("service.version", env!("CARGO_PKG_VERSION")))
            .build();
        let mut provider = SdkTracerProvider::builder()
            .with_sampler(sampler.clone())
            .with_resource(resource);

        #[cfg(feature = "telemetry-otlp")]
        if let Some(owner) = &otlp {
            provider = provider
                .with_sampler(sampling::ScopedSampler(sampler))
                .with_id_generator(sampling::SamplingIds)
                .with_max_attributes_per_span(32)
                .with_max_events_per_span(16)
                .with_max_links_per_span(16);
            if let Some(processor) = owner.processor() {
                provider = provider.with_span_processor(processor);
            }
        }
        if cfg.enabled && cfg.multi_signal.is_none() {
            // HTTP/protobuf exporter 使用独立后台线程；请求线程只把已结束 span try_send 到
            // bounded 队列。这里显式配置队列/批次，避免 SDK 环境变量意外放大内存预算。
            let exporter = opentelemetry_otlp::SpanExporter::builder()
                .with_http()
                .with_protocol(Protocol::HttpBinary)
                // `with_endpoint` 与 OTEL_* 基地址环境变量语义不同：程序化值被当成最终
                // signal URL，不会自动补 `/v1/traces`。根地址在这里显式规范化。
                .with_endpoint(trace_endpoint(&cfg.endpoint)?)
                .with_timeout(Duration::from_millis(cfg.export_timeout_ms))
                .build()
                .context("build OTLP HTTP span exporter")?;
            let batch = BatchSpanProcessor::builder(exporter)
                .with_batch_config(
                    BatchConfigBuilder::default()
                        .with_max_queue_size(cfg.queue_size)
                        .with_max_export_batch_size(cfg.batch_size)
                        .with_scheduled_delay(Duration::from_millis(cfg.scheduled_delay_ms))
                        .build(),
                )
                .build();
            provider = provider.with_span_processor(batch);
        }

        let provider = provider.build();
        let tracer = provider.tracer("gateway.data-plane");
        Ok(Arc::new(Self {
            log: arc_swap::ArcSwapOption::empty(),
            provider,
            tracer,
            propagator: TraceContextPropagator::new(),
            b3_compat: cfg.b3_compat,
            recording,
            #[cfg(feature = "telemetry-otlp")]
            otlp,
            #[cfg(feature = "telemetry-otlp")]
            sampling_policy: sampling::Policy::platform(cfg),
        }))
    }

    /// 业务作用：返回给 `tracing-opentelemetry` layer 的 SDK tracer；clone 只共享 provider 内部 Arc。
    pub fn tracer(&self) -> SdkTracer {
        self.tracer.clone()
    }

    /// 业务作用：建立可信传播上下文；分层采样模式先冻结标识，实际选路后才决定是否记录 span。
    ///
    /// 参数说明：
    /// - `headers`：原地规范化
    /// - `trusted_inbound`：控制远端 W3C/B3 是否可信
    /// - `method`：是入口事实，新出口只保留其明确允许的低敏属性。
    /// - `path`：是入口事实，新出口只保留其明确允许的低敏属性。
    /// - `scheme`：是入口事实，新出口只保留其明确允许的低敏属性。
    /// - `peer_ip`：是入口事实，新出口只保留其明确允许的低敏属性。
    ///
    /// 返回：请求生命周期守卫；不可信 trace 头先清除，关闭记录时只维持传播。
    pub fn begin_server(
        &self,
        headers: &mut HeaderMap,
        trusted_inbound: bool,
        method: &http::Method,
        path: &str,
        scheme: &'static str,
        peer_ip: std::net::IpAddr,
    ) -> ServerTrace {
        if !self.recording {
            return self.begin_fast_server(headers, trusted_inbound);
        }
        let rejected_untrusted_context = !trusted_inbound && has_trace_headers(headers);
        let parent = if trusted_inbound {
            let w3c = self
                .propagator
                .extract_with_context(&Context::new(), &HeaderExtractor(headers));
            if w3c.span().span_context().is_valid() {
                w3c
            } else if self.b3_compat {
                extract_b3(headers).unwrap_or_default()
            } else {
                Context::new()
            }
        } else {
            Context::new()
        };

        remove_trace_headers(headers);
        #[cfg(feature = "telemetry-otlp")]
        if let Some(owner) = &self.otlp {
            let pending = sampling::RequestSampling::new(
                parent,
                self.sampling_policy,
                method,
                scheme,
                rejected_untrusted_context,
            );
            let context = pending.context();
            inject_context(&self.propagator, &context, headers, self.b3_compat);
            let request_log = owner.request_log(context.span().span_context());
            return ServerTrace {
                tracer: Some(self.tracer.clone()),
                propagator: Some(self.propagator.clone()),
                context: Some(context),
                fast: None,
                b3_compat: self.b3_compat,
                recording: true,
                finished: false,
                request_log,
                sampling: Some(pending),
            };
        }
        let builder = if self.recording {
            SpanBuilder::from_name(format!("{} {}", method.as_str(), path))
                .with_kind(SpanKind::Server)
                .with_attributes([
                    KeyValue::new("http.request.method", method.as_str().to_owned()),
                    KeyValue::new("url.path", path.to_owned()),
                    KeyValue::new("url.scheme", scheme),
                    KeyValue::new("client.address", peer_ip.to_string()),
                    KeyValue::new("gateway.trace_context_rejected", rejected_untrusted_context),
                ])
        } else {
            // AlwaysOff 仍需要一个有效 span context 来生成/转发 traceparent；静态名称不会分配，
            // 且关闭态没有 exporter，构造 HTTP/route/client 等属性没有任何可观察价值。
            SpanBuilder::from_name("gateway.request").with_kind(SpanKind::Server)
        };
        let span = self.tracer.build_with_context(builder, &parent);
        let context = parent.with_span(span);
        inject_context(&self.propagator, &context, headers, self.b3_compat);
        #[cfg(feature = "telemetry-otlp")]
        let request_log = self
            .otlp
            .as_ref()
            .and_then(|owner| owner.request_log(context.span().span_context()));
        ServerTrace {
            tracer: Some(self.tracer.clone()),
            propagator: Some(self.propagator.clone()),
            context: Some(context),
            fast: None,
            b3_compat: self.b3_compat,
            recording: self.recording,
            finished: false,
            #[cfg(feature = "telemetry-otlp")]
            request_log,
            #[cfg(feature = "telemetry-otlp")]
            sampling: None,
        }
    }

    /// 业务作用：在关闭 trace 记录时保留传播与信任边界，不构造 SDK span 或属性。
    ///
    /// 参数说明：
    /// - `headers`：原地替换为规范传播头
    /// - `trusted_inbound`：决定是否继承远端身份。
    ///
    /// 返回：轻量传播守卫，请求完成日志仍按独立开关执行。
    fn begin_fast_server(&self, headers: &mut HeaderMap, trusted_inbound: bool) -> ServerTrace {
        let parent =
            trusted_inbound.then(|| extract_fast_parent(&self.propagator, headers, self.b3_compat));
        let parent = parent.flatten();
        let fast = parent.unwrap_or_else(|| FastPropagationContext {
            trace_id: fast_trace_id(),
            trace_flags: TraceFlags::NOT_SAMPLED,
            trace_state: None,
        });
        let span_id = fast_span_id();
        // 只使用通过信任判定的父链路。统一注入时覆盖所有同名值并清除没有继承的字段。
        inject_fast_context(&fast, span_id, headers, self.b3_compat);
        #[cfg(feature = "telemetry-otlp")]
        let request_log = self.otlp.as_ref().and_then(|owner| {
            owner.request_log(&SpanContext::new(
                fast.trace_id,
                span_id,
                fast.trace_flags,
                false,
                TraceState::default(),
            ))
        });
        ServerTrace {
            tracer: None,
            propagator: None,
            context: None,
            fast: Some(fast),
            b3_compat: self.b3_compat,
            recording: false,
            finished: false,
            #[cfg(feature = "telemetry-otlp")]
            request_log,
            #[cfg(feature = "telemetry-otlp")]
            sampling: None,
        }
    }

    /// 业务作用：先停止 provider 生产，再在有界时间内排空全部信号。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：provider 或出口排空失败时报错，但始终撤销三信号任务。
    pub fn shutdown(&self) -> Result<()> {
        let result = self
            .provider
            .shutdown()
            .map_err(|error| anyhow::anyhow!("shutdown OpenTelemetry provider: {error}"));
        #[cfg(feature = "telemetry-otlp")]
        if let Some(owner) = &self.otlp {
            owner.shutdown()?;
        }
        result
    }
}

impl SwappableTelemetryRuntime {
    /// 业务作用：用启动期已构建的 provider 创建可原子换代的稳定句柄。
    ///
    /// 参数说明：
    /// - `initial`：是已完成 exporter、队列与 sampler 复验的初始代。
    ///
    /// 返回：返回 Proxy 全生命周期共用的可换代句柄。
    pub fn new(initial: Arc<TelemetryRuntime>) -> Arc<Self> {
        Arc::new(Self {
            active: ArcSwap::from(initial),
            #[cfg(feature = "telemetry-otlp")]
            metric_source: OnceLock::new(),
            #[cfg(feature = "telemetry-otlp")]
            metric_owner: OnceLock::new(),
            #[cfg(feature = "telemetry-otlp")]
            tap: Arc::new(tap::Registry::default()),
        })
    }

    /// 业务作用：让活动遥测代使用本次已经发布的模块日志，单改日志时复用现有出口。
    /// 参数说明：
    /// - `logs`：本次完整发布的范围日志集合。
    ///
    /// 返回：后续遥测记录使用新目的地，已退休的遥测代保持原有归属。
    pub fn bind_log(&self, logs: &super::logging::scoped::Active) {
        use super::logging::scoped::Module;

        let active = self.active.load();
        let output = logs.output(Module::Telemetry, None);
        let previous = active.log.swap(output.clone());
        if let Some(output) = output {
            if previous
                .as_ref()
                .is_none_or(|previous| !Arc::ptr_eq(previous, &output))
            {
                output.write(|| {
                    tracing::info!(
                        recording = active.recording,
                        "telemetry module log activated"
                    );
                });
            }
        }
    }

    /// 业务作用：在首快照发布后登记共享指标目录，后续 exporter 换代复用同一事实源。
    ///
    /// 参数说明：
    /// - `metrics`：是进程常驻计数器与当前活动配置。
    /// - `snapshot`：是进程常驻计数器与当前活动配置。
    ///
    /// 返回：目录登记成功后开始采集；重复绑定或目录冲突时拒绝，不创建第二个 producer。
    #[cfg(feature = "telemetry-otlp")]
    pub fn bind_metrics(
        &self,
        metrics: &Arc<crate::observability::metrics::Metrics>,
        snapshot: &Arc<ArcSwap<crate::config::GatewaySnapshot>>,
    ) -> Result<()> {
        let source = otlp::bind(metrics, snapshot)?;
        self.tap.bind(snapshot)?;
        self.metric_source
            .set(source.clone())
            .map_err(|_| anyhow::anyhow!("telemetry metrics already bound"))?;
        let _ = self.metric_owner.set(Arc::downgrade(metrics));
        let current = self.active.load();
        metrics
            .telemetry_metrics_enabled
            .store(current.otlp.is_some(), Ordering::Release);
        if let Some(owner) = &current.otlp {
            owner.start_metrics(source);
        }
        Ok(())
    }

    /// 业务作用：用当前 telemetry 代开启 server span 并固化本请求的传播上下文。
    ///
    /// 参数说明：
    /// - `headers`：是可规范化的请求头
    /// - `trusted_inbound`：是远端上下文信任门
    /// - `method`：描述当前入站请求。
    /// - `path`：描述当前入站请求。
    /// - `scheme`：描述当前入站请求。
    /// - `peer_ip`：描述当前入站请求。
    ///
    /// 返回：返回持有本次所选 provider/tracer 的请求 trace，后续 reload 不会把它跨代。
    pub fn begin_server(
        &self,
        headers: &mut HeaderMap,
        trusted_inbound: bool,
        method: &http::Method,
        path: &str,
        scheme: &'static str,
        peer_ip: std::net::IpAddr,
    ) -> ServerTrace {
        // 同步建立上下文期间借用当前代。返回的守卫已持有本次请求所需的状态，不跨 await 借用。
        self.active
            .load()
            .begin_server(headers, trusted_inbound, method, path, scheme, peer_ip)
    }

    /// 业务作用：发布新 exporter 代，保留旧 provider 一个有界排空窗口后 flush。
    ///
    /// 参数说明：
    /// - `candidate`：是发布前已完成构建的候选代
    /// - `drain`：是旧 span 的最长自然收尾窗口。
    ///
    /// 返回：无返回值；新请求立即只选候选代，旧代在窗口后有界关闭。
    pub fn replace(&self, candidate: Arc<TelemetryRuntime>, drain: Duration) {
        let old = self.active.swap(candidate);
        #[cfg(feature = "telemetry-otlp")]
        {
            if let Some(owner) = &old.otlp {
                owner.stop_metrics();
            }
            let current = self.active.load();
            if let Some(metrics) = self.metric_owner.get().and_then(std::sync::Weak::upgrade) {
                metrics
                    .telemetry_metrics_enabled
                    .store(current.otlp.is_some(), Ordering::Release);
            }
            if let (Some(owner), Some(source)) = (&current.otlp, self.metric_source.get()) {
                owner.start_metrics(source.clone());
            }
        }
        let output = old.log.load_full();
        tokio::spawn(super::logging::scoped::route(output, async move {
            tokio::time::sleep(drain).await;
            let result = tokio::task::spawn_blocking(move || old.shutdown()).await;
            match result {
                Ok(Ok(())) => {}
                Ok(Err(error)) => tracing::warn!(%error, "old telemetry generation flush failed"),
                Err(error) => {
                    tracing::warn!(%error, "old telemetry generation shutdown task failed")
                }
            }
        }));
    }

    /// 业务作用：进程停机时 flush 当前 exporter 代。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：当前 provider 完成 shutdown 时成功，SDK 拒绝或 flush 失败时返回错误。
    pub fn shutdown(&self) -> Result<()> {
        self.active.load_full().shutdown()
    }
}

/// 业务作用：定位当前追踪出口，保持导出传输与已验证配置一致。
fn trace_endpoint(configured: &str) -> Result<String> {
    let uri: http::Uri = configured
        .parse()
        .context("telemetry.endpoint must be a valid URI")?;
    match uri.path_and_query().map(|value| value.as_str()) {
        None | Some("/") => Ok(format!("{}/v1/traces", configured.trim_end_matches('/'))),
        Some(_) => Ok(configured.to_owned()),
    }
}

/// 单请求 server span 上下文；client attempt 只 clone OTel `Context` 内部共享指针。
pub struct ServerTrace {
    tracer: Option<SdkTracer>,
    propagator: Option<TraceContextPropagator>,
    context: Option<Context>,
    /// telemetry 关闭态的无 SDK 传播上下文；启用态为空。
    fast: Option<FastPropagationContext>,
    b3_compat: bool,
    recording: bool,
    finished: bool,
    #[cfg(feature = "telemetry-otlp")]
    request_log: Option<otlp::RequestLog>,
    #[cfg(feature = "telemetry-otlp")]
    sampling: Option<sampling::RequestSampling>,
}

impl ServerTrace {
    /// 业务作用：在唯一一次实际选路前后应用冻结采样，不通过预匹配重复执行路由。
    ///
    /// 参数说明：
    /// - `policy`：来自活动快照
    /// - `headers`：更新当前传播
    /// - `selected`：表示已经命中真实路由。
    ///
    /// 返回：固定入口或最终路由策略，重选不能改变已开始的 span。
    #[cfg(feature = "telemetry-otlp")]
    pub(crate) fn select_sampling(
        &mut self,
        policy: sampling::Policy,
        headers: &mut HeaderMap,
        selected: bool,
    ) {
        let Some(pending) = &mut self.sampling else {
            return;
        };
        let tracer = self.tracer.as_ref().expect("sampled runtime has tracer");
        if selected {
            if let Some(context) = pending.select(policy, tracer) {
                self.context = Some(context);
            }
        } else {
            if let Some(context) = pending.fallback(policy) {
                self.context = Some(context);
            }
        }
        let context = self.context.as_ref().expect("sampling context exists");
        inject_context(
            self.propagator
                .as_ref()
                .expect("sampling propagator exists"),
            context,
            headers,
            self.b3_compat,
        );
    }

    /// 业务作用：为最终响应执行有限提升决策，并把日志关联固定到最终 server context。
    ///
    /// 参数说明：
    /// - `status`：是响应头终态，取消使用 499。
    ///
    /// 返回：最多创建一个 server span，不补录早先未采集的子 span。
    #[cfg(feature = "telemetry-otlp")]
    fn finish_sampling(&mut self, status: u16) {
        if let Some(pending) = &mut self.sampling {
            if let Some(context) = pending.finish(
                status,
                self.tracer.as_ref().expect("sampling tracer exists"),
            ) {
                self.context = Some(context);
            }
        }
        if let (Some(log), Some(context)) = (&mut self.request_log, &self.context) {
            log.set_context(context.span().span_context());
        }
    }
    /// 业务作用：只允许已采样且有效的 server span 成为直方图 exemplar 的关联证据。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：已采样上下文的副本；关闭记录或未采样时为空，不额外分配 ID 文本。
    #[cfg(feature = "telemetry-otlp")]
    pub(crate) fn exemplar_context(&self) -> Option<SpanContext> {
        let context = self.context.as_ref()?.span().span_context().clone();
        (context.is_valid() && context.is_sampled()).then_some(context)
    }
    /// 业务作用：返回供 access log 持有的 trace-id。
    ///
    /// 只在 producer 确认日志启用后才调用并分配 `Arc<str>`；关闭 access log 的默认热路径
    /// 不再为了一个无人读取的字段格式化 128-bit id。
    pub fn trace_id(&self) -> Arc<str> {
        let trace_id = if let Some(context) = self.context.as_ref() {
            context.span().span_context().trace_id()
        } else {
            self.fast
                .as_ref()
                .expect("server trace has recording or fast context")
                .trace_id
        };
        Arc::from(trace_id.to_string())
    }

    /// 业务作用：为每次真实回源生成独立的子链路，在请求过滤器之后规范化传播头。
    ///
    /// 参数说明：
    /// - `headers`：本次发送的请求头，同名传播字段全部替换。
    /// - `upstream`：用于记录本次尝试的目标。
    /// - `attempt`：本次请求的回源序号。
    ///
    /// 返回：本次尝试的跟踪守卫，关闭记录时仅传播身份。
    pub fn begin_client(
        &self,
        headers: &mut HeaderMap,
        upstream: &str,
        attempt: usize,
    ) -> ClientTrace {
        if let Some(fast) = self.fast.as_ref() {
            inject_fast_context(fast, fast_span_id(), headers, self.b3_compat);
            return ClientTrace {
                context: None,
                recording: false,
                finished: false,
            };
        }
        let parent = self
            .context
            .as_ref()
            .expect("recording server trace has context");
        let builder = if self.recording {
            SpanBuilder::from_name("HTTP upstream")
                .with_kind(SpanKind::Client)
                .with_attributes([
                    KeyValue::new("server.address", upstream.to_owned()),
                    KeyValue::new("gateway.upstream.attempt", attempt as i64),
                ])
        } else {
            SpanBuilder::from_name("gateway.upstream").with_kind(SpanKind::Client)
        };
        let span = self
            .tracer
            .as_ref()
            .expect("recording server trace has tracer")
            .build_with_context(builder, parent);
        let context = parent.with_span(span);
        prepare_b3_headers(headers, self.b3_compat);
        inject_context(
            self.propagator
                .as_ref()
                .expect("recording server trace has propagator"),
            &context,
            headers,
            self.b3_compat,
        );
        ClientTrace {
            context: Some(context),
            recording: self.recording,
            finished: false,
        }
    }

    /// 业务作用：在最终响应头形成后结束 server span，并投递固定白名单请求日志。
    ///
    /// 参数说明：
    /// - `status`：是最终状态、已选路由、上游与尝试次数。
    /// - `route`：是最终状态、已选路由、上游与尝试次数。
    /// - `upstream`：是最终状态、已选路由、上游与尝试次数。
    /// - `attempts`：是最终状态、已选路由、上游与尝试次数。
    ///
    /// 返回：最多完成一次，不读取实体流，不将 collector 等待带入请求。
    pub fn finish(
        &mut self,
        status: u16,
        route: Option<&str>,
        upstream: Option<&str>,
        attempts: usize,
    ) {
        if self.finished {
            return;
        }
        #[cfg(feature = "telemetry-otlp")]
        self.finish_sampling(status);
        #[cfg(feature = "telemetry-otlp")]
        if let Some(log) = &self.request_log {
            log.finish(status, route, attempts);
        }
        if let Some(context) = self.context.as_ref() {
            let span = context.span();
            if self.recording {
                span.set_attributes([
                    KeyValue::new("http.response.status_code", i64::from(status)),
                    KeyValue::new("http.route", route.unwrap_or("-").to_owned()),
                    KeyValue::new("server.address", upstream.unwrap_or("-").to_owned()),
                    KeyValue::new("gateway.upstream.attempts", attempts as i64),
                ]);
                if status >= 500 {
                    span.set_status(Status::error(format!("HTTP {status}")));
                }
            }
            span.end();
        }
        self.finished = true;
    }
}

impl Drop for ServerTrace {
    /// 业务作用：请求 future 被取消时结束 span 和有限日志，避免遗留未结束观测。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：仅投递非阻塞完成事件，不执行网络 I/O。
    fn drop(&mut self) {
        if self.finished {
            return;
        }
        #[cfg(feature = "telemetry-otlp")]
        self.finish_sampling(499);
        // Handler future 被下游取消时仍结束 span，避免 exporter 中出现永久悬挂；不做 IO。
        #[cfg(feature = "telemetry-otlp")]
        if let Some(log) = &self.request_log {
            log.finish(499, None, 0);
        }
        if let Some(context) = self.context.as_ref() {
            let span = context.span();
            if self.recording {
                span.set_attribute(KeyValue::new("gateway.request.cancelled", true));
                span.set_status(Status::error("request cancelled"));
            }
            span.end();
        }
    }
}

/// 单次上游 client span。Drop 是取消/早退兜底。
pub struct ClientTrace {
    context: Option<Context>,
    recording: bool,
    finished: bool,
}

impl ClientTrace {
    /// 业务作用：上游返回 response head 后完成 span。
    pub fn finish_status(mut self, status: u16) {
        if let Some(context) = self.context.as_ref() {
            let span = context.span();
            if self.recording {
                span.set_attribute(KeyValue::new(
                    "http.response.status_code",
                    i64::from(status),
                ));
                if status >= 400 {
                    span.set_status(Status::error(format!("HTTP {status}")));
                }
            }
            span.end();
        }
        self.finished = true;
    }

    /// 业务作用：上游连接/协议/超时失败时完成 span；错误文本只进 span，不作为 metric label。
    pub fn finish_error(mut self, error: &str) {
        if let Some(context) = self.context.as_ref() {
            let span = context.span();
            if self.recording {
                span.set_status(Status::error(error.to_owned()));
            }
            span.end();
        }
        self.finished = true;
    }
}

impl Drop for ClientTrace {
    /// 业务作用：对未正常结束的上游尝试记录取消并结束 span，避免观测生命周期悬空。
    fn drop(&mut self) {
        if self.finished {
            return;
        }
        if let Some(context) = self.context.as_ref() {
            let span = context.span();
            if self.recording {
                span.set_attribute(KeyValue::new("gateway.upstream.cancelled", true));
                span.set_status(Status::error("upstream attempt cancelled"));
            }
            span.end();
        }
    }
}

struct HeaderExtractor<'a>(&'a HeaderMap);

impl Extractor for HeaderExtractor<'_> {
    /// 业务作用：向传播器提供当前请求的合法文本头，不复制整个头部集合。
    fn get(&self, key: &str) -> Option<&str> {
        self.0.get(key).and_then(|value| value.to_str().ok())
    }

    /// 业务作用：向传播器枚举现有头名，供标准传播格式解析使用。
    fn keys(&self) -> Vec<&str> {
        self.0.keys().map(HeaderName::as_str).collect()
    }
}

struct HeaderInjector<'a>(&'a mut HeaderMap);

impl Injector for HeaderInjector<'_> {
    /// 业务作用：把传播器生成的合法追踪头写入请求，拒绝不能表示为 HTTP 头的值。
    fn set(&mut self, key: &str, value: String) {
        // SDK 会为无 TraceState 的 root 写空 `tracestate`。空传播头没有语义，却会让下游误以为
        // 网关保留了不可信输入；原地删除还能少建一个 HeaderValue。
        if value.is_empty() {
            self.0.remove(key);
            return;
        }
        let Ok(name) = HeaderName::from_bytes(key.as_bytes()) else {
            return;
        };
        let Ok(value) = HeaderValue::from_str(&value) else {
            return;
        };
        self.0.insert(name, value);
    }
}

/// 业务作用：将选定的追踪上下文写入出站请求，防止遗留头与新上下文混用。
fn inject_context(
    propagator: &TraceContextPropagator,
    context: &Context,
    headers: &mut HeaderMap,
    b3_compat: bool,
) {
    propagator.inject_context(context, &mut HeaderInjector(headers));
    if b3_compat {
        let span = context.span();
        let span_context = span.span_context();
        if span_context.is_valid() {
            let sampled = if span_context.is_sampled() {
                '1'
            } else {
                '0'
            };
            let value = format!(
                "{}-{}-{sampled}",
                span_context.trace_id(),
                span_context.span_id()
            );
            if let Ok(value) = HeaderValue::from_str(&value) {
                headers.insert(B3, value);
            }
        }
    }
}

/// 业务作用：从可信入口提取一次父上下文；关闭 telemetry 时只保留传播需要的三个小字段。
fn extract_fast_parent(
    propagator: &TraceContextPropagator,
    headers: &HeaderMap,
    b3_compat: bool,
) -> Option<FastPropagationContext> {
    let w3c = propagator.extract_with_context(&Context::new(), &HeaderExtractor(headers));
    if let Some(parent) = fast_context_from_otel(&w3c) {
        return Some(parent);
    }
    b3_compat
        .then(|| extract_b3(headers))
        .flatten()
        .and_then(|context| fast_context_from_otel(&context))
}

/// 业务作用：从标准 OTel 上下文提取固定长度标识，供低分配传播路径使用。
fn fast_context_from_otel(context: &Context) -> Option<FastPropagationContext> {
    let span = context.span();
    let span_context = span.span_context();
    if !span_context.is_valid() {
        return None;
    }
    let trace_state = span_context.trace_state().header();
    Some(FastPropagationContext {
        trace_id: span_context.trace_id(),
        trace_flags: span_context.trace_flags(),
        trace_state: (!trace_state.is_empty())
            .then(|| HeaderValue::from_str(&trace_state).ok())
            .flatten(),
    })
}

/// 业务作用：在入口与每次回源统一写入已确定的追踪身份，避免重复字段绕过信任判定。
///
/// 参数说明：
/// - `context`：可信父链路或本机生成的身份及其可继承状态。
/// - `span_id`：本次入口或回源使用的子链路标识。
/// - `headers`：即将交付给路由或上游的请求头。
/// - `b3_compat`：是否同时发送 B3 单头。
///
/// 返回：原地覆盖传播头，清除未启用、未继承以及多头格式的旧值。
fn inject_fast_context(
    context: &FastPropagationContext,
    span_id: SpanId,
    headers: &mut HeaderMap,
    b3_compat: bool,
) {
    // insert 会替换同名字段的全部值。只显式清除不会被覆盖的字段，避免保留入口或过滤器写入的旁路身份。
    prepare_b3_headers(headers, b3_compat);
    if context.trace_state.is_none() {
        headers.remove(TRACESTATE);
    }
    let (traceparent, b3) =
        encode_fast_headers(context.trace_id, span_id, context.trace_flags, b3_compat);
    headers.insert(TRACEPARENT, traceparent);
    if let Some(trace_state) = context.trace_state.as_ref() {
        headers.insert(TRACESTATE, trace_state.clone());
    }
    if let Some(b3) = b3 {
        headers.insert(B3, b3);
    }
}

/// 业务作用：关闭记录时只编码一次追踪标识，使 W3C 与 B3 传播同一身份。
///
/// 参数说明：
/// - `trace_id`：整条链路的追踪标识。
/// - `span_id`：当前入口或回源的子链路标识。
/// - `flags`：W3C 追踪标志，B3 只取采样位。
/// - `b3_compat`：是否额外生成 B3 单头。
///
/// 返回：W3C traceparent 与可选的 B3 值。两者可独立替换，共享只读存储。
fn encode_fast_headers(
    trace_id: TraceId,
    span_id: SpanId,
    flags: TraceFlags,
    b3_compat: bool,
) -> (HeaderValue, Option<HeaderValue>) {
    const TRACEPARENT_LEN: usize = 55;
    const B3_LEN: usize = 51;

    if !b3_compat {
        let mut traceparent = [0_u8; TRACEPARENT_LEN];
        encode_traceparent_into(trace_id, span_id, flags, &mut traceparent);
        return (
            HeaderValue::from_bytes(&traceparent).expect("fixed lowercase W3C traceparent"),
            None,
        );
    }

    let mut encoded = BytesMut::with_capacity(TRACEPARENT_LEN + B3_LEN);
    encoded.resize(TRACEPARENT_LEN + B3_LEN, 0);
    let (w3c, b3) = encoded.split_at_mut(TRACEPARENT_LEN);
    encode_traceparent_into(trace_id, span_id, flags, w3c);
    encode_b3_into(w3c, flags.is_sampled(), b3);
    let encoded = encoded.freeze();
    let traceparent = HeaderValue::from_maybe_shared(encoded.slice(..TRACEPARENT_LEN))
        .expect("fixed lowercase W3C traceparent");
    let b3 = HeaderValue::from_maybe_shared(encoded.slice(TRACEPARENT_LEN..))
        .expect("fixed lowercase B3 single header");
    (traceparent, Some(b3))
}

/// 业务作用：把追踪和 span 身份编码为 W3C traceparent，保持固定格式与采样位。
fn encode_traceparent_into(
    trace_id: TraceId,
    span_id: SpanId,
    flags: TraceFlags,
    encoded: &mut [u8],
) {
    debug_assert_eq!(encoded.len(), 55);
    encoded[..3].copy_from_slice(b"00-");
    encode_hex(&trace_id.to_bytes(), &mut encoded[3..35]);
    encoded[35] = b'-';
    encode_hex(&span_id.to_bytes(), &mut encoded[36..52]);
    encoded[52] = b'-';
    encode_hex(&[flags.to_u8()], &mut encoded[53..55]);
}

/// 业务作用：复用本机刚编码的 W3C 身份字段，保持两种协议的追踪标识一致。
///
/// 参数说明：
/// - `w3c`：本次生成的固定宽度 traceparent，不接受外部原始头。
/// - `sampled`：当前链路的采样决定。
/// - `encoded`：容纳 B3 单头的独立写入区。
///
/// 返回：写入追踪标识、子链路标识以及 B3 的单字节采样标记。
fn encode_b3_into(w3c: &[u8], sampled: bool, encoded: &mut [u8]) {
    debug_assert_eq!(w3c.len(), 55);
    debug_assert_eq!(encoded.len(), 51);
    // 去掉 W3C 版本前缀与两位标志后，中间的 trace-id、分隔符和 span-id 可原样复用。
    encoded[..50].copy_from_slice(&w3c[3..53]);
    encoded[50] = if sampled {
        b'1'
    } else {
        b'0'
    };
}

/// 业务作用：将固定宽度标识写为十六进制文本，避免格式化临时分配。
fn encode_hex(source: &[u8], target: &mut [u8]) {
    debug_assert_eq!(target.len(), source.len() * 2);
    for (byte, pair) in source.iter().zip(target.chunks_exact_mut(2)) {
        pair[0] = LOWER_HEX[usize::from(byte >> 4)];
        pair[1] = LOWER_HEX[usize::from(byte & 0x0f)];
    }
}

/// 业务作用：生成非零追踪标识，供无需构造完整导出上下文的请求传播使用。
fn fast_trace_id() -> TraceId {
    let mut bytes = [0_u8; 16];
    bytes[..8].copy_from_slice(&fast_nonzero_u64().to_be_bytes());
    bytes[8..].copy_from_slice(&fast_nonzero_u64().to_be_bytes());
    TraceId::from_bytes(bytes)
}

/// 业务作用：生成非零 span 标识，使当前请求与父上下文可区分。
fn fast_span_id() -> SpanId {
    SpanId::from_bytes(fast_nonzero_u64().to_be_bytes())
}

/// 业务作用：为追踪标识提供非零分量，满足传播协议对无效零标识的约束。
fn fast_nonzero_u64() -> u64 {
    FAST_ID_STATE.with(|state| {
        let next = state.get().wrapping_add(0x9e37_79b9_7f4a_7c15);
        state.set(next);
        splitmix64(next).max(1)
    })
}

/// 业务作用：建立进程内追踪标识生成状态，避免启动实例使用完全相同的序列起点。
fn initial_fast_id_state() -> u64 {
    static PROCESS_SEED: OnceLock<u64> = OnceLock::new();
    let process_seed = *PROCESS_SEED.get_or_init(|| {
        let mut seed = [0_u8; 8];
        if getrandom::getrandom(&mut seed).is_ok() {
            u64::from_ne_bytes(seed)
        } else {
            // 此关联标识不承担安全认证；系统随机源不可用时允许由时间和进程号初始化一次种子，
            // 后续仍通过线程内序列区分标识，不把时钟读数直接当作每次生成结果。
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos() as u64;
            nanos ^ u64::from(std::process::id())
        }
    });
    let thread_sequence = FAST_ID_THREAD_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    splitmix64(process_seed ^ thread_sequence).max(1)
}

/// 业务作用：混合标识生成状态的位分布，减少连续计数在追踪标识中的直接相关性。
fn splitmix64(mut value: u64) -> u64 {
    value = (value ^ (value >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    value = (value ^ (value >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    value ^ (value >> 31)
}

/// 业务作用：识别请求是否携带已有传播头，供信任边界决定保留或重新生成。
fn has_trace_headers(headers: &HeaderMap) -> bool {
    headers.contains_key(&TRACEPARENT)
        || headers.contains_key(&TRACESTATE)
        || headers.contains_key(&B3)
        || headers.contains_key(&X_B3_TRACE_ID)
        || headers.contains_key(&X_B3_SPAN_ID)
}

/// 业务作用：清除不被当前连接信任的传播头，阻止客户端伪造父链路身份。
fn remove_trace_headers(headers: &mut HeaderMap) {
    // 这些名字位于每条请求的 server/client 两段传播路径。使用编译期 HeaderName 可直接
    // 复用 http crate 的标准头索引/预计算表示，避免 `&str` AsHeaderName 每次重新校验 ASCII、
    // 小写化并识别标准头。只原地删除 map entry，不 clone HeaderMap 或 HeaderValue。
    headers.remove(TRACEPARENT);
    headers.remove(TRACESTATE);
    headers.remove(B3);
    remove_legacy_b3_headers(headers);
}

/// 业务作用：清除 B3 多头的全部兼容字段，避免入口或回源链路存在第二套身份。
///
/// 参数说明：
/// - `headers`：尚未写入本次追踪身份的请求头。
///
/// 返回：移除所有同名值，保留 W3C 和 B3 单头供调用方覆盖或清理。
#[inline]
fn remove_legacy_b3_headers(headers: &mut HeaderMap) {
    headers.remove(X_B3_TRACE_ID);
    headers.remove(X_B3_SPAN_ID);
    headers.remove(X_B3_SAMPLED);
    headers.remove(X_B3_FLAGS);
    headers.remove(X_B3_PARENT_SPAN_ID);
}

/// 业务作用：在写入规范传播头前撤下所有 B3 旁路字段。
///
/// 参数说明：
/// - `headers`：即将由注入器覆盖传播身份的请求头。
/// - `b3_compat`：是否会写入新的 B3 单头。
///
/// 返回：完整清除 B3 多头。关闭 B3 兼容时一并清除原有单头。
#[inline]
fn prepare_b3_headers(headers: &mut HeaderMap, b3_compat: bool) {
    // HeaderName 已规范为小写。只有确认没有待清理字段时才能跳过删除，单头兼容模式仍由调用方覆盖 b3。
    // 限制按名称遍历的工作量，较大的头表直接按固定字段删除，重复值也由 HeaderMap 一次移除。
    const SCAN_LIMIT: usize = 16;
    if headers.keys_len() <= SCAN_LIMIT
        && !headers.keys().any(|name| {
            let key = name.as_str();
            key.starts_with("x-b3-") || (!b3_compat && key == "b3")
        })
    {
        return;
    }
    remove_legacy_b3_headers(headers);
    if !b3_compat {
        headers.remove(B3);
    }
}

/// 业务作用：验证并解析 B3 传播上下文，非法标识不能作为可信父 span。
fn extract_b3(headers: &HeaderMap) -> Option<Context> {
    if let Some(single) = headers.get(&B3).and_then(|value| value.to_str().ok()) {
        let mut fields = single.split('-');
        let trace_id = fields.next()?;
        let span_id = fields.next()?;
        let sampled = fields.next().map(b3_sampled).unwrap_or(false);
        return remote_context(trace_id, span_id, sampled);
    }

    let trace_id = headers.get(&X_B3_TRACE_ID)?.to_str().ok()?;
    let span_id = headers.get(&X_B3_SPAN_ID)?.to_str().ok()?;
    let sampled = headers
        .get(&X_B3_FLAGS)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value == "1")
        || headers
            .get(&X_B3_SAMPLED)
            .and_then(|value| value.to_str().ok())
            .is_some_and(b3_sampled);
    remote_context(trace_id, span_id, sampled)
}

/// 业务作用：解释 B3 的采样标志，使不同合法文本形式采用一致的采样语义。
fn b3_sampled(value: &str) -> bool {
    matches!(value, "1" | "true" | "d")
}

/// 业务作用：构造远程父 span 上下文，区分传播身份与本进程新建 span。
fn remote_context(trace_id: &str, span_id: &str, sampled: bool) -> Option<Context> {
    if !matches!(trace_id.len(), 16 | 32)
        || span_id.len() != 16
        || !trace_id.bytes().all(|byte| byte.is_ascii_hexdigit())
        || !span_id.bytes().all(|byte| byte.is_ascii_hexdigit())
    {
        return None;
    }
    let trace_id = TraceId::from_hex(trace_id).ok()?;
    let span_id = SpanId::from_hex(span_id).ok()?;
    if trace_id == TraceId::INVALID || span_id == SpanId::INVALID {
        return None;
    }
    let flags = if sampled {
        TraceFlags::SAMPLED
    } else {
        TraceFlags::NOT_SAMPLED
    };
    Some(Context::new().with_remote_span_context(SpanContext::new(
        trace_id,
        span_id,
        flags,
        true,
        TraceState::default(),
    )))
}
