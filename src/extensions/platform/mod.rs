//! 路由插件的签名安装、逐入口授权与不可变执行计划。

mod candidate;
#[cfg(feature = "node-journal")]
pub(crate) use candidate::durable::{CatalogDecision, Confirmation};
pub(crate) use candidate::rejection_summary;
mod compile;
mod diagnostics;
pub(crate) mod distribution;
mod execute;
mod explanation;
#[cfg(feature = "admin-grpc")]
mod fleet;
mod inventory;
mod lifecycle;
pub mod model;
#[cfg(feature = "admin-grpc")]
mod observation;
mod parameters;
#[cfg(feature = "plugin-processor")]
mod processor;
mod references;
pub(crate) mod revocation;
mod selection;
pub(crate) mod simulation;
mod stages;
pub(crate) mod storage;
mod supervision;
pub(crate) mod templates;
mod trace;
#[cfg(all(
    feature = "admin-grpc",
    any(
        feature = "lua-scripts",
        all(unix, feature = "wasm-plugins"),
        feature = "plugin-processor"
    )
))]
mod warmup;
#[cfg(any(feature = "lua-scripts", all(unix, feature = "wasm-plugins")))]
mod worker;

/// 业务作用：只启动匿名管道中的隔离 Wasm 执行器，跳过网关配置与监听初始化。
///
/// 参数说明: 无。
///
/// 返回：输入正常结束时退出，无效握手或通道失效时返回错误。
#[cfg(all(unix, feature = "wasm-plugins"))]
pub fn serve_wasm_worker() -> anyhow::Result<()> {
    worker::serve_wasm()
}

use anyhow::{ensure, Result};
pub(crate) use compile::{compile, Authority, Preparation};
pub(crate) use execute::cache::CacheApproval;
pub(crate) use execute::complete::{CompleteScope, SseProgress};
pub use execute::connection::ConnectionHooks;
#[cfg(feature = "grpc-edge")]
pub(crate) use execute::edge::EdgePermit;
#[cfg(any(feature = "lua-scripts", all(unix, feature = "wasm-plugins")))]
pub(crate) use execute::entity::EntityActionError;
pub(crate) use execute::error::ErrorScope;
#[cfg(any(feature = "lua-scripts", all(unix, feature = "wasm-plugins")))]
pub(crate) use execute::stream::StreamEntity;
pub use execute::udp::UdpSession;
pub(crate) use execute::websocket::{WebSocketOffer, WebSocketSession};
pub(crate) use execute::Call;
#[cfg(any(
    feature = "lua-scripts",
    all(unix, feature = "wasm-plugins"),
    feature = "plugin-processor"
))]
pub(crate) use execute::HeaderPermit;
#[cfg(feature = "node-actions")]
pub(crate) use fleet::revision;
#[cfg(feature = "admin-grpc")]
pub(crate) use fleet::{details::Directory, Evidence};
pub(crate) use inventory::{Difference, Kind};
use model::{Binding, Grant};
use naway_plugin::headers::Contract;
pub(crate) use naway_plugin::headers::ErrorKind;
pub use naway_plugin::headers::UdpReason;
#[cfg(all(feature = "node-actions", feature = "admin-operations-workflow-pgsql"))]
pub(crate) use observation::Samples;
#[cfg(feature = "plugin-processor")]
pub(crate) use processor::body_work::{
    admit as admit_body_work, Permit as BodyWorkPermit, Rejection as BodyWorkRejection,
};
#[cfg(feature = "plugin-processor")]
pub(crate) use processor::circuit::{Receipt as CircuitReceipt, Rejected as CircuitRejected};
#[cfg(feature = "plugin-processor")]
pub(crate) use processor::claims::{Receipt as OperationReceipt, Rejected as OperationRejected};
#[cfg(feature = "plugin-processor")]
pub(crate) use processor::delivery::{prepare as prepare_delivery, Permit as DeliveryPermit};
#[cfg(feature = "plugin-processor")]
pub(crate) use processor::dependencies::{admit as admit_dependency, Permit as DependencyPermit};
#[cfg(feature = "plugin-processor")]
pub(crate) use processor::fallback::Delivery as FallbackDelivery;
#[cfg(all(feature = "plugin-processor", feature = "grpc-edge"))]
pub(crate) use processor::fanouts::{prepare as prepare_fanout, Permit as FanoutPermit};
#[cfg(feature = "plugin-processor")]
pub(crate) use processor::pre_auth::{
    check as check_route_pre_auth, Rejection as PreAuthRejection,
};
#[cfg(feature = "plugin-processor")]
pub(crate) use processor::pressure::pauses_new as pressure_pauses_new;
#[cfg(all(feature = "plugin-processor", feature = "mqtt-governance"))]
pub use processor::protocol_operations::MqttOperationPermit;
#[cfg(feature = "plugin-processor")]
pub(crate) use processor::rate::Rejection as RateRejection;
#[cfg(feature = "rate-ledger-pgsql")]
pub(crate) use processor::rate::SendPermit as RateSendPermit;
#[cfg(feature = "plugin-processor")]
pub(crate) use processor::seals::{strip as strip_response_seal, Permit as ResponseSealPermit};
#[cfg(feature = "plugin-processor")]
pub(crate) use processor::settlements::Permit as UsageSettlementPermit;
#[cfg(feature = "plugin-processor")]
pub(crate) use processor::subrequests::{
    ContextPermit as SubrequestPermit, Receipt as SubrequestReceipt,
};
#[cfg(all(feature = "plugin-processor", feature = "http3"))]
pub(crate) use processor::tunnels::{prepare as admit_tunnel, Permit as TunnelPermit};
#[cfg(feature = "plugin-processor")]
pub(crate) use processor::{signing_dependencies, Attempt, SendGuard};
use selection::{Condition, PathLimits, Selection};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

// 发行版唯一的内置速率插件装配点。外部制品不能注册进程内执行器。
#[cfg(feature = "plugin-processor")]
const BUILTIN_RATES: &[naway_plugin::rate::Descriptor] = &[naway_builtin_sentinel::RATE];
#[cfg(feature = "plugin-processor")]
const BUILTIN_QUEUES: &[naway_plugin::rate::QueueDescriptor] = &[naway_builtin_sentinel::QUEUE];
#[cfg(feature = "plugin-processor")]
const BUILTIN_CONCURRENCY: &[naway_plugin::rate::ConcurrencyDescriptor] =
    &[naway_builtin_sentinel::CONCURRENCY];
#[cfg(feature = "plugin-processor")]
const BUILTIN_CIRCUIT: naway_plugin::circuit::Descriptor = naway_builtin_sentinel::CIRCUIT;
#[cfg(feature = "plugin-processor")]
const BUILTIN_FALLBACK: naway_plugin::fallback::Descriptor = naway_builtin_sentinel::FALLBACK;
#[cfg(feature = "plugin-processor")]
const BUILTIN_CLAIM: naway_plugin::operation_claim::Descriptor =
    naway_builtin_operation_claim::CLAIM;
#[cfg(feature = "plugin-processor")]
const BUILTIN_RESPONSE_SEAL: naway_plugin::response_seal::Descriptor =
    naway_builtin_response_seal::SEAL;
const MAX_REFERENCES: usize = 16;
const MAX_HEADER_BYTES: usize = 64 * 1024;

/// 业务作用：仅允许部署方可处置的固定原因穿过候选构建边界，隔离文件名、密钥和业务回包。
///
/// 参数说明:
/// - `reason`：来自编译或准备流程的单层错误说明。
///
/// 返回：能够安全展示的稳定类别，未登记的错误不提供详情。
pub(crate) fn preparation_reason(reason: &str) -> Option<&'static str> {
    const CODES: &[&str] = &[
        "artifact_version_conflict",
        "binding_order_invalid",
        "binding_order_cycle",
        "template_version_conflict",
        "template_target_conflict",
        "blocked_plugin_change",
        "blocked_route_requires_replacement",
        "plugin_revocation_required",
        "native_disabled",
        "native_deployment_missing",
        "native_deployment_invalid",
        "native_publisher_denied",
        "native_workspace_denied",
        "native_workspace_capacity",
        "native_workspace_occupied",
        "native_approval_required",
        "native_grant_revoked",
        "native_grant_capacity",
        "native_node_capacity",
        "native_pool_capacity",
        "target_missing",
        "abi_mismatch",
        "isolation_unavailable",
        "dependency_missing",
        "runner_missing",
        "runner_identity_rejected",
        "runner_digest_mismatch",
        "runner_unhealthy",
        "native_load_failed",
        "native_handshake_failed",
    ];
    CODES.iter().copied().find(|code| reason == *code)
}

/// 业务作用：保留服务端完整错误链，同时限制管理候选可见的顶层拒绝原因。
///
/// 参数说明:
/// - `error`：路由插件编译或资源准备失败。
///
/// 返回：包裹稳定原因的原始错误，普通配置问题沿用统一拒绝文案。
pub(crate) fn compilation_error(error: anyhow::Error) -> anyhow::Error {
    let reason = error
        .chain()
        .find_map(|cause| preparation_reason(&cause.to_string()))
        .unwrap_or("compile route plugin bindings");
    error.context(reason)
}

/// 管理目录只持有脱敏展示材料、计数和运行关系，原包与服务凭据不进入响应。
#[derive(Default)]
pub(crate) struct Catalog {
    layers: explanation::Layers,
    unbound: BTreeMap<(String, String, String), String>,
    #[cfg(any(feature = "lua-scripts", all(unix, feature = "wasm-plugins")))]
    trial_sources: BTreeMap<(String, String), worker::Source>,
    traces: std::sync::OnceLock<Arc<trace::Book>>,
    #[cfg(feature = "lua-scripts")]
    activated: std::sync::atomic::AtomicBool,
    #[cfg(feature = "node-actions")]
    decision: Option<[u8; 32]>,
    #[cfg(feature = "node-actions")]
    recovery_only: bool,
    #[cfg(feature = "node-actions")]
    abandoned_startup: std::sync::atomic::AtomicBool,
    #[cfg(all(
        feature = "admin-grpc",
        any(
            feature = "lua-scripts",
            all(unix, feature = "wasm-plugins"),
            feature = "plugin-processor"
        )
    ))]
    deferred: Option<Arc<tokio::sync::Mutex<warmup::Deferred>>>,
    #[cfg(feature = "admin-grpc")]
    layout: std::sync::OnceLock<fleet::Layout>,
    inventory: inventory::Inventory,
    control: Arc<revocation::Control>,
    accesses: BTreeMap<(String, String), Arc<revocation::Access>>,
    generation: Arc<lifecycle::Generation>,
    unified: bool,
    imports: BTreeMap<String, distribution::Trust>,
    artifacts: Vec<Value>,
    installations: Vec<Value>,
    grants: Vec<Value>,
    bindings: Vec<Value>,
    routes: Vec<RouteRecord>,
    listeners: BTreeMap<String, Arc<Plan>>,
    connections: BTreeMap<String, Arc<Plan>>,
    catalogs: BTreeMap<String, candidate::Release>,
    ingress: BTreeMap<String, (Arc<Plan>, Vec<String>)>,
    pub(crate) templates: Vec<Value>,
    pub(crate) template_links: Vec<Value>,
}

struct RouteRecord {
    proxy: String,
    route: String,
    workspace: String,
    principal_traffic: bool,
    plan: Arc<Plan>,
    #[cfg(feature = "lua-scripts")]
    variants: Option<compile::variants::Summary>,
}

/// 已验证且按数据依赖顺序排列的入口。未启用引用只保留来源关系。
pub(crate) struct Plan {
    trace_layout: std::sync::OnceLock<Arc<trace::Layout>>,
    generation: Arc<lifecycle::Generation>,
    pub(crate) digest: String,
    references: Vec<Value>,
    steps: Vec<Step>,
    request_steps: bool,
    path_limits: PathLimits,
    conditional_http: bool,
    conditional_service: Option<String>,
    grpc_method: Option<String>,
    grpc_service: Option<String>,
    required: BTreeSet<String>,
    matched_target: Option<MatchedTarget>,
    before_attempt: bool,
    attempt_result: bool,
    retry: Option<Box<crate::upstream::NextUpstreamPolicy>>,
    #[cfg(feature = "plugin-processor")]
    rates: Vec<processor::rate::Operation>,
    #[cfg(feature = "plugin-processor")]
    circuit: Option<processor::circuit::Operation>,
    #[cfg(feature = "plugin-processor")]
    claim: Option<processor::claims::Operation>,
    #[cfg(feature = "plugin-processor")]
    response_seal: Option<processor::seals::Operation>,
    #[cfg(feature = "plugin-processor")]
    subrequests: Option<processor::subrequests::Operation>,
    #[cfg(feature = "plugin-processor")]
    usage_settlement: Option<processor::settlements::Operation>,
    #[cfg(feature = "plugin-processor")]
    session_revalidation: Option<processor::session::Operation>,
    #[cfg(feature = "plugin-processor")]
    pre_auth: Option<processor::pre_auth::Operation>,
    #[cfg(feature = "plugin-processor")]
    dependencies: Option<processor::dependencies::Operation>,
    #[cfg(feature = "plugin-processor")]
    body_work: Option<processor::body_work::Operation>,
    #[cfg(all(feature = "plugin-processor", feature = "http3"))]
    tunnels: Option<processor::tunnels::Operation>,
    #[cfg(all(feature = "plugin-processor", feature = "grpc-edge"))]
    fanout: Option<processor::fanouts::Operation>,
    #[cfg(feature = "plugin-processor")]
    delivery: Option<processor::delivery::Operation>,
    #[cfg(feature = "plugin-processor")]
    cache_miss: Option<processor::cache_misses::Operation>,
    #[cfg(feature = "plugin-processor")]
    pressure: Option<processor::pressure::Operation>,
    on_error: bool,
    complete: bool,
    request_entity: bool,
    response_entity: bool,
    request_stream: bool,
    response_stream: bool,
    request_trailers: bool,
    response_trailers: bool,
    #[cfg(feature = "plugin-processor")]
    protection: Option<processor::Protection>,
}

struct MatchedTarget {
    workspace: String,
    proxy: String,
    route: String,
}

struct Step {
    binding: Arc<Bound>,
    reservations: Arc<std::sync::atomic::AtomicUsize>,
    explicit_requirement: bool,
    can_require: bool,
    inputs: BTreeMap<String, (usize, String)>,
    metrics: Stats,
}

#[derive(Default)]
struct Stats {
    #[cfg(feature = "admin-grpc")]
    recent: observation::Meter,
    faults: supervision::Counters,
    calls: AtomicU64,
    continued: AtomicU64,
    errors: AtomicU64,
    skipped: AtomicU64,
    denied: AtomicU64,
    logs: AtomicU64,
    dropped_logs: AtomicU64,
    delivery: Arc<diagnostics::Report>,
}

struct Bound {
    binding: Binding,
    grant: Arc<Grant>,
    access: Arc<revocation::Access>,
    slot: std::sync::OnceLock<usize>,
    plugin: String,
    artifact: String,
    methods: BTreeSet<String>,
    when: Option<Condition>,
    config: Value,
    contract: Contract,
    #[cfg(feature = "plugin-processor")]
    decision: Option<processor::Decision>,
    #[cfg(feature = "plugin-processor")]
    remote_headers: Option<processor::Headers>,
    #[cfg(feature = "plugin-processor")]
    rate: Option<processor::rate::Binding>,
    #[cfg(feature = "plugin-processor")]
    claim: bool,
    #[cfg(feature = "plugin-processor")]
    response_seal: bool,
    input_contracts: BTreeMap<String, String>,
    output_contracts: BTreeMap<String, String>,
    warn_on_err: bool,
    revoked: bool,
    identity: String,
}

impl Bound {
    /// 业务作用：按制品摘要和精确入口共享冻结的执行材料，绑定权限仍各自独立。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：预热及试跑都能使用的入口索引。
    #[cfg(any(feature = "lua-scripts", all(unix, feature = "wasm-plugins")))]
    fn worker_key(&self) -> (String, String) {
        (self.artifact.clone(), self.binding.entry.clone())
    }

    /// 业务作用：配置停用与独立撤权分别生效，任何一项都不能由另一份旧快照解除。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：该入口已被撤销或许可已到期时为真。
    fn blocked(&self) -> bool {
        self.revoked || self.access.blocked()
    }
}

impl std::fmt::Debug for Plan {
    /// 业务作用：路由配置诊断只输出计划身份，避免泄露参数、源码和进程信息。
    ///
    /// 参数说明:
    /// - `out`：诊断输出目标。
    ///
    /// 返回：只含脱敏身份的格式化结果。
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.debug_struct("Plan")
            .field("digest", &self.digest)
            .finish()
    }
}

impl Plan {
    /// 业务作用: 创建不携带 HTTP 执行资格的基础计划，供监听器与无绑定的隔离预览复用。
    ///
    /// 参数说明:
    /// - `generation`：当前候选持有的授权与执行器集合。
    /// - `digest`：已复核配置与绑定身份的摘要。
    ///
    /// 返回: 只属于指定代的空计划，不会隐式启用任何请求或响应处理。
    fn empty(generation: Arc<lifecycle::Generation>, digest: String) -> Self {
        Self {
            trace_layout: Default::default(),
            generation,
            digest,
            references: Vec::new(),
            steps: Vec::new(),
            required: Default::default(),
            matched_target: None,
            grpc_method: None,
            grpc_service: None,
            before_attempt: false,
            attempt_result: false,
            retry: None,
            #[cfg(feature = "plugin-processor")]
            rates: Vec::new(),
            #[cfg(feature = "plugin-processor")]
            circuit: None,
            #[cfg(feature = "plugin-processor")]
            claim: None,
            #[cfg(feature = "plugin-processor")]
            response_seal: None,
            #[cfg(feature = "plugin-processor")]
            subrequests: None,
            #[cfg(feature = "plugin-processor")]
            usage_settlement: None,
            #[cfg(feature = "plugin-processor")]
            session_revalidation: None,
            #[cfg(feature = "plugin-processor")]
            pre_auth: None,
            #[cfg(feature = "plugin-processor")]
            dependencies: None,
            #[cfg(feature = "plugin-processor")]
            body_work: None,
            #[cfg(all(feature = "plugin-processor", feature = "http3"))]
            tunnels: None,
            #[cfg(all(feature = "plugin-processor", feature = "grpc-edge"))]
            fanout: None,
            #[cfg(feature = "plugin-processor")]
            delivery: None,
            #[cfg(feature = "plugin-processor")]
            cache_miss: None,
            #[cfg(feature = "plugin-processor")]
            pressure: None,
            on_error: false,
            complete: false,
            request_entity: false,
            response_entity: false,
            request_stream: false,
            response_stream: false,
            request_trailers: false,
            response_trailers: false,
            request_steps: false,
            path_limits: PathLimits::default(),
            conditional_http: false,
            conditional_service: None,
            #[cfg(feature = "plugin-processor")]
            protection: None,
        }
    }

    #[cfg(feature = "plugin-processor")]
    /// 业务作用: 让适配器识别必须完成受管流量或熔断准入后才允许发送的计划。
    ///
    /// 参数说明: 无。
    ///
    /// 返回: 计划包含任一受管准入操作时返回真。
    pub(crate) fn rate_limited(&self) -> bool {
        !self.rates.is_empty() || self.circuit.is_some()
    }

    /// 业务作用: 确认直连回源还必须出示本次熔断许可的唯一收据。
    /// 参数说明: 无。
    /// 返回: 当前计划包含成对熔断步骤时为真。
    #[cfg(feature = "plugin-processor")]
    pub(crate) fn uses_circuit(&self) -> bool {
        self.circuit.is_some()
    }

    /// 业务作用: 识别第一次发送前必须先登记唯一写入资格的路由。
    ///
    /// 参数说明: 无。
    ///
    /// 返回: 包含已冻结持久防重策略时为真。
    #[cfg(feature = "plugin-processor")]
    pub(crate) fn claims_writes(&self) -> bool {
        self.claim.is_some()
    }

    /// 业务作用: 识别客户端交付前需要冻结完整表示的签封路由。
    ///
    /// 参数说明: 无。
    ///
    /// 返回: 已关联独立签封模板与批准入口时为真。
    #[cfg(feature = "plugin-processor")]
    pub(crate) fn seals_response(&self) -> bool {
        self.response_seal.is_some()
    }

    /// 业务作用: 标识所有子请求都必须独立取得发送许可的聚合计划。
    ///
    /// 参数说明: 无。
    ///
    /// 返回: 当前计划声明已核验的子请求授权时返回真。
    #[cfg(feature = "plugin-processor")]
    pub(crate) fn authorizes_subrequests(&self) -> bool {
        self.subrequests.is_some()
    }

    /// 业务作用: 标识必须先取得响应字节预留并附加唯一终态结算的路由。
    ///
    /// 参数说明: 无。
    ///
    /// 返回: 当前计划关联独立的用量结算规则时返回真。
    #[cfg(feature = "plugin-processor")]
    pub(crate) fn settles_usage(&self) -> bool {
        self.usage_settlement.is_some()
    }

    /// 业务作用: 确认当前 WebTransport 路由只接受经过核对的隧道计划。
    ///
    /// 参数说明: 无。
    ///
    /// 返回: 同代已附加固定出口及流方向保护时返回真。
    #[cfg(all(feature = "plugin-processor", feature = "http3"))]
    pub(crate) fn admits_tunnels(&self) -> bool {
        self.tunnels.is_some()
    }

    /// 业务作用: 仅为实际包含排队的路由准备实体预算与原始等待期限。
    /// 参数说明: 无。
    /// 返回: 本计划需要宿主管理的队列时返回真。
    #[cfg(feature = "plugin-processor")]
    pub(crate) fn queues_requests(&self) -> bool {
        self.steps
            .iter()
            .any(|step| step.binding.binding.phase == "queue_schedule")
    }

    pub(crate) fn conditional_http(&self) -> bool {
        self.conditional_http
    }

    /// 业务作用：标记实际转发必须携带本次请求裁决的路由。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：仅独立身份策略已经编译到本计划时为真，缺少发送资格必须拒绝转发。
    #[cfg(feature = "plugin-processor")]
    pub(crate) fn protected(&self) -> bool {
        self.protection.is_some()
    }

    /// 业务作用：区分保留关闭引用的声明与真实参与流量的执行链。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：存在明确启用的入口时为真，包含需拒绝的撤权入口。
    pub(crate) fn enabled(&self) -> bool {
        !self.steps.is_empty()
    }

    /// 业务作用: 供宿主验证请求完整实体的独占处理器与业务保护。
    /// 参数说明: 无。
    /// 返回: 路由启用了完整请求实体入口时为真。
    pub(crate) fn request_entity(&self) -> bool {
        self.request_entity
    }

    /// 业务作用: 供宿主避免同时配置多种完整响应变换。
    /// 参数说明: 无。
    /// 返回: 路由启用了完整响应实体入口时为真。
    pub(crate) fn response_entity(&self) -> bool {
        self.response_entity
    }

    /// 业务作用: 标记普通请求是否启用了流式正文处理。
    /// 参数说明: 无。
    /// 返回: 开启流式请求正文入口时为真。
    pub(crate) fn request_stream(&self) -> bool {
        self.request_stream
    }

    /// 业务作用: 标记最终响应是否启用了流式正文处理。
    /// 参数说明: 无。
    /// 返回: 开启流式响应正文入口时为真。
    pub(crate) fn response_stream(&self) -> bool {
        self.response_stream
    }

    /// 业务作用: 标识通过协议和监听器归属核对的 UDP 计划。
    /// 参数说明: 无。
    /// 返回: 存在 UDP 执行入口时为真，试跑不能借用普通 HTTP 应答。
    pub(crate) fn udp(&self) -> bool {
        self.steps.iter().any(|step| {
            let contract = &step.binding.contract;
            contract.udp_open || contract.udp_datagram || contract.udp_close
        })
    }

    /// 业务作用: 识别仅在宿主 Edge 动作通过原生权限检查后启用的附加投递裁决。
    /// 参数说明: 无。
    /// 返回: 当前路由含有已通过动作和方法检查的 Edge 入口时为真。
    pub(crate) fn edge(&self) -> bool {
        self.steps.iter().any(|step| step.binding.contract.edge)
    }

    /// 业务作用: 确认此路由是否要求按完整 SSE 事件执行准入。
    /// 参数说明: 无。
    /// 返回: 已批准事件入口时为真，普通 HTTP 响应不得跳过解析。
    pub(crate) fn sse(&self) -> bool {
        self.steps
            .iter()
            .any(|step| step.binding.contract.sse_event)
    }

    /// 业务作用: 识别必须通过已授权子协议握手后才能交付的会话路由。
    /// 参数说明: 无。
    /// 返回: 当前计划含有唯一 WebSocket 握手入口时为真。
    pub(crate) fn websocket(&self) -> bool {
        self.steps
            .iter()
            .any(|step| !step.binding.contract.ws_protocols.is_empty())
    }

    /// 业务作用: 识别由独立 RPC 消息层负责实体边界的路由。
    /// 参数说明: 无。
    /// 返回: 已通过方法和传输检查的 RPC 路由为真，普通 HTTP 实体处理不能占用同一方向。
    pub(crate) fn grpc(&self) -> bool {
        self.grpc_method.is_some()
    }

    /// 只有显式绑定了强制裁决的路由才为重试构造结果视图。
    pub(crate) fn decides_retry(&self) -> bool {
        self.steps
            .iter()
            .any(|step| step.binding.contract.retry_decide)
    }

    /// 业务作用: 区分需逐次选址的受保护业务请求和沿用宿主负载均衡的请求。
    /// 参数说明: 无。
    /// 返回: 当前计划包含已获准的节点选择入口时为真。
    pub(crate) fn selects_upstream(&self) -> bool {
        self.steps
            .iter()
            .any(|step| step.binding.contract.select_upstream)
    }

    /// 业务作用: 标识普通路由是否由唯一的插件终端负责业务响应。
    /// 参数说明: 无。
    /// 返回: 存在已启用的本地处理器时为真，此路由不能再交给上游。
    pub(crate) fn local_handler(&self) -> bool {
        self.steps.iter().any(|step| step.binding.contract.handle)
    }

    /// 业务作用: 标记请求方向的尾部处理，供实体所有权与签名边界检查。
    /// 参数说明: 无。
    /// 返回: 至少一个请求尾部入口启用时为真。
    pub(crate) fn request_trailers(&self) -> bool {
        self.request_trailers
    }

    /// 业务作用: 标记响应方向的尾部处理，避免多个处理器重复消费最后一帧。
    /// 参数说明: 无。
    /// 返回: 至少一个响应尾部入口启用时为真。
    pub(crate) fn response_trailers(&self) -> bool {
        self.response_trailers
    }

    /// 业务作用: 只在有请求内入口时创建普通调用上下文。
    /// 参数说明: 无。
    /// 返回: 需要请求或响应执行上下文的步骤启用时为真。
    pub(crate) fn enabled_for_request(&self) -> bool {
        self.request_steps
    }
}

#[cfg(feature = "rate-ledger-pgsql")]
impl Plan {
    /// 业务作用：验证实际回源请求持有全部共享速率规则的原允许凭据。
    /// 参数说明:
    /// - `permit`：本次请求取得的共享账本回执。
    ///
    /// 返回：共享规则全部匹配时可进入预留发送端的阶段。
    pub(crate) fn accepts_rate_postgres_send(&self, permit: Option<&RateSendPermit>) -> bool {
        self.rates
            .iter()
            .all(|rate| rate.accepts_postgres_send(permit))
    }
}

impl Catalog {
    /// 业务作用：阻止热更在仍保留业务路由时撤掉已启用的共享账本或切回新桶。
    /// 参数说明:
    /// - `active`：持有现役计量规则的插件目录。
    ///
    /// 返回：仍在发布范围内的原共享计量都有同权威继任者时通过。
    #[cfg(feature = "rate-ledger-pgsql")]
    fn validate_rate_postgres_handoff(&self, active: &Self) -> Result<()> {
        for previous in &active.routes {
            let candidate = self
                .routes
                .iter()
                .find(|route| route.proxy == previous.proxy && route.route == previous.route);
            let rates = if let Some(candidate) = candidate {
                candidate.plan.rates.as_slice()
            } else if self
                .unbound
                .keys()
                .any(|(_, proxy, route)| proxy == &previous.proxy && route == &previous.route)
            {
                &[]
            } else {
                continue;
            };
            // 业务路由仍开放时，跨权威切换需要独立的余额承接证据。
            ensure!(
                previous
                    .plan
                    .rates
                    .iter()
                    .all(|op| op.postgres_handoff(rates)),
                "PostgreSQL rate authority handoff unavailable"
            );
        }
        Ok(())
    }

    /// 业务作用：把候选中的共享账本部署坐标交给有权预检该配置的管理者。
    /// 参数说明: 无。
    ///
    /// 返回：域与写入批准的摘要集合，无共享规则时返回空集合。
    #[cfg(feature = "rate-ledger-pgsql")]
    pub(crate) fn rate_postgres_approvals(&self) -> Vec<Value> {
        self.routes
            .iter()
            .flat_map(|record| {
                record
                    .plan
                    .rates
                    .iter()
                    .filter_map(processor::rate::Operation::postgres_approval)
            })
            .collect()
    }
    /// 业务作用：向管理面提供当前配置合同，避免将旧配置显示为可编辑的统一安装目录。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：已使用统一配置并完成构建时为真，旧配置保持原有路径。
    pub(crate) fn unified(&self) -> bool {
        self.unified
    }

    /// 业务作用：按真实编译顺序演算过滤条件，既不执行插件也不冒充实际运行结论。
    ///
    /// 参数说明:
    /// - `workspace`：路由已登记的实际归属。
    /// - `proxy`：已选中的代理。
    /// - `route`：已选中的路由。
    /// - `method`：模拟的业务请求方法。
    /// - `facts`：可选的公开请求路径和最终状态，缺失时条件保持未知。
    /// - `values`：允许查看当前入口已投影的有限业务参数。
    ///
    /// 返回：按步骤列出可证明的跳过、拒绝和运行时依赖，无对应计划时为空。
    pub(crate) fn explain(
        &self,
        workspace: &str,
        proxy: &str,
        route: &str,
        method: &http::Method,
        facts: (Option<&str>, Option<http::StatusCode>),
        values: bool,
    ) -> Option<Value> {
        let record = self
            .routes
            .iter()
            .find(|item| item.workspace == workspace && item.proxy == proxy && item.route == route);
        let denial = self.candidate_denial(proxy, route, record);
        if record.is_none() || denial.is_some() {
            let digest = if let Some(bound) = record {
                &bound.plan.digest
            } else {
                self.unbound
                    .get(&(workspace.into(), proxy.into(), route.into()))?
            };
            return Some(json!({
                "workspace":workspace,"proxy":proxy,"route":route,"executed":false,
                "plan_digest":digest,"steps":[],"references":[],"reason":denial.unwrap_or("not_bound"),
                "ordering":["phase","dependencies","order","binding"],
            }));
        }
        let record = record?;
        let (raw, status) = facts;
        let Ok(path) = record.plan.sample_path(raw) else {
            return Some(json!({"reason":"invalid_request_path"}));
        };
        let send_blockers = record.plan.send_blockers(method.as_str(), path.as_deref());
        let mut blocked = false;
        let steps = record
            .plan
            .steps
            .iter()
            .enumerate()
            .map(|(position, step)| {
                let entry = &step.binding;
                let condition = entry.select(method.as_str(), path.as_deref(), status);
                let result = if blocked {
                    "unreachable"
                } else if condition == Selection::MethodMismatch
                    && record.plan.required.contains(&entry.binding.id)
                {
                    blocked = true;
                    "deny_required_method"
                } else if condition == Selection::Matched && entry.blocked() {
                    blocked = true;
                    "deny_revoked"
                } else {
                    condition.reason()
                };
                let mut item = self.explain_step(&record.plan, position, values, result);
                item["condition"] = json!(condition.reason());
                item["revoked"] = json!(entry.blocked());
                item
            })
            .collect::<Vec<_>>();
        Some(json!({
            "executed":false,"plan_digest":record.plan.digest,"steps":steps,
            "send_blockers":send_blockers,
            "ordering":["phase","dependencies","order","binding"],
            "references": record.plan.references,
            "workspace":record.workspace,"proxy":record.proxy,"route":record.route
        }))
    }

    /// 业务作用：按实际工作区和路由展示同代计划、调用统计与未执行的声明，禁止返回参数原文。
    ///
    /// 参数说明:
    /// - `generation`：调用方持有的同代网关版本。
    /// - `logging`：与发布代一致的日志范围，用于确认每个入口的实际可见级别。
    ///
    /// 返回：本机已发布事实与执行计数，不推断其他节点状态。
    pub(crate) fn describe(
        &self,
        generation: u64,
        logging: &crate::observability::logging::scoped::Active,
    ) -> Value {
        let mut grants = self.grants.clone();
        let mut bindings = self.bindings.clone();
        // 管理快照中的声明不持有永久授权，读面必须合并当前水位和到期事实。
        for (rows, key) in [(&mut grants, "id"), (&mut bindings, "grant")] {
            for row in rows {
                let id = (
                    row["workspace"].as_str().unwrap_or_default().to_owned(),
                    row[key].as_str().unwrap_or_default().to_owned(),
                );
                if self.accesses.get(&id).is_none_or(|access| access.blocked()) {
                    row["revoked"] = Value::Bool(true);
                }
            }
        }
        let routes = self
            .routes
            .iter()
            .map(|route| {
                let policy = logging.inspect(
                    crate::observability::logging::scoped::Module::Http,
                    &route.proxy,
                    diagnostics::Policy::inspect,
                );
                let steps = route
                    .plan
                    .steps
                    .iter()
                    .map(|step| {
                        let counts = &step.metrics;
                        let entry = &step.binding;
                        json!({
                            "binding":entry.binding.id,
                            "grant":entry.grant.id,
                            "builtin":entry.binding.builtin,
                            "installation":entry.binding.installation,
                            "entry":entry.binding.entry,
                            "phase":entry.binding.phase,
                            "plugin":entry.plugin,
                            "artifact":entry.artifact,
                            "methods":entry.methods,
                            "when":entry.binding.when,
                            "order":entry.binding.order,
                            "before":entry.binding.before,
                            "after":entry.binding.after,
                            "write_headers":entry.contract.write_headers,
                            "timeout_ms":entry.binding.timeout_ms,
                            "revoked":entry.blocked(),
                            "required":route.plan.required.contains(&entry.binding.id),
                            "explicit_requirement":step.explicit_requirement,
                            "can_require":step.can_require,
                            "reservations":step.reservations.load(Ordering::Acquire),
                            "calls":counts.calls.load(Ordering::Relaxed),
                            "continued":counts.continued.load(Ordering::Relaxed),
                            "errors":counts.errors.load(Ordering::Relaxed),
                            "skipped":counts.skipped.load(Ordering::Relaxed),
                            "denied":counts.denied.load(Ordering::Relaxed),
                            "faults":counts.faults.describe(),
                            "executor":self.generation.describe(entry),
                            "logs":counts.logs.load(Ordering::Relaxed),
                            "diagnostics":counts.delivery.describe(step,&policy),
                            "warn_on_err":entry.warn_on_err,
                            "dropped_logs":counts.dropped_logs.load(Ordering::Relaxed),
                        })
                    })
                    .collect::<Vec<_>>();
                #[cfg(feature = "plugin-processor")]
                let quota = route
                    .plan
                    .protection
                    .as_ref()
                    .and_then(processor::Protection::quota_report);
                #[cfg(not(feature = "plugin-processor"))]
                let quota = Option::<Value>::None;
                #[cfg(feature = "plugin-processor")]
                let rates = route
                    .plan
                    .rates
                    .iter()
                    .map(processor::rate::Operation::describe)
                    .collect::<Vec<_>>();
                #[cfg(not(feature = "plugin-processor"))]
                let rates = Vec::<Value>::new();
                #[cfg(feature = "plugin-processor")]
                let attempts = route
                    .plan
                    .protection
                    .as_ref()
                    .map(|policy| policy.attempts.describe());
                #[cfg(not(feature = "plugin-processor"))]
                let attempts = Option::<Value>::None;
                #[cfg(feature = "plugin-processor")]
                let circuit = route
                    .plan
                    .circuit
                    .as_ref()
                    .map(|op| self.generation.describe_circuit(op));
                #[cfg(not(feature = "plugin-processor"))]
                let circuit = Option::<Value>::None;
                #[cfg(feature = "plugin-processor")]
                let claim = route
                    .plan
                    .claim
                    .as_ref()
                    .map(|op| json!({"domain":op.id,"authority":"durable_local"}));
                #[cfg(not(feature = "plugin-processor"))]
                let claim = Option::<Value>::None;
                #[cfg(feature = "plugin-processor")]
                let seal = route
                    .plan
                    .response_seal
                    .as_ref()
                    .map(processor::seals::Operation::describe);
                #[cfg(not(feature = "plugin-processor"))]
                let seal = Option::<Value>::None;
                let mut row = json!({
                    "workspace":route.workspace,
                    "proxy":route.proxy,
                    "route":route.route,
                    "plan_digest":route.plan.digest,
                    "principal_traffic":route.principal_traffic,
                    "quota":quota,
                    "rates":rates,
                    "circuit":circuit,
                    "operation_claim":claim,
                    "response_seal":seal,
                    "attempts":attempts,
                    "references":route.plan.references,
                    "steps":steps
                });
                #[cfg(feature = "lua-scripts")]
                if let Some(variants) = &route.variants {
                    row["variant_plan"] = json!(variants);
                }
                if route.proxy == "catalog" {
                    if let Some(catalog) = self.catalogs.get(&route.route) {
                        row["catalog"] = catalog.describe();
                    }
                }
                row
            })
            .collect::<Vec<_>>();
        #[cfg(feature = "native-plugins")]
        let native = naway_plugin::native::supported();
        #[cfg(not(feature = "native-plugins"))]
        let native = false;
        #[cfg(feature = "admin-grpc")]
        let revocation_sync = self.sync_status();
        #[cfg(not(feature = "admin-grpc"))]
        let revocation_sync = Value::Null;
        #[cfg(feature="plugin-processor")]
        let builtin_rates=BUILTIN_RATES.iter().map(|d|json!({"id":d.id,"api":d.api,"phase":"rate_limit",
            "entry":d.entry,"schema":(d.schema)(),"artifact":naway_plugin::digest(d.implementation)})).collect::<Vec<_>>();
        #[cfg(not(feature = "plugin-processor"))]
        let builtin_rates = Vec::<Value>::new();
        #[cfg(feature = "plugin-processor")]
        let builtin_queues = BUILTIN_QUEUES
            .iter()
            .map(|entry| {
                json!({
                    "id": entry.id,
                    "api": entry.api,
                    "phase": "queue_schedule",
                    "entry": entry.entry,
                    "schema": (entry.schema)(),
                    "artifact": naway_plugin::digest(entry.implementation),
                })
            })
            .collect::<Vec<_>>();
        #[cfg(not(feature = "plugin-processor"))]
        let builtin_queues = Vec::<Value>::new();
        #[cfg(feature = "plugin-processor")]
        let builtin_concurrency = BUILTIN_CONCURRENCY
            .iter()
            .map(|entry| {
                json!({
                    "id": entry.id,
                    "api": entry.api,
                    "phase": "concurrency_acquire",
                    "entry": entry.entry,
                    "schema": (entry.schema)(),
                    "artifact": naway_plugin::digest(entry.implementation),
                })
            })
            .collect::<Vec<_>>();
        #[cfg(not(feature = "plugin-processor"))]
        let builtin_concurrency = Vec::<Value>::new();
        #[cfg(feature = "plugin-processor")]
        let builtin_circuits = {
            let entry = &BUILTIN_CIRCUIT;
            vec![json!({
                "id": entry.id,
                "api": entry.api,
                "entries": {
                    "circuit_acquire": entry.acquire,
                    "circuit_record": entry.record,
                },
                "schema": (entry.schema)(),
                "artifact": naway_plugin::digest(entry.implementation),
            })]
        };
        #[cfg(not(feature = "plugin-processor"))]
        let builtin_circuits = Vec::<Value>::new();
        #[cfg(feature = "plugin-processor")]
        let builtin_fallbacks = {
            let entry = &BUILTIN_FALLBACK;
            vec![json!({
                "id": entry.id,
                "api": entry.api,
                "phase": "fallback_select",
                "entry": entry.entry,
                "schema": (entry.schema)(),
                "artifact": naway_plugin::digest(entry.implementation),
            })]
        };
        #[cfg(not(feature = "plugin-processor"))]
        let builtin_fallbacks = Vec::<Value>::new();
        #[cfg(feature = "plugin-processor")]
        let builtin_claims = vec![json!({
            "id":BUILTIN_CLAIM.id,"api":BUILTIN_CLAIM.api,"entry":BUILTIN_CLAIM.entry,
            "phase":"operation_claim","artifact":naway_plugin::digest(BUILTIN_CLAIM.implementation)
        })];
        #[cfg(not(feature = "plugin-processor"))]
        let builtin_claims = Vec::<Value>::new();
        #[cfg(feature = "plugin-processor")]
        let builtin_response_seals = vec![json!({
            "id":BUILTIN_RESPONSE_SEAL.id,"api":BUILTIN_RESPONSE_SEAL.api,"entry":BUILTIN_RESPONSE_SEAL.entry,
            "phase":"seal_response","artifact":naway_plugin::digest(BUILTIN_RESPONSE_SEAL.implementation)
        })];
        #[cfg(not(feature = "plugin-processor"))]
        let builtin_response_seals = Vec::<Value>::new();
        #[cfg(feature = "plugin-processor")]
        let builtin_subrequests = {
            let descriptor = &naway_builtin_boundary_policy::SUBREQUEST;
            vec![
                json!({"id":descriptor.id,"api":descriptor.api,"entry":descriptor.entry,
                "phase":"authorize_subrequest","artifact":naway_plugin::digest(descriptor.implementation)}),
            ]
        };
        #[cfg(not(feature = "plugin-processor"))]
        let builtin_subrequests = Vec::<Value>::new();
        #[cfg(feature = "plugin-processor")]
        let builtin_usage_settlements = {
            let descriptor = &naway_builtin_boundary_policy::USAGE;
            vec![
                json!({"id":descriptor.id,"api":descriptor.api,"entry":descriptor.entry,
                "phase":"usage_settle","artifact":naway_plugin::digest(descriptor.implementation)}),
            ]
        };
        #[cfg(not(feature = "plugin-processor"))]
        let builtin_usage_settlements = Vec::<Value>::new();
        #[cfg(feature = "plugin-processor")]
        let builtin_session_policies = {
            let descriptor = &naway_builtin_boundary_policy::SESSION;
            vec![
                json!({"id":descriptor.id,"api":descriptor.api,"entry":descriptor.entry,
                "phase":"session_revalidate","artifact":naway_plugin::digest(descriptor.implementation)}),
            ]
        };
        #[cfg(not(feature = "plugin-processor"))]
        let builtin_session_policies = Vec::<Value>::new();
        #[cfg(feature = "plugin-processor")]
        let builtin_pre_auth_policies = {
            let descriptor = &naway_builtin_boundary_policy::PRE_AUTH;
            vec![
                json!({"id":descriptor.id,"api":descriptor.api,"entry":descriptor.entry,
                "phase":"route_pre_auth","artifact":naway_plugin::digest(descriptor.implementation)}),
            ]
        };
        #[cfg(not(feature = "plugin-processor"))]
        let builtin_pre_auth_policies = Vec::<Value>::new();
        #[cfg(feature = "plugin-processor")]
        let builtin_dependency_policies = {
            let descriptor = &naway_builtin_boundary_policy::DEPENDENCY;
            vec![
                json!({"id":descriptor.id,"api":descriptor.api,"entry":descriptor.entry,
                "phase":"dependency_admit","artifact":naway_plugin::digest(descriptor.implementation)}),
            ]
        };
        #[cfg(not(feature = "plugin-processor"))]
        let builtin_dependency_policies = Vec::<Value>::new();
        #[cfg(feature = "plugin-processor")]
        let builtin_body_work_policies = {
            let descriptor = &naway_builtin_boundary_policy::BODY_WORK;
            vec![
                json!({"id":descriptor.id,"api":descriptor.api,"entry":descriptor.entry,
                "phase":"body_work_admit","artifact":naway_plugin::digest(descriptor.implementation)}),
            ]
        };
        #[cfg(not(feature = "plugin-processor"))]
        let builtin_body_work_policies = Vec::<Value>::new();
        #[cfg(all(feature = "plugin-processor", feature = "http3"))]
        let builtin_tunnel_policies = {
            let descriptor = &naway_builtin_boundary_policy::TUNNEL;
            vec![
                json!({"id":descriptor.id,"api":descriptor.api,"entry":descriptor.entry,
                "phase":"tunnel_stream_admit","artifact":naway_plugin::digest(descriptor.implementation)}),
            ]
        };
        #[cfg(not(all(feature = "plugin-processor", feature = "http3")))]
        let builtin_tunnel_policies = Vec::<Value>::new();
        #[cfg(all(feature = "plugin-processor", feature = "grpc-edge"))]
        let builtin_fanout_policies = {
            let descriptor = &naway_builtin_boundary_policy::FANOUT;
            vec![
                json!({"id":descriptor.id,"api":descriptor.api,"entry":descriptor.entry,
                "phase":"fanout_admit","artifact":naway_plugin::digest(descriptor.implementation)}),
            ]
        };
        #[cfg(not(all(feature = "plugin-processor", feature = "grpc-edge")))]
        let builtin_fanout_policies = Vec::<Value>::new();
        #[cfg(feature = "plugin-processor")]
        let builtin_delivery_policies = {
            let descriptor = &naway_builtin_boundary_policy::DELIVERY;
            vec![
                json!({"id":descriptor.id,"api":descriptor.api,"entry":descriptor.entry,
                "phase":"delivery_grant","artifact":naway_plugin::digest(descriptor.implementation)}),
            ]
        };
        #[cfg(not(feature = "plugin-processor"))]
        let builtin_delivery_policies = Vec::<Value>::new();
        #[cfg(feature = "plugin-processor")]
        let authenticate_features = {
            let mut features = vec![
                processor::HTTPS_LOOKUP,
                processor::HTTPS_LOOKUP_RESUME,
                processor::HTTPS_LOOKUP_CHOOSE,
                processor::HTTPS_LOOKUP_SOURCES,
            ];
            if cfg!(feature = "redis-runtime") {
                features.extend(["redis.lookup.v1", "redis.lookup.resume.v1"]);
            }
            features
        };
        #[cfg(not(feature = "plugin-processor"))]
        let authenticate_features = Vec::<&str>::new();
        let https_authenticate_features = authenticate_features
            .iter()
            .copied()
            .filter(|feature| matches!(*feature, "http.lookup.v1" | "redis.lookup.v1"))
            .collect::<Vec<_>>();
        #[cfg(feature = "plugin-processor")]
        let authorize_features = [processor::LOOKUP_CONSUME];
        #[cfg(not(feature = "plugin-processor"))]
        let authorize_features: [&str; 0] = [];
        json!({
            "generation":generation,
            "scope":"local",
            "draining":self.generation.draining(),
            "unified":self.unified,
            "capabilities":{"stages":stages::describe(),"lua":cfg!(feature="lua-scripts"),"grpc":cfg!(feature="plugin-processor"),
                "http_protocols":if cfg!(feature="plugin-processor") {json!({
                    "naway.headers/v1":{"phases":["request_headers","response_headers"],
                      "transport":"https","feature":"headers.text.v1","read_status":"optional","target_fields":["workspace","proxy","route","method"],
                      "actions":["proceed","replace","failure"],"max_values":32,"max_bytes":131072},
                    "naway.processor/v1":{"phases":["authenticate","authorize","admit","sign_attempt"],"transport":"https",
                      "actions":["allow","deny","failure"],
                      "authenticate_features":https_authenticate_features,
                      "authorize_features":["lookup.consume.v1"],
                      "authenticate_actions":["principal","invalid","failure"],
                      "admit_actions":["admission","deny","failure"],
                      "sign_attempt_actions":["sign_plan","deny","failure"],"max_bytes":131072}
                })}else{json!({})},
                "builtin_rates":builtin_rates,
                "builtin_queues":builtin_queues,
                "builtin_concurrency":builtin_concurrency,
                "builtin_circuits":builtin_circuits,
                "builtin_fallbacks":builtin_fallbacks,
                "builtin_claims":builtin_claims,
                "builtin_response_seals":builtin_response_seals,
                "builtin_subrequests":builtin_subrequests,
                "builtin_usage_settlements":builtin_usage_settlements,
                "builtin_session_policies":builtin_session_policies,
                "builtin_pre_auth_policies":builtin_pre_auth_policies,
                "builtin_dependency_policies":builtin_dependency_policies,
                "builtin_body_work_policies":builtin_body_work_policies,
                "builtin_tunnel_policies":builtin_tunnel_policies,
                "builtin_fanout_policies":builtin_fanout_policies,
                "builtin_delivery_policies":builtin_delivery_policies,
                "grpc_protocols":if cfg!(feature="plugin-processor") {json!({
                    "naway.sentinel.v1.RatePolicy":{"phases":["rate_limit"],"features":naway_plugin::RATE_FEATURES,
                    "mode":"managed","scope":"local","key":"route"},
                    "naway.extensions.v1.Processor":{"phases":["authenticate","authorize","admit","sign_attempt"],
                      "authenticate_features":authenticate_features,"authorize_features":authorize_features},
                    "naway.extensions.v1.HeaderProcessor":{"phases":["request_headers","response_headers"],
                      "feature":"headers.text.v1","read_status":"optional","target_fields":["workspace","proxy","route","method"],
                      "actions":["proceed","replace","failure"],"max_values":32,"max_bytes":131072}
                })} else {json!({})},
                "principal_export":cfg!(all(feature="lua-scripts", feature="plugin-processor")),
                "lua_protocols":if cfg!(feature="lua-scripts") {json!({"naway.lua/v1":{"max_entries":1},
                    "naway.lua/v2":{"max_entries":32,"phases":["request_headers","response_headers"]}})} else {json!({})},
                "wasm_protocols":if cfg!(all(unix, feature="wasm-plugins")) {json!({
                    (naway_plugin::WASM_HEADERS_PROTOCOL):{"max_entries":1,"phases":naway_plugin::WASM_HTTP_PHASES,
                    "max_module_bytes":262144,"host_imports":false,"diagnostics":false},
                    (naway_plugin::WASM_DIAGNOSTICS_PROTOCOL):{"max_entries":1,"phases":naway_plugin::WASM_HTTP_PHASES,
                    "max_module_bytes":262144,"host_imports":true,"imports":["naway_v2.emit_log"],"diagnostics":true}
                })} else {json!({})},
                "native":native,"native_compiled":cfg!(feature="native-plugins")},
            "artifacts":self.artifacts,
            "installations":self.installations,
            "grants":grants,
            "bindings":bindings,
            "revocation_watermark":self.revocation_watermark(),
            "revocation_sync":revocation_sync,
            "publication_blocked":self.publication_blocked(),
            "routes":routes,
        })
    }
}

/// 业务作用：在配置解码丢失缺省信息前排除旧分派入口，包括显式空数组和空值。
///
/// 参数说明:
/// - `tree`：已合并本地模块且尚未转成强类型的网关主文档。
///
/// 返回：统一合同不混用旧插件键且低版本不能携带新声明时成功。
pub(crate) fn validate_tree(tree: &Value) -> Result<()> {
    let unified = tree.get("schema_version").and_then(Value::as_u64) == Some(5);
    ensure!(
        unified || tree.get("extensions").is_none(),
        "extensions require explicit schema_version: 5"
    );
    let proxies = tree
        .get("proxies")
        .and_then(Value::as_array)
        .into_iter()
        .flatten();
    let routes = std::iter::once(tree).chain(proxies).flat_map(|value| {
        value
            .get("routes")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
    });
    for route in routes {
        if !unified {
            ensure!(
                route.get("plugins").is_none() && route.get("variant_plan").is_none(),
                "route plugins require explicit schema_version: 5"
            );
            continue;
        }
        // 旧键即使为空也表示操作了另一套执行语义，不能被解码为默认空链。
        for key in [
            "external_plugins",
            "script_plugins",
            "wasm_plugins",
            "ext_proc",
        ] {
            ensure!(
                route.get(key).is_none(),
                "schema_version: 5 does not accept {key}"
            );
        }
        if let Some(ws) = route.get("ws_frame") {
            ensure!(
                ws.get("client_plugins").is_none() && ws.get("server_plugins").is_none(),
                "legacy WebSocket plugin chains are unavailable"
            );
        }
    }
    Ok(())
}
