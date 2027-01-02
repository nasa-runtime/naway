//! 普通 HTTP 入口的最小投影和原子返回值。服务地址、原始凭据与宿主内部对象不进入视图。

use crate::{empty_object, schema, Diagnostic, Hook, Manifest, Runtime};
use anyhow::{ensure, Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

/// UDP 会话只投影地址族、逐方向报文元数据和计数，不暴露源地址或数据报正文。
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum UdpView {
    Open {
        ipv6: bool,
    },
    Datagram {
        from_client: bool,
        index: u32,
        bytes: u32,
    },
    Close {
        reason: UdpReason,
        allowed: u64,
        sent: u64,
        dropped: u64,
    },
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UdpReason {
    PolicyError,
    Idle,
    Lifetime,
    Closed,
    Revoked,
    Transport,
    Cancelled,
}

/// Edge 投递目标以宿主通过身份和租户检查后的范围为准，插件不能指定替代目标。
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EdgeView {
    pub scope: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bytes: Option<u64>,
}

/// SSE 只投影完整事件的类型与正文，重连续传游标由宿主管理。
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum SseView {
    Event {
        event: String,
    },
    End {
        reason: StreamReason,
        sent: u32,
        filtered: u32,
        last_index: u32,
    },
}

/// 终态由接收端确认，区分源端自然结束、解析异常和宿主主动停止。
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StreamReason {
    Eof,
    ParseError,
    PolicyError,
    BodyError,
    Cancelled,
    Revoked,
    Idle,
    Lifetime,
    Drain,
}

/// WebSocket 握手只暴露签名清单允许的子协议，关闭时不投影对端自由文本。
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum WebSocketView {
    Upgrade {
        protocol: String,
    },
    Message {
        text: bool,
    },
    Close {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        code: Option<u16>,
    },
}

/// RPC 方法只来自命中的精确路由。未观察到有效 grpc-status 时保留缺失状态。
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum RpcView {
    Start {
        method: String,
    },
    End {
        outcome: TerminalOutcome,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        status: Option<u8>,
    },
}

/// 单次业务尝试的候选。句柄只在本次调用的宿主表内有效，不携带网络地址。
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Candidate {
    pub handle: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub zone: Option<String>,
}

/// 业务服务内获准的来源，别名和短期句柄不包含注册连接信息。
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceChoice {
    pub alias: String,
    pub handle: String,
}

/// 两次选择共享同一次业务尝试。只有来源确定后才交付该来源的节点句柄。
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "step", rename_all = "snake_case", deny_unknown_fields)]
pub enum UpstreamSelection {
    Sources {
        choices: Vec<SourceChoice>,
    },
    Nodes {
        source: SourceChoice,
    },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct View {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub principal: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub udp: Option<UdpView>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub edge: Option<EdgeView>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sse: Option<SseView>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ws: Option<WebSocketView>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rpc: Option<RpcView>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub candidates: Vec<Candidate>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
    #[serde(default)]
    pub headers: BTreeMap<String, Vec<String>>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub trailers_base64: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    pub inputs: BTreeMap<String, String>,
    #[serde(default = "empty_object")]
    pub config: Value,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub target: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attempt: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub terminal: Option<TerminalView>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<AttemptResultView>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<ErrorView>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lifecycle: Option<LifecycleView>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body_base64: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub frame: Option<FrameView>,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FrameView {
    pub index: u32,
    pub end_of_stream: bool,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(tag = "event", rename_all = "snake_case", deny_unknown_fields)]
pub enum LifecycleView {
    Activated {
        generation: u64,
    },
    Draining {
        generation: u64,
        pending: usize,
    },
    Disposed {
        generation: u64,
    },
}

impl LifecycleView {
    /// 业务作用: 从同一版本事实读取宿主快照编号，避免通知与诊断分别标记不同代。
    /// 参数说明: 无。
    /// 返回: 当前通知对应的快照编号。
    pub fn generation(self) -> u64 {
        match self {
            Self::Activated {
                generation,
            }
            | Self::Draining {
                generation,
                ..
            }
            | Self::Disposed {
                generation,
            } => generation,
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AttemptOutcome {
    Responded,
    NotSent,
    Uncertain,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RetryView {
    pub remaining_ms: u64,
    pub has_alternative: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RetryVote {
    Stop,
    Continue,
    Delay(u32),
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AttemptResultView {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retry: Option<RetryView>,
    pub attempt: u32,
    pub outcome: AttemptOutcome,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
    pub cancelled: bool,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorKind {
    AuthenticationRequired,
    AccessDenied,
    QuotaExhausted,
    RateLimited,
    QueueLimited,
    ConcurrencyLimited,
    CircuitOpen,
    OperationAlreadyClaimed,
    OperationConflict,
    PolicyUnavailable,
    UpstreamFailure,
    UpstreamTimeout,
    InvalidBody,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ErrorView {
    pub kind: ErrorKind,
    pub status: u16,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TerminalOutcome {
    Completed,
    BodyError,
    Cancelled,
    Handoff,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TerminalView {
    pub outcome: TerminalOutcome,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
}

/// 普通 HTTP 本地终端只能交付受限文本表示，状态和媒体类型由宿主逐一核验。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalResponse {
    pub status: u16,
    pub content_type: String,
    pub body: String,
}

/// 一条已知配置字段及其清单声明的拒绝原因，不携带字段内容。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfigFieldError {
    pub path: String,
    pub code: String,
}

/// 候选校验入口可指认的配置投影和静态原因集合。
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FieldErrorContract {
    paths: BTreeSet<String>,
    codes: BTreeSet<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Action {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retry: Option<RetryVote>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub choice: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selected_upstream: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_response: Option<LocalResponse>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub set_headers: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub set_trailers: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub outputs: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub reject: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub field_errors: Vec<ConfigFieldError>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub stop_retry: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub skip_cache: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_partition: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_ttl_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body_base64: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Event {
    pub template: String,
    pub fields: BTreeMap<String, Value>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Reply {
    pub action: Action,
    #[serde(default)]
    pub events: Vec<Event>,
    #[serde(default)]
    pub dropped_events: u32,
}

/// 固定入口的最小权能。宿主和子进程分别根据同一合同核对返回值。
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Contract {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub principal: Option<crate::Projection>,
    pub read_status: bool,
    pub read_headers: BTreeSet<String>,
    pub write_headers: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub read_trailers: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub write_trailers: BTreeSet<String>,
    pub inputs: BTreeMap<String, Vec<String>>,
    pub outputs: BTreeMap<String, Vec<String>>,
    pub diagnostics: BTreeMap<String, Diagnostic>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub read_target: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub read_attempt: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub read_terminal: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub read_result: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub retry_decide: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub read_error: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub read_lifecycle: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub read_body: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub write_body: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub read_frame: bool,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub error_codes: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub field_error_contract: Option<FieldErrorContract>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub cache_partitions: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub limit_cache_ttl: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub handle: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub select_upstream: bool,
    /// 来源选择成立后，由宿主独立完成节点负载均衡。
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub source_only: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub read_zone: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub grpc_start: bool,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub ws_protocols: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub event_choice: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub prefix: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub udp_open: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub udp_datagram: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub udp_close: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub edge: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub edge_tenant: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub edge_size: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub sse_event: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub stream_end: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub ws_message: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub ws_close: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub grpc_end: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub stop_retry: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub skip_cache: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub reject: bool,
}

/// 业务作用: 限定 gRPC 入口只使用规范的服务和方法名，不让查询参数或任意请求路径进入调用。
///
/// 参数说明:
/// - `path`：路由固定的完整方法路径。
///
/// 返回: 包含服务名和方法名两个合法标识段时为真。
pub fn rpc_method(path: &str) -> bool {
    let Some((service, method)) = path.strip_prefix('/').and_then(|rest| rest.split_once('/'))
    else {
        return false;
    };
    let valid = |name: &str| {
        name.as_bytes()
            .first()
            .is_some_and(|byte| byte.is_ascii_alphabetic() || *byte == b'_')
            && name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
    };
    path.len() <= 512 && valid(method) && service.split('.').all(valid)
}

/// 业务作用: 验证两阶段来源和节点句柄来自不同作用域，防止混用或追加未经批准的字段。
///
/// 参数说明:
/// - `view`：宿主提供的完整当前阶段视图。
/// - `allows_nodes`：当前入口是否取得独立的节点选择权。
///
/// 返回: 来源候选与当前句柄表配对时成功。节点阶段还须具备权限，并关联一个已选来源。
fn validate_source_selection(view: &View, allows_nodes: bool) -> Result<()> {
    let event = view
        .event
        .as_ref()
        .and_then(Value::as_object)
        .context("missing source view")?;
    ensure!(event.len() == 2, "unexpected source view fields");
    let selection = serde_json::from_value::<UpstreamSelection>(
        event
            .get("selection")
            .context("missing source selection step")?
            .clone(),
    )?;
    let valid_source = |source: &SourceChoice| {
        (1..=128).contains(&source.alias.len())
            && source
                .alias
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"-_.".contains(&byte))
            && source.handle.len() == 32
            && source.handle.bytes().all(|byte| byte.is_ascii_hexdigit())
    };
    match selection {
        UpstreamSelection::Sources {
            choices,
        } => {
            let mut aliases = BTreeSet::new();
            ensure!(
                (1..=16).contains(&choices.len())
                    && choices.len() == view.candidates.len()
                    && choices
                        .iter()
                        .zip(&view.candidates)
                        .all(|(source, handle)| {
                            valid_source(source)
                                && aliases.insert(&source.alias)
                                && source.handle == handle.handle
                                && handle.zone.is_none()
                        }),
                "invalid source choices"
            );
        }
        UpstreamSelection::Nodes {
            source,
        } => ensure!(
            allows_nodes
                && valid_source(&source)
                && view
                    .candidates
                    .iter()
                    .all(|node| node.handle != source.handle),
            "invalid selected source or mixed handle"
        ),
    }
    Ok(())
}

impl Contract {
    /// 业务作用：从已核验清单选出一个入口的读写约束，排除未批准的状态、头名和主动诊断。
    ///
    /// 参数说明:
    /// - `manifest`：包含属性契约与模板的签名清单。
    /// - `hook`：调用目标入口。
    /// - `enabled_logs`：当前安装方批准的模板标识集合。
    ///
    /// 返回：可在进程间独立复核的有限合同；不适用的阶段与受保护头被拒绝。
    pub fn compile(manifest: &Manifest, hook: &Hook, enabled_logs: &[String]) -> Result<Self> {
        let matched = hook.phase == "route_matched";
        let handle = hook.phase == "handle";
        let select_upstream = hook.phase == "select_upstream";
        let lookup = hook.phase == "cache_lookup";
        let store = hook.phase == "cache_store";
        let before_attempt = hook.phase == "before_attempt";
        let event = matches!(
            hook.phase.as_str(),
            "discover"
                | "validate_config"
                | "ingress"
                | "before_route"
                | "select_route"
                | "tls_client_hello"
                | "tls_established"
                | "connection_open"
                | "stream_preread"
                | "stream_route"
                | "stream_close"
                | "connection_close"
        );
        let udp_open = hook.phase == "udp_session_open";
        let udp_datagram = hook.phase == "udp_datagram";
        let udp_close = hook.phase == "udp_session_close";
        let udp = udp_open || udp_datagram || udp_close;
        let edge_message = matches!(hook.phase.as_str(), "edge_publish" | "edge_push");
        let edge = edge_message || hook.phase == "edge_subscribe";
        let sse_event = hook.phase == "sse_event";
        let stream_end = hook.phase == "stream_end";
        let sse = sse_event || stream_end;
        let ws_upgrade = hook.phase == "ws_upgrade";
        let ws_in = hook.phase == "ws_message_in";
        let ws_message = ws_in || hook.phase == "ws_message_out";
        let ws_close = hook.phase == "ws_close";
        let ws = ws_upgrade || ws_message || ws_close;
        let grpc_start = hook.phase == "grpc_start";
        let grpc_end = hook.phase == "grpc_end";
        let grpc_in = hook.phase == "grpc_message_in";
        let grpc_message = grpc_in || hook.phase == "grpc_message_out";
        let grpc = grpc_start || grpc_message || grpc_end;
        let complete = hook.phase == "complete";
        let attempt_result = hook.phase == "attempt_result";
        let retry_decide = hook.phase == "retry_decide";
        let on_error = hook.phase == "on_error";
        let request_body = matches!(hook.phase.as_str(), "request_body" | "request_body_stream");
        let response_body = matches!(
            hook.phase.as_str(),
            "response_body" | "response_body_stream"
        );
        let streaming = matches!(
            hook.phase.as_str(),
            "request_body_stream" | "response_body_stream"
        );
        let request_trailers = hook.phase == "request_trailers";
        let response_trailers = hook.phase == "response_trailers";
        let trailers = request_trailers || response_trailers;
        let prepare = hook.phase == "prepare";
        let notice = matches!(hook.phase.as_str(), "activate" | "drain" | "dispose");
        ensure!(
            matched
                || grpc
                || event
                || udp
                || edge
                || sse
                || ws
                || handle
                || select_upstream
                || lookup
                || store
                || before_attempt
                || complete
                || attempt_result
                || retry_decide
                || on_error
                || request_body
                || response_body
                || trailers
                || prepare
                || notice
                || matches!(hook.phase.as_str(), "request_headers" | "response_headers"),
            "unsupported HTTP hook phase"
        );
        let has = |cap: &str| hook.requires.iter().any(|name| name == cap);
        let status = has("response.status.read");
        ensure!(
            has("principal.read") == hook.reads.principal.is_some()
                && has("principal.export") == has("principal.read")
                && (!has("principal.read")
                    || (hook.phase == "request_headers"
                        && matches!(manifest.runtime, crate::Runtime::Lua { .. })
                        && hook.writes.headers.len() == 1
                        && hook.reads.headers.is_empty()
                        && hook.inputs.is_empty()
                        && hook.outputs.is_empty()
                        && enabled_logs.is_empty()
                        && !has("log.emit"))),
            "invalid principal export contract"
        );
        for capability in &hook.requires {
            ensure!(
                matches!(
                    capability.as_str(),
                    "response.status.read"
                        | "config.read"
                        | "principal.read"
                        | "principal.export"
                        | "log.emit"
                        | "request.header.read"
                        | "request.header.write"
                        | "response.header.read"
                        | "response.header.write"
                        | "property.read"
                        | "property.write"
                        | "route.reject"
                        | "request.target.read"
                        | "attempt.index.read"
                        | "terminal.read"
                        | "attempt.result.read"
                        | "retry.stop"
                        | "retry.decide"
                        | "error.read"
                        | "error.code.select"
                        | "prepare.check"
                        | "generation.read"
                        | "request.body.read"
                        | "request.body.write"
                        | "request.body.reject"
                        | "response.body.read"
                        | "response.body.write"
                        | "catalog.publish"
                        | "config.validate"
                        | "config.field_errors"
                        | "event.read"
                        | "event.reject"
                        | "event.choose"
                        | "stream.prefix.read"
                        | "udp.open.read"
                        | "udp.datagram.read"
                        | "udp.close.read"
                        | "udp.reject"
                        | "edge.scope.read"
                        | "edge.tenant.read"
                        | "edge.size.read"
                        | "edge.reject"
                        | "sse.event.read"
                        | "sse.filter"
                        | "stream.end.read"
                        | "ws.protocol.read"
                        | "ws.message.read"
                        | "ws.message.write"
                        | "ws.reject"
                        | "ws.close.read"
                        | "grpc.method.read"
                        | "grpc.end.read"
                        | "grpc.reject"
                        | "grpc.message.read"
                        | "grpc.message.write"
                        | "frame.read"
                        | "response.local"
                        | "upstream.select"
                        | "upstream.source.select"
                        | "upstream.zone.read"
                        | "cache.skip"
                        | "cache.partition"
                        | "cache.ttl.limit"
                        | "request.trailer.read"
                        | "request.trailer.write"
                        | "request.trailer.reject"
                        | "response.trailer.read"
                        | "response.trailer.write"
                ),
                "unsupported header capability"
            );
            ensure!(
                !(capability.starts_with("request.header.")
                    && hook.phase != "request_headers"
                    && hook.phase != "ingress"
                    && !before_attempt
                    && !lookup
                    || matches!(
                        capability.as_str(),
                        "response.status.read" | "response.header.read" | "response.header.write"
                    ) && hook.phase != "response_headers"
                        && !store
                    || capability.starts_with("request.trailer.") && !request_trailers
                    || capability.starts_with("response.trailer.") && !response_trailers
                    || capability.starts_with("request.body.") && !request_body
                    || capability.starts_with("response.body.") && !response_body),
                "header capability belongs to a different phase"
            );
        }
        ensure!(
            !has("attempt.index.read") || before_attempt || select_upstream,
            "attempt index requires an attempt stage"
        );
        ensure!(
            !has("terminal.read") || complete,
            "terminal facts require complete"
        );
        ensure!(
            (attempt_result || !has("retry.stop"))
                && (!has("attempt.result.read") || attempt_result || retry_decide)
                && has("retry.decide") == retry_decide
                && (!retry_decide || has("attempt.result.read")),
            "invalid attempt observation or retry decision capabilities"
        );
        ensure!(
            !has("route.reject") || matched,
            "route reject requires route_matched"
        );
        ensure!(
            (!has("error.read") && !has("error.code.select")) || on_error,
            "gateway error capabilities require on_error"
        );
        ensure!(
            (!has("cache.skip") || lookup || store)
                && (!has("cache.ttl.limit") || store)
                && (!has("cache.partition") || lookup)
                && has("cache.partition") != hook.cache_partitions.is_empty(),
            "cache capability or partition outside phase"
        );
        ensure!(
            has("response.local") == handle,
            "local response requires handle"
        );
        ensure!(
            (has("upstream.select") || has("upstream.source.select")) == select_upstream
                && (!has("upstream.zone.read") || has("upstream.select")),
            "upstream capability outside selection"
        );
        if select_upstream {
            // 选址只能缩小宿主给出的范围，不可从头字段或身份内容取得新目标。
            ensure!(
                hook.effects == ["upstream_selection"]
                    && hook.reads.principal.is_none()
                    && hook.reads.target.is_empty(),
                "invalid selection effect or projection"
            );
        }
        if handle {
            // 本地响应不能使用未经批准的身份、头部或输入作为表示内容。
            ensure!(
                hook.effects == ["local_response"] && hook.reads.principal.is_none(),
                "invalid local terminal effect or projection"
            );
        }
        if lookup || store {
            // 缓存入口只能收紧公共表示的使用，不能修改消息、读身份或把数据传递到其它阶段。
            ensure!(
                hook.effects == ["read_only"]
                    && hook.writes.headers.is_empty()
                    && hook.reads.target.is_empty()
                    && hook.reads.principal.is_none()
                    && hook.inputs.is_empty()
                    && hook.outputs.is_empty()
                    && (has("cache.skip") || has("cache.ttl.limit") || has("cache.partition"))
                    && !has("response.header.read")
                    && !has("response.header.write")
                    && !has("request.header.write"),
                "invalid cache hook projection or effect"
            );
        }
        if on_error {
            ensure!(
                has("error.code.select") != hook.reason_codes.is_empty(),
                "gateway error codes and selection capability disagree"
            );
        }
        ensure!(
            has("prepare.check") == prepare,
            "prepare check capability must match its phase"
        );
        ensure!(
            !has("generation.read") || notice,
            "generation observation requires a notice phase"
        );
        if notice {
            ensure!(
                hook.reads.target.is_empty(),
                "generation notice has no request target"
            );
        }
        if prepare {
            // 准备发生在候选变为活动代之前，配置验证不能读取业务路由或产生外部通知。
            ensure!(
                hook.reads.target.is_empty() && !has("log.emit"),
                "unsupported preparation projection"
            );
        }
        ensure!(
            !has("frame.read") || streaming || grpc_message || ws_message || sse_event,
            "frame facts require streaming body"
        );
        ensure!(
            has("grpc.method.read") == grpc_start
                && has("grpc.end.read") == grpc_end
                && has("grpc.message.read") == grpc_message
                && (!has("grpc.message.write") || grpc_message)
                && (!has("grpc.reject") || grpc_start || grpc_message),
            "invalid RPC capability or stage"
        );
        ensure!(
            has("ws.protocol.read") == ws_upgrade
                && has("ws.close.read") == ws_close
                && has("ws.message.read") == ws_message
                && (!has("ws.message.write") || ws_message)
                && (!has("ws.reject") || ws_upgrade || ws_message),
            "invalid WebSocket capability or stage"
        );
        ensure!(
            has("catalog.publish") == (hook.phase == "discover")
                && has("config.validate") == (hook.phase == "validate_config")
                && (hook.phase != "discover" || has("event.choose"))
                && (!matches!(hook.phase.as_str(), "discover" | "validate_config")
                    || !has("log.emit"))
                && has("event.read") == event
                && (!has("event.reject")
                    || matches!(
                        hook.phase.as_str(),
                        "discover"
                            | "validate_config"
                            | "ingress"
                            | "before_route"
                            | "select_route"
                            | "tls_client_hello"
                            | "tls_established"
                            | "connection_open"
                            | "stream_preread"
                            | "stream_route"
                    ))
                && (!has("event.choose")
                    || matches!(
                        hook.phase.as_str(),
                        "discover"
                            | "validate_config"
                            | "ingress"
                            | "before_route"
                            | "select_route"
                            | "tls_client_hello"
                            | "stream_preread"
                            | "stream_route"
                    ))
                && (!has("stream.prefix.read") || hook.phase == "stream_preread"),
            "invalid event capabilities or phase"
        );
        ensure!(
            has("udp.open.read") == udp_open
                && has("udp.datagram.read") == udp_datagram
                && has("udp.close.read") == udp_close
                && (!has("udp.reject") || udp_open || udp_datagram),
            "invalid UDP capability or phase"
        );
        ensure!(
            has("edge.scope.read") == edge
                && (!has("edge.tenant.read") || edge)
                && (!has("edge.size.read") || edge_message)
                && (!has("edge.reject") || edge),
            "invalid Edge capability or stage"
        );
        ensure!(
            has("sse.event.read") == sse_event
                && has("stream.end.read") == stream_end
                && (!has("sse.filter") || sse_event),
            "invalid SSE capability or stage"
        );
        let read_body = sse_event
            || has("request.body.read")
            || has("response.body.read")
            || grpc_message
            || ws_message;
        let write_body = has("request.body.write")
            || has("response.body.write")
            || has("grpc.message.write")
            || has("ws.message.write");
        if grpc || ws || sse || edge || event || udp {
            // 消息权限不能转为普通 HTTP 头、主体或属性的可见性。两个方向的写权相互独立。
            let effect = if !write_body {
                "read_only"
            } else if grpc_in || ws_in {
                "request_mutation"
            } else {
                "response_mutation"
            };
            ensure!(
                hook.effects == [effect]
                    && hook.reads.target.is_empty()
                    && hook.reads.principal.is_none(),
                "invalid protocol projection or effect"
            );
        }
        if request_body || response_body {
            let effect = if !write_body {
                "read_only"
            } else if request_body {
                "request_mutation"
            } else {
                "response_mutation"
            };
            ensure!(
                (read_body || (has("request.body.reject") || has("frame.read")) && !write_body)
                    && hook.effects == [effect]
                    && hook.reads.target.is_empty()
                    && hook.reads.principal.is_none(),
                "invalid HTTP entity hook capabilities or effect"
            );
        }
        if trailers {
            let effect = if hook.writes.trailers.is_empty() {
                "read_only"
            } else if request_trailers {
                "request_mutation"
            } else {
                "response_mutation"
            };
            // 尾部只授予本方向的自定义业务字段，不暴露原头部、身份和实体控制信息。
            ensure!(
                hook.effects == [effect]
                    && hook.reads.target.is_empty()
                    && hook.reads.principal.is_none()
                    && (!hook.reads.trailers.is_empty()
                        || !hook.writes.trailers.is_empty()
                        || has("request.trailer.reject")),
                "invalid trailer projection or effect"
            );
        }
        if matches!(hook.phase.as_str(), "request_headers" | "response_headers") {
            ensure!(
                !has("route.reject")
                    && hook.reads.target.iter().all(|field| matches!(
                        field.as_str(),
                        "workspace" | "proxy" | "route" | "method"
                    )),
                "unsupported ordinary header target or effect"
            );
        } else if matched
            || grpc
            || event
            || udp
            || edge
            || sse
            || ws
            || handle
            || select_upstream
            || trailers
            || complete
            || attempt_result
            || retry_decide
            || on_error
            || prepare
            || notice
            || request_body
            || response_body
        {
            ensure!(
                (hook.reads.headers.is_empty()
                    || (hook.phase == "ingress"
                        && hook
                            .reads
                            .headers
                            .iter()
                            .all(|field| field.starts_with("x-public-")
                                || matches!(
                                    field.as_str(),
                                    "accept" | "accept-language" | "content-type"
                                ))))
                    && hook.writes.headers.is_empty()
                    && hook.inputs.is_empty()
                    && hook.outputs.is_empty()
                    && hook.reads.target.iter().all(|field| {
                        matches!(field.as_str(), "workspace" | "proxy" | "route" | "method")
                    }),
                "unsupported HTTP observer projection"
            );
        } else {
            ensure!(
                !has("request.target.read") && !has("route.reject"),
                "route capabilities require route_matched"
            );
        }
        ensure!(
            has("property.read") != hook.inputs.is_empty()
                && has("property.write") != hook.outputs.is_empty(),
            "property slots and capability disagree"
        );
        ensure!(
            !status || hook.phase == "response_headers" || store,
            "response status unavailable"
        );
        ensure!(
            has("log.emit") != enabled_logs.is_empty(),
            "log templates and capability disagree"
        );
        crate::unique(enabled_logs, 64)?;
        let field_error_contract = if has("config.field_errors") {
            // 只读候选校验只能用已批准的配置路径和静态原因解释拒绝，不能携带原值或产生动作。
            ensure!(
                matches!(manifest.runtime, Runtime::Lua { .. })
                    && hook.phase == "validate_config"
                    && has("config.read")
                    && has("event.reject")
                    && !hook.reason_codes.is_empty(),
                "invalid config field error capability"
            );
            let projection = hook
                .reads
                .config
                .as_ref()
                .context("config field errors require an explicit projection")?;
            ensure!(
                projection.mode == "paths",
                "config field errors require named projection paths"
            );
            Some(FieldErrorContract {
                paths: projection
                    .paths
                    .iter()
                    .chain(&projection.subtrees)
                    .cloned()
                    .collect(),
                codes: hook.reason_codes.iter().cloned().collect(),
            })
        } else {
            None
        };
        let mut diagnostics = BTreeMap::new();
        for name in enabled_logs {
            let template = manifest
                .diagnostics
                .get(name)
                .context("unknown diagnostic template")?;
            diagnostics.insert(name.clone(), template.clone());
        }
        for name in hook.reads.headers.iter().chain(&hook.writes.headers) {
            ensure!(!protected(name), "protected header in plugin declaration");
        }
        let slots = |fields: &BTreeMap<String, String>| -> Result<BTreeMap<String, Vec<String>>> {
            fields
                .iter()
                .map(|(key, contract)| {
                    let values = manifest
                        .contracts
                        .get(contract)
                        .context("unknown contract")?;
                    Ok((key.clone(), values.clone()))
                })
                .collect()
        };
        Ok(Self {
            principal: hook.reads.principal.clone(),
            read_status: status,
            read_headers: hook.reads.headers.iter().cloned().collect(),
            write_headers: hook.writes.headers.iter().cloned().collect(),
            read_trailers: hook.reads.trailers.iter().cloned().collect(),
            write_trailers: hook.writes.trailers.iter().cloned().collect(),
            inputs: slots(&hook.inputs)?,
            outputs: slots(&hook.outputs)?,
            diagnostics,
            read_target: hook.reads.target.iter().cloned().collect(),
            read_attempt: has("attempt.index.read"),
            read_terminal: complete && has("terminal.read"),
            read_result: has("attempt.result.read"),
            retry_decide,
            read_error: on_error && has("error.read"),
            read_lifecycle: notice && has("generation.read"),
            read_body,
            write_body,
            read_frame: has("frame.read"),
            grpc_start,
            grpc_end,
            ws_protocols: hook.ws_protocols.iter().cloned().collect(),
            event: (event || has("upstream.source.select")).then(|| hook.phase.clone()),
            event_choice: has("event.choose"),
            prefix: has("stream.prefix.read"),
            udp_open,
            udp_datagram,
            udp_close,
            edge,
            edge_tenant: has("edge.tenant.read"),
            edge_size: has("edge.size.read"),
            sse_event,
            stream_end,
            ws_message,
            ws_close,
            error_codes: if on_error {
                hook.reason_codes.iter().cloned().collect()
            } else {
                BTreeSet::new()
            },
            field_error_contract,
            stop_retry: attempt_result && has("retry.stop"),
            skip_cache: has("cache.skip"),
            limit_cache_ttl: has("cache.ttl.limit"),
            handle,
            select_upstream,
            source_only: has("upstream.source.select") && !has("upstream.select"),
            read_zone: has("upstream.zone.read"),
            cache_partitions: hook.cache_partitions.iter().cloned().collect(),
            reject: has("event.reject")
                || has("udp.reject")
                || has("edge.reject")
                || has("sse.filter")
                || has("ws.reject")
                || has("grpc.reject")
                || matched && has("route.reject")
                || request_body && has("request.body.reject")
                || request_trailers && has("request.trailer.reject"),
        })
    }

    /// 业务作用: 判断当前入口是否有权在选择节点前取得独立来源句柄。
    ///
    /// 参数说明: 无。
    ///
    /// 返回: 制品声明了逐次来源选择时为真。仅有节点选择权时不会提供来源视图。
    pub fn selects_source(&self) -> bool {
        self.select_upstream && self.event.as_deref() == Some("select_upstream")
    }

    /// 业务作用：投递前检查头部和尾部的独立可见范围与必需输入，缺失状态与未知枚举均不可猜测。
    ///
    /// 参数说明:
    /// - `view`：宿主已按当前入口投影的调用视图。
    ///
    /// 返回：仅当视图符合声明、未夹带额外字段并且各头值有界时成功。
    pub fn validate_input(&self, view: &View) -> Result<()> {
        match (&self.principal, &view.principal) {
            (None, None) => {}
            (Some(projection), Some(data)) => ensure!(
                projection.project(data)? == *data,
                "unauthorized principal input"
            ),
            _ => anyhow::bail!("principal input mismatch"),
        }
        ensure!(
            match (&self.event, &view.event) {
                (None, None) => true,
                (Some(phase), Some(data)) =>
                    data.get("phase").and_then(Value::as_str) == Some(phase.as_str())
                        && (self.prefix || data.get("prefix_base64").is_none()),
                _ => false,
            },
            "invalid event projection"
        );
        if self.selects_source() {
            validate_source_selection(view, !self.source_only)?;
        }
        let udp_valid = match view.udp {
            Some(UdpView::Open {
                ..
            }) => self.udp_open,
            Some(UdpView::Datagram {
                index,
                bytes,
                ..
            }) => self.udp_datagram && index > 0 && bytes <= 65507,
            Some(UdpView::Close {
                allowed,
                sent,
                dropped,
                ..
            }) => {
                self.udp_close
                    && sent <= allowed
                    && allowed.saturating_add(dropped) <= 2 * u64::from(u32::MAX)
            }
            None => !self.udp_open && !self.udp_datagram && !self.udp_close,
        };
        ensure!(udp_valid, "invalid UDP projection");
        ensure!(
            view.edge.is_some() == self.edge,
            "missing or unexpected Edge facts"
        );
        if let Some(edge) = &view.edge {
            ensure!(
                !edge.scope.is_empty()
                    && edge.scope.len() <= 4096
                    && edge.tenant.is_some() == self.edge_tenant
                    && edge.bytes.is_some() == self.edge_size
                    && edge
                        .tenant
                        .as_ref()
                        .is_none_or(|value| { !value.is_empty() && value.len() <= 4096 }),
                "Edge facts outside granted scope"
            );
        }
        let sse_valid = match &view.sse {
            Some(SseView::Event {
                event,
            }) => {
                self.sse_event
                    && !event.is_empty()
                    && event.len() <= 128
                    && !event.contains(['\r', '\n'])
            }
            Some(SseView::End {
                sent,
                filtered,
                last_index,
                ..
            }) => {
                self.stream_end
                    && sent.checked_add(*filtered).is_some_and(|seen| {
                        (*sent == 0 && *last_index == 0)
                            || (*sent > 0 && *sent <= *last_index && *last_index <= seen)
                    })
            }
            None => !self.sse_event && !self.stream_end,
        };
        ensure!(sse_valid, "invalid SSE projection");
        // 子协议必须来自已批准集合，载荷类型与关闭状态只在各自阶段可见。
        let ws_valid = match &view.ws {
            Some(WebSocketView::Upgrade {
                protocol,
            }) => self.ws_protocols.contains(protocol),
            Some(WebSocketView::Message {
                ..
            }) => self.ws_message,
            Some(WebSocketView::Close {
                code,
            }) => {
                self.ws_close
                    && code.is_none_or(
                        |value| matches!(value, 1000..=1003 | 1007..=1014 | 3000..=4999),
                    )
            }
            None => self.ws_protocols.is_empty() && !self.ws_message && !self.ws_close,
        };
        ensure!(ws_valid, "invalid WebSocket facts");
        match &view.rpc {
            Some(RpcView::Start {
                method,
            }) => {
                ensure!(self.grpc_start && rpc_method(method), "invalid RPC method");
            }
            Some(RpcView::End {
                outcome,
                status,
            }) => {
                ensure!(
                    self.grpc_end
                        && status.is_none_or(|code| code <= 16)
                        && !matches!(outcome, TerminalOutcome::Handoff),
                    "invalid RPC terminal"
                );
            }
            None => ensure!(!self.grpc_start && !self.grpc_end, "missing RPC facts"),
        }
        // 候选必须完整且可区分。缺少地域许可时连可选字段也不得出现。
        let mut handles = BTreeSet::new();
        ensure!(
            self.select_upstream != view.candidates.is_empty()
                && view.candidates.len() <= 32
                && view.candidates.iter().all(|node| {
                    node.handle.len() == 32
                        && node.handle.bytes().all(|byte| byte.is_ascii_hexdigit())
                        && handles.insert(&node.handle)
                        && node.zone.as_ref().is_none_or(|zone| {
                            self.read_zone
                                && !zone.is_empty()
                                && zone.len() <= 128
                                && !zone.chars().any(char::is_control)
                        })
                }),
            "invalid candidate projection"
        );
        ensure!(
            view.config.is_object() && view.status.is_some() == self.read_status,
            "wrong view"
        );
        if let Some(status) = view.status {
            ensure!((100..=599).contains(&status), "invalid HTTP status");
        }
        ensure!(
            view.target.keys().eq(self.read_target.iter()),
            "target fields outside view"
        );
        ensure!(
            view.attempt.is_some() == self.read_attempt && view.attempt != Some(0),
            "attempt index outside view"
        );
        ensure!(
            view.terminal.is_some() == self.read_terminal,
            "terminal facts outside view"
        );
        if let Some(terminal) = view.terminal {
            ensure!(
                terminal
                    .status
                    .is_none_or(|status| (100..=599).contains(&status))
                    && match terminal.outcome {
                        TerminalOutcome::Completed | TerminalOutcome::BodyError =>
                            terminal.status.is_some(),
                        TerminalOutcome::Handoff => terminal.status == Some(101),
                        TerminalOutcome::Cancelled => true,
                    },
                "invalid terminal facts"
            );
        }
        ensure!(
            view.result.is_some() == self.read_result
                && view.result.is_some_and(|r| r.retry.is_some()) == self.retry_decide,
            "attempt result outside view"
        );
        if let Some(result) = view.result {
            ensure!(
                result.attempt > 0
                    && result.retry.is_none_or(|retry| retry.remaining_ms > 0
                        && !result.cancelled
                        && !matches!(result.outcome, AttemptOutcome::Uncertain))
                    && match result.outcome {
                        AttemptOutcome::Responded => result
                            .status
                            .is_some_and(|code| (100..=599).contains(&code)),
                        AttemptOutcome::NotSent | AttemptOutcome::Uncertain =>
                            result.status.is_none(),
                    },
                "invalid attempt result"
            );
        }
        ensure!(
            view.error.is_some() == self.read_error,
            "gateway error facts outside view"
        );
        if let Some(error) = view.error {
            ensure!(
                (400..=599).contains(&error.status),
                "invalid gateway error status"
            );
        }
        ensure!(
            view.lifecycle.is_some() == self.read_lifecycle,
            "generation facts outside view"
        );
        if let Some(notice) = view.lifecycle {
            ensure!(notice.generation() > 0, "invalid plugin generation");
        }
        ensure!(
            view.body_base64.is_some() == self.read_body,
            "HTTP body outside view"
        );
        if let Some(body) = &view.body_base64 {
            let bytes = decode_body(body)?;
            if self.sse_event {
                ensure!(std::str::from_utf8(&bytes).is_ok(), "invalid event data");
            }
        }
        ensure!(
            view.frame.is_some() == self.read_frame,
            "body frame outside view"
        );
        if let Some(frame) = view.frame {
            ensure!(
                frame.index > 0
                    && (!frame.end_of_stream
                        || view.body_base64.as_ref().is_none_or(String::is_empty)),
                "invalid body frame"
            );
        }
        for value in view.target.values() {
            text(value)?;
        }
        for (name, values) in &view.headers {
            ensure!(
                self.read_headers.contains(name) && (1..=32).contains(&values.len()),
                "header outside read grant"
            );
            for value in values {
                text(value)?;
            }
        }
        for (name, values) in &view.trailers_base64 {
            ensure!(
                self.read_trailers.contains(name) && (1..=32).contains(&values.len()),
                "trailer outside read grant"
            );
            for value in values {
                let bytes = decode_body(value)?;
                ensure!(
                    bytes.len() <= 8192
                        && bytes
                            .iter()
                            .all(|&byte| byte == b'\t' || (byte >= 32 && byte != 127)),
                    "invalid trailer value"
                );
            }
        }
        slots(&self.inputs, &view.inputs)
    }

    /// 业务作用：核对配置拒绝只包含允许指认的路径和静态原因，屏蔽任意业务数据输出。
    ///
    /// 参数说明：
    /// - `action`：候选校验返回的整组动作。
    ///
    /// 返回：只有明确拒绝、仅使用授权路径且原因都已声明时接纳字段信息。
    fn validate_field_errors(&self, action: &Action) -> Result<()> {
        if action.field_errors.is_empty() {
            return Ok(());
        }
        let contract = self
            .field_error_contract
            .as_ref()
            .context("config field errors outside grant")?;
        ensure!(
            action.reject && action.choice.is_none() && action.field_errors.len() <= 16,
            "invalid config field error decision"
        );
        let mut paths = BTreeSet::new();
        for error in &action.field_errors {
            ensure!(
                (1..=256).contains(&error.path.len())
                    && contract.paths.contains(&error.path)
                    && paths.insert(error.path.as_str())
                    && contract.codes.contains(&error.code),
                "unknown or duplicate config field error"
            );
        }
        Ok(())
    }

    /// 业务作用：整体检查普通头、尾部、实体与具名输出，禁止合法字段掩盖同组中的其他非法变更。
    ///
    /// 参数说明:
    /// - `action`：在提交到请求或响应之前的原子结果。
    ///
    /// 返回：全部动作及必需输出均通过校验时成功，任一越界则整组丢弃。
    pub fn validate_action(&self, action: &Action) -> Result<()> {
        self.validate_field_errors(action)?;
        if self.principal.is_some() {
            ensure!(
                action.set_headers.len() == 1
                    && action.set_headers.values().all(|v| !v.trim().is_empty()),
                "missing principal export"
            );
        }
        ensure!(
            action.selected_upstream.is_some() == self.select_upstream
                && action.selected_upstream.as_ref().is_none_or(|handle| {
                    handle.len() == 32 && handle.bytes().all(|byte| byte.is_ascii_hexdigit())
                }),
            "missing or unapproved selection"
        );
        ensure!(
            action.local_response.is_some() == self.handle,
            "missing or unapproved local response"
        );
        if let Some(local) = &action.local_response {
            // 拒绝重定向、认证挑战、升级和无实体状态，长度与传输字段只由宿主决定。
            ensure!(
                matches!(local.status, 200 | 201 | 202 | 400 | 404 | 409 | 422)
                    && local.body.len() <= 64 * 1024,
                "invalid local response status or size"
            );
            match local.content_type.as_str() {
                "text/plain" => {}
                "application/json" => {
                    serde_json::from_str::<Value>(&local.body)?;
                }
                _ => anyhow::bail!("unsupported local response media type"),
            }
        }
        if let Some(choice) = &action.choice {
            ensure!(
                self.event_choice
                    && !action.reject
                    && !choice.is_empty()
                    && choice.len() <= 128
                    && choice
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)),
                "invalid event choice"
            );
        }
        ensure!(!action.reject || self.reject, "reject action outside grant");
        ensure!(
            !action.skip_cache
                || self.skip_cache
                    && action.cache_partition.is_none()
                    && action.cache_ttl_ms.is_none(),
            "invalid cache skip action"
        );
        // 声明分区后遗漏选择不能回退至全局共享键。
        ensure!(
            match &action.cache_partition {
                Some(name) => self.cache_partitions.contains(name),
                None => self.cache_partitions.is_empty() || action.skip_cache,
            },
            "missing or unapproved cache partition"
        );
        if let Some(ms) = action.cache_ttl_ms {
            ensure!(
                self.limit_cache_ttl && (1..=604_800_000).contains(&ms),
                "invalid cache TTL limit"
            );
        }
        ensure!(
            action.retry.is_some() == self.retry_decide
                && !matches!(action.retry, Some(RetryVote::Delay(0 | 60001..))),
            "missing or invalid retry vote"
        );
        ensure!(
            !action.stop_retry || self.stop_retry,
            "stop retry action outside grant"
        );
        ensure!(
            action
                .error_code
                .as_ref()
                .is_none_or(|code| self.error_codes.contains(code)),
            "error code outside grant"
        );
        if let Some(body) = &action.body_base64 {
            ensure!(
                self.write_body && !action.reject,
                "body action outside grant"
            );
            decode_body(body)?;
        }
        for (name, value) in &action.set_headers {
            ensure!(
                self.write_headers.contains(name),
                "header outside write grant"
            );
            text(value)?;
        }
        for (name, value) in &action.set_trailers {
            ensure!(
                self.write_trailers.contains(name) && !action.reject,
                "trailer outside write grant"
            );
            text(value)?;
        }
        slots(&self.outputs, &action.outputs)
    }

    /// 业务作用：按模板独立复核主动诊断，避免记录自由文本、额外参数或不可信级别。
    ///
    /// 参数说明:
    /// - `event`：仅含模板名和受限参数的诊断。
    ///
    /// 返回：通过验证的模板；无效事件单独拒绝，不改变业务动作。
    pub fn event(&self, event: &Event) -> Result<&Diagnostic> {
        let template = self
            .diagnostics
            .get(&event.template)
            .context("unapproved log template")?;
        ensure!(
            template.fields.keys().eq(event.fields.keys()),
            "log fields differ"
        );
        for (name, rule) in &template.fields {
            schema::validate(rule, &event.fields[name], false)?;
        }
        Ok(template)
    }
}

/// 业务作用：按声明的局部名和版本锁定的文本枚举验证输入或输出。
///
/// 参数说明:
/// - `contract`：该入口允许的槽位及枚举值。
/// - `actual`：一次调用实际交付的内容。
///
/// 返回：名称精确匹配且所有枚举成员均合法时成功。
fn slots(
    contract: &BTreeMap<String, Vec<String>>,
    actual: &BTreeMap<String, String>,
) -> Result<()> {
    ensure!(
        contract.keys().eq(actual.keys()),
        "required plugin slots differ"
    );
    for (key, values) in contract {
        ensure!(
            values.contains(&actual[key]),
            "value outside property contract"
        );
    }
    Ok(())
}

/// 业务作用: 从有界进程消息中恢复实体字节，原样保留非 UTF-8 内容。
///
/// 参数说明:
/// - `encoded`：约定的标准 Base64 实体表示。
///
/// 返回: 正文原始字节，越过协议容量或编码非法时拒绝。
pub fn decode_body(encoded: &str) -> Result<Vec<u8>> {
    ensure!(
        encoded.len() <= 128 * 1024,
        "HTTP body exceeds frame budget"
    );
    STANDARD
        .decode(encoded)
        .context("invalid HTTP body encoding")
}

/// 业务作用：使用 HTTP 可传输的文本子集，避免控制字符或超大值参与头部替换。
///
/// 参数说明:
/// - `value`：单个头部值。
///
/// 返回：可作为有界 HTTP 字段值的文本通过，否则拒绝本次输入或输出。
fn text(value: &str) -> Result<()> {
    ensure!(
        value.len() <= 8192 && !value.chars().any(char::is_control),
        "invalid header value"
    );
    Ok(())
}

/// 业务作用: 仅允许尾部入口使用普通自定义字段，避免在首部提交后补写身份或表示元数据。
///
/// 参数说明:
/// - `name`：清单或样本中的规范小写字段名。
///
/// 返回: 名称在业务范围内且不属于宿主保留字段时为真。
pub fn trailer_field(name: &str) -> bool {
    name.starts_with("x-")
        && (3..=128).contains(&name.len())
        && name
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        && !protected(name)
        && !matches!(
            name,
            "x-real-ip"
                | "x-request-id"
                | "x-client-ip"
                | "x-original-uri"
                | "x-http-method-override"
        )
}

/// 业务作用：保留宿主控制的身份、分帧、传输、代理和协议策略字段。
///
/// 参数说明:
/// - `name`：已按清单约束规范为小写的 HTTP 头名称。
///
/// 返回：属于宿主专用范围时为真，即使获准普通头读写也不得提供。
pub fn protected(name: &str) -> bool {
    [
        "x-naway-",
        "x-forwarded-",
        "access-control-",
        "grpc-",
        "sec-websocket-",
    ]
    .iter()
    .any(|p| name.starts_with(p))
        || matches!(
            name,
            "authorization"
                | "proxy-authorization"
                | "proxy-authenticate"
                | "www-authenticate"
                | "cookie"
                | "set-cookie"
                | "x-api-key"
                | "host"
                | "connection"
                | "keep-alive"
                | "transfer-encoding"
                | "upgrade"
                | "trailer"
                | "te"
                | "content-length"
                | "forwarded"
                | "content-encoding"
                | "content-range"
                | "range"
                | "if-range"
                | "etag"
                | "last-modified"
                | "content-security-policy"
                | "strict-transport-security"
                | "expect"
                | "via"
        )
}
