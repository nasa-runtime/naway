//! 主机和 SDK 共用的阶段顺序。编号只用于定位合同，实际分派仍由各生命周期的事实触发。

use serde::Serialize;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Scope {
    Catalog,
    Listener,
    Ingress,
    Route,
    Operation,
    Session,
    Background,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Support {
    Lua,
    LuaOrWasm,
    Processor,
    Builtin,
    LuaOrHeaderProcessor,
    LuaWithProcessor,
    LuaWithEdge,
    Planned,
    IncludedIn(u8),
}

#[derive(Clone, Copy, Debug, Serialize)]
pub struct Stage {
    pub id: u8,
    pub name: &'static str,
    pub scope: Scope,
    pub support: Support,
    /// 主链以外的入口只在本事件发生时调度，不隐含相邻行之间有依赖边。
    pub trigger: &'static str,
}

const fn stage(
    id: u8,
    name: &'static str,
    scope: Scope,
    support: Support,
    trigger: &'static str,
) -> Stage {
    Stage {
        id,
        name,
        scope,
        support,
        trigger,
    }
}

use Scope::*;
use Support::*;

/// 路由编译器仅对显式引用的阶段排序。跨阶段先后由宿主锁定，阶段内按数据依赖排序。
pub const STAGES: &[Stage] = &[
    stage(1, "discover", Catalog, Lua, "catalog_refresh"),
    stage(2, "validate_config", Catalog, Lua, "candidate"),
    stage(3, "prepare", Route, Lua, "prepare"),
    stage(4, "activate", Route, Lua, "published"),
    stage(5, "connection_open", Listener, Lua, "connection"),
    stage(6, "tls_client_hello", Listener, Lua, "client_hello"),
    stage(7, "tls_established", Listener, Lua, "handshake"),
    stage(8, "ingress", Ingress, Lua, "ingress"),
    stage(9, "before_route", Ingress, Lua, "before_match"),
    stage(66, "route_pre_auth", Route, Builtin, "matched_layer"),
    stage(
        74,
        "challenge_select",
        Route,
        IncludedIn(66),
        "matched_layer",
    ),
    stage(10, "route_matched", Route, Lua, "route"),
    stage(11, "authenticate", Route, Processor, "route"),
    stage(12, "select_route", Route, Lua, "branch"),
    stage(13, "authorize", Route, Processor, "route"),
    stage(14, "admit", Route, Processor, "route"),
    stage(54, "rate_limit", Route, Processor, "logical_request"),
    stage(55, "queue_schedule", Route, Builtin, "logical_request"),
    stage(
        15,
        "request_headers",
        Route,
        LuaOrHeaderProcessor,
        "request",
    ),
    stage(36, "ws_upgrade", Route, Lua, "upgrade"),
    stage(32, "grpc_start", Route, Lua, "rpc"),
    stage(33, "grpc_message_in", Route, Lua, "request_message"),
    stage(16, "request_body", Route, LuaOrWasm, "buffered_request"),
    stage(17, "request_body_stream", Route, LuaOrWasm, "request_frame"),
    stage(18, "request_trailers", Route, LuaOrWasm, "request_trailers"),
    stage(60, "operation_claim", Route, Builtin, "request_frozen"),
    stage(56, "concurrency_acquire", Route, Builtin, "logical_request"),
    stage(42, "edge_subscribe", Route, LuaWithEdge, "subscribe"),
    stage(43, "edge_publish", Route, LuaWithEdge, "publish"),
    stage(44, "edge_push", Route, LuaWithEdge, "push"),
    stage(70, "fanout_admit", Operation, Builtin, "audience_frozen"),
    stage(19, "cache_lookup", Route, Lua, "cache_read"),
    stage(20, "handle", Route, Lua, "local_terminal"),
    stage(63, "authorize_subrequest", Operation, Builtin, "subrequest"),
    stage(75, "cache_miss_admit", Route, Builtin, "origin_fill"),
    stage(
        57,
        "circuit_acquire",
        Route,
        Builtin,
        "before_first_attempt",
    ),
    stage(21, "select_upstream", Route, LuaWithProcessor, "attempt"),
    stage(22, "before_attempt", Route, LuaWithProcessor, "attempt"),
    stage(23, "sign_attempt", Route, Processor, "attempt"),
    // 同步移交给上游传输。24 是逐次结果，61 只能在允许重试时返回 21。
    stage(24, "attempt_result", Route, LuaWithProcessor, "attempt_end"),
    stage(
        61,
        "retry_decide",
        Route,
        LuaWithProcessor,
        "retry_eligible",
    ),
    stage(58, "circuit_record", Route, Builtin, "final_attempt_end"),
    stage(59, "fallback_select", Route, Builtin, "open_or_failure"),
    stage(25, "cache_store", Route, Lua, "cache_fill"),
    stage(30, "on_error", Route, Lua, "mappable_failure"),
    stage(
        26,
        "response_headers",
        Route,
        LuaOrHeaderProcessor,
        "final_response",
    ),
    stage(27, "response_body", Route, LuaOrWasm, "buffered_response"),
    stage(62, "seal_response", Route, Builtin, "representation_frozen"),
    stage(
        28,
        "response_body_stream",
        Route,
        LuaOrWasm,
        "response_frame",
    ),
    stage(34, "grpc_message_out", Route, Lua, "response_message"),
    stage(40, "sse_event", Route, Lua, "event"),
    stage(
        29,
        "response_trailers",
        Route,
        LuaOrWasm,
        "response_trailers",
    ),
    stage(35, "grpc_end", Route, Lua, "rpc_end"),
    stage(41, "stream_end", Route, Lua, "event_stream_end"),
    stage(64, "usage_settle", Operation, Builtin, "reservation_end"),
    stage(31, "complete", Route, Lua, "request_end"),
    stage(37, "ws_message_in", Route, Lua, "ws_in"),
    stage(38, "ws_message_out", Route, Lua, "ws_out"),
    stage(39, "ws_close", Route, Lua, "ws_end"),
    stage(45, "stream_preread", Listener, Lua, "tcp_preread"),
    stage(46, "stream_route", Listener, Lua, "tcp_route"),
    stage(47, "stream_close", Listener, Lua, "tcp_end"),
    stage(48, "udp_session_open", Listener, Lua, "udp_open"),
    stage(49, "udp_datagram", Listener, Lua, "datagram"),
    stage(50, "udp_session_close", Listener, Lua, "udp_end"),
    // 依赖、正文、续权和交付由具体工作触发，可在一次请求中出现多次。
    stage(
        67,
        "dependency_admit",
        Operation,
        Builtin,
        "before_client_acquire",
    ),
    stage(
        68,
        "body_work_admit",
        Operation,
        Builtin,
        "before_body_work",
    ),
    stage(69, "tunnel_stream_admit", Session, Builtin, "before_tunnel"),
    stage(
        72,
        "protocol_operation_admit",
        Session,
        Builtin,
        "operation_decoded",
    ),
    stage(65, "session_revalidate", Session, Builtin, "renewal"),
    stage(71, "delivery_grant", Session, Builtin, "before_delivery"),
    stage(73, "pressure_policy", Background, Builtin, "window_closed"),
    stage(51, "connection_close", Listener, Lua, "connection_end"),
    stage(52, "drain", Route, Lua, "retired"),
    stage(53, "dispose", Route, Lua, "last_lease_released"),
];

/// 只按稳定名称解析，禁止把未知名称视为可略过的可选扩展。
pub fn find(name: &str) -> Option<&'static Stage> {
    STAGES.iter().find(|stage| stage.name == name)
}
