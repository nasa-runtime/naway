//! 只允许带有稳定名称、显式时钟和可复核上游应答的合成样本集。

use super::super::explanation::displayable;
use anyhow::{ensure, Result};
use http::{HeaderMap, HeaderName, HeaderValue, Method};
use naway_plugin::{
    headers::{decode_body, protected, ErrorView},
    identifier,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub(super) type Fields = BTreeMap<String, String>;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Suite {
    pub(crate) revision: String,
    pub(crate) now_ms: u64,
    pub(crate) binding: Option<String>,
    pub(crate) samples: Vec<Sample>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct UdpFixture {
    pub(super) ipv6: bool,
    pub(super) datagrams: Vec<Datagram>,
    pub(super) reason: naway_plugin::headers::UdpReason,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Datagram {
    pub(super) from_client: bool,
    pub(super) bytes: u32,
    pub(super) sent: bool,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct EdgeFixture {
    pub(super) phase: String,
    pub(super) tenant: String,
    pub(super) scope: String,
    pub(super) sizes: Vec<u32>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct SseFixture {
    pub(super) events: Vec<EventFixture>,
    pub(super) reason: naway_plugin::headers::StreamReason,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct EventFixture {
    pub(super) event: String,
    pub(super) data: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct WebSocketFixture {
    pub(super) protocol: String,
    pub(super) messages: Vec<WebSocketMessage>,
    pub(super) close_code: Option<u16>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct WebSocketMessage {
    pub(super) from_client: bool,
    pub(super) text: bool,
    pub(super) body_base64: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RpcFixture {
    pub(super) input_base64: Vec<String>,
    pub(super) output_base64: Vec<String>,
    pub(super) status: Option<u8>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Sample {
    pub(crate) id: String,
    pub(crate) route: Option<String>,
    pub(super) method: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) request_path: Option<String>,
    #[serde(default)]
    pub(super) elapsed_ms: u64,
    #[serde(default)]
    pub(super) fixtures: BTreeMap<String, Fixture>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) principal: Option<serde_json::Value>,
    #[serde(default)]
    pub(super) request_headers: Fields,
    #[serde(default)]
    pub(super) response_headers: Fields,
    #[serde(default, skip_serializing_if = "Fields::is_empty")]
    pub(super) request_trailers: Fields,
    #[serde(default, skip_serializing_if = "Fields::is_empty")]
    pub(super) response_trailers: Fields,
    #[serde(default)]
    pub(super) inputs: Fields,
    #[serde(default)]
    pub(super) upstream: Vec<u16>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(super) retry_remaining_ms: Vec<u64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(super) candidate_zones: Vec<Vec<Option<String>>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) grpc: Option<RpcFixture>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) websocket: Option<WebSocketFixture>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) sse: Option<SseFixture>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) edge: Option<EdgeFixture>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) udp: Option<UdpFixture>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) gateway_error: Option<ErrorView>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) cache: Option<CacheFixture>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) request_body_base64: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) response_body_base64: Option<String>,
    #[serde(default)]
    pub(super) expect: Expected,
}

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(tag = "outcome", rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum CacheFixture {
    Bypass,
    Hit {
        status: u16,
    },
    Miss {
        eligible: bool,
    },
}

#[derive(Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Expected {
    pub(super) status: Option<u16>,
    pub(super) terminal: Option<String>,
    pub(super) calls: Option<usize>,
    pub(super) simulated_calls: Option<usize>,
    #[serde(default)]
    pub(super) request_headers: Fields,
    #[serde(default)]
    pub(super) response_headers: Fields,
    #[serde(default, skip_serializing_if = "Fields::is_empty")]
    pub(super) request_trailers: Fields,
    #[serde(default, skip_serializing_if = "Fields::is_empty")]
    pub(super) response_trailers: Fields,
    #[serde(default)]
    pub(super) outputs: BTreeMap<String, Fields>,
}

#[derive(Deserialize, Serialize)]
#[serde(tag = "outcome", rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum Fixture {
    #[cfg(feature = "plugin-processor")]
    Headers {
        #[serde(default)]
        replace: Vec<HeaderGroup>,
        #[serde(default)]
        outputs: Vec<Property>,
    },
    LookupHit {
        subject: String,
        #[serde(default)]
        claims: BTreeMap<String, Vec<String>>,
        expires_at_ms: u64,
    },
    LookupMiss,
    LookupUnavailable,
    Authenticated {
        subject: String,
        #[serde(default)]
        claims: BTreeMap<String, Vec<String>>,
        expires_at_ms: Option<u64>,
    },
    Invalid,
    Allowed,
    Denied,
    Unavailable,
    Price {
        policy: String,
        cost: u32,
        tighter_limit: Option<u64>,
    },
    Sign {
        templates: Vec<String>,
    },
}

#[cfg(feature = "plugin-processor")]
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct HeaderGroup {
    pub(super) name: String,
    pub(super) values: Vec<String>,
}

#[cfg(feature = "plugin-processor")]
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Property {
    pub(super) name: String,
    pub(super) contract: String,
    pub(super) text: String,
}

impl Fixture {
    /// 业务作用：仅接收有限的合成裁决，不接收端点地址、凭据或签名材料。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：主体别名、声明和逐尝试模板均符合结构限制时成功。
    fn validate(&self) -> Result<()> {
        match self {
            #[cfg(feature = "plugin-processor")]
            Self::Headers {
                replace,
                outputs,
            } => {
                ensure!(
                    replace.len() <= 32 && outputs.len() <= 16,
                    "too many fixture fields"
                );
                let mut names = BTreeSet::new();
                for field in replace {
                    let name = HeaderName::from_bytes(field.name.as_bytes())?;
                    ensure!(
                        name.as_str() == field.name
                            && names.insert(&field.name)
                            && !protected(&field.name)
                            && (1..=32).contains(&field.values.len())
                            && field
                                .values
                                .iter()
                                .all(|v| displayable(&field.name, &serde_json::json!(v))),
                        "invalid header fixture"
                    );
                    for value in &field.values {
                        HeaderValue::from_str(value)?;
                    }
                }
                names.clear();
                for slot in outputs {
                    identifier(&slot.name)?;
                    ensure!(
                        names.insert(&slot.name)
                            && slot.contract.len() <= 128
                            && displayable(&slot.name, &serde_json::json!(slot.text)),
                        "invalid output fixture"
                    );
                }
            }
            Self::LookupHit {
                subject,
                claims,
                ..
            }
            | Self::Authenticated {
                subject,
                claims,
                ..
            } => {
                identifier(subject)?;
                ensure!(claims.len() <= 16, "too many mock claims");
                for (pointer, items) in claims {
                    ensure!(
                        pointer.starts_with('/') && pointer.len() <= 128 && items.len() <= 32,
                        "invalid mock claim"
                    );
                    for item in items {
                        identifier(item)?;
                    }
                }
            }
            Self::Sign {
                templates,
            } => {
                ensure!(templates.len() <= 8, "too many simulated attempts");
                for name in templates {
                    identifier(name)?;
                }
            }
            Self::Price {
                policy,
                ..
            } => identifier(policy)?,
            _ => {}
        }
        Ok(())
    }
}

/// 业务作用：只把可公开的合成字段放入头部视图，拒绝真实身份、代理控制字段和重复别名。
///
/// 参数说明:
/// - `fields`：样本或预期声明的单值头部。
///
/// 返回：可用于独立执行的规范头部，非法名称、不可见值或受保护字段均拒绝。
pub(super) fn headers(fields: &Fields) -> Result<HeaderMap> {
    ensure!(fields.len() <= 32, "too many headers");
    let mut headers = HeaderMap::new();
    for (key, value) in fields {
        let name = HeaderName::from_bytes(key.as_bytes())?;
        ensure!(
            name.as_str() == key && !protected(key) && displayable(key, &serde_json::json!(value)),
            "invalid sample header"
        );
        headers.try_insert(name, HeaderValue::from_str(value)?)?;
    }
    Ok(headers)
}

// 与其他试跑参数使用同一份敏感字段和标量限制。只允许有界的模拟值。
fn public_sample(path: &str, value: &serde_json::Value, depth: usize) -> bool {
    if depth > 8 {
        return false;
    }
    match value {
        serde_json::Value::Object(fields) => {
            fields.len() <= 32
                && fields.iter().all(|(key, child)| {
                    identifier(key).is_ok()
                        && public_sample(&format!("{path}/{key}"), child, depth + 1)
                })
        }
        _ => displayable(path, value),
    }
}

impl Suite {
    /// 业务作用：在占用执行额度前限制样本数量、模拟时钟、入口输入和预期断言的范围。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：所有样本都可独立定位且不包含受限字段时成功。缺少模拟应答留给执行阶段标为未覆盖。
    pub(crate) fn validate(&self) -> Result<()> {
        identifier(&self.revision)?;
        if let Some(binding) = &self.binding {
            identifier(binding)?;
        }
        ensure!(
            (1..=32).contains(&self.samples.len())
                && (1..=9_007_199_254_740_991).contains(&self.now_ms),
            "invalid sample set"
        );
        let mut ids = BTreeSet::new();
        let mut previous = 0;
        for sample in &self.samples {
            ensure!(
                (previous..=604_800_000).contains(&sample.elapsed_ms),
                "invalid sample clock"
            );
            previous = sample.elapsed_ms;
            if let Some(value) = &sample.principal {
                ensure!(
                    value.is_object()
                        && serde_json::to_vec(value)?.len() <= 8192
                        && public_sample("", value, 0),
                    "invalid synthetic principal"
                );
            }
            ensure!(sample.fixtures.len() <= 16, "too many fixtures");
            for (name, fixture) in &sample.fixtures {
                identifier(name)?;
                fixture.validate()?;
            }
            identifier(&sample.id)?;
            ensure!(ids.insert(&sample.id), "duplicate sample");
            let method = sample.method.parse::<Method>()?;
            ensure!(
                method.as_str().len() <= 32
                    && method
                        .as_str()
                        .bytes()
                        .all(|c| c.is_ascii_uppercase() || c == b'-'),
                "invalid method"
            );
            for fields in [
                &sample.request_headers,
                &sample.response_headers,
                &sample.expect.request_headers,
                &sample.expect.response_headers,
            ] {
                headers(fields)?;
            }
            for fields in [
                &sample.request_trailers,
                &sample.response_trailers,
                &sample.expect.request_trailers,
                &sample.expect.response_trailers,
            ] {
                ensure!(
                    fields
                        .keys()
                        .all(|key| naway_plugin::headers::trailer_field(key))
                        && fields
                            .iter()
                            .map(|(key, value)| key.len() + value.len())
                            .sum::<usize>()
                            <= 8192,
                    "invalid trailer fixture"
                );
                headers(fields)?;
            }
            ensure!(
                sample.candidate_zones.len() <= 8
                    && sample.candidate_zones.iter().all(|nodes| {
                        nodes.len() <= 32
                            && nodes.iter().flatten().all(|zone| {
                                !zone.is_empty()
                                    && zone.len() <= 128
                                    && displayable("zone", &serde_json::json!(zone))
                            })
                    }),
                "invalid candidate fixture"
            );
            ensure!(
                sample.retry_remaining_ms.len() <= sample.upstream.len()
                    && sample
                        .retry_remaining_ms
                        .iter()
                        .all(|ms| (1..=86400000).contains(ms))
                    && sample.upstream.len() <= 8
                    && sample
                        .upstream
                        .iter()
                        .chain(&sample.expect.status)
                        .all(|code| (100..=599).contains(code)),
                "invalid upstream fixture"
            );
            ensure!(
                self.binding.is_some() || sample.inputs.is_empty(),
                "chain inputs must come from producers"
            );
            if let Some(terminal) = &sample.expect.terminal {
                ensure!(
                    matches!(
                        terminal.as_str(),
                        "completed" | "denied" | "failed" | "skipped"
                    ),
                    "unknown expected terminal"
                );
            }
            if let Some(udp) = &sample.udp {
                // 连续的数据报共用一个来源和会话，必须由首份上行报文建立，不能假借 HTTP 状态证明投递。
                ensure!(
                    sample.method == "UDP"
                        && sample.edge.is_none()
                        && sample.grpc.is_none()
                        && sample.websocket.is_none()
                        && sample.sse.is_none()
                        && sample.gateway_error.is_none()
                        && sample.cache.is_none()
                        && sample.upstream.is_empty()
                        && sample.fixtures.is_empty()
                        && sample.request_body_base64.is_none()
                        && sample.response_body_base64.is_none()
                        && sample.request_trailers.is_empty()
                        && sample.response_trailers.is_empty()
                        && sample.request_headers.is_empty()
                        && sample.response_headers.is_empty()
                        && udp.datagrams.len() <= 32
                        && udp.datagrams.first().is_some_and(|item| item.from_client)
                        && udp.datagrams.iter().all(|item| item.bytes <= 65507),
                    "invalid UDP sample"
                );
            }
            if let Some(edge) = &sample.edge {
                // 合成动作只表达原生授权已经通过后的只读事实，不提供身份凭据、消息或真实入队结果。
                ensure!(
                    sample.grpc.is_none()
                        && sample.websocket.is_none()
                        && sample.sse.is_none()
                        && sample.gateway_error.is_none()
                        && sample.cache.is_none()
                        && sample.upstream.is_empty()
                        && sample.request_body_base64.is_none()
                        && sample.response_body_base64.is_none()
                        && sample.request_trailers.is_empty()
                        && sample.response_trailers.is_empty()
                        && !edge.tenant.is_empty()
                        && edge.tenant.len() <= 1024
                        && !edge.scope.is_empty()
                        && edge.scope.len() <= 1024
                        && match edge.phase.as_str() {
                            "edge_subscribe" =>
                                matches!(sample.method.as_str(), "POST" | "GET")
                                    && edge.sizes.is_empty(),
                            "edge_push" => sample.method == "POST" && edge.sizes.len() == 1,
                            "edge_publish" =>
                                sample.method == "POST" && (1..=16).contains(&edge.sizes.len()),
                            _ => false,
                        },
                    "invalid Edge sample"
                );
            }
            if let Some(sse) = &sample.sse {
                // 合成记录必须来自同一条成功的响应，不能用 HTTP 正文或其它传输的输入替代。
                ensure!(
                    sample.method == "GET"
                        && sample.grpc.is_none()
                        && sample.websocket.is_none()
                        && sample.gateway_error.is_none()
                        && sample.cache.is_none()
                        && sample.upstream == [200]
                        && sample.request_body_base64.is_none()
                        && sample.response_body_base64.is_none()
                        && sample.request_trailers.is_empty()
                        && sample.response_trailers.is_empty()
                        && sse.events.len() <= 16
                        && sse.events.iter().all(|item| {
                            !item.event.is_empty()
                                && item.event.len() <= 128
                                && !item.event.contains(['\r', '\n'])
                                && !item.data.contains('\r')
                                && item.data.len() <= 65536
                        }),
                    "invalid SSE fixture"
                );
            }
            if let Some(ws) = &sample.websocket {
                // 握手未升级不能附带消息或关闭事实，保留宿主对关闭码和文本编码的校验。
                ensure!(
                    sample.method == "GET"
                        && sample.grpc.is_none()
                        && sample.gateway_error.is_none()
                        && sample.cache.is_none()
                        && sample.upstream.len() <= 1
                        && sample.request_body_base64.is_none()
                        && sample.response_body_base64.is_none()
                        && sample.request_trailers.is_empty()
                        && sample.response_trailers.is_empty()
                        && (sample.upstream == [101]
                            || (ws.messages.is_empty() && ws.close_code.is_none()))
                        && !ws.protocol.is_empty()
                        && ws.protocol.len() <= 128
                        && ws.messages.len() <= 16,
                    "invalid WebSocket fixture"
                );
                if let Some(code) = ws.close_code {
                    ensure!(
                        crate::protocols::ws_frame::validate_close_payload(&code.to_be_bytes())
                            .is_ok(),
                        "invalid WebSocket close code"
                    );
                }
                for message in &ws.messages {
                    let body = decode_body(&message.body_base64)?;
                    ensure!(
                        !message.text || std::str::from_utf8(&body).is_ok(),
                        "invalid WebSocket text"
                    );
                }
            }
            if let Some(grpc) = &sample.grpc {
                // 合成 RPC 只接收完整消息与独立的协议状态，不与普通实体或多次发送事实混用。
                ensure!(
                    sample.method == "POST"
                        && sample.gateway_error.is_none()
                        && sample.cache.is_none()
                        && sample.upstream.len() <= 1
                        && sample.request_body_base64.is_none()
                        && sample.response_body_base64.is_none()
                        && sample.request_trailers.is_empty()
                        && sample.response_trailers.is_empty()
                        && grpc.status.is_none_or(|status| status <= 16)
                        && grpc.input_base64.len() + grpc.output_base64.len() <= 16,
                    "invalid RPC fixture"
                );
                for message in grpc.input_base64.iter().chain(&grpc.output_base64) {
                    decode_body(message)?;
                }
            }
            for encoded in sample
                .request_body_base64
                .iter()
                .chain(&sample.response_body_base64)
            {
                decode_body(encoded)?;
            }
            if let Some(CacheFixture::Hit {
                status,
            }) = sample.cache
            {
                ensure!(
                    (200..=599).contains(&status) && sample.upstream.is_empty(),
                    "cache hit requires a status and no upstream"
                );
            }
            if let Some(error) = sample.gateway_error {
                ensure!(
                    sample.upstream.is_empty()
                        && sample.cache.is_none()
                        && sample.fixtures.is_empty()
                        && sample.request_body_base64.is_none()
                        && sample.response_body_base64.is_none()
                        && sample.request_trailers.is_empty()
                        && sample.response_trailers.is_empty()
                        && (400..=599).contains(&error.status),
                    "gateway error fixture cannot contain upstream or processor replies"
                );
            }
            for binding in sample.expect.outputs.keys() {
                identifier(binding)?;
            }
            for fields in sample.expect.outputs.values().chain([&sample.inputs]) {
                ensure!(fields.len() <= 32, "too many fields");
                for (name, value) in fields {
                    identifier(name)?;
                    ensure!(
                        displayable(name, &serde_json::json!(value)),
                        "invalid sample field"
                    );
                }
            }
        }
        Ok(())
    }
}
