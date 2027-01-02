//! 受管 HTTPS 裁决与 gRPC 使用同一个宿主身份和权限合同。JSON 只携带已经裁剪的调用视图。

mod credentials;

use super::{super::supervision::Fault, http_transport, remote::Deployment};
use anyhow::Result;
use base64::{engine::general_purpose::STANDARD, Engine as _};
use naway_processor::v1;
use serde::{de::Error as _, Deserialize, Deserializer};
use serde_json::{json, Value};
use std::{net::SocketAddr, time::Duration};

const BASE: &str = "/naway.processor/v1/";

pub(super) struct Http {
    client: reqwest::Client,
    base: reqwest::Url,
}

impl Http {
    /// 业务作用：构造供静态安装检查和运行协商共用的 HTTPS 协议目标。
    ///
    /// 参数说明:
    /// - `record`：固化 TLS 名称的独立部署记录。
    /// - `address`：本次待验证的精确副本地址。
    ///
    /// 返回：规范化后仍与部署锁一致的目标，不建立连接。
    pub(super) fn base(record: &Deployment, address: SocketAddr) -> Result<reqwest::Url> {
        http_transport::endpoint(&record.server_name, address, BASE)
    }

    /// 业务作用：固定裁决服务实际连接的套接字、TLS 名称和独立信任根。
    ///
    /// 参数说明:
    /// - `record`：部署方已批准的服务和发布版本。
    /// - `address`：当前副本唯一获准的套接字。
    ///
    /// 返回：可用于协商的 HTTPS 客户端，无法固定身份时拒绝创建。
    pub(super) fn new(record: &Deployment, address: SocketAddr) -> Result<Self> {
        let base = Self::base(record, address)?;
        let client = http_transport::client(&base, address, &record.ca_pem, 8)?;
        Ok(Self {
            client,
            base,
        })
    }

    /// 业务作用：以无业务输入的协商确认副本的裁决入口和预算。
    ///
    /// 参数说明:
    /// - `request`：固定包版本及节点需要的特性。
    ///
    /// 返回：具备严格结构的说明；实际版本、完整入口表与预算仍须宿主复验。
    pub(super) async fn describe(&self, request: v1::DescribeRequest) -> Result<v1::DescribeReply> {
        let body = serde_json::to_vec(&json!({
            "plugin": request.plugin,
            "required_features": request.required_features,
        }))?;
        let bytes = http_transport::post_json(
            &self.client,
            &self.base,
            "describe",
            body,
            Duration::from_secs(2),
            65536,
        )
        .await
        .map_err(|_| anyhow::anyhow!("HTTPS decision negotiation failed"))?;
        let value = crate::extensions::json::decode(&bytes)?;
        // 协商须完整提供对象形式的入口，禁止借数组位置绕过命名字段边界。
        anyhow::ensure!(
            value.is_object()
                && value["entries"]
                    .as_array()
                    .is_some_and(|entries| entries.iter().all(Value::is_object)),
            "invalid HTTPS decision description"
        );
        let reply: Description = serde_json::from_value(value)?;
        Ok(v1::DescribeReply {
            plugin: reply.plugin,
            release: reply.release,
            entries: reply
                .entries
                .into_iter()
                .map(|entry| v1::Entry {
                    name: entry.name,
                    phase: match entry.phase {
                        Phase::Authenticate => v1::Phase::Authenticate.into(),
                        Phase::Authorize => v1::Phase::Authorize.into(),
                        Phase::Admit => v1::Phase::Admit.into(),
                        Phase::SignAttempt => v1::Phase::SignAttempt.into(),
                    },
                    max_input_bytes: entry.max_input_bytes,
                    max_output_bytes: entry.max_output_bytes,
                })
                .collect(),
            features: reply.features,
        })
    }

    /// 业务作用：向一个已经协商的副本发送一次当前阶段裁决，传输失败不重新派发。
    ///
    /// 参数说明:
    /// - `body`：同代许可下已编码并核对大小的阶段输入。
    /// - `remaining_ms`：请求授予当前调用的剩余时间。
    /// - `output`：原始 JSON 回复预算。
    ///
    /// 返回：结构有效的唯一回复，调用关联和允许的裁决由原宿主路径复验。
    pub(super) async fn invoke(
        &self,
        body: Vec<u8>,
        remaining_ms: u32,
        output: usize,
    ) -> Result<v1::InvokeReply, Fault> {
        let bytes = http_transport::post_json(
            &self.client,
            &self.base,
            "invoke",
            body,
            Duration::from_millis(remaining_ms.into()),
            output,
        )
        .await?;
        let value = crate::extensions::json::decode(&bytes).map_err(|_| Fault::InvalidReply)?;
        if !value.is_object() || !value["result"].is_object() {
            return Err(Fault::InvalidReply);
        }
        let reply: Reply = serde_json::from_value(value).map_err(|_| Fault::InvalidReply)?;
        reply.into_wire()
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Description {
    plugin: String,
    release: String,
    entries: Vec<Entry>,
    features: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    name: String,
    phase: Phase,
    max_input_bytes: u32,
    max_output_bytes: u32,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Phase {
    Authenticate,
    Authorize,
    Admit,
    SignAttempt,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Reply {
    call_id: String,
    generation: String,
    result: Verdict,
}

#[derive(Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case", deny_unknown_fields)]
enum Verdict {
    Principal {
        kind: String,
        subject: String,
        valid_for_ms: u64,
        data: Value,
    },
    Invalid {},
    Allow {},
    Deny {
        reason_code: String,
    },
    Admission {
        policy_id: String,
        cost: u32,
        #[serde(default, deserialize_with = "tighter_limit")]
        tighter_limit: Option<u64>,
    },
    SignPlan {
        template_id: String,
    },
    Failure {
        code: Failure,
    },
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Failure {
    Unavailable,
    InvalidReply,
    Capacity,
}

impl Reply {
    /// 业务作用：将 HTTPS 的封闭结果集交回原有裁决管道，禁止协议转接改变允许或拒绝的含义。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：关联代和裁决可精确表示时交付原宿主结构，非规范代号直接拒绝。
    fn into_wire(self) -> Result<v1::InvokeReply, Fault> {
        use v1::invoke_reply::Result as Outcome;
        let generation = decimal(&self.generation).ok_or(Fault::InvalidReply)?;
        let result = match self.result {
            Verdict::Principal {
                kind,
                subject,
                valid_for_ms,
                data,
            } => Outcome::Principal(credentials::proposal(kind, subject, valid_for_ms, &data)?),
            Verdict::Invalid {} => Outcome::Invalid(v1::Empty {}),
            Verdict::Allow {} => Outcome::Allow(v1::Empty {}),
            Verdict::Deny {
                reason_code,
            } => Outcome::Deny(v1::Denial {
                reason_code,
            }),
            Verdict::Admission {
                policy_id,
                cost,
                tighter_limit,
            } => Outcome::Admission(v1::Admission {
                policy_id,
                cost,
                tighter_limit,
            }),
            Verdict::SignPlan {
                template_id,
            } => Outcome::SignPlan(v1::SignPlan {
                template_id,
            }),
            Verdict::Failure {
                code,
            } => {
                let code = match code {
                    Failure::Unavailable => v1::failure::Code::Unavailable,
                    Failure::InvalidReply => v1::failure::Code::InvalidReply,
                    Failure::Capacity => v1::failure::Code::Capacity,
                };
                Outcome::Failure(v1::Failure {
                    code: code.into(),
                })
            }
        };
        Ok(v1::InvokeReply {
            call_id: self.call_id,
            generation,
            result: Some(result),
        })
    }
}

/// 业务作用：以唯一十进制编码传递配置代及账本上限，保持任意语言的无符号整数精度。
///
/// 参数说明:
/// - `raw`：对端提交的无符号十进制字符串。
///
/// 返回：数值和标准编码同时有效时返回整数，否则拒绝使用。
fn decimal(raw: &str) -> Option<u64> {
    let value = raw.parse::<u64>().ok()?;
    (value.to_string() == raw).then_some(value)
}

/// 业务作用：严格辨认显式准入上限，避免 null 或其他类型解除更严额度。
///
/// 参数说明:
/// - `decoder`：准入回包中已经出现的上限字段。
///
/// 返回：规范字符串解码为明确上限。字段缺席由外层默认规则处理，出现时非法表示使回复失败。
fn tighter_limit<'de, D: Deserializer<'de>>(decoder: D) -> Result<Option<u64>, D::Error> {
    let raw = String::deserialize(decoder)?;
    let limit = decimal(&raw).ok_or_else(|| D::Error::custom("invalid admission limit"))?;
    Ok(Some(limit))
}

/// 业务作用：只转换宿主已冻结的单次阶段裁决输入，转换器不读取原请求。
///
/// 参数说明:
/// - `request`：签名入口合同生成的阶段调用。
///
/// 返回：无歧义的 JSON 投影，未协商的阶段或未知字段类型不会投递。
pub(super) fn encode(request: &v1::InvokeRequest) -> Result<Vec<u8>, Fault> {
    use v1::invoke_request::Input;
    // 单一阶段决定唯一输入字段，Bearer 只在认证入口编码。
    let (phase, input) = match &request.input {
        Some(Input::Authenticate(auth)) => ("authenticate", credentials::encode(auth)?),
        Some(Input::Authorize(auth)) => ("authorize", authorization(auth)?),
        Some(Input::Admit(admit)) => (
            "admit",
            json!({
                "identity": identity(admit.identity.as_ref())?,
                "permitted_policy_ids": admit.permitted_policy_ids,
            }),
        ),
        Some(Input::SignAttempt(sign)) => ("sign_attempt", signing(sign)?),
        _ => return Err(Fault::Unavailable),
    };
    let config =
        crate::extensions::json::decode(&request.config_json).map_err(|_| Fault::InvalidReply)?;
    let mut body = json!({
        "call_id": request.call_id,
        "request_id": request.request_id,
        "generation": request.generation.to_string(),
        "binding": request.binding,
        "plugin": request.plugin,
        "entry": request.entry,
        "remaining_ms": request.remaining_ms,
        "config": config,
        (phase): input,
    });
    if let Some(t) = &request.target {
        let mut target = serde_json::Map::new();
        for (key, value) in [
            ("workspace", &t.workspace),
            ("proxy", &t.proxy),
            ("route", &t.route),
            ("service", &t.service),
            ("method", &t.method),
            ("matched_path", &t.matched_path),
        ] {
            if !value.is_empty() {
                target.insert(key.to_owned(), json!(value));
            }
        }
        body["target"] = Value::Object(target);
    }
    serde_json::to_vec(&body).map_err(|_| Fault::InvalidReply)
}

/// 业务作用：把授权入口单独批准的主体和资源投影组织为确定的输入。
///
/// 参数说明:
/// - `input`：当前授权阶段经过独立批准的主体及资源投影。
///
/// 返回：资源及主体投影均有确定表示时成功，任何字段异常使整份输入关闭。
fn authorization(input: &v1::AuthorizeInput) -> Result<Value, Fault> {
    let identity = identity(input.identity.as_ref())?;
    let resources = input
        .resource
        .iter()
        .map(attribute)
        .collect::<Result<Vec<_>, _>>()?;
    Ok(json!({"identity": identity, "resource": resources}))
}

/// 业务作用：只交付本次发送尝试的目标别名和模板选项，实际签发材料始终由宿主持有。
///
/// 参数说明:
/// - `input`：为当前业务实例和尝试独立冻结的获准投影。
///
/// 返回：具有主体视图、尝试身份与可选模板的裁决输入，范围外字段不被读取。
fn signing(input: &v1::SignAttemptInput) -> Result<Value, Fault> {
    let facts = input
        .facts
        .iter()
        .map(attribute)
        .collect::<Result<Vec<_>, _>>()?;
    Ok(json!({
        "identity": identity(input.identity.as_ref())?,
        "attempt_id": input.attempt_id,
        "target_ref": input.target_ref,
        "permitted_template_ids": input.permitted_template_ids,
        "facts": facts,
    }))
}

/// 业务作用：为读取主体的裁决入口提供与独立授权相符的业务视图。
///
/// 参数说明:
/// - `input`：宿主按当前入口合同投影的主体。
///
/// 返回：明确的匿名或业务字段对象。缺少身份分支及携带宿主身份元数据均拒绝。
fn identity(input: Option<&v1::IdentityView>) -> Result<Value, Fault> {
    use v1::identity_view::Identity;
    match input.and_then(|view| view.identity.as_ref()) {
        Some(Identity::Anonymous(_)) => Ok(json!({"kind": "anonymous"})),
        Some(Identity::Principal(view))
            if view.issuer.is_empty() && view.kind.is_empty() && view.subject.is_empty() =>
        {
            Ok(json!({
                "kind": "principal",
                "data": crate::extensions::json::decode(&view.principal_json)
                    .map_err(|_| Fault::InvalidReply)?,
            }))
        }
        // 此协议只授予业务字段投影。带有宿主身份元数据的输入不能传给授权服务。
        _ => Err(Fault::InvalidReply),
    }
}

/// 业务作用：保留资源或签名事实的原始类型与整数精度，投递前仍遵从同一授权投影。
///
/// 参数说明:
/// - `field`：宿主为当前裁决调用生成的获准具名字段。
///
/// 返回：带类型的单个字段；缺失值不会被当成默认属性发送。
fn attribute(field: &v1::Attribute) -> Result<Value, Fault> {
    use v1::attribute::Value as AttributeValue;
    let (kind, value) = match field.value.as_ref().ok_or(Fault::InvalidReply)? {
        AttributeValue::Text(text) => ("text", json!(text)),
        AttributeValue::Number(number) => ("number", json!(number.to_string())),
        AttributeValue::Flag(flag) => ("flag", json!(flag)),
        AttributeValue::Strings(list) => ("strings", json!(list.values)),
        AttributeValue::Binary(bytes) => ("binary", json!(STANDARD.encode(bytes))),
    };
    Ok(json!({"name": field.name, "kind": kind, "value": value}))
}
