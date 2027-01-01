//! HTTPS 仅承担受管处理器的一次请求与一次应答。协议版本、方法、路径由宿主锁定。
use super::{super::supervision::Fault, remote::Deployment};
use anyhow::{ensure, Context, Result};
use naway_processor::v1::{self, header_entry::Phase};
use serde::{de::DeserializeOwned, Deserialize};
use serde_json::{json, Value};
use std::{net::SocketAddr, time::Duration};

pub(super) struct Http {
    client: reqwest::Client,
    base: reqwest::Url,
}

impl Http {
    pub(super) fn base(record: &Deployment, address: SocketAddr) -> Result<reqwest::Url> {
        // DNS 名称仅用于 TLS 和 Host。拒绝 URI 语法、数值主机和 URL 规范化后指向其它主机的输入。
        let name = &record.server_name;
        ensure!(
            name.is_ascii()
                && !name.is_empty()
                && name.split('.').all(|s| !s.is_empty()
                    && s.len() <= 63
                    && !s.starts_with('-')
                    && !s.ends_with('-')
                    && s.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')),
            "invalid header processor name"
        );
        let base = reqwest::Url::parse(&format!(
            "https://{name}:{}/naway.headers/v1/",
            address.port()
        ))?;
        ensure!(
            base.domain().is_some_and(|s| s.eq_ignore_ascii_case(name)),
            "header processor requires DNS identity"
        );
        Ok(base)
    }
    pub(super) fn new(record: &Deployment, address: SocketAddr) -> Result<Self> {
        let base = Self::base(record, address)?;
        let domain = base
            .domain()
            .context("header processor requires DNS identity")?;
        let roots = reqwest::Certificate::from_pem_bundle(record.ca_pem.as_bytes())
            .context("invalid header processor trust root")?;
        ensure!(!roots.is_empty(), "missing header processor trust root");
        let client = reqwest::Client::builder()
            .https_only(true)
            .http1_only()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .tls_certs_only(roots)
            .resolve(domain, address)
            .no_gzip()
            .no_deflate()
            .no_brotli()
            .no_zstd()
            .pool_max_idle_per_host(8)
            .pool_idle_timeout(Duration::from_secs(45))
            .connect_timeout(Duration::from_secs(2))
            .build()
            .context("header client construction failed")?;
        Ok(Self {
            client,
            base,
        })
    }

    async fn post<R: DeserializeOwned>(
        &self,
        path: &'static str,
        body: Vec<u8>,
        timeout: Duration,
        limit: usize,
    ) -> Result<R, Fault> {
        let url = self.base.join(path).map_err(|_| Fault::Unavailable)?;
        let failure = |error: reqwest::Error| {
            if error.is_timeout() {
                Fault::Timeout
            } else {
                Fault::Transport
            }
        };
        let mut response = self
            .client
            .post(url)
            .timeout(timeout)
            .header("content-type", "application/json")
            .header("accept", "application/json")
            .body(body)
            .send()
            .await
            .map_err(failure)?;
        let content = response.headers().get_all("content-type");
        if response.status() != reqwest::StatusCode::OK
            || content.iter().count() != 1
            || !content
                .iter()
                .next()
                .and_then(|s| s.to_str().ok())
                .is_some_and(|s| {
                    let mut parts = s.split(';');
                    parts
                        .next()
                        .is_some_and(|t| t.trim().eq_ignore_ascii_case("application/json"))
                        && parts
                            .next()
                            .is_none_or(|t| t.trim().eq_ignore_ascii_case("charset=utf-8"))
                        && parts.next().is_none()
                })
            || response.headers().contains_key("content-encoding")
            || response.content_length().is_some_and(|n| n > limit as u64)
        {
            return Err(Fault::InvalidReply);
        }
        let mut bytes = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(failure)? {
            if chunk.len() > limit - bytes.len() {
                return Err(Fault::InvalidReply);
            }
            bytes.extend_from_slice(&chunk);
        }
        // Serde 还接受按字段次序排列的元组。先限制对象形状，再对原始字节做强类型解码以拒绝重复键。
        let shape = serde_json::from_slice::<Value>(&bytes).map_err(|_| Fault::InvalidReply)?;
        if !shape.is_object() || !valid_shape(&shape) {
            return Err(Fault::InvalidReply);
        }
        serde_json::from_slice(&bytes).map_err(|_| Fault::InvalidReply)
    }

    pub(super) async fn describe(
        &self,
        request: v1::DescribeRequest,
    ) -> Result<v1::HeaderDescription> {
        let body = serde_json::to_vec(
            &json!({"plugin":request.plugin,"required_features":request.required_features}),
        )?;
        let reply: Description = self
            .post("describe", body, Duration::from_secs(2), 65536)
            .await
            .map_err(|_| anyhow::anyhow!("HTTP header negotiation failed"))?;
        Ok(v1::HeaderDescription {
            plugin: reply.plugin,
            release: reply.release,
            features: reply.features,
            entries: reply.entries.into_iter().map(Entry::into_wire).collect(),
        })
    }

    pub(super) async fn invoke(
        &self,
        request: &v1::HeaderInvocation,
        input: usize,
        output: usize,
        event: &super::super::trace::Span,
    ) -> Result<v1::HeaderReply, Fault> {
        let body = encode(request)?;
        if body.len() > input {
            return Err(Fault::Capacity);
        }
        event.dispatched();
        let reply: Reply = self
            .post(
                "invoke",
                body,
                Duration::from_millis(request.remaining_ms.into()),
                output,
            )
            .await?;
        Ok(reply.into_wire())
    }
}

fn valid_shape(value: &Value) -> bool {
    match value {
        Value::Object(map) => map.iter().all(|(name, v)| match name.as_str() {
            "entries" | "inputs" | "outputs" | "replace" => v
                .as_array()
                .is_some_and(|a| a.iter().all(|i| i.is_object() && valid_shape(i))),
            "features" | "read_headers" | "replace_headers" | "target_fields" | "values" => {
                v.as_array().is_some_and(|a| a.iter().all(Value::is_string))
            }
            "slot" | "result" | "patch" | "failure" | "proceed" => v.is_object() && valid_shape(v),
            _ => v.is_string() || v.is_number() || v.is_boolean(),
        }),
        _ => false,
    }
}

fn group(fields: &[v1::HeaderValues]) -> Result<Vec<Value>, Fault> {
    fields
        .iter()
        .map(|field| {
            let values = field
                .values
                .iter()
                .map(|s| std::str::from_utf8(s).map_err(|_| Fault::InvalidReply))
                .collect::<Result<Vec<_>, _>>()?;
            Ok(json!({"name":field.name,"values":values}))
        })
        .collect()
}

pub(super) fn encode(request: &v1::HeaderInvocation) -> Result<Vec<u8>, Fault> {
    use v1::header_invocation::View;
    let inputs=request.inputs.iter().map(|p|{
        let slot=p.slot.as_ref().ok_or(Fault::InvalidReply)?;
        Ok(json!({"slot":{"name":slot.name,"contract":slot.contract},"text":p.text.as_ref().ok_or(Fault::InvalidReply)?}))
    }).collect::<Result<Vec<_>,_>>()?;
    let config: Value =
        serde_json::from_slice(&request.config_json).map_err(|_| Fault::InvalidReply)?;
    let mut body = json!({
        "call_id":request.call_id,"request_id":request.request_id,"generation":request.generation.to_string(),
        "binding":request.binding,"plugin":request.plugin,"entry":request.entry,"remaining_ms":request.remaining_ms,
        "config":config,"inputs":inputs
    });
    if let Some(t) = &request.target {
        let mut target = json!({});
        for (key, val) in [
            ("workspace", &t.workspace),
            ("proxy", &t.proxy),
            ("route", &t.route),
            ("method", &t.method),
        ] {
            if !val.is_empty() {
                target[key] = json!(val);
            }
        }
        body["target"] = target;
    }
    match request.view.as_ref().ok_or(Fault::InvalidReply)? {
        View::Request(v) => body["request"] = json!({"fields":group(&v.fields)?}),
        View::Response(v) => {
            body["response"] = json!({"fields":group(&v.fields)?});
            if let Some(status) = v.status {
                body["response"]["status"] = json!(status);
            }
        }
    }
    serde_json::to_vec(&body).map_err(|_| Fault::InvalidReply)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Description {
    plugin: String,
    release: String,
    features: Vec<String>,
    entries: Vec<Entry>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    name: String,
    phase: Side,
    max_input_bytes: u32,
    max_output_bytes: u32,
    inputs: Vec<Slot>,
    outputs: Vec<Slot>,
    read_headers: Vec<String>,
    replace_headers: Vec<String>,
    read_status: bool,
    target_fields: Vec<String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Slot {
    name: String,
    contract: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Property {
    slot: Slot,
    text: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Group {
    name: String,
    values: Vec<String>,
}
#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Side {
    RequestHeaders,
    ResponseHeaders,
}
#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Code {
    Unavailable,
    InvalidReply,
    Capacity,
}
#[derive(Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
enum Verdict {
    Proceed {},
    Patch {
        replace: Vec<Group>,
    },
    Failure {
        code: Code,
    },
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Reply {
    call_id: String,
    generation: String,
    phase: Side,
    result: Verdict,
    outputs: Vec<Property>,
}

impl Side {
    fn phase(self) -> i32 {
        (match self {
            Self::RequestHeaders => Phase::RequestHeaders,
            Self::ResponseHeaders => Phase::ResponseHeaders,
        }) as i32
    }
}
impl Slot {
    fn into_wire(self) -> v1::PropertySlot {
        v1::PropertySlot {
            name: self.name,
            contract: self.contract,
        }
    }
}
impl Entry {
    fn into_wire(self) -> v1::HeaderEntry {
        v1::HeaderEntry {
            name: self.name,
            phase: self.phase.phase(),
            max_input_bytes: self.max_input_bytes,
            max_output_bytes: self.max_output_bytes,
            inputs: self.inputs.into_iter().map(Slot::into_wire).collect(),
            outputs: self.outputs.into_iter().map(Slot::into_wire).collect(),
            read_headers: self.read_headers,
            replace_headers: self.replace_headers,
            read_status: self.read_status,
            target_fields: self.target_fields,
        }
    }
}
impl Reply {
    fn into_wire(self) -> v1::HeaderReply {
        use v1::header_reply::Result as Outcome;
        let result = match self.result {
            Verdict::Proceed {} => Outcome::Proceed(v1::Empty {}),
            Verdict::Patch {
                replace,
            } => Outcome::Patch(v1::HeaderPatch {
                replace: replace
                    .into_iter()
                    .map(|g| v1::HeaderValues {
                        name: g.name,
                        values: g.values.into_iter().map(String::into_bytes).collect(),
                    })
                    .collect(),
            }),
            Verdict::Failure {
                code,
            } => Outcome::Failure(v1::Failure {
                code: match code {
                    Code::Unavailable => v1::failure::Code::Unavailable,
                    Code::InvalidReply => v1::failure::Code::InvalidReply,
                    Code::Capacity => v1::failure::Code::Capacity,
                } as i32,
            }),
        };
        let generation = self
            .generation
            .parse::<u64>()
            .ok()
            .filter(|v| v.to_string() == self.generation)
            .unwrap_or_default();
        v1::HeaderReply {
            call_id: self.call_id,
            generation,
            phase: self.phase.phase(),
            result: Some(result),
            outputs: self
                .outputs
                .into_iter()
                .map(|p| v1::TextProperty {
                    slot: Some(p.slot.into_wire()),
                    text: Some(p.text),
                })
                .collect(),
        }
    }
}

pub(super) fn simulated_reply_len(reply: &v1::HeaderReply) -> Result<usize, Fault> {
    use v1::header_reply::Result as Outcome;
    let phase = match reply.phase() {
        Phase::RequestHeaders => "request_headers",
        Phase::ResponseHeaders => "response_headers",
        _ => return Err(Fault::InvalidReply),
    };
    let result = match reply.result.as_ref().ok_or(Fault::InvalidReply)? {
        Outcome::Proceed(_) => json!({"proceed":{}}),
        Outcome::Patch(p) => json!({"patch":{"replace":group(&p.replace)?}}),
        Outcome::Failure(_) => return Err(Fault::InvalidReply),
    };
    let outputs=reply.outputs.iter().map(|p|{
        let slot=p.slot.as_ref().ok_or(Fault::InvalidReply)?;
        Ok(json!({"slot":{"name":slot.name,"contract":slot.contract},"text":p.text.as_ref().ok_or(Fault::InvalidReply)?}))
    }).collect::<Result<Vec<_>,_>>()?;
    let value = json!({"call_id":reply.call_id,"generation":reply.generation.to_string(),"phase":phase,"result":result,"outputs":outputs});
    Ok(serde_json::to_vec(&value)
        .map_err(|_| Fault::InvalidReply)?
        .len())
}
