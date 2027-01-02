//! 业务包可申请的入口、字段和运行方式。任何部署授权都由网关另行提供。

use crate::{identifier, schema};
use anyhow::{bail, ensure, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

/// 受管 HTTPS JSON 一元裁决协议。
pub const HTTPS_DECISION_PROTOCOL: &str = "naway.processor/v1";
/// 只通过线性内存交换投影和动作的核心 Wasm 合同。
pub const WASM_HEADERS_PROTOCOL: &str = "naway.wasm/v1";
/// 允许向宿主提交本入口授权诊断的核心 Wasm 合同。
pub const WASM_DIAGNOSTICS_PROTOCOL: &str = "naway.wasm/v2";
/// 两种核心 Wasm 合同共用的普通 HTTP 阶段。
pub const WASM_HTTP_PHASES: &[&str] = &[
    "request_headers",
    "request_body",
    "request_body_stream",
    "request_trailers",
    "response_headers",
    "response_body",
    "response_body_stream",
    "response_trailers",
];

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    #[serde(rename = "apiVersion")]
    pub api_version: String,
    pub kind: String,
    pub metadata: Metadata,
    pub runtime: Runtime,
    pub hooks: Vec<Hook>,
    #[serde(default)]
    pub config_schema: Option<String>,
    #[serde(default = "empty_object")]
    pub config_defaults: Value,
    #[serde(default)]
    pub overridable_paths: Vec<String>,
    #[serde(default)]
    pub contracts: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    pub diagnostics: BTreeMap<String, Diagnostic>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Metadata {
    pub name: String,
    pub version: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Runtime {
    Lua {
        protocol: String,
        #[serde(
            default,
            deserialize_with = "present",
            skip_serializing_if = "Option::is_none"
        )]
        file: Option<String>,
        #[serde(
            default,
            deserialize_with = "present",
            skip_serializing_if = "Option::is_none"
        )]
        entries: Option<Vec<LuaEntry>>,
    },
    Wasm {
        protocol: String,
        file: String,
    },
    Grpc {
        protocol: String,
        release: String,
    },
    Http {
        protocol: String,
        release: String,
    },
    Native {
        abi: String,
        requires: Vec<String>,
        protocol: String,
        release: String,
        targets: Vec<NativeTarget>,
    },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LuaEntry {
    pub entry: String,
    pub file: String,
}

fn present<'de, T: Deserialize<'de>, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(deserializer).map(Some)
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeTarget {
    pub target: String,
    pub file: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Diagnostic {
    pub level: String,
    pub message: String,
    #[serde(default)]
    pub fields: BTreeMap<String, Value>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Hook {
    pub phase: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rate: Option<RateContract>,
    pub entry: String,
    pub protocols: Vec<String>,
    pub requires: Vec<String>,
    pub effects: Vec<String>,
    #[serde(default)]
    pub reads: Reads,
    #[serde(default)]
    pub writes: Writes,
    #[serde(default)]
    pub proposes: Option<Proposal>,
    #[serde(default)]
    pub reason_codes: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cache_partitions: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ws_protocols: Vec<String>,
    #[serde(default)]
    pub inputs: BTreeMap<String, String>,
    #[serde(default)]
    pub outputs: BTreeMap<String, String>,
}

pub const RATE_PROTOCOL: &str = "naway.sentinel.v1.RatePolicy";
pub const RATE_FEATURES: [&str; 3] = [
    "rate.transition.v1",
    "rate.validity.v1",
    "rate.config_check.v1",
];

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RateContract {
    pub mode: String,
    pub state_format: String,
    pub max_state_bytes: usize,
    pub features: Vec<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Reads {
    #[serde(default)]
    pub headers: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub trailers: Vec<String>,
    #[serde(default)]
    pub target: Vec<String>,
    #[serde(default)]
    pub config: Option<Projection>,
    #[serde(default)]
    pub principal: Option<Projection>,
    /// 只描述一个逻辑输入。认证可触发受管查询，授权只能消费当前请求中已确认的主体投影。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lookup: Option<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Writes {
    #[serde(default)]
    pub headers: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub trailers: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Proposal {
    pub data: Projection,
    pub schema: Value,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Projection {
    pub mode: String,
    #[serde(default)]
    pub paths: Vec<String>,
    #[serde(default)]
    pub subtrees: Vec<String>,
}

/// 业务作用：无参数的入口仅获得空对象，避免将缺省值解释为整份配置。
///
/// 参数说明: 无。
///
/// 返回：不包含任何字段的对象。
pub fn empty_object() -> Value {
    Value::Object(Default::default())
}

/// 业务作用：对跨发布方与宿主的集合执行同一数量和唯一性检查。
///
/// 参数说明:
/// - `values`：声明的能力、标识或可见字段。
/// - `max`：该集合允许的最大元素数。
///
/// 返回：未超出容量且不存在重复值时成功。
pub fn unique(values: &[String], max: usize) -> Result<()> {
    ensure!(
        values.len() <= max && values.iter().collect::<BTreeSet<_>>().len() == values.len(),
        "duplicate or excessive declarations (max {max})"
    );
    Ok(())
}

impl Runtime {
    pub fn remote_headers(&self) -> bool {
        matches!(self,Self::Http{protocol,..} if protocol=="naway.headers/v1")
            || matches!(self, Self::Grpc {protocol,..} if protocol=="naway.extensions.v1.HeaderProcessor")
    }

    /// 业务作用：识别签名清单明确请求的 HTTPS 裁决合同。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：只有精确协议与 HTTP 运行方式同时匹配时为真。
    pub fn https_decision(&self) -> bool {
        matches!(self, Self::Http {protocol, ..} if protocol == HTTPS_DECISION_PROTOCOL)
    }
}

impl Manifest {
    /// 业务作用：从签名清单生成精确的逻辑版本名，供安装锁与部署描述共同核对。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：包含包名和精确版本的标识。
    pub fn plugin(&self) -> String {
        format!("{}@{}", self.metadata.name, self.metadata.version)
    }

    /// 业务作用：列举清单声明的最小分发集合，禁止把业务仓库的其他文件一并发布。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：校验过的逻辑文件名与角色；重名、错误平台或未支持的运行协议都会失败。
    pub fn files(&self) -> Result<BTreeMap<String, String>> {
        ensure!(
            self.api_version == "naway.extensions/v1" && self.kind == "Plugin",
            "unknown plugin manifest"
        );
        identifier(&self.metadata.name)?;
        ensure!(self.metadata.version.len() <= 64, "version too long");
        semver::Version::parse(&self.metadata.version)
            .context("plugin requires an exact semantic version")?;
        let mut files = BTreeMap::new();
        let mut add = |path: &str, role: &str| -> Result<()> {
            ensure!(
                path.len() <= 256 && path.split('/').count() <= 8,
                "invalid package path"
            );
            for segment in path.split('/') {
                identifier(segment)?;
            }
            ensure!(
                files.insert(path.to_owned(), role.to_owned()).is_none(),
                "duplicate package path"
            );
            Ok(())
        };
        add("plugin.yaml", "manifest")?;
        if let Some(path) = &self.config_schema {
            add(path, "schema")?;
        }
        ensure!(
            (1..=32).contains(&self.hooks.len()),
            "requires 1..=32 hooks"
        );
        let mut entries = BTreeSet::new();
        for hook in &self.hooks {
            identifier(&hook.entry)?;
            ensure!(entries.insert(&hook.entry), "duplicate plugin entry");
            hook.validate(self)
                .with_context(|| format!("entry {}", hook.entry))?;
        }
        match &self.runtime {
            Runtime::Lua {
                protocol,
                file,
                entries: sources,
            } => match (protocol.as_str(), file, sources) {
                ("naway.lua/v1", Some(file), None) => {
                    ensure!(
                        self.hooks.len() == 1 && file.ends_with(".lua"),
                        "Lua v1 requires one function"
                    );
                    add(file, "lua")?;
                }
                ("naway.lua/v2", None, Some(sources)) => {
                    ensure!(
                        sources.len() == self.hooks.len()
                            && self.hooks.iter().all(|hook| matches!(
                                hook.phase.as_str(),
                                "request_headers" | "response_headers"
                            )),
                        "Lua v2 requires one source per ordinary header entry"
                    );
                    // 标识和路径均为 ASCII。在大小写不敏感的文件系统上也必须一一对应。
                    let mut names = BTreeSet::new();
                    let mut paths = BTreeSet::from(["plugin.yaml".to_owned()]);
                    if let Some(schema) = &self.config_schema {
                        paths.insert(schema.to_ascii_lowercase());
                    }
                    for source in sources {
                        ensure!(
                            entries.remove(&source.entry)
                                && names.insert(source.entry.to_ascii_lowercase()),
                            "missing, duplicate or unknown Lua entry"
                        );
                        ensure!(
                            source.file.ends_with(".lua")
                                && paths.insert(source.file.to_ascii_lowercase()),
                            "invalid or duplicate Lua source path"
                        );
                        add(&source.file, "lua")?;
                    }
                    for path in &paths {
                        ensure!(
                            path.match_indices('/')
                                .all(|(n, _)| !paths.contains(&path[..n])),
                            "file cannot be a package directory"
                        );
                    }
                }
                _ => bail!("invalid Lua protocol or source mapping"),
            },
            Runtime::Wasm {
                protocol,
                file,
            } => {
                ensure!(
                    matches!(
                        protocol.as_str(),
                        WASM_HEADERS_PROTOCOL | WASM_DIAGNOSTICS_PROTOCOL
                    ) && self.hooks.len() == 1
                        && file.ends_with(".wasm"),
                    "Wasm requires one ordinary HTTP entry and one core module"
                );
                add(file, "wasm")?;
            }
            Runtime::Grpc {
                protocol,
                release,
            } => {
                identifier(release)?;
                ensure!(
                    matches!(
                        protocol.as_str(),
                        "naway.extensions.v1.Processor"
                            | "naway.extensions.v1.HeaderProcessor"
                            | RATE_PROTOCOL
                    ),
                    "unsupported gRPC contract"
                );
            }
            Runtime::Http {
                protocol,
                release,
            } => {
                identifier(release)?;
                ensure!(
                    matches!(
                        protocol.as_str(),
                        "naway.headers/v1" | HTTPS_DECISION_PROTOCOL
                    ),
                    "unsupported HTTP contract"
                );
            }
            Runtime::Native {
                abi,
                requires,
                protocol,
                release,
                targets,
            } => {
                identifier(release)?;
                ensure!(
                    matches!(abi.as_str(), "naway.native/v1" | "naway.native/v2")
                        && requires == &["native.execute"]
                        && protocol == "naway.extensions.v1.Processor",
                    "unsupported native contract"
                );
                let mut platforms = BTreeSet::new();
                ensure!(
                    (1..=16).contains(&targets.len()),
                    "invalid native target count"
                );
                for target in targets {
                    identifier(&target.target)?;
                    ensure!(platforms.insert(&target.target), "duplicate native target");
                    let ext = if target.target.ends_with("-apple-darwin") {
                        ".dylib"
                    } else if target.target.ends_with("-pc-windows-msvc") {
                        ".dll"
                    } else if target.target.ends_with("-linux-gnu")
                        || target.target.ends_with("-linux-musl")
                    {
                        ".so"
                    } else {
                        bail!("unknown native target");
                    };
                    ensure!(
                        target.file.ends_with(ext),
                        "target and library extension disagree"
                    );
                    add(&target.file, &target.target)?;
                }
            }
        }
        Ok(files)
    }
}

impl Hook {
    /// 业务作用：检查入口的读写意图、交付协议与声明能力是否相符，防止未协商阶段被当作普通回调。
    ///
    /// 参数说明:
    /// - `package`：提供运行方式、诊断模板和文本契约的包清单。
    ///
    /// 返回：入口可由对应协议表达时成功；字段、阶段或权限缺失则拒绝登记。
    fn validate(&self, package: &Manifest) -> Result<()> {
        let phase = self.phase.as_str();
        let stage = crate::stages::find(phase).context("unknown plugin phase")?;
        match stage.support {
            crate::stages::Support::Planned => anyhow::bail!("phase {phase} has no executor"),
            crate::stages::Support::Builtin => {
                anyhow::bail!("phase {phase} requires an issuer builtin")
            }
            crate::stages::Support::IncludedIn(parent) => {
                anyhow::bail!("phase {phase} is an action of stage {parent}")
            }
            _ => {}
        }
        let event = matches!(
            phase,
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
        let udp = matches!(
            phase,
            "udp_session_open" | "udp_datagram" | "udp_session_close"
        );
        let edge = matches!(phase, "edge_subscribe" | "edge_publish" | "edge_push");
        let sse = matches!(phase, "sse_event" | "stream_end");
        let websocket = matches!(
            phase,
            "ws_upgrade" | "ws_message_in" | "ws_message_out" | "ws_close"
        );
        let grpc = matches!(
            phase,
            "grpc_start" | "grpc_message_in" | "grpc_message_out" | "grpc_end"
        );
        let headers = matches!(phase, "request_headers" | "response_headers");
        let before_attempt = phase == "before_attempt";
        let lookup = phase == "cache_lookup";
        let trailers = matches!(phase, "request_trailers" | "response_trailers");
        let body = matches!(
            phase,
            "request_body" | "response_body" | "request_body_stream" | "response_body_stream"
        );
        let decision = matches!(
            phase,
            "authenticate" | "authorize" | "admit" | "sign_attempt"
        );
        let compatible = match &package.runtime {
            Runtime::Lua {
                ..
            } => {
                headers
                    || grpc
                    || event
                    || udp
                    || edge
                    || sse
                    || websocket
                    || before_attempt
                    || trailers
                    || lookup
                    || phase == "cache_store"
                    || phase == "handle"
                    || phase == "select_upstream"
                    || body
                    || matches!(
                        phase,
                        "prepare"
                            | "activate"
                            | "drain"
                            | "dispose"
                            | "route_matched"
                            | "complete"
                            | "attempt_result"
                            | "retry_decide"
                            | "on_error"
                    )
            }
            Runtime::Wasm {
                protocol,
                ..
            } => {
                WASM_HTTP_PHASES.contains(&phase)
                    && (protocol == WASM_DIAGNOSTICS_PROTOCOL)
                        == self
                            .requires
                            .iter()
                            .any(|capability| capability == "log.emit")
                    && !self.requires.iter().any(|capability| {
                        matches!(capability.as_str(), "principal.read" | "principal.export")
                    })
            }
            Runtime::Http {
                protocol,
                ..
            } if protocol == HTTPS_DECISION_PROTOCOL => {
                matches!(
                    phase,
                    "authenticate" | "authorize" | "admit" | "sign_attempt"
                ) && !self.requires.iter().any(|name| name == "log.emit")
            }
            Runtime::Http {
                ..
            } => headers,
            Runtime::Grpc {
                protocol,
                ..
            } if protocol.ends_with(".HeaderProcessor") => headers,
            Runtime::Grpc {
                protocol,
                ..
            } if protocol == RATE_PROTOCOL => phase == "rate_limit",
            Runtime::Grpc {
                ..
            } => decision,
            Runtime::Native {
                ..
            } => phase == "authorize",
        };
        ensure!(
            compatible
                && self.protocols
                    == [if grpc {
                        "grpc"
                    } else if matches!(phase, "discover" | "validate_config") {
                        "control"
                    } else if matches!(phase, "ingress" | "before_route" | "select_route") {
                        "http"
                    } else if matches!(phase, "tls_client_hello" | "tls_established") {
                        "tls"
                    } else if matches!(phase, "connection_open" | "connection_close")
                        && self.protocols == ["quic"]
                    {
                        "quic"
                    } else if event {
                        "tcp"
                    } else if udp {
                        "udp"
                    } else if edge {
                        "grpc_edge"
                    } else if sse {
                        "sse"
                    } else if websocket {
                        "websocket"
                    } else {
                        "http"
                    }],
            "phase and runtime disagree"
        );
        ensure!(
            (phase == "rate_limit") == self.rate.is_some(),
            "rate contract phase mismatch"
        );
        if let Some(rate) = &self.rate {
            identifier(&rate.state_format)?;
            let required = [
                "config.read",
                "rate.config.check",
                "rate.decide",
                "rate.state.propose",
            ];
            ensure!(
                package.hooks.len() == 1
                    && package.diagnostics.is_empty()
                    && rate.mode == "managed"
                    && (1..=65536).contains(&rate.max_state_bytes)
                    && rate.features.len() == RATE_FEATURES.len()
                    && RATE_FEATURES
                        .iter()
                        .all(|name| rate.features.iter().any(|f| f == name))
                    && self.effects == ["read_only"]
                    && self.requires.len() == required.len()
                    && required
                        .iter()
                        .all(|name| self.requires.iter().any(|c| c == name))
                    && self.reads.config.is_some()
                    && self.reads.target.is_empty()
                    && self.reads.principal.is_none()
                    && self.reads.headers.is_empty()
                    && self.writes.headers.is_empty()
                    && self.inputs.is_empty()
                    && self.outputs.is_empty()
                    && self.reason_codes.is_empty(),
                "invalid managed rate contract"
            );
        }
        if package.runtime.remote_headers() {
            ensure!(
                !self.requires.iter().any(|name| name == "log.emit"),
                "headers.text.v1 does not carry diagnostics"
            );
        }
        unique(&self.requires, 32)?;
        unique(&self.effects, 8)?;
        unique(&self.reason_codes, 64)?;
        unique(&self.cache_partitions, 32)?;
        unique(&self.ws_protocols, 16)?;
        ensure!(
            (phase == "ws_upgrade") != self.ws_protocols.is_empty(),
            "missing or misplaced WebSocket subprotocols"
        );
        ensure!(
            lookup || self.cache_partitions.is_empty(),
            "cache partitions require cache_lookup"
        );
        for item in self
            .requires
            .iter()
            .chain(&self.effects)
            .chain(&self.reason_codes)
            .chain(&self.cache_partitions)
            .chain(&self.ws_protocols)
        {
            identifier(item)?;
        }
        ensure!(!self.effects.is_empty(), "effects must be explicit");
        let has = |cap: &str| self.requires.iter().any(|item| item == cap);
        ensure!(
            u8::from(has("redis.lookup"))
                + u8::from(has("service.call"))
                + u8::from(has("lookup.consume"))
                == u8::from(self.reads.lookup.is_some()),
            "lookup capability and input disagree"
        );
        ensure!(
            has("principal.export")
                == (phase == "request_headers" && self.reads.principal.is_some()),
            "principal export must be explicit"
        );
        ensure!(
            (!has("redis.lookup.resume") || has("redis.lookup"))
                && (!has("service.call.resume") || has("service.call"))
                && (!has("service.choose") || has("service.call.resume")),
            "resumable lookup requires the matching managed lookup capability"
        );
        if let Some(alias) = &self.reads.lookup {
            identifier(alias)?;
            let grpc = matches!(&package.runtime, Runtime::Grpc { .. });
            let https = package.runtime.https_decision();
            let fixed_https = https && !has("redis.lookup.resume") && !has("service.call.resume");
            let consumer =
                phase == "authorize" && has("lookup.consume") && self.reads.principal.is_some();
            // 固定读取使用一次裁决。恢复和分阶段选址需要保持原调用，必须由支持流式关联的执行器处理。
            ensure!(
                !has("credential.bearer.read")
                    && (((grpc || fixed_https)
                        && phase == "authenticate"
                        && !has("lookup.consume"))
                        || (consumer && (grpc || https))),
                "managed lookup requires a dedicated authentication input or authorized consumer"
            );
        }
        ensure!(
            has("config.read") == self.reads.config.is_some(),
            "config projection and capability disagree"
        );
        ensure!(
            has("principal.read") == self.reads.principal.is_some(),
            "principal projection and capability disagree"
        );
        ensure!(
            has("request.target.read") != self.reads.target.is_empty(),
            "target projection and capability disagree"
        );
        unique(&self.reads.target, 6)?;
        for key in &self.reads.target {
            ensure!(
                matches!(
                    key.as_str(),
                    "workspace" | "proxy" | "route" | "service" | "method" | "matched_path"
                ),
                "unknown target field"
            );
        }
        if let Some(projection) = &self.reads.principal {
            projection.validate()?;
        }
        ensure!(
            !matches!(
                phase,
                "prepare"
                    | "activate"
                    | "drain"
                    | "dispose"
                    | "route_matched"
                    | "complete"
                    | "attempt_result"
                    | "retry_decide"
                    | "on_error"
            ) || (self.reads.principal.is_none() && self.effects == ["read_only"]),
            "preparation, route match, result and error hooks must be read only"
        );
        if let Some(projection) = &self.reads.config {
            projection.validate()?;
        }
        if let Some(proposal) = &self.proposes {
            ensure!(
                phase == "authenticate" && has("principal.propose"),
                "principal proposal requires authentication"
            );
            proposal.data.validate()?;
            schema::check(&proposal.schema)?;
            schema::check_projection(&proposal.schema, &proposal.data)?;
        }
        ensure!(
            phase != "authenticate" || self.proposes.is_some(),
            "authentication requires a principal schema"
        );
        ensure!(
            !has("log.emit") || !package.diagnostics.is_empty(),
            "log.emit requires templates"
        );
        ensure!(
            !has("log.emit")
                || !matches!(&package.runtime, Runtime::Native{abi,..} if abi.ends_with("/v1")),
            "native diagnostic operation requires a compatible ABI"
        );
        if trailers {
            let direction = if phase == "request_trailers" {
                "request"
            } else {
                "response"
            };
            for (names, action) in [
                (&self.reads.trailers, "read"),
                (&self.writes.trailers, "write"),
            ] {
                unique(names, 32)?;
                ensure!(
                    has(&format!("{direction}.trailer.{action}")) != names.is_empty(),
                    "trailer capability and fields disagree"
                );
                for name in names {
                    ensure!(
                        crate::headers::trailer_field(name),
                        "unsupported trailer name"
                    );
                }
            }
        } else {
            // 普通头的授权不能带到尾部提交点。
            ensure!(
                self.reads.trailers.is_empty() && self.writes.trailers.is_empty(),
                "trailer fields require a trailer phase"
            );
        }
        if headers || before_attempt || lookup || phase == "ingress" {
            let prefix =
                if phase == "request_headers" || before_attempt || lookup || phase == "ingress" {
                    "request"
                } else {
                    "response"
                };
            if self.reads.principal.is_some() {
                ensure!(
                    phase == "request_headers"
                        && matches!(package.runtime, Runtime::Lua { .. })
                        && has("principal.export")
                        && self.writes.headers.len() == 1
                        && self.reads.headers.is_empty()
                        && self.inputs.is_empty()
                        && self.outputs.is_empty()
                        && !has("log.emit"),
                    "principal header export requires a dedicated Lua request entry"
                );
            }
            for (names, action) in [
                (&self.reads.headers, "read"),
                (&self.writes.headers, "write"),
            ] {
                unique(names, 32)?;
                ensure!(
                    has(&format!("{prefix}.header.{action}")) != names.is_empty(),
                    "header capability and fields disagree"
                );
                for name in names {
                    ensure!(
                        !name.is_empty()
                            && name.len() <= 128
                            && name
                                .bytes()
                                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-'),
                        "invalid header name"
                    );
                }
            }
            for slots in [&self.inputs, &self.outputs] {
                ensure!(slots.len() <= 16, "too many property slots");
                for (name, contract) in slots {
                    identifier(name)?;
                    ensure!(
                        package.contracts.contains_key(contract),
                        "undeclared property contract"
                    );
                }
            }
        } else {
            ensure!(
                self.inputs.is_empty()
                    && self.outputs.is_empty()
                    && self.reads.headers.is_empty()
                    && self.writes.headers.is_empty(),
                "unsupported processor fields"
            );
        }
        Ok(())
    }
}

impl Projection {
    /// 业务作用：核对入口请求的只读视图，禁止将路径遗漏解释为开放全部字段。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：完整投影或互不重叠的规范路径集合有效。
    pub fn validate(&self) -> Result<()> {
        match self.mode.as_str() {
            "full" if self.paths.is_empty() && self.subtrees.is_empty() => Ok(()),
            "paths" if !self.paths.is_empty() || !self.subtrees.is_empty() => {
                let mut selectors = self.paths.clone();
                selectors.extend_from_slice(&self.subtrees);
                schema::non_overlapping(&selectors)
            }
            _ => bail!("invalid projection mode or paths"),
        }
    }
}
