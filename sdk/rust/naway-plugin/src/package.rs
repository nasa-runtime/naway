//! 对有界文件集合使用确定的索引签名。受信公钥和命名空间由安装方提供。

use crate::{document, identifier, schema, Manifest, Runtime};
use anyhow::{ensure, Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

/// 单个签名包原文上限，包含 Base64 包装、签名和内容索引。
pub const MAX_PACKAGE: usize = 32 * 1024 * 1024;
const MAX_FILES: usize = 32 + 2; // 每入口一份脚本，另有清单与可选参数合同。
pub const MAX_CONTENT: usize = 24 * 1024 * 1024 - 128 * 1024;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    index: Index,
    signature: String,
    files: BTreeMap<String, String>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Index {
    format: String,
    namespace: String,
    plugin: String,
    files: BTreeMap<String, FileLock>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileLock {
    role: String,
    size: usize,
    digest: String,
}

pub struct Package {
    pub namespace: String,
    pub manifest: Manifest,
    pub schema: Value,
    pub artifact: String,
    files: BTreeMap<String, Vec<u8>>,
}

/// 业务作用：按单个文件的原始字节计算内容标识，不受来源路径和时间戳影响。
///
/// 参数说明:
/// - `bytes`：待锁定的索引或文件正文。
///
/// 返回：带算法标识的小写十六进制摘要。
pub fn digest(bytes: &[u8]) -> String {
    format!("sha256:{:x}", Sha256::digest(bytes))
}

/// 业务作用：从安装方指定的信任根解析公钥，不接受包自行声明的签名身份。
///
/// 参数说明:
/// - `text`：管理员登记的标准 Base64 公钥。
///
/// 返回：有效的 Ed25519 验签公钥；错误编码或长度会阻断安装。
pub fn public_key(text: &str) -> Result<VerifyingKey> {
    let raw: [u8; 32] = STANDARD
        .decode(text)?
        .try_into()
        .map_err(|_| anyhow::anyhow!("invalid public key length"))?;
    let key = VerifyingKey::from_bytes(&raw)?;
    ensure!(!key.is_weak(), "invalid publisher key");
    Ok(key)
}

impl Package {
    /// 使用签名清单的入口名解析源码。即使只启用一个入口也不退回第一份脚本。
    pub fn lua_source(&self, entry: &str) -> Result<&[u8]> {
        let path = match &self.manifest.runtime {
            Runtime::Lua {
                file: Some(file),
                entries: None,
                ..
            } if self.manifest.hooks.len() == 1 && self.manifest.hooks[0].entry == entry => {
                file.as_str()
            }
            Runtime::Lua {
                file: None,
                entries: Some(entries),
                ..
            } => entries
                .iter()
                .find(|row| row.entry == entry)
                .context("unknown Lua entry")?
                .file
                .as_str(),
            _ => anyhow::bail!("expected a declared Lua entry"),
        };
        self.file(path)
    }

    /// 业务作用：按签名清单固定普通 HTTP 入口对应的唯一 Wasm 模块。
    /// 参数说明:
    /// - `entry`：当前安装已经验证的入口名。
    ///
    /// 返回：受清单保护且具有合法核心模块文件头的原始字节，其他内容不进入执行器。
    pub fn wasm_source(&self, entry: &str) -> Result<&[u8]> {
        let Runtime::Wasm {
            file,
            ..
        } = &self.manifest.runtime
        else {
            anyhow::bail!("expected a declared Wasm entry");
        };
        ensure!(
            self.manifest.hooks.len() == 1 && self.manifest.hooks[0].entry == entry,
            "unknown Wasm entry"
        );
        let module = self.file(file)?;
        ensure!(
            (8..=256 * 1024).contains(&module.len()) && module.starts_with(b"\0asm\x01\0\0\0"),
            "invalid core Wasm module"
        );
        Ok(module)
    }

    /// 业务作用：按清单重新建立内容索引，静态校验参数、入口声明与全部交付文件。
    ///
    /// 参数说明:
    /// - `namespace`：发布身份所属的受控命名空间。
    /// - `files`：发布者实际提供的相对文件名及原始字节。
    ///
    /// 返回：仅完成内容检查的包；从外部接收时须先使用 verify 核对签名。
    pub fn from_files(namespace: &str, files: BTreeMap<String, Vec<u8>>) -> Result<Self> {
        identifier(namespace)?;
        ensure!(
            files.len() <= MAX_FILES && files.values().map(Vec::len).sum::<usize>() <= MAX_CONTENT,
            "plugin contents exceed limit"
        );
        let manifest: Manifest = serde_json::from_value(document(
            files.get("plugin.yaml").context("missing plugin.yaml")?,
        )?)?;
        let roles = manifest.files()?;
        ensure!(
            roles.keys().eq(files.keys()),
            "file set differs from manifest"
        );
        let schema = match &manifest.config_schema {
            Some(path) => {
                let data = &files[path];
                let value = document(data)?;
                // 参数合同要求严格 JSON，另用有界文档解析器排除重复键与超深结构。
                ensure!(
                    serde_json::from_slice::<Value>(data)? == value,
                    "config schema must be unambiguous JSON"
                );
                value
            }
            None => {
                serde_json::json!({"type":"object","properties":{},"additionalProperties":false})
            }
        };
        schema::check(&schema)?;
        schema::validate(&schema, &manifest.config_defaults, true).context("config_defaults")?;
        schema::non_overlapping(&manifest.overridable_paths)?;
        for path in &manifest.overridable_paths {
            schema::at(&schema, path)?;
        }
        for hook in &manifest.hooks {
            if let Some(view) = &hook.reads.config {
                schema::check_projection(&schema, view)?;
            }
            if matches!(
                hook.phase.as_str(),
                "prepare"
                    | "activate"
                    | "drain"
                    | "dispose"
                    | "route_matched"
                    | "request_headers"
                    | "request_body"
                    | "response_body"
                    | "request_body_stream"
                    | "response_body_stream"
                    | "discover"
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
                    | "udp_session_open"
                    | "udp_datagram"
                    | "udp_session_close"
                    | "edge_subscribe"
                    | "edge_publish"
                    | "edge_push"
                    | "sse_event"
                    | "stream_end"
                    | "ws_upgrade"
                    | "ws_message_in"
                    | "ws_message_out"
                    | "ws_close"
                    | "grpc_start"
                    | "grpc_message_in"
                    | "grpc_message_out"
                    | "grpc_end"
                    | "handle"
                    | "select_upstream"
                    | "cache_lookup"
                    | "cache_store"
                    | "request_trailers"
                    | "response_trailers"
                    | "before_attempt"
                    | "attempt_result"
                    | "retry_decide"
                    | "response_headers"
                    | "complete"
                    | "on_error"
            ) {
                let templates = if hook.requires.iter().any(|cap| cap == "log.emit") {
                    manifest.diagnostics.keys().cloned().collect()
                } else {
                    Vec::new()
                };
                crate::headers::Contract::compile(&manifest, hook, &templates)?;
            }
        }
        ensure!(manifest.contracts.len() <= 64, "too many text contracts");
        for (contract, values) in &manifest.contracts {
            let (key, version) = contract
                .rsplit_once('@')
                .context("contract requires a version")?;
            let (group, name) = key
                .split_once('/')
                .context("contract requires a namespace")?;
            identifier(group)?;
            identifier(name)?;
            let major = version.parse::<u32>()?;
            ensure!(
                major > 0 && major.to_string() == version,
                "invalid contract version"
            );
            crate::unique(values, 128)?;
            ensure!(
                !values.is_empty()
                    && values
                        .iter()
                        .all(|v| v.len() <= 1024 && !v.chars().any(char::is_control)),
                "invalid text contract values"
            );
        }
        ensure!(
            manifest.diagnostics.len() <= 64,
            "too many diagnostic templates"
        );
        for (name, descriptor) in &manifest.diagnostics {
            identifier(name)?;
            ensure!(
                matches!(
                    descriptor.level.as_str(),
                    "trace" | "debug" | "info" | "warn" | "error"
                ) && (1..=256).contains(&descriptor.message.len())
                    && printable(&descriptor.message)
                    && descriptor.fields.len() <= 8,
                "invalid diagnostic template"
            );
            for (name, field) in &descriptor.fields {
                identifier(name)?;
                // 生成记录身份和裁决结论是宿主职责，参数名不能仿冒这些结构化字段。
                ensure!(
                    !matches!(
                        name.to_ascii_lowercase().as_str(),
                        "origin"
                            | "target"
                            | "request_id"
                            | "session_id"
                            | "call_id"
                            | "generation"
                            | "position"
                            | "attempt"
                            | "workspace"
                            | "installation"
                            | "binding"
                            | "phase"
                            | "hook"
                            | "plugin"
                            | "artifact"
                            | "version"
                            | "template"
                            | "parameters"
                            | "message"
                            | "event"
                            | "code"
                            | "level"
                            | "timestamp"
                            | "node_id"
                    ),
                    "reserved diagnostic field"
                );
                ensure!(
                    field["type"] == "integer"
                        || field["type"] == "boolean"
                        || (field["type"] == "string"
                            && field["enum"].as_array().is_some_and(|values| {
                                values.iter().all(|value| {
                                    value
                                        .as_str()
                                        .is_some_and(|text| text.len() <= 128 && printable(text))
                                })
                            })),
                    "diagnostic fields require a bounded type"
                );
                schema::check(
                    &serde_json::json!({"type":"object","properties":{(name):field},"additionalProperties":false}),
                )?;
            }
        }
        for (path, role) in &roles {
            if role != "lua" {
                continue;
            }
            let script = &files[path];
            ensure!(
                (1..=256 * 1024).contains(&script.len())
                    && std::str::from_utf8(script).is_ok()
                    && !script.contains(&0),
                "Lua source must be bounded UTF-8 text"
            );
        }
        let mut package = Self {
            namespace: namespace.to_owned(),
            manifest,
            schema,
            artifact: String::new(),
            files,
        };
        if matches!(package.manifest.runtime, Runtime::Wasm { .. }) {
            package.wasm_source(&package.manifest.hooks[0].entry)?;
        }
        package.artifact = digest(&serde_json::to_vec(&package.index()?)?);
        Ok(package)
    }

    /// 业务作用：将文件角色、名称、长度和摘要与逻辑包身份绑定，签名封套不参与自引用。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：按相对路径排序的完整内容索引，文件缺失时拒绝。
    fn index(&self) -> Result<Index> {
        let mut locks = BTreeMap::new();
        for (path, role) in self.manifest.files()? {
            let content = self.files.get(&path).context("missing file")?;
            locks.insert(
                path,
                FileLock {
                    role,
                    size: content.len(),
                    digest: digest(content),
                },
            );
        }
        Ok(Index {
            format: "naway.package/v1".to_owned(),
            namespace: self.namespace.clone(),
            plugin: self.manifest.plugin(),
            files: locks,
        })
    }

    /// 业务作用：向执行器提供与签名一致的只读内存内容，禁止按包内路径再次打开宿主文件。
    ///
    /// 参数说明:
    /// - `path`：已锁定的包内相对文件名。
    ///
    /// 返回：包内原始字节；不存在的文件不会回退到磁盘查找。
    pub fn file(&self, path: &str) -> Result<&[u8]> {
        self.files
            .get(path)
            .map(Vec::as_slice)
            .context("file outside plugin")
    }

    /// 业务作用：为已检查的内容索引生成确定性签名和可移交的单文件制品。
    ///
    /// 参数说明:
    /// - `key`：由发布方独立管理的签名密钥。
    ///
    /// 返回：签名包原文，超出传输预算或内存中内容已变化则拒绝发布。
    #[cfg(feature = "cli")]
    pub fn sign(&self, key: &ed25519_dalek::SigningKey) -> Result<Vec<u8>> {
        use ed25519_dalek::Signer;
        let index = self.index()?;
        let bytes = serde_json::to_vec(&index)?;
        ensure!(digest(&bytes) == self.artifact, "content index changed");
        let envelope = Envelope {
            index,
            signature: STANDARD.encode(key.sign(&bytes).to_bytes()),
            files: self
                .files
                .iter()
                .map(|(path, data)| (path.clone(), STANDARD.encode(data)))
                .collect(),
        };
        let result = serde_json::to_vec(&envelope)?;
        ensure!(result.len() <= MAX_PACKAGE, "package too large");
        Ok(result)
    }

    /// 业务作用：独立复核命名空间与受信签名，逐文件重建索引，拒绝外层替换、歧义编码和未签名附件。
    ///
    /// 参数说明:
    /// - `encoded`：单个包的原始字节。
    /// - `namespace`：安装方允许的发布命名空间。
    /// - `key`：该命名空间已登记的发布方公钥。
    ///
    /// 返回：签名、角色、大小、内容摘要及内部声明一致的包；安装方还须比对安装锁中的精确摘要和版本。
    pub fn verify(encoded: &[u8], namespace: &str, key: &VerifyingKey) -> Result<Self> {
        ensure!(encoded.len() <= MAX_PACKAGE, "package too large");
        let envelope: Envelope = serde_json::from_slice(encoded)?;
        // 只接受发布工具的唯一编码，避免不同解析器对重复键、顺序和签名覆盖范围作出不同解释。
        ensure!(
            envelope.index.namespace == namespace
                && envelope.index.files.len() <= MAX_FILES
                && envelope.index.files.keys().eq(envelope.files.keys())
                && serde_json::to_vec(&envelope)? == encoded,
            "noncanonical package or wrong namespace"
        );
        let index = serde_json::to_vec(&envelope.index)?;
        let signature = Signature::from_slice(&STANDARD.decode(&envelope.signature)?)?;
        key.verify_strict(&index, &signature)
            .context("untrusted publisher signature")?;
        let mut files = BTreeMap::new();
        for (path, payload) in envelope.files {
            let content = STANDARD.decode(payload)?;
            let expected = &envelope.index.files[&path];
            ensure!(
                content.len() == expected.size && digest(&content) == expected.digest,
                "file does not match signed index"
            );
            files.insert(path, content);
        }
        let package = Self::from_files(namespace, files)?;
        ensure!(
            package.artifact == digest(&index),
            "manifest and signed index disagree"
        );
        Ok(package)
    }
}

/// 业务作用：保证模板正文与枚举文本在日志收集端保持单行和原有阅读方向。
///
/// 参数说明:
/// - `text`：清单中的固定诊断文本。
///
/// 返回：不含控制字符、行段分隔符和双向显示控制符时允许进入模板。
fn printable(text: &str) -> bool {
    !text.chars().any(|c|c.is_control()||matches!(c,'\u{061c}'|'\u{200e}'|'\u{200f}'|'\u{2028}'..='\u{202e}'|'\u{2066}'..='\u{2069}'))
}
