//! 控制台跨节点请求冻结主体、原节点和用途，候选正文只由长度与摘要绑定。

use anyhow::{ensure, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub(in crate::admin) const MAX_BODY: usize = 4 * 1024 * 1024;
pub(in crate::admin) const MAX_REPLY: usize = MAX_BODY + 16 * 1024;
pub(in crate::admin) const MAX_WINDOW_MS: u64 = 20_000;

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(in crate::admin) enum Family {
    Sources,
    Diagnostics,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(tag = "by", rename_all = "snake_case", deny_unknown_fields)]
pub(in crate::admin) enum Purpose {
    Sources {},
    SourceStatus {
        source: String,
    },
    SourceExplain {
        source: String,
        offset: u32,
        limit: u32,
        etag: Option<String>,
    },
    SourceExport {
        source: String,
        etag: String,
    },
    SourceCandidate {
        source: String,
        etag: String,
        diff: bool,
        format: SourceFormat,
    },
    Diagnostics {},
    DiagnosticsPropose {},
    DiagnosticsApprove {
        task: String,
        digest: String,
    },
    DiagnosticsStop {
        task: String,
    },
    DiagnosticsDownload {
        task: String,
    },
    Resolve {
        family: Family,
        original_request: String,
    },
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(in crate::admin) enum SourceFormat {
    Json,
    Yaml,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(in crate::admin) struct Target {
    pub node_id: String,
    pub boot_id: String,
    pub config_version: String,
}

#[derive(Serialize)]
pub(in crate::admin) struct NodeView {
    pub node_id: String,
    pub availability: &'static str,
    pub target: Option<Target>,
    pub role: Option<String>,
    pub valid_for_ms: u64,
    pub discovery_enabled: Option<bool>,
    pub configuration_enabled: Option<bool>,
    pub config_fingerprint: Option<String>,
    pub center_observations: Option<crate::upstream::centers::Overview>,
    pub can_request: bool,
}

impl NodeView {
    /// 业务作用：为原分母中缺少受信当前证明的节点保留位置，不能反射旧启动、角色或配置事实。
    ///
    /// 参数说明：
    /// - `node`：平台声明或当前工作区明确允许的节点身份。
    /// - `availability`：固定的未知、缺席或权限证明状态。
    ///
    /// 返回：不含节点元数据且不能发起用途的目录行。
    pub(in crate::admin) fn unknown(node: &str, availability: &'static str) -> Self {
        Self {
            node_id: node.into(),
            availability,
            target: None,
            role: None,
            valid_for_ms: 0,
            discovery_enabled: None,
            configuration_enabled: None,
            config_fingerprint: None,
            center_observations: None,
            can_request: false,
        }
    }
}

#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(in crate::admin) struct Command {
    pub schema: u32,
    pub cluster: String,
    pub issuer: String,
    pub session: [u8; 32],
    pub request_id: String,
    pub principal: String,
    pub scope: String,
    pub scope_authority: Option<[u8; 32]>,
    pub target: Target,
    pub purpose: Purpose,
    pub body_bytes: u32,
    pub body_sha256: [u8; 32],
    pub issued_at_ms: String,
    pub expires_at_ms: String,
}

impl Purpose {
    /// 业务作用：把原用途映射到独立能力领域，读取旧收据不能借其它领域的权限交付正文。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：来源或诊断领域，原收据查询仍保留明确领域。
    pub(in crate::admin) fn family(&self) -> Family {
        match self {
            Self::Sources {}
            | Self::SourceStatus {
                ..
            }
            | Self::SourceExplain {
                ..
            }
            | Self::SourceExport {
                ..
            }
            | Self::SourceCandidate {
                ..
            } => Family::Sources,
            Self::Diagnostics {}
            | Self::DiagnosticsPropose {}
            | Self::DiagnosticsApprove {
                ..
            }
            | Self::DiagnosticsStop {
                ..
            }
            | Self::DiagnosticsDownload {
                ..
            } => Family::Diagnostics,
            Self::Resolve {
                family,
                ..
            } => *family,
        }
    }

    /// 业务作用：将诊断申请、审批、停止和下载计数视为一次明确改变，传输未知不能自动重做。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：可能改变节点诊断责任或额度时为真；来源候选只验证，不发布外部事实。
    pub(in crate::admin) fn changes_state(&self) -> bool {
        matches!(
            self,
            Self::DiagnosticsPropose {}
                | Self::DiagnosticsApprove { .. }
                | Self::DiagnosticsStop { .. }
                | Self::DiagnosticsDownload { .. }
        )
    }

    /// 业务作用：在下载正文前验证固定用途、精确来源或任务身份，不能以签名携带任意管理路径。
    ///
    /// 参数说明：
    /// - `body_bytes`：签名声明的候选或申请正文长度。
    ///
    /// 返回：字段和用途预算完整时成功，未知字段由严格解码拒绝。
    fn validate(&self, body_bytes: u32) -> Result<()> {
        let source = match self {
            Self::SourceStatus {
                source,
            }
            | Self::SourceExplain {
                source,
                ..
            }
            | Self::SourceExport {
                source,
                ..
            }
            | Self::SourceCandidate {
                source,
                ..
            } => Some(source),
            _ => None,
        };
        if let Some(source) = source {
            ensure!(
                identifier(source, 64, b"_-"),
                "console source identity differs"
            );
        }
        match self {
            Self::SourceExplain {
                offset,
                limit,
                etag,
                ..
            } => {
                ensure!(
                    *offset <= 8192 && (1..=128).contains(limit),
                    "console explanation page differs"
                );
                ensure!(
                    *offset == 0 || etag.is_some(),
                    "console explanation condition absent"
                );
                if let Some(etag) = etag {
                    ensure!(source_etag(etag), "console explanation condition differs");
                }
            }
            Self::SourceExport {
                etag,
                ..
            }
            | Self::SourceCandidate {
                etag,
                ..
            } => {
                ensure!(source_etag(etag), "console source condition differs");
            }
            Self::DiagnosticsApprove {
                task,
                digest,
            } => {
                ensure!(identifier(task, 64, b"-"), "console task identity differs");
                ensure!(hex(digest, 64), "console task condition differs");
            }
            Self::DiagnosticsStop {
                task,
            }
            | Self::DiagnosticsDownload {
                task,
            } => {
                ensure!(identifier(task, 64, b"-"), "console task identity differs");
            }
            Self::Resolve {
                original_request,
                ..
            } => {
                ensure!(
                    hex(original_request, 32),
                    "console original request differs"
                );
            }
            _ => {}
        }
        let valid = match self {
            Self::SourceCandidate {
                ..
            } => (1..=MAX_BODY).contains(&(body_bytes as usize)),
            Self::DiagnosticsPropose {} => (2..=8192).contains(&body_bytes),
            _ => body_bytes == 0,
        };
        ensure!(valid, "console purpose body differs");
        Ok(())
    }
}

/// 业务作用：要求来源语义条件保持原生强ETag，不能用局部页摘要或弱条件代替完整来源声明。
///
/// 参数说明：
/// - `value`：原生来源接口交付的完整ETag。
///
/// 返回：精确原生格式且摘要完整时为真。
fn source_etag(value: &str) -> bool {
    value
        .strip_prefix("\"sha256-")
        .and_then(|value| value.strip_suffix('"'))
        .is_some_and(|value| hex(value, 64))
}

impl Command {
    /// 业务作用：完整请求先绑定同一节点启动、活动配置和短窗口，再允许验签或分配正文。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：身份、范围、用途、摘要和窗口完整时成功；不代表当前节点已授权主体或已执行动作。
    pub(in crate::admin) fn validate(&self) -> Result<()> {
        ensure!(self.schema == 1, "console schema differs");
        ensure!(
            identifier(&self.cluster, 128, b"_.-"),
            "console cluster identity differs"
        );
        ensure!(
            identifier(&self.principal, 64, b"_.-@"),
            "console principal identity differs"
        );
        for value in [&self.issuer, &self.target.node_id, &self.target.boot_id] {
            ensure!(identifier(value, 64, b"_.-"), "console identity differs");
        }
        ensure!(
            hex(&self.request_id, 32) && self.session.iter().any(|byte| *byte != 0),
            "console request session differs"
        );
        let workspace = self.scope.strip_prefix("workspace.");
        ensure!(
            self.scope == "platform"
                || workspace.is_some_and(|value| identifier(value, 128, b"_.-")),
            "console scope differs"
        );
        ensure!(
            if workspace.is_some() {
                self.scope_authority
                    .is_some_and(|digest| digest.iter().any(|byte| *byte != 0))
            } else {
                self.scope_authority.is_none()
            },
            "console workspace authority differs"
        );
        // 诊断覆盖实际入口与路由，工作区来源读取不能隐式取得平台诊断采集或下载权。
        ensure!(
            self.purpose.family() != Family::Diagnostics || self.scope == "platform",
            "console diagnostics scope differs"
        );
        ensure!(
            decimal(&self.target.config_version)? > 0,
            "console configuration version differs"
        );
        let issued = decimal(&self.issued_at_ms)?;
        let expires = decimal(&self.expires_at_ms)?;
        ensure!(
            issued > 0 && expires > issued && expires - issued <= MAX_WINDOW_MS,
            "console delivery window differs"
        );
        self.purpose.validate(self.body_bytes)?;
        if self.body_bytes == 0 {
            ensure!(
                self.body_sha256 == <[u8; 32]>::from(Sha256::digest([])),
                "console empty body digest differs"
            );
        }
        Ok(())
    }

    /// 业务作用：为来源与诊断专用证明生成完整消息身份，配置动作、材料或运行态证明不能跨域使用。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：绑定全部声明的固定签名消息；结构非法拒绝签名，正文仅由长度和摘要引用。
    pub(in crate::admin) fn message(&self) -> Result<String> {
        self.validate()?;
        let bytes = serde_json::to_vec(self)?;
        ensure!(
            bytes.len() <= 8192,
            "console command metadata exceeds budget"
        );
        let mut hash = Sha256::new();
        hash.update(b"naway-node-console-command\0");
        hash.update((bytes.len() as u64).to_be_bytes());
        hash.update(bytes);
        Ok(format!("naway-node-console-command:{:x}", hash.finalize()))
    }
}

/// 业务作用：限定节点、主体、范围和原生选择器的有限标识，不允许地址、路径分隔或控制字符。
///
/// 参数说明：
/// - `value`：待校验原样标识。
/// - `maximum`：该业务字段的字节上限。
/// - `extra`：对应合同明确允许的附加ASCII标点。
///
/// 返回：非空、有界且字符完整合法时为真。
pub(in crate::admin) fn identifier(value: &str, maximum: usize, extra: &[u8]) -> bool {
    !value.is_empty()
        && value.len() <= maximum
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || extra.contains(&byte))
}

/// 业务作用：规范原请求与条件摘要，截断或大小写改写不能成为另一种身份表示。
///
/// 参数说明：
/// - `value`：原请求或摘要文本。
/// - `length`：合同规定的精确字符数。
///
/// 返回：长度完整的ASCII小写十六进制时为真。
pub(in crate::admin) fn hex(value: &str, length: usize) -> bool {
    value.len() == length
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// 业务作用：保持节点配置代与绝对时间的规范u64文本身份，不接受浮点或可歧义表示。
///
/// 参数说明：
/// - `value`：业务整数的原十进制文本。
///
/// 返回：精确u64；空白、前导零、符号、指数或溢出拒绝。
pub(in crate::admin) fn decimal(value: &str) -> Result<u64> {
    let parsed = value.parse::<u64>()?;
    ensure!(
        parsed.to_string() == value,
        "console decimal representation differs"
    );
    Ok(parsed)
}
