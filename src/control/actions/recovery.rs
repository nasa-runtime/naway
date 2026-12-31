//! 原操作取证只核对当前持久事实。查询不占用投递租约，也不能代替审批或业务收据。

mod closure;

use super::{
    command::{Delivery, Intent},
    receipt::Outcome,
};
use crate::control::ownership::{Owner, PLATFORM};
use anyhow::{ensure, Result};
pub(crate) use closure::Approval;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// 同一复核不能互换两种处置。历史封闭记录没有显式用途，始终只允许封闭。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Disposition {
    #[default]
    CloseBlocked,
    Restore,
}

impl Disposition {
    /// 业务作用：保持既有封闭签名和历史证据的规范编码，补偿必须显式携带独立用途。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：只有不能恢复授权或文件的纯封闭操作可以省略用途字段。
    pub(crate) fn closure(&self) -> bool {
        matches!(self, Self::CloseBlocked)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Request {
    pub workspace: String,
    pub owner: Option<Owner>,
    pub principal: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<Origin>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub close: Option<Approval>,
}

/// 原审批时的撤权观测只用于复算历史静态计划，不得替换当前撤权状态。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Origin {
    pub revocations: [u8; 32],
    pub watermark: u64,
}

/// 在当前撤权顺序上重新检查过的原基线。文档、依赖和执行修订必须同时一致。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Baseline {
    pub origin: Origin,
    pub documents: [u8; 32],
    pub dependencies: [u8; 32],
    pub authority: [u8; 32],
    pub revision: [u8; 32],
    pub watermark: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Evidence {
    pub journal_revision: u64,
    pub stage: String,
    pub direction: Option<String>,
    pub published: bool,
    pub owned: bool,
    pub pending: u8,
    pub receipts: u8,
    pub effects: [Option<Outcome>; 4],
    pub documents_match: bool,
    pub dependencies_match: bool,
    pub plan_matches: bool,
    pub grants_blocked: bool,
    pub document_sha256: String,
    pub revision_sha256: String,
    pub record_sha256: String,
    pub authority_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub baseline: Option<Baseline>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub closed: Option<closure::Closed>,
}

impl Baseline {
    /// 业务作用：用原审批的撤权承诺重算静态身份，再单独冻结当前真实撤权顺序上的有效基线。
    ///
    /// 参数说明:
    /// - `intent`：原目标的制品、文档与授权承诺。
    /// - `request`：只读核实或已批准的逐目标恢复请求。
    /// - `snapshot`：从节点保存的原文件重建的实际执行计划。
    /// - `dependencies`：与重建使用的三份文档一起采集的依赖承诺。
    ///
    /// 返回：原文、制品、授权和计划均匹配且当前仍获准时给出可复验基线。撤权事实不会被历史值替换。
    pub(crate) fn prove(
        intent: &Intent,
        request: &Request,
        snapshot: &crate::config::GatewaySnapshot,
        dependencies: [u8; 32],
    ) -> Result<Self> {
        use anyhow::Context;
        let origin = request
            .origin
            .context("original grant observation missing")?;
        let approved = intent.plugin.as_deref().context("plugin plan missing")?;
        intent.require_documents(snapshot, false)?;
        let layout = snapshot.plugins.revision();
        // 旧撤权根只对原审批的静态身份有证明力。当前水位不能回退，任何失权步骤均禁止补偿。
        ensure!(
            snapshot.plugins.unified()
                && layout.watermark >= origin.watermark
                && crate::extensions::platform::revision(
                    &layout.inventory,
                    &layout.plan,
                    &layout.grants,
                    &origin.revocations,
                    origin.watermark,
                ) == approved.previous_revision
                && snapshot.plugins.baseline_allowed(&request.workspace)
                && snapshot.plugins.revision().digest() == layout.digest(),
            "original plugin baseline is not eligible"
        );
        Ok(Self {
            origin,
            authority: super::authorization::Scope::parse(&intent.scope)
                .and_then(|scope| {
                    scope.authority_through(
                        snapshot,
                        crate::config::model::AdminResource::PluginRecovery,
                    )
                })
                .context("plugin baseline ownership missing")?,
            documents: *snapshot
                .document_identity
                .as_ref()
                .context("original document identity missing")?
                .digest(),
            dependencies,
            revision: layout.digest(),
            watermark: layout.watermark,
        })
    }
}

impl Request {
    /// 业务作用：将独立恢复用途限定到原提案、真实项目和当前管理会话，查询不携带任何写入水位。
    ///
    /// 参数说明:
    /// - `intent`：逐目标的原始审批身份。
    /// - `delivery`：受签名时限与会话约束的本次投递。
    ///
    /// 返回：仅原插件操作、归属与用途匹配时成功，普通配置操作不能取得这一入口。
    pub(crate) fn validate(&self, intent: &Intent, delivery: &Delivery) -> Result<()> {
        naway_plugin::identifier(&self.workspace)?;
        ensure!(
            intent.plugin.is_some()
                && (intent.scope == PLATFORM
                    || intent.scope.strip_prefix("workspace.") == Some(self.workspace.as_str()))
                && self
                    .owner
                    .as_ref()
                    .map_or(self.workspace == PLATFORM, |owner| {
                        owner.workspace == self.workspace
                            && !owner.tenant.is_empty()
                            && !owner.environment.is_empty()
                    })
                && crate::config::operations::token(&self.principal, 128),
            "plugin recovery request differs"
        );
        if let Some(approval) = &self.close {
            // 查询签名没有任何写水位，封闭必须由仍在独立审批期限内的新投递授权。
            approval.validate(&self.principal)?;
            ensure!(
                (1..=i64::MAX as u64).contains(&delivery.fence)
                    && (approval.disposition.closure() || self.origin.is_some())
                    && delivery.issued_at_ms >= approval.approved_at_ms
                    && delivery.expires_at_ms <= approval.expires_at_ms,
                "plugin closure authority expired"
            );
        } else {
            ensure!(delivery.fence == 0, "plugin query cannot carry a lease");
        }
        Ok(())
    }
}

impl Evidence {
    /// 业务作用：将目标提供的脱敏效果绑定到原意图摘要，避免把其他节点的相同文件状态当成本节点凭据。
    ///
    /// 参数说明:
    /// - `intent`：本次被查询的完整节点意图。
    ///
    /// 返回：有限字段及固定宽度摘要均合法时给出本次证据的独立承诺，未知状态或损坏字段拒绝。
    pub(crate) fn digest(&self, intent: &Intent) -> Result<String> {
        let fingerprint = intent.fingerprint()?;
        if let Some(receipt) = &self.closed {
            ensure!(
                receipt.intent_sha256 == fingerprint
                    && receipt.epoch.to_string() == intent.baseline.node_admission_epoch,
                "plugin closure target differs"
            );
            self.validate_history(receipt.epoch, receipt.fence, u64::MAX)?;
        }
        self.digest_for(&fingerprint)
    }

    /// 业务作用：复算完整节点证据，使已持久的原收据也能脱离业务正文进行校验。
    ///
    /// 参数说明:
    /// - `fingerprint`：原始受理意图摘要，包含节点、存储、代际和业务目标。
    ///
    /// 返回：仅规范的有界事实产生可审阅的摘要，缺失的结果不会被填成成功。
    fn digest_for(&self, fingerprint: &[u8; 32]) -> Result<String> {
        ensure!(
            self.journal_revision > 0
                && self.baseline.as_ref().is_none_or(|baseline| {
                    baseline.watermark >= baseline.origin.watermark
                        && self.documents_match
                        && self.dependencies_match
                        && (!self.published || self.owned)
                })
                && matches!(
                    self.stage.as_str(),
                    "vacant"
                        | "preparing"
                        | "prepared"
                        | "invalidated"
                        | "forward"
                        | "applied"
                        | "backward"
                        | "reverted"
                        | "restoring"
                        | "rejected"
                        | "compensated"
                        | "protected"
                )
                && matches!(
                    self.direction.as_deref(),
                    None | Some("forward" | "backward")
                )
                && (!self.owned || self.published)
                && self.pending <= 4
                && self.receipts <= 4
                && [
                    &self.document_sha256,
                    &self.revision_sha256,
                    &self.record_sha256,
                    &self.authority_sha256
                ]
                .into_iter()
                .all(|value| value.len() == 64
                    && value
                        .bytes()
                        .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())),
            "invalid plugin recovery evidence"
        );
        let mut hash = Sha256::new();
        hash.update(b"naway.plugin.recovery.evidence\0");
        hash.update(fingerprint);
        hash.update(serde_json::to_vec(self)?);
        Ok(format!("{:x}", hash.finalize()))
    }
}

/// 业务作用：限制恢复消息大小并要求唯一序列化，签发者与目标不得对同一字段得到不同解释。
///
/// 参数说明:
/// - `bytes`：独立管理协议携带的恢复意图或取证回报。
///
/// 返回：字段、编码与大小都符合本机合同才解码，非规范或附带未知字段的消息拒绝。
pub(crate) fn decode<T: serde::de::DeserializeOwned + Serialize>(bytes: &[u8]) -> Result<T> {
    ensure!(
        (1..=4096).contains(&bytes.len()),
        "invalid recovery message size"
    );
    let value = serde_json::from_slice::<T>(bytes)?;
    ensure!(
        serde_json::to_vec(&value)? == bytes,
        "invalid recovery encoding"
    );
    Ok(value)
}

/// 业务作用：将内部摘要转换成管理协议固定使用的小写十六进制，不传输原始文档和命令。
///
/// 参数说明:
/// - `bytes`：本次核实的完整摘要。
///
/// 返回：固定宽度的规范文本。
pub(crate) fn hex(bytes: &[u8; 32]) -> String {
    use std::fmt::Write;
    let mut output = String::with_capacity(64);
    for byte in bytes {
        write!(&mut output, "{byte:02x}").expect("write to string");
    }
    output
}
