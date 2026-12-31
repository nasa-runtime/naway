//! 节点审阅仅返回业务身份和摘要，不回传原始文档、租户参数或受信部署文件。

use super::{approval, revision, Change, GatewaySnapshot};
use crate::extensions::platform::Kind;
use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Delta {
    kind: Kind,
    workspace: String,
    proxy: String,
    id: String,
    change: String,
    previous_plugin: Option<String>,
    next_plugin: Option<String>,
    before: Option<String>,
    after: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(in crate::admin) struct Proof {
    pub change_sha256: String,
    pub document_bytes: u64,
    pub document_sha256: String,
    pub documents_sha256: String,
    pub previous_revision: String,
    pub previous_plan_sha256: String,
    pub revision: String,
    pub plan_sha256: String,
    pub inventory_sha256: String,
    pub grants_sha256: String,
    pub revocations_sha256: String,
    pub revocation_watermark: u64,
    pub transition_sha256: String,
    pub authority_transition_sha256: String,
    pub batch: u16,
    changes: Vec<Delta>,
}

/// 业务作用：把固定长度承诺统一表示为持久操作协议使用的小写十六进制。
///
/// 参数说明:
/// - `bytes`：节点已计算的摘要。
///
/// 返回：恰好 64 个小写十六进制字符。
pub(in crate::admin) fn hex(bytes: &[u8; 32]) -> String {
    use std::fmt::Write;
    let mut value = String::with_capacity(64);
    for byte in bytes {
        write!(&mut value, "{byte:02x}").expect("write to string");
    }
    value
}

/// 业务作用：在节点重放前检查接流代的原修订，不允许从已退役的执行代构造新审批。
///
/// 参数说明:
/// - `active`：原文基线对应的接流快照。
///
/// 返回：观察稳定时给出修订，换代或撤权竞争时返回空。
pub(super) fn current_revision(active: &GatewaySnapshot) -> Option<[u8; 32]> {
    let value = active.plugins.fleet_evidence()?;
    Some(revision(
        &value.inventory,
        &value.plan,
        &value.grants,
        &value.revocations,
        value.watermark,
    ))
}

impl Change {
    /// 业务作用：从已物化的目标计划生成可持久化的变更凭据，预检与正式准备使用同一套检查。
    ///
    /// 参数说明:
    /// - `active`：安装、授权与文件原修订所属的活动代。
    /// - `next`：本机按共享意图生成的候选快照。
    /// - `node`：原提案中的目标节点。
    /// - `creator`：原提案提交主体。
    ///
    /// 返回：完整的节点文档及执行语义承诺，任何范围漂移、空变化或过大差异都拒绝。
    pub(in crate::admin) fn prove(
        &self,
        active: &GatewaySnapshot,
        next: &GatewaySnapshot,
        node: &str,
        creator: &str,
    ) -> Result<Proof> {
        let who = self.validate(active, &self.scope, creator)?;
        let original = self.originals.get(node).context("plugin target missing")?;
        let before = active.plugins.revision();
        let after = next.plugins.revision();
        // 插件批准不包含对启动权威、其它项目、独立撤权顺序或既有签发内容的修改权。
        ensure!(
            original.revision == before.digest()
                && before.watermark == after.watermark
                && before.revocations == after.revocations
                && crate::control::reload::shared_bootstrap_change(active, next).is_none()
                && approval::authority_unchanged(active, next),
            "plugin deployment authority changed"
        );
        let diff = active.plugins.differences(&next.plugins);
        let delegated = if self.scope == crate::control::ownership::PLATFORM {
            None
        } else {
            self.binding.as_ref()
        };
        ensure!(
            approval::can_propose(&who, &diff, delegated)
                && diff
                    .iter()
                    .all(|item| item.object.workspace == self.intent.workspace
                        && (item.object.kind != Kind::Grant || item.change == "add")),
            "plugin proposal changes unauthorized objects"
        );
        let docs = next
            .document_identity
            .as_ref()
            .context("candidate identity missing")?;
        let (document_bytes, digest) = docs.gateway();
        let proof = Proof {
            change_sha256: hex(&Sha256::digest(self.encode()?.as_bytes()).into()),
            document_bytes,
            document_sha256: hex(&digest),
            documents_sha256: hex(docs.digest()),
            previous_revision: hex(&original.revision),
            previous_plan_sha256: hex(&before.plan),
            revision: hex(&after.digest()),
            plan_sha256: hex(&after.plan),
            inventory_sha256: hex(&after.inventory),
            grants_sha256: hex(&after.grants),
            revocations_sha256: hex(&after.revocations),
            revocation_watermark: after.watermark,
            transition_sha256: hex(&active.plugins.transition_lock(&next.plugins)),
            authority_transition_sha256: hex(&super::execution::authority_transition(
                &self.authority,
                &super::authority(next, &self.scope)?,
                &after.digest(),
            )),
            batch: original.batch,
            changes: diff
                .into_iter()
                .map(|item| Delta {
                    kind: item.object.kind,
                    id: item.object.id,
                    workspace: item.object.workspace,
                    proxy: item.object.proxy,
                    change: item.change.into(),
                    previous_plugin: item.previous_plugin,
                    next_plugin: item.next_plugin,
                    before: item.before,
                    after: item.after,
                })
                .collect(),
        };
        ensure!(proof.valid(), "plugin preview exceeds limits");
        Ok(proof)
    }
}

impl Proof {
    /// 业务作用：用实际安装锁核实批前原件或批后结果，安装、删除和未绑定实例都不能依赖调用数推断。
    ///
    /// 参数说明:
    /// - `directory`：同一审批域的完整节点投影。
    /// - `applied`：本节点是否应已完成获批换代。
    ///
    /// 返回：所有变更实例的存在性、版本及安装摘要与本批方向逐项一致时为真。
    #[cfg(feature = "admin-operations-workflow-pgsql")]
    pub(in crate::admin) fn matches_installations(
        &self,
        directory: &crate::extensions::platform::Directory,
        applied: bool,
    ) -> bool {
        self.changes
            .iter()
            .filter(|item| item.kind == Kind::Installation)
            .all(|item| {
                let installed = directory.installations.iter().find(|row| row.id == item.id);
                let (lock, plugin) = if applied {
                    (&item.after, &item.next_plugin)
                } else {
                    (&item.before, &item.previous_plugin)
                };
                installed.map(|row| &row.lock_digest) == lock.as_ref()
                    && installed.map(|row| &row.plugin) == plugin.as_ref()
            })
    }

    /// 业务作用：限定需要核对业务样本的路由入口集合，不能借用其它项目或无关热点路由的流量。
    ///
    /// 参数说明:
    /// - `instance`：安装身份。
    /// - `binding`：实际引用的绑定。
    /// - `proxy`：所属代理。
    /// - `route`：路由稳定身份。
    ///
    /// 返回：安装或绑定发生变动、或完整路由计划已改变时为真。
    #[cfg(feature = "admin-operations-workflow-pgsql")]
    pub(in crate::admin) fn affects(
        &self,
        instance: &str,
        binding: &str,
        proxy: &str,
        route: &str,
    ) -> bool {
        self.changes.iter().any(|item| match item.kind {
            Kind::Installation => item.id == instance,
            Kind::Binding => item.id == binding,
            Kind::Route => item.proxy == proxy && item.id == route,
            _ => false,
        })
    }

    /// 业务作用：对本机结果与跨节点结果执行一致的摘要、唯一性及完整响应预算检查。
    /// 参数说明: 无。
    /// 返回：摘要规范、具有有效变化且整份证据可在限额内交付时为真，绝不截断差异。
    pub(in crate::admin) fn valid(&self) -> bool {
        let mut seen = BTreeSet::new();
        (1..=crate::config::document::MAX_DOCUMENT_BYTES as u64).contains(&self.document_bytes)
            && self.batch > 0
            && self.previous_revision != self.revision
            && [
                &self.change_sha256,
                &self.document_sha256,
                &self.documents_sha256,
                &self.previous_revision,
                &self.previous_plan_sha256,
                &self.revision,
                &self.plan_sha256,
                &self.inventory_sha256,
                &self.grants_sha256,
                &self.revocations_sha256,
                &self.transition_sha256,
                &self.authority_transition_sha256,
            ]
            .into_iter()
            .all(|digest| {
                digest.len() == 64
                    && digest
                        .bytes()
                        .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
            })
            && (1..=256).contains(&self.changes.len())
            && self.changes.iter().all(|item| {
                !item.id.is_empty()
                    && !item.workspace.is_empty()
                    && seen.insert((item.kind, &item.workspace, &item.proxy, &item.id))
                    && item.before != item.after
                    && item
                        .before
                        .iter()
                        .chain(&item.after)
                        .all(|value| crate::extensions::platform::distribution::hex(value).is_ok())
                    && matches!(
                        item.change.as_str(),
                        "add" | "remove" | "update" | "upgrade" | "rollback"
                    )
            })
            && serde_json::to_vec(self).is_ok_and(|bytes| bytes.len() <= 24 * 1024)
    }
}
