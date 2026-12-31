//! 集群插件意图只携带业务动作与冻结身份，节点自己的主文档始终在节点内物化。

mod proof;
pub(in crate::admin) use proof::Proof;

use super::{approval, edit, AdminAction, AdminIdentity, AdminResource, GatewaySnapshot};
use crate::control::{
    actions::authorization::Scope,
    ownership::{Binding, PLATFORM},
};
use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

// NUL 不是合法的 YAML 主文档起始字符。未实现该类型的目标无法将意图误解为完整配置。
pub(in crate::admin) const PREFIX: &str = "\0naway.plugin-change/1\n";

#[cfg(feature = "admin-operations-workflow-pgsql")]
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::admin) struct Selection {
    workspace: String,
    actions: Vec<edit::Action>,
    pub batches: Vec<Vec<String>>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::admin) struct Origin {
    pub batch: u16,
    pub revision: [u8; 32],
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::admin) struct Change {
    scope: String,
    binding: Option<Binding>,
    authority: [u8; 32],
    pub originals: BTreeMap<String, Origin>,
    intent: edit::Intent,
}

/// 业务作用：把报告与目标物化时看到的安装、计划、授权和独立撤权顺序绑定为一个原修订。
///
/// 参数说明:
/// - `inventory`：包含本机受信部署和制品选片的安装清单摘要。
/// - `plan`：实际引用、保护要求和执行顺序摘要。
/// - `grants`：已生效授权及信任域摘要。
/// - `revocations`：按顺序生效的独立阻断集合摘要。
/// - `watermark`：同一次观察取得的撤权水位。
///
/// 返回：固定长度的配置承诺，运行时调用和在途数量不影响其身份。
pub(in crate::admin) fn revision(
    inventory: &[u8],
    plan: &[u8],
    grants: &[u8],
    revocations: &[u8],
    watermark: u64,
) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(b"naway.plugin.revision");
    hash.update(inventory);
    hash.update(plan);
    hash.update(grants);
    hash.update(revocations);
    hash.update(watermark.to_be_bytes());
    hash.finalize().into()
}

/// 业务作用：按持久提案的范围冻结完整权限，普通网关动作的历史权限掩码不覆盖插件管理权。
///
/// 参数说明:
/// - `snapshot`：当前主体与归属图所在的快照。
/// - `scope`：持久操作已经验证的提案范围。
///
/// 返回：覆盖插件授权、复核及恢复权限的承诺，无法确认范围时拒绝。
fn authority(snapshot: &GatewaySnapshot, scope: &str) -> Result<[u8; 32]> {
    Scope::parse(scope)
        .and_then(|value| value.authority_through(snapshot, AdminResource::PluginRecovery))
        .context("plugin change authority unavailable")
}

impl Change {
    /// 业务作用：以管理端实测的原目标和认证上下文生成共享意图，调用方不能指定权威摘要或替换节点基线。
    ///
    /// 参数说明:
    /// - `snapshot`：当前管理权限及项目归属目录。
    /// - `scope`：已验证的持久提案范围。
    /// - `creator`：原始提交主体。
    /// - `selection`：表单选择的工作区、动作及节点分组。
    /// - `originals`：逐节点从已认证报告取得的唯一修订和批次。
    ///
    /// 返回：可按相同顺序重放的类型化变更，权限、范围或操作冲突时拒绝。
    #[cfg(feature = "admin-operations-workflow-pgsql")]
    pub(in crate::admin) fn freeze(
        snapshot: &GatewaySnapshot,
        scope: &str,
        creator: &str,
        selection: Selection,
        originals: BTreeMap<String, Origin>,
    ) -> Result<Self> {
        let context = naway_plugin::digest(&serde_json::to_vec(&(
            scope,
            &selection.workspace,
            &selection.actions,
            &originals,
        ))?);
        let change = Self {
            scope: scope.to_owned(),
            binding: snapshot.ownership.binding(&selection.workspace),
            authority: authority(snapshot, scope)?,
            originals,
            intent: edit::Intent {
                context_id: context,
                workspace: selection.workspace,
                actions: selection.actions,
                preview_digest: None,
            },
        };
        change.validate(snapshot, scope, creator)?;
        Ok(change)
    }

    /// 业务作用：固定共享意图的传输表示，让数据库、命令和节点对收到的同一份字节核对身份。
    /// 参数说明: 无。
    /// 返回：带独立类型标记的规范化正文，序列化失败时不产生半份意图。
    pub(in crate::admin) fn encode(&self) -> Result<String> {
        Ok(format!("{PREFIX}{}", serde_json::to_string(self)?))
    }

    /// 业务作用：只把受支持的规范化插件意图交给编排器，普通候选继续使用原有整文档路径。
    ///
    /// 参数说明:
    /// - `bytes`：已核对长度和共享摘要的候选原文。
    ///
    /// 返回：普通文档返回空，未知类型标记、重复字段或非规范表示拒绝执行。
    pub(in crate::admin) fn decode(bytes: &[u8]) -> Result<Option<Self>> {
        if bytes.first() != Some(&0) {
            return Ok(None);
        }
        let payload = bytes
            .strip_prefix(PREFIX.as_bytes())
            .context("unknown change type")?;
        let change: Self = serde_json::from_slice(payload)?;
        ensure!(
            change.encode()?.as_bytes() == bytes,
            "noncanonical plugin change"
        );
        Ok(Some(change))
    }

    /// 业务作用：把命令中的主体重新映射到当前活动代的显式插件权限，项目身份不回退到平台权限。
    ///
    /// 参数说明:
    /// - `snapshot`：当前节点用于操作授权的配置。
    /// - `principal`：签名命令或本次请求已认证的主体。
    ///
    /// 返回：限于本次操作范围的权限，未配置主体、角色漂移或权限图变化时拒绝。
    pub(in crate::admin) fn identity(
        &self,
        snapshot: &GatewaySnapshot,
        principal: &str,
    ) -> Result<AdminIdentity> {
        // 不沿用发起时的权限位。角色或项目成员变化后，已有审批不能继续借用旧权威。
        ensure!(
            snapshot.admin_auth.rbac_enabled && self.authority == authority(snapshot, &self.scope)?,
            "plugin authority changed"
        );
        let user = snapshot
            .admin_auth
            .principals
            .iter()
            .find(|user| user.id.as_ref() == principal)
            .context("plugin principal unavailable")?;
        let permissions = if self.scope == PLATFORM {
            user.permission_bits()
        } else {
            snapshot
                .ownership
                .plugin_permissions(&self.intent.workspace, principal)
        };
        Ok(AdminIdentity {
            principal_id: user.id.clone(),
            permissions: Some(permissions),
        })
    }

    /// 业务作用：复核业务作用域、原目标、创建者和唯一写集合，防止跨工作区引用或改变已决定的批次。
    ///
    /// 参数说明:
    /// - `snapshot`：本次检查使用的活动权限目录。
    /// - `scope`：命令或提案实际使用的完整范围。
    /// - `creator`：当前仍须满足变更权限的原提案人。
    ///
    /// 返回：当前创建者的受限身份。归属不符、原目标越界或无权提交时拒绝。
    pub(in crate::admin) fn validate(
        &self,
        snapshot: &GatewaySnapshot,
        scope: &str,
        creator: &str,
    ) -> Result<AdminIdentity> {
        let workspace = &self.intent.workspace;
        naway_plugin::identifier(workspace)?;
        self.intent.check_writes()?;
        ensure!(
            self.scope == scope
                && (scope == PLATFORM || scope.strip_prefix("workspace.") == Some(workspace))
                && self.binding == snapshot.ownership.binding(workspace)
                && self.intent.preview_digest.is_none()
                && (1..=crate::config::operations::MAX_TARGETS).contains(&self.originals.len()),
            "plugin proposal scope mismatch"
        );
        if workspace != PLATFORM || self.binding.is_some() {
            // 租户命名空间不能只凭工作区名称选择节点，必须沿用完整归属及其显式成员清单。
            let (domain, _) = snapshot
                .ownership
                .cluster_scope(workspace)
                .context("workspace unavailable")?;
            ensure!(
                self.binding.is_some()
                    && self
                        .originals
                        .keys()
                        .all(|id| domain.cluster_nodes.contains(id)),
                "plugin tenant target mismatch"
            );
        }
        let who = self.identity(snapshot, creator)?;
        ensure!(
            who.allows(AdminResource::Plugins, AdminAction::Read)
                && who.allows(AdminResource::Plugins, AdminAction::DryRun)
                && who.allows(AdminResource::Plugins, AdminAction::Write),
            "plugin proposal denied"
        );
        Ok(who)
    }

    /// 业务作用：在已冻结的本节点原文上按稳定业务 ID 执行变更，不从控制端复制任何节点专有配置。
    ///
    /// 参数说明:
    /// - `active`：同一启动身份和文件基线对应的活动快照。
    /// - `source`：从本机归档复原的未求值主文档。
    /// - `scope`：原操作签名绑定的作用域。
    /// - `creator`：原操作的提交主体。
    /// - `node`：本机明确配置的管理节点 ID。
    ///
    /// 返回：只包含批准字段变化的整份本机主文档。原修订、权限或非插件对象有变时拒绝。
    pub(in crate::admin) fn materialize(
        &self,
        active: &GatewaySnapshot,
        source: &str,
        scope: &str,
        creator: &str,
        node: &str,
    ) -> Result<String> {
        let who = self.validate(active, scope, creator)?;
        let limit = active.admin_max_config_body_bytes;
        // 名称相同不代表同一安装。原文件、插件锁及撤权水位必须共同匹配，不能重新按标签选择目标。
        ensure!(
            active.plugins.unified()
                && !active.named_configuration
                && !active.config_source.nacos.enabled
                && active
                    .admin_management
                    .as_ref()
                    .is_some_and(|plan| plan.node_id == node && plan.plugin_inventory_enabled())
                && active
                    .document_identity
                    .as_ref()
                    .is_some_and(|docs| docs.matches_gateway(source.as_bytes()))
                && self
                    .originals
                    .get(node)
                    .is_some_and(|origin| Some(origin.revision) == proof::current_revision(active)),
            "plugin node baseline changed"
        );
        if self.scope != PLATFORM {
            ensure!(
                self.intent.delegated(active, &who),
                "plugin actions outside tenant permissions"
            );
        }
        let edited = edit::apply(source, &self.intent, limit)?;
        ensure!(
            !edited.rollback || who.allows(AdminResource::Plugins, AdminAction::Rollback),
            "plugin rollback denied"
        );
        // 原始占位符和其它工作区配置必须保持等价。只有插件声明和列出的路由引用允许改变。
        ensure!(
            approval::outside_plugins(source.as_bytes(), limit)?
                == approval::outside_plugins(edited.source.as_bytes(), limit)?,
            "non-plugin configuration changed"
        );
        Ok(edited.source)
    }
}
