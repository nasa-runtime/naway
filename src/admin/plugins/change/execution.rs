//! 插件提案的逐节点决定与投递会话分离。原文件、实际计划及审批身份共同决定可写内容。

use super::{
    authority, AdminAction, AdminIdentity, AdminResource, Change, GatewaySnapshot, Proof, PLATFORM,
};
use crate::control::actions::command::{Intent, PluginApproval};
use anyhow::{ensure, Context, Result};
use sha2::{Digest, Sha256};

/// 业务作用：把审阅记录中的规范 SHA-256 字段还原成签名使用的固定宽度身份。
///
/// 参数说明:
/// - `value`：原提案或节点报告中的小写十六进制摘要。
///
/// 返回：正好 32 字节且编码规范时返回对应数据，拒绝截断、前缀和大小写混用。
pub(in crate::admin) fn digest(value: &str) -> Result<[u8; 32]> {
    ensure!(
        value.len() == 64
            && value
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()),
        "invalid plugin approval digest"
    );
    let mut output = [0; 32];
    for (byte, pair) in output.iter_mut().zip(value.as_bytes().chunks_exact(2)) {
        *byte = u8::from_str_radix(std::str::from_utf8(pair)?, 16)?;
    }
    Ok(output)
}

/// 业务作用：按请求的原始作用域选择唯一权限来源，避免用平台角色代替项目委托。
///
/// 参数说明:
/// - `snapshot`：当前管理权限和工作区目录。
/// - `scope`：提案签名覆盖的平台或工作区范围。
/// - `principal`：需要重新取得当前权限的主体。
///
/// 返回：当前主体和对应的权限位，主体离开或作用域无效时拒绝。
pub(in crate::admin) fn identity(
    snapshot: &GatewaySnapshot,
    scope: &str,
    principal: &str,
) -> Result<AdminIdentity> {
    let user = snapshot
        .admin_auth
        .principals
        .iter()
        .find(|user| user.id.as_ref() == principal)
        .context("plugin principal unavailable")?;
    let permissions = if scope == PLATFORM {
        user.permission_bits()
    } else {
        let workspace = scope
            .strip_prefix("workspace.")
            .context("invalid plugin scope")?;
        snapshot.ownership.plugin_permissions(workspace, principal)
    };
    Ok(AdminIdentity {
        principal_id: user.id.clone(),
        permissions: Some(permissions),
    })
}

/// 业务作用：按原租户与环境核实独立恢复人的当前资格，不复用离职人员的发布授权。
///
/// 参数说明:
/// - `snapshot`：当前已认证的管理权限和项目目录。
/// - `scope`：原提案的权限范围。
/// - `request`：受发行签名约束的原操作取证或封闭请求。
///
/// 返回：读取需独立取证权，封闭还须两位不同主体均有当前的处置权，任一资格缺失则拒绝。
pub(in crate::admin) fn recover(
    snapshot: &GatewaySnapshot,
    scope: &str,
    request: &crate::control::actions::recovery::Request,
) -> Result<[u8; 32]> {
    // 工作区名称可重复使用，绑定原租户和环境后再解释新授予的恢复权限。
    ensure!(
        snapshot.admin_auth.enabled
            && snapshot.admin_auth.rbac_enabled
            && snapshot.admin_audit.enabled
            && snapshot.admin_audit.fsync
            && snapshot
                .ownership
                .binding(&request.workspace)
                .map(|value| value.owner)
                == request.owner
            && (scope == PLATFORM
                || scope.strip_prefix("workspace.") == Some(request.workspace.as_str())),
        "plugin recovery ownership changed"
    );
    for principal in std::iter::once(&request.principal)
        .chain(request.close.as_ref().map(|approval| &approval.reviewer))
    {
        // 原审批、撤权及平台成员身份均不能替代本次处置的双人资格。
        let actor = identity(snapshot, scope, principal)?;
        ensure!(
            actor.allows(AdminResource::PluginRecovery, AdminAction::Read)
                && actor.allows(AdminResource::Plugins, AdminAction::Read)
                && request.close.as_ref().is_none_or(|approval| {
                    approval.reviewer != request.principal
                        && actor.allows(AdminResource::PluginRecovery, AdminAction::Write)
                }),
            "plugin recovery access denied"
        );
    }
    authority(snapshot, scope)
}

/// 业务作用：将获批的对象引用变化和完整权限图绑定，避免接流后再用旧对象图判断原动作的收尾资格。
///
/// 参数说明:
/// - `previous`：提案受理时的原权限图身份。
/// - `next`：仅重放获批对象编辑后得到的权限图身份。
/// - `revision`：同一目标的精确执行修订。
///
/// 返回：只对这一对权限图和目标修订有效的承诺，不对外传递任一原始权限摘要。
pub(super) fn authority_transition(
    previous: &[u8; 32],
    next: &[u8; 32],
    revision: &[u8; 32],
) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(b"naway.plugin.authority.transition");
    hash.update(previous);
    hash.update(next);
    hash.update(revision);
    hash.finalize().into()
}

/// 业务作用：在创建执行、投递和节点持久决定前复查插件专用的创建、独立审批与执行权。
///
/// 参数说明:
/// - `snapshot`：作出本次决定的活动配置。
/// - `intent`：本次命令中冻结的主体、范围、权限和节点批准。
/// - `principal`：显式请求执行时的当前操作者，后台按原操作恢复时为空。
///
/// 返回：普通文档沿用领域校验，插件变更要求原权限图、原双人和显式执行者的当前资格同时有效。
pub(in crate::admin) fn authorize(
    snapshot: &GatewaySnapshot,
    intent: &Intent,
    principal: Option<&str>,
) -> Result<()> {
    let Some(approval) = &intent.plugin else {
        return Ok(());
    };
    ensure!(
        snapshot.admin_auth.rbac_enabled && intent.creator != intent.reviewer,
        "plugin action authority unavailable"
    );
    let actual = authority(snapshot, &intent.scope)?;
    if actual == approval.authority_sha256 {
        ensure!(
            super::Scope::parse(&intent.scope).and_then(|scope| scope.authority(snapshot))
                == Some(intent.authority_sha256),
            "plugin action gateway authority changed"
        );
    } else {
        // 换版切换了安装或绑定的授权边，完整归属摘要也随之变化。只接受签名中精确的发布后状态；
        // 成员、角色、文档或其它引用的任何第三种状态都不能借用这份收尾资格。
        intent.require_plan(snapshot, true)?;
        ensure!(
            authority_transition(&approval.authority_sha256, &actual, &approval.revision)
                == approval.authority_transition_sha256,
            "plugin action authority changed"
        );
    }
    let creator = identity(snapshot, &intent.scope, &intent.creator)?;
    let reviewer = identity(snapshot, &intent.scope, &intent.reviewer)?;
    ensure!(
        creator.allows(AdminResource::Plugins, AdminAction::Read)
            && creator.allows(AdminResource::Plugins, AdminAction::DryRun)
            && creator.allows(AdminResource::Plugins, AdminAction::Write)
            && reviewer.allows(AdminResource::PluginReviews, AdminAction::Read)
            && reviewer.allows(AdminResource::PluginReviews, AdminAction::Write),
        "plugin action approval unavailable"
    );
    if let Some(principal) = principal {
        let issuer = identity(snapshot, &intent.scope, principal)?;
        ensure!(
            issuer.allows(AdminResource::Plugins, AdminAction::Write),
            "plugin execution denied"
        );
    }
    Ok(())
}

impl Change {
    /// 业务作用：只从已持久审批的业务意图恢复目标项目，禁止用外部请求另选租户或环境。
    ///
    /// 参数说明:
    /// - `principal`：本次认证成功的恢复人员。
    ///
    /// 返回：保留原项目身份的只读取证声明，授权需由管理端和节点各自复验。
    #[cfg(feature = "admin-operations-workflow-pgsql")]
    pub(in crate::admin) fn recovery_request(
        &self,
        principal: &str,
    ) -> crate::control::actions::recovery::Request {
        crate::control::actions::recovery::Request {
            workspace: self.workspace().to_owned(),
            owner: self.binding.as_ref().map(|binding| binding.owner.clone()),
            principal: principal.to_owned(),
            origin: None,
            close: None,
        }
    }

    /// 业务作用：把获批的整组证据和本节点逐对象结果压缩到命令内，独立绑定原文、目标文件和执行语义。
    ///
    /// 参数说明:
    /// - `review_sha256`：发行端重算并由复核人确认的整组审阅身份。
    /// - `proof`：节点预检结果或正式准备时独立复算的同结构结果。
    ///
    /// 返回：签名所需的固定长度逐节点批准，拒绝非规范摘要或超限结果。
    pub(in crate::admin) fn approval(
        &self,
        review_sha256: [u8; 32],
        proof: &Proof,
    ) -> Result<PluginApproval> {
        ensure!(proof.valid(), "invalid plugin node proof");
        Ok(PluginApproval {
            review_sha256,
            proof_sha256: Sha256::digest(serde_json::to_vec(proof)?).into(),
            authority_sha256: self.authority,
            document_bytes: proof.document_bytes.try_into()?,
            document_sha256: digest(&proof.document_sha256)?,
            documents_sha256: digest(&proof.documents_sha256)?,
            previous_revision: digest(&proof.previous_revision)?,
            revision: digest(&proof.revision)?,
            transition_sha256: digest(&proof.transition_sha256)?,
            authority_transition_sha256: digest(&proof.authority_transition_sha256)?,
            batch: proof.batch,
        })
    }
}
