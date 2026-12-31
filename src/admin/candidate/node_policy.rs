//! 集群原文复用本机 bootstrap 和工作区边界，远程签名不能扩大配置写入范围。

use crate::{
    admin::{management::actions::Work, plugins::change::Change, AdminState},
    config::{candidate::Documents, GatewaySnapshot},
    control::actions::domain::Domain,
};
use anyhow::{ensure, Result};
use bytes::Bytes;
use sha2::{Digest, Sha256};

/// 业务作用：区分签名整份文档和插件意图，只在后者按原活动归档物化本节点主配置。
///
/// 参数说明:
/// - `state`：本节点版本归档与当前授权目录。
/// - `work`：携带签名目标、原基线和审批的排他操作。
/// - `body`：已核对投递长度和共享摘要的原始正文。
///
/// 返回：可写入隔离区的文档与可选的变更上下文，类型不匹配、原文或物化结果漂移时拒绝。
pub(super) fn materialize(
    state: &AdminState,
    work: &Work,
    body: Bytes,
) -> Result<(Bytes, Option<Change>)> {
    let intent = &work.command().intent;
    let change = Change::decode(&body)?;
    match (intent.plugin.as_deref(), change) {
        (Some(approval), Some(change)) => {
            let active = work.active();
            intent.require_plan(active, false)?;
            // 归档由原活动版本选择，不能用磁盘上尚未发布的文件重新推导受批对象。
            let archived = state.config_history.read_archived(active.version)?;
            let document = change.materialize(
                active,
                &archived.gateway,
                &intent.scope,
                &intent.creator,
                &intent.node_id,
            )?;
            ensure!(
                document.len() == approval.document_bytes as usize
                    && Sha256::digest(document.as_bytes())[..] == approval.document_sha256,
                "plugin action materialization differs"
            );
            Ok((Bytes::from(document), Some(change)))
        }
        (None, None) => {
            require_scope(work, &body)?;
            Ok((body, None))
        }
        _ => anyhow::bail!("node action body type differs"),
    }
}

/// 业务作用：在正式准备前复算各项审阅事实，防止同一份文件因依赖或权限变动产生未批准的变化。
///
/// 参数说明:
/// - `change`：按本机归档物化的原动作。
/// - `work`：仍受原许可约束的操作与节点。
/// - `snapshot`：本次静态或正式构建实际得到的执行计划。
///
/// 返回：节点结果逐项绑定到同一整组审批时通过，差异对象、授权或版本发生变化时拒绝。
pub(super) fn verify(change: &Change, work: &Work, snapshot: &GatewaySnapshot) -> Result<()> {
    let intent = &work.command().intent;
    let approved = intent
        .plugin
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("plugin approval missing"))?;
    let proof = change.prove(work.active(), snapshot, &intent.node_id, &intent.creator)?;
    ensure!(
        &change.approval(approved.review_sha256, &proof)? == approved,
        "plugin action proof differs"
    );
    Ok(())
}

/// 业务作用：在工作区候选进入完整构建前检查原始声明范围，拒绝未委派字段和跨租户正文。
///
/// 参数说明：
/// - `work`：已验签且当前写入权限仍有效的工作。
/// - `bytes`：原命令唯一领域的完整原文。
///
/// 返回：平台范围或经原对象动作证明的工作区主配置成功；全局规则、错误基线或越权变化拒绝。
fn require_scope(work: &Work, bytes: &[u8]) -> Result<()> {
    let command = work.command();
    let Some(workspace) = command.intent.scope.strip_prefix("workspace.") else {
        ensure!(
            command.intent.scope == "platform",
            "node action scope differs"
        );
        return Ok(());
    };
    // 当前两份规则属于不可委派的平台资源，工作区角色不能通过完整文件替换间接修改它们。
    ensure!(
        command.intent.domain == Domain::Gateway,
        "global node rules require platform authority"
    );
    let active = work.active();
    let limit = crate::config::document::MAX_DOCUMENT_BYTES;
    let original = crate::io::bounded_io::read_file(
        &active.source_config_path,
        limit,
        "node workspace baseline",
    )?;
    ensure!(
        active
            .document_identity
            .as_ref()
            .is_some_and(|identity| identity.matches_gateway(&original)),
        "node workspace baseline identity changed"
    );
    let baseline = crate::config::document::parse(&original, limit)?;
    let candidate = crate::config::document::parse(bytes, command.intent.candidate_bytes as usize)?;
    active
        .ownership
        .validate_replacement(baseline, candidate, &command.intent.creator, workspace)
}

/// 业务作用：对隔离区完整文件重建执行语义，插件变更先静态检查，再按原审批取得准备资格。
///
/// 参数说明:
/// - `state`：真实配置根和本节点的永久绑定。
/// - `work`：含方向、原始批准和冻结活动实例的命令。
/// - `documents`：当前真实工作区的整组文档。
/// - `version`：本次候选快照版本。
/// - `prepare`：首次静态构建为假，依赖和原审批复核后为真。
///
/// 返回：符合本机权威和所选方向的完整快照，未批准的安装、权限与部署变化均拒绝。
pub(super) fn load(
    state: &AdminState,
    work: &Work,
    documents: Documents<'_>,
    version: u64,
    prepare: bool,
) -> Result<GatewaySnapshot> {
    use super::Preparation;
    let command = work.command();
    let active = work.active();
    let forward = command.envelope.phase != nasa::saga::StepPhase::Compensate.as_str();
    let mode = match command.intent.plugin.as_deref() {
        None => Preparation::Current,
        Some(_) if !prepare => Preparation::Inspect,
        Some(approved) if forward => Preparation::Approved(approved.transition_sha256),
        Some(approved) => Preparation::Restore(approved.previous_revision),
    };
    let built = super::load_documents(
        &state.cfg_path,
        documents,
        version,
        active,
        &state.config_history,
        mode,
    )?;
    let blocked = if command.intent.plugin.is_some() {
        // 签名只放开已批准的插件计划，管理连接、授权目录和存储等本地控制字段维持原约束。
        command.intent.require_plan(&built, forward)?;
        if forward {
            command.intent.require_plan(active, false)?;
        }
        crate::control::reload::shared_bootstrap_change(active, &built)
    } else {
        crate::control::reload::remote_bootstrap_change(active, &built)
    };
    ensure!(
        blocked.is_none(),
        "node candidate changes local bootstrap authority"
    );
    Ok(built)
}
