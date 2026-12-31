//! 预览方和批准方分别按当前角色核对同一份已持久化的原目标证据。

use super::{execution::Context, Domain, Error};
use crate::{
    admin::{management::FRESHNESS, operations::plugin_reviews::Verified},
    config::model::{AdminAction, AdminResource},
    control::ownership::config::Action,
};
use std::sync::Arc;

/// 业务作用：在授权的提案范围内还原完整已审差异，复核人不需要下载整份节点配置。
///
/// 参数说明:
/// - `context`：经过身份验证的提案范围与管理快照。
/// - `id`：持久提案标识。
///
/// 返回：原创建者及有权复核的主体可以查看审阅依据。归属变化或记录缺失时不返回部分内容。
pub(super) async fn read(context: &Context<'_>, id: &str) -> Result<serde_json::Value, Error> {
    let verified = authorized(context, id, false).await?;
    Ok(serde_json::json!({
        "plugin_review": verified.seal,
        "rollout_policy": verified.change.rollout,
        "record": verified.record,
    }))
}

/// 业务作用：将审批人确认的摘要与原所有者、原目标及控制端当前节点观察逐项匹配。
///
/// 参数说明:
/// - `context`：本次复核请求的认证和管理状态。
/// - `id`：原持久提案标识。
/// - `confirmed`：复核人确认的完整审阅摘要。
///
/// 返回：目标未被替代、原文和计划没有变化时允许进入数据库复核，失联、换代和权限漂移均拒绝。
pub(super) async fn confirm(context: &Context<'_>, id: &str, confirmed: &str) -> Result<(), Error> {
    let verified = authorized(context, id, true).await?;
    if verified.seal.review_sha256 != confirmed || verified.seal.approved_at_ms.is_some() {
        return Err(Error::Conflict);
    }
    let plan = context
        .snapshot
        .admin_management
        .as_ref()
        .ok_or(Error::Unavailable)?;
    let observed = context.state.management.observations(plan);
    for node in &verified.record.targets {
        let target = &node.target;
        let origin = verified
            .change
            .originals
            .get(&target.node_id)
            .ok_or(Error::Conflict)?;
        // 必须来自同一次新鲜观察。不能把当前启动与旧计划拼接，或把离线节点从批准范围移除。
        let item = observed
            .iter()
            .find(|item| item.id == target.node_id)
            .ok_or(Error::Conflict)?;
        if item.availability != "available"
            || item.at.is_none_or(|at| at.elapsed() >= FRESHNESS)
            || item.action_baseline.availability != "available"
            || item.action_baseline.node_baseline.as_deref() != target.node_baseline.as_ref()
            || item.plugins.as_ref().and_then(|plugin| plugin.revision()) != Some(origin.revision)
            || item.facts.as_ref().is_none_or(|facts| {
                !facts.ready
                    || facts.boot_id != target.boot_id
                    || facts.config_version != target.base_version
                    || facts.config_fingerprint.as_ref() != Some(&target.base_fingerprint)
            })
        {
            return Err(Error::Conflict);
        }
    }
    Ok(())
}

/// 业务作用：复核创建者与操作主体各自在原权限域中的资格，已保存的审批意图不能替代当前认证。
///
/// 参数说明:
/// - `context`：已冻结当前配置代的认证请求。
/// - `id`：原持久提案标识。
/// - `write`：本次是否要赋予独立复核结果以批准效力。
///
/// 返回：本次操作可以使用的持久依据，权限不足、原用户失权或配置已换代时拒绝。
async fn authorized(context: &Context<'_>, id: &str, write: bool) -> Result<Verified, Error> {
    if context.query.domain != Domain::Gateway {
        return Err(Error::Missing);
    }
    let scope = &context.query.scope;
    let record = context.store.read_plugin_review(&scope.key, id).await?;
    if !Arc::ptr_eq(&context.state.snap.load_full(), context.snapshot) {
        return Err(Error::Conflict);
    }
    record
        .change
        .validate(context.snapshot, &scope.key, &record.record.creator)
        .map_err(|_| Error::Denied)?;
    if !write && record.record.creator == context.principal {
        scope.check(
            context.snapshot,
            context.principal,
            Domain::Gateway,
            Action::Write,
        )?;
        return Ok(record);
    }
    scope.check(
        context.snapshot,
        context.principal,
        Domain::Gateway,
        Action::Review,
    )?;
    let viewer = record
        .change
        .identity(context.snapshot, context.principal)
        .map_err(|_| Error::Denied)?;
    if !viewer.allows(AdminResource::PluginReviews, AdminAction::Read)
        || write
            && (!viewer.allows(AdminResource::PluginReviews, AdminAction::Write)
                || record.record.creator == context.principal)
    {
        return Err(Error::Denied);
    }
    Ok(record)
}
