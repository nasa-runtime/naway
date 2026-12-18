//! 共享运行态发行只接受当前独立开关与原主体权限，不混用节点检查得到的独立权限摘要。

use crate::{
    admin::{
        operations::{model::Error, Store},
        AdminState,
    },
    config::GatewaySnapshot,
    control::runtime_actions::{
        authorization::{self, Access},
        command::{Intent, Phase},
    },
};
use std::sync::Arc;

/// 业务作用：为独立运行态域复验当前资源、发行身份和持久结构，不从配置或材料域继承运行权。
///
/// 参数说明：
/// - `state`：实际管理owner及当前完整快照。
/// - `store`：唯一 operations datasource 与连接池。
/// - `snapshot`：本轮事务与网络共同冻结的精确活动实例。
///
/// 返回：当前同集群发行计划；关闭、停机、旧快照、缺结构或异源资源拒绝。
pub(in crate::admin::operations) fn running(
    state: &AdminState,
    store: &Store,
    snapshot: &Arc<GatewaySnapshot>,
) -> Result<Arc<crate::admin::management::Plan>, Error> {
    if store.stopping.is_cancelled()
        || !store.outbox_accounting_installed
        || !store.runtime_installed
        || store.workflow.get().is_none()
        || !Arc::ptr_eq(&state.snap.load_full(), snapshot)
        || !state
            .operations
            .get()
            .is_some_and(|installed| std::ptr::eq(installed.as_ref(), store))
        || !snapshot.admin_auth.enabled
        || !snapshot.admin_auth.rbac_enabled
        || !snapshot.admin_audit.enabled
        || !snapshot.admin_audit.fsync
        || !snapshot.admin_operations.as_ref().is_some_and(|plan| {
            plan.config.runtime_actions.enabled && plan.same_bootstrap(&store.plan)
        })
        || nasa::outbox::pgsql::outbox_tenant_quota_of(&store.plan.config.cluster_id) != Some(16)
    {
        return Err(Error::Unavailable);
    }
    let plan = state
        .management
        .action_plan(snapshot, &store.plan.config.cluster_id)
        .map_err(|_| Error::Denied)?;
    if plan
        .receiver
        .as_ref()
        .is_none_or(|receiver| receiver.runtime_targets.is_empty())
        && !snapshot
            .admin_operations
            .as_ref()
            .is_some_and(|plan| plan.config.runtime_actions.local_target && state.mode.runs_data())
    {
        // 空目录不能被报成可发行；显式本机目标仍要求真实数据角色，不能把Admin自身补作数据节点。
        return Err(Error::Unavailable);
    }
    Ok(plan)
}

/// 业务作用：按真实阶段复验原主体与入口冻结权威，查询只恢复读取而不要求已撤销的原写摘要。
///
/// 参数说明：
/// - `state`：当前实际管理owner。
/// - `store`：原持久资源身份。
/// - `snapshot`：本轮保留的精确活动实例。
/// - `intent`：原节点完整意图，节点权限摘要由该节点独立复验。
/// - `phase`：当前准备、执行、查询或关闭阶段。
/// - `ingress_authority`：原创建入口独立冻结的权限摘要，不使用其它节点自报摘要替代。
///
/// 返回：原主体在同范围仍具当前阶段权限时成功；新增效果还要求入口原权威未变。
pub(super) fn phase(
    state: &AdminState,
    store: &Store,
    snapshot: &Arc<GatewaySnapshot>,
    intent: &Intent,
    phase: Phase,
    ingress_authority: &[u8; 32],
) -> Result<(), Error> {
    let plan = running(state, store, snapshot)?;
    let access = match phase {
        Phase::Query => Access::Read,
        Phase::Cancel | Phase::Release => Access::Release,
        Phase::Prepare | Phase::Execute => Access::Execute,
    };
    if intent.target.baseline.cluster_id != store.plan.config.cluster_id {
        return Err(Error::Denied);
    }
    authorization::check_action(
        snapshot,
        &intent.principal,
        &intent.scope,
        &intent.action,
        access,
    )
    .map_err(|_| Error::Denied)?;
    if access == Access::Execute {
        // 每个数据节点具有独立权威；发行侧只能比对原入口摘要，节点侧再比对其原检查摘要，不能要求两者相等。
        if authorization::authority(snapshot, &intent.scope) != Some(*ingress_authority)
            || (intent.target.node_id == plan.node_id
                && !snapshot
                    .admin_operations
                    .as_ref()
                    .is_some_and(|plan| plan.config.runtime_actions.local_target))
        {
            return Err(Error::Denied);
        }
    }
    Ok(())
}
