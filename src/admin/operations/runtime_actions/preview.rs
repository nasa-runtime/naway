//! 独立条件从实际受信成员读取，超时和能力缺席保留在原全分母中，不接受浏览器提供节点地址。

use super::{
    authority,
    model::{Assessment, Member, Preview},
};
use crate::{
    admin::{
        cluster,
        management::runtime_actions::Local,
        operations::{model::Error, Store},
        AdminState,
    },
    config::GatewaySnapshot,
    control::runtime_actions::{
        authorization::{self, Access},
        command::MAX_OPERATION_MS,
        input::{decimal, Action},
        inspection::{Command, Request, Target},
    },
};
use futures::{stream, StreamExt};
use std::{
    collections::BTreeMap,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

/// 业务作用：按当前明确声明的运行态成员收集实际独立条件，原分母不会因失联、慢响应或未支持而缩减。
///
/// 参数说明：
/// - `state`：当前实际控制面owner。
/// - `store`：同一永久集群的受管资源。
/// - `snapshot`：本次权限和成员目录共用的精确活动实例。
/// - `principal`：入口实际认证的稳定主体。
/// - `scope`：明确选择的平台或工作区范围。
/// - `action`：完整类型化原生动作，不含节点地址。
/// - `operation_ms`：首次创建后固定的业务窗口，接管不刷新。
///
/// 返回：六秒总预算内的完整有序分母，最多四个同时条件请求；错权限、空目录或配置换代拒绝。
pub(super) async fn collect(
    state: &Arc<AdminState>,
    store: &Store,
    snapshot: &Arc<GatewaySnapshot>,
    principal: &str,
    scope: &str,
    action: &Action,
    operation_ms: &str,
) -> Result<Preview, Error> {
    let plan = authority::running(state, store, snapshot)?;
    action
        .clone()
        .prepare(String::new())
        .map_err(|_| Error::Invalid)?;
    if !(1000..=MAX_OPERATION_MS).contains(&decimal(operation_ms).map_err(|_| Error::Invalid)?) {
        return Err(Error::Invalid);
    }
    for access in [Access::Read, Access::Execute] {
        authorization::check_action(snapshot, principal, scope, action, access)
            .map_err(|_| Error::Denied)?;
    }
    let receiver = plan.receiver.as_ref().ok_or(Error::Unavailable)?;
    let observations: BTreeMap<_, _> = state
        .management
        .observations(&plan)
        .into_iter()
        .map(|entry| (entry.id.clone(), entry))
        .collect();
    let mut members = BTreeMap::new();
    let mut requests = BTreeMap::new();
    for node in &receiver.runtime_targets {
        let entry = observations.get(node);
        members.insert(
            node.clone(),
            Member {
                node_id: node.clone(),
                boot_id: entry
                    .and_then(|entry| entry.facts.as_ref().map(|facts| facts.boot_id.clone())),
                assessment: Assessment::Unavailable,
            },
        );
        if let Some(entry) = entry {
            if let (Some(facts), Some(baseline)) =
                (&entry.facts, &entry.action_baseline.node_baseline)
            {
                if entry.availability == "available"
                    && facts.ready
                    && matches!(facts.mode.as_str(), "data" | "sidecar" | "all-in-one")
                {
                    let target = Target {
                        node_id: node.clone(),
                        boot_id: facts.boot_id.clone(),
                        config_version: facts.config_version.to_string(),
                        config_fingerprint: facts
                            .config_fingerprint
                            .clone()
                            .ok_or(Error::Unavailable)?,
                        baseline: baseline.as_ref().clone(),
                    };
                    requests.insert(node.clone(), request(principal, scope, action, target)?);
                }
            }
        }
    }
    let local = snapshot
        .admin_operations
        .as_ref()
        .is_some_and(|plan| plan.config.runtime_actions.local_target);
    if local {
        if !state.mode.runs_data() || members.contains_key(&plan.node_id) {
            return Err(Error::Unavailable);
        }
        let facts = cluster::facts::collect(state, snapshot);
        members.insert(
            plan.node_id.clone(),
            Member {
                node_id: plan.node_id.clone(),
                boot_id: Some(facts.boot_id.clone()),
                assessment: Assessment::Unavailable,
            },
        );
    }
    if members.is_empty() || members.len() > crate::config::operations::MAX_TARGETS {
        return Err(Error::Invalid);
    }
    let deadline = tokio::time::Instant::now() + Duration::from_secs(6);
    if local {
        let baseline =
            tokio::time::timeout_at(deadline, cluster::baseline::collect(state, snapshot))
                .await
                .map_err(|_| Error::Unavailable)?;
        let facts = cluster::facts::collect(state, snapshot);
        if facts.ready {
            if let Some(baseline) = baseline.node_baseline {
                requests.insert(
                    plan.node_id.clone(),
                    request(
                        principal,
                        scope,
                        action,
                        Target {
                            node_id: plan.node_id.clone(),
                            boot_id: facts.boot_id,
                            config_version: facts.config_version.to_string(),
                            config_fingerprint: facts
                                .config_fingerprint
                                .ok_or(Error::Unavailable)?,
                            baseline: baseline.as_ref().clone(),
                        },
                    )?,
                );
            }
        }
    }
    let local_id = plan.node_id.clone();
    let issuer = plan.node_id.clone();
    let mut work = stream::iter(requests.into_values().map(|request| {
        let state = state.clone();
        let snapshot = snapshot.clone();
        let local = request.target.node_id == local_id;
        let issuer = issuer.clone();
        async move {
            let id = request.target.node_id.clone();
            (id, inspect(&state, &snapshot, request, issuer, local).await)
        }
    }))
    .buffer_unordered(4);
    while let Ok(Some((node, result))) = tokio::time::timeout_at(deadline, work.next()).await {
        if let Ok(assessment) = result {
            members.get_mut(&node).ok_or(Error::Unavailable)?.assessment = assessment;
        }
    }
    // 超时只撤销本次读取等待；预置的原成员仍在分母中，未取得证据的条目没有补造基线。
    drop(work);
    authority::running(state, store, snapshot)?;
    let preview = Preview {
        cluster: store.plan.config.cluster_id.clone(),
        principal: principal.into(),
        scope: scope.into(),
        ingress_authority: authorization::authority(snapshot, scope).ok_or(Error::Denied)?,
        action: action.clone(),
        operation_ms: operation_ms.into(),
        members: members.into_values().collect(),
    };
    preview.condition().map_err(|_| Error::Unavailable)?;
    Ok(preview)
}

/// 业务作用：为一次原目标检查分配独立身份，绑定原主体、完整动作和实际持久基线。
///
/// 参数说明：
/// - `principal`：入口真实主体。
/// - `scope`：明确授权范围。
/// - `action`：原完整类型化动作。
/// - `target`：可信当前目录或本机读取的实际目标。
///
/// 返回：严格有限检查；非法目标、范围或熵源失败在任何网络发送之前拒绝。
fn request(
    principal: &str,
    scope: &str,
    action: &Action,
    target: Target,
) -> Result<Request, Error> {
    let mut random = [0_u8; 16];
    getrandom::getrandom(&mut random).map_err(|_| Error::Unavailable)?;
    let request = Request {
        schema: 1,
        inspection_id: crate::admin::operations::model::hex(&random),
        principal: principal.into(),
        scope: scope.into(),
        action: action.clone(),
        target,
    };
    request.validate().map_err(|_| Error::Invalid)?;
    Ok(request)
}

/// 业务作用：通过独立签名和真实节点工作取得原条件，消息受理本身不构成后续执行资格。
///
/// 参数说明：
/// - `state`：实际管理owner。
/// - `snapshot`：原精确活动实例。
/// - `request`：已经严格绑定的原条件。
/// - `issuer`：当前计划的发行节点身份。
/// - `local`：原固定目标是否为本机真实数据角色。
///
/// 返回：当前原会话确认的完整条件；超时、能力缺席和原基线变化都不生成执行证明。
async fn inspect(
    state: &Arc<AdminState>,
    snapshot: &Arc<GatewaySnapshot>,
    request: Request,
    issuer: String,
    local: bool,
) -> Result<Assessment, Error> {
    let local = if local {
        Some(
            Local::new(
                state.clone(),
                snapshot.clone(),
                &request.target.baseline.cluster_id,
            )
            .map_err(|_| Error::Unavailable)?,
        )
    } else {
        None
    };
    let address = match &local {
        Some(local) => local.address(),
        None => state
            .management
            .remote_runtime_inspection_session(snapshot, &request)
            .map_err(|_| Error::Unavailable)?,
    };
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Error::Unavailable)?
        .as_millis();
    let issued = u64::try_from(now)
        .ok()
        .filter(|value| *value > 0 && *value <= i64::MAX as u64 - 6000)
        .ok_or(Error::Unavailable)?;
    let command = Command {
        request: request.clone(),
        issuer_node_id: issuer,
        session: address.token,
        issued_at_ms: issued.to_string(),
        expires_at_ms: (issued + 6000).to_string(),
    };
    let evidence = if let Some(local) = local {
        let inspected = local
            .inspect(command)
            .await
            .map_err(|_| Error::Unavailable)?;
        inspected.authorize(state).map_err(|_| Error::Denied)?;
        inspected.evidence
    } else {
        let mut ticket = state
            .management
            .offer_runtime_inspection(snapshot.clone(), command)
            .map_err(|_| Error::Unavailable)?;
        let evidence = ticket.receive().await.map_err(|_| Error::Unavailable)?;
        ticket.authorize().map_err(|_| Error::Denied)?;
        evidence
    };
    evidence
        .validate(&request)
        .map_err(|_| Error::Unavailable)?;
    Ok(Assessment::Checked {
        inspection_id: request.inspection_id,
        target: Box::new(request.target),
        evidence,
    })
}
