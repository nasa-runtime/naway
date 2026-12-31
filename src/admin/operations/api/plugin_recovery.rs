//! 取证始终沿用原操作的全部目标。缺席、失联、权限变更和命令在途均保留未知。

mod close;
pub(super) use close::write;

use super::{execution::Context, Domain, Error};
use crate::{
    admin::{
        management::actions::local::Local,
        operations::{
            execution::{authority, frozen::Frozen},
            model::hex,
            recovery::Inspection,
        },
        plugins::change::{execution::recover, Change},
        AdminState,
    },
    control::actions::{
        command::{Delivery, Intent},
        recovery::{Evidence, Request},
        release::{Release, Terminal},
    },
};
use futures::{stream::FuturesOrdered, StreamExt};
use serde::Serialize;
use std::{
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

const CONCURRENCY: usize = 8;

/// 业务作用：将到节点的等待时间分配给全部原目标，失联的一批不能独占整个请求窗口。
///
/// 参数说明:
/// - `targets`：本次须重新取得回报的目标数量。
///
/// 返回：每批最多等待五秒，给本地校验和共享库的确认事务留出余量。
fn reply_wait(targets: usize) -> Duration {
    let groups = targets.div_ceil(CONCURRENCY).max(1);
    Duration::from_millis((16_000 / groups as u64).min(5_000))
}

#[derive(Serialize)]
struct Observation<'a> {
    node_id: &'a str,
    node_epoch: &'a str,
    evidence: Option<Evidence>,
    evidence_sha256: Option<String>,
}

/// 业务作用：按原操作重新认证本次取证人员，确认仍持有当前执行存储与同一管理实例。
///
/// 参数说明:
/// - `context`：通过原范围读取检查的请求。
/// - `request`：从原审批正文恢复的项目及当前申请人。
///
/// 返回：已启用执行且具备原范围的独立恢复读权时返回当前发行者身份，失权或关停时拒绝。
fn authorize(context: &Context<'_>, request: &Request) -> Result<String, Error> {
    // 读正文、等待节点或数据库期间如管理代际切换，旧授权不再有效。
    if !Arc::ptr_eq(&context.state.snap.load_full(), context.snapshot) {
        return Err(Error::Denied);
    }
    let plan = authority::running(context.state, context.store, context.snapshot)?;
    recover(context.snapshot, &context.query.scope.key, request).map_err(|_| Error::Denied)?;
    Ok(plan.node_id.clone())
}

/// 业务作用：从原执行及仅供回查的历史记录装配请求，不能重新选择在线节点或套用原发布人员权限。
///
/// 参数说明:
/// - `context`：当前可信请求。
/// - `id`：原子操作的持久标识。
///
/// 返回：逐项匹配审批、原范围和当前恢复授权时返回原冻结意图及本次独立声明。
async fn original(context: &Context<'_>, id: &str) -> Result<(Arc<Frozen>, Request), Error> {
    if context.query.domain != Domain::Gateway {
        return Err(Error::Missing);
    }
    let frozen = context
        .store
        .execution_record(id, context.store.plugin_recovery_installed)
        .await?;
    let first = frozen.targets.first().ok_or(Error::Unavailable)?;
    // 不把别的项目、其它业务域或普通配置操作解释为可恢复的插件发布。
    if first.scope != context.query.scope.key
        || first.domain != Domain::Gateway
        || first.operation_id != id
        || first.plugin.is_none()
    {
        return Err(Error::Missing);
    }
    let change = Change::decode(&frozen.body)
        .map_err(|_| Error::Unavailable)?
        .ok_or(Error::Missing)?;
    let request = change.recovery_request(context.principal);
    authorize(context, &request)?;
    Ok((frozen, request))
}

/// 业务作用：在不取得写租约的前提下发出一次短期、绑定当前启动的原操作查询。
///
/// 参数说明:
/// - `state`：实际发行进程及同进程目标的本机管理入口。
/// - `context`：本次操作权限快照。
/// - `request`：已从冻结意图重建并验权的取证身份。
/// - `intent`：原目标的审批与文件基线。
/// - `definition`：原操作的完整定义摘要。
///
/// 返回：当前会话提供且双方权限仍然有效的有限证据，任何超时、失权或错代均不确认。
async fn observe(
    state: &Arc<AdminState>,
    context: &Context<'_>,
    request: &Request,
    intent: &Intent,
    definition: &str,
) -> Result<Evidence, Error> {
    let issuer = authorize(context, request)?;
    let local = if intent.node_id == issuer {
        Some(
            Local::bind(
                state.clone(),
                context.snapshot.clone(),
                &intent.baseline.cluster_id,
                true,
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
            .delivery_session(context.snapshot, intent, false, true)
            .map_err(|_| Error::Unavailable)?,
    };
    let now: u64 = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Error::Unavailable)?
        .as_millis()
        .try_into()
        .map_err(|_| Error::Unavailable)?;
    let release = Release {
        schema: 2,
        intent: intent.clone(),
        definition_digest: definition.into(),
        terminal: Terminal::Recovery(Box::new(request.clone())),
        delivery: Delivery {
            issuer_node_id: issuer,
            receiving_boot_id: address.boot,
            fence: 0,
            session: address.token,
            issued_at_ms: now,
            expires_at_ms: now.checked_add(15_000).ok_or(Error::Unavailable)?,
            resolve_compensation: false,
        },
    };
    if let Some(local) = local {
        let result = local
            .release(release)
            .await
            .map_err(|_| Error::Unavailable)?;
        result.authorize(state).map_err(|_| Error::Denied)?;
        authorize(context, request)?;
        result.evidence().cloned().ok_or(Error::Unavailable)
    } else {
        let mut ticket = state
            .management
            .offer_release(context.snapshot.clone(), release)
            .map_err(|_| Error::Unavailable)?;
        let received = ticket.receive().await.map_err(|_| Error::Unavailable)?;
        if received.closed || received.result.is_some() {
            return Err(Error::Invalid);
        }
        let value = received.evidence.clone().ok_or(Error::Unavailable)?;
        // 取证完成前复验整个签发窗口，过期回报不可成为当前操作证据。
        ticket.authorize().map_err(|_| Error::Denied)?;
        authorize(context, request)?;
        received.confirm();
        Ok(value)
    }
}

/// 业务作用：逐目标回读文件方向和未决项，按签发上限分组，不占据执行事务等待慢节点。
///
/// 参数说明:
/// - `state`：当前执行端。
/// - `context`：已核验的本次读取范围。
/// - `id`：原插件操作，已封闭时限于回读已确认的历史事实。
///
/// 返回：固定原始分母及各目标脱敏证据，无法核实的目标保留空值，不登记业务效果或释放占位。
pub(super) async fn read(
    state: &Arc<AdminState>,
    context: &Context<'_>,
    id: &str,
) -> Result<serde_json::Value, Error> {
    let (frozen, request) = original(context, id).await?;
    let status = context.store.inspect_recovery(&frozen).await?;
    let targets = collect(state, context, &frozen, &request, &status).await?;
    let known = targets
        .iter()
        .filter(|row| row.evidence_sha256.is_some())
        .count();
    Ok(serde_json::json!({
        "cluster_id":frozen.targets[0].baseline.cluster_id,
        "operation_id":id,
        "candidate_sha256":hex(&frozen.targets[0].candidate_sha256),
        "workspace":request.workspace,
        "target_count":targets.len(),
        "known":known,
        "targets":targets,
        "workflow_sha256":status.workflow_sha256,
        "proposed":status.proposed.as_ref().map(|entry| entry.summary(&frozen)).transpose()?,
        "approved":status.approved.as_ref().map(|entry| entry.summary(&frozen)).transpose()?,
        "closed_count":status.closed.iter().filter(|v|v.is_some()).count(),
        "restore_enabled":context.store.plugin_restore_installed,
        "write_enabled":context.store.plugin_recovery_installed && close::writer(context,&request).is_ok(),
    }))
}

/// 业务作用：只对未确认目标重新取证。共享库已验证的关闭收据是原代际永久事实。
///
/// 参数说明:
/// - `state`：实际管理发行进程。
/// - `context`：通过认证的请求。
/// - `frozen`：全量原目标，不能按当前在线状态缩小。
/// - `request`：独立查询授权。
/// - `status`：同一恢复操作已有的已核实收据。
///
/// 返回：保持原始顺序的节点证据，不可达目标为空，不按新代际推断旧操作。
async fn collect<'a>(
    state: &Arc<AdminState>,
    context: &Context<'_>,
    frozen: &'a Frozen,
    request: &Request,
    status: &Inspection,
) -> Result<Vec<Observation<'a>>, Error> {
    let definition = &frozen.definition.digest();
    let operator = request;
    let mut targets = Vec::with_capacity(frozen.targets.len());
    let wait = reply_wait(frozen.targets.len());
    for group in frozen.targets.chunks(CONCURRENCY) {
        let mut work = FuturesOrdered::new();
        for intent in group {
            let mut read = operator.clone();
            read.origin = Some(
                *frozen
                    .origins
                    .get(intent.target_index as usize)
                    .ok_or(Error::Unavailable)?,
            );
            work.push_back(async move {
                // 已归还原槽的目标可以承接新提案，绝不向它重发旧操作。
                let evidence = match status.closed.get(intent.target_index as usize) {
                    Some(Some(evidence)) => Some(evidence.clone()),
                    // 超时只留下未知，不能以失联即时替代节点已关闭的证据。
                    _ => tokio::time::timeout(
                        wait,
                        observe(state, context, &read, intent, definition),
                    )
                    .await
                    .ok()
                    .and_then(Result::ok),
                };
                let evidence_sha256 = evidence
                    .as_ref()
                    .and_then(|value| value.digest(intent).ok());
                Observation {
                    node_id: &intent.node_id,
                    node_epoch: &intent.baseline.node_admission_epoch,
                    evidence,
                    evidence_sha256,
                }
            });
        }
        while let Some(row) = work.next().await {
            targets.push(row);
        }
    }
    authorize(context, request)?;
    Ok(targets)
}
