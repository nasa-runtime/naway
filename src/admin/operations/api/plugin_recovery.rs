//! 取证始终沿用原操作的全部目标。缺席、失联、权限变更和命令在途均保留未知。

use super::{execution::Context, Domain, Error};
use crate::{
    admin::{
        management::actions::local::Local,
        operations::{
            execution::{authority, frozen::Frozen},
            model::hex,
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
    time::{SystemTime, UNIX_EPOCH},
};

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
    let plan = authority::running(context.state, context.store, context.snapshot)?;
    recover(context.snapshot, &context.query.scope.key, request).map_err(|_| Error::Denied)?;
    Ok(plan.node_id.clone())
}

/// 业务作用：从仍占用容量的原执行装配请求，不能重新选择在线节点或套用原发布人员权限。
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
    let frozen = context.store.load_execution(id).await?;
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
/// - `id`：仍有占位的原插件操作。
///
/// 返回：固定原始分母及各目标脱敏证据，无法核实的目标保留空值，不登记业务效果或释放占位。
pub(super) async fn read(
    state: &Arc<AdminState>,
    context: &Context<'_>,
    id: &str,
) -> Result<serde_json::Value, Error> {
    let (frozen, request) = original(context, id).await?;
    let definition = &frozen.definition.digest();
    let operator = &request;
    let mut targets = Vec::with_capacity(frozen.targets.len());
    for group in frozen.targets.chunks(8) {
        let mut work = FuturesOrdered::new();
        for intent in group {
            work.push_back(async move {
                let evidence = observe(state, context, operator, intent, definition)
                    .await
                    .ok();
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
    authorize(context, &request)?;
    let known = targets
        .iter()
        .filter(|row| row.evidence_sha256.is_some())
        .count();
    Ok(serde_json::json!({
        "operation_id":id,
        "candidate_sha256":hex(&frozen.targets[0].candidate_sha256),
        "workspace":request.workspace,
        "target_count":targets.len(),
        "known":known,
        "targets":targets,
    }))
}
