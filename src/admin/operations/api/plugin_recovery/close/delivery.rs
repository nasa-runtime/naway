//! 逐目标封闭时不持数据库事务等待节点。节点关闭和共享退还之间的中断由原收据重查。

use super::{pair, AdminState, Arc, Context, Decision, Error, Frozen, Inspection, Request, Value};
use crate::{
    admin::management::actions::local::Local,
    control::actions::{
        command::Intent,
        release::{Release, Terminal},
    },
};
use futures::{stream::FuturesUnordered, StreamExt};
use tokio::sync::Mutex;

use super::super::{reply_wait, CONCURRENCY};

/// 业务作用：向一个原节点投递经当前双方复验的封闭声明，收据必须和原租约一起提交。
///
/// 参数说明:
/// - `state`：发行端进程及实际管理会话。
/// - `context`：本次操作的调用主体和原范围。
/// - `frozen`：原执行全部业务意图。
/// - `read`：从原审批恢复的项目归属。
/// - `decision`：仍在有效期内的独立封闭决议。
/// - `intent`：本次要退还的唯一原目标。
/// - `confirmations`：同一请求共用的确认队列，只在收到节点完整回报后占用。
///
/// 返回：节点持久关闭且共享退还已明确提交时成功。超时、失权或错代时只允许重查原操作。
async fn target(
    state: &Arc<AdminState>,
    context: &Context<'_>,
    frozen: &Frozen,
    read: &Request,
    decision: &Decision,
    intent: &Intent,
    confirmations: &Mutex<()>,
) -> Result<(), Error> {
    let request = decision.request(read, intent)?;
    let authorize = || {
        pair(context, read, decision)?;
        super::authorize(context, &request).map(|_| ())
    };
    let issuer = super::authorize(context, &request)?;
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
    // 原投递租约一经替换，先前持有者不能确认共享释放；节点并行检查旧命令是否已改变原证据。
    let owner = context.store.execution_owner()?;
    let lease = context
        .store
        .acquire_delivery(intent, &owner, Some(decision), &authorize)
        .await?;
    let mut delivery = lease.into_delivery(intent, issuer, address.boot, address.token)?;
    let approval = request.close.as_ref().ok_or(Error::Denied)?;
    delivery.expires_at_ms = delivery.expires_at_ms.min(approval.expires_at_ms);
    if delivery.expires_at_ms.saturating_sub(delivery.issued_at_ms) < 2_000 {
        return Err(Error::Expired);
    }
    let release = Release {
        schema: 2,
        intent: intent.clone(),
        definition_digest: frozen.definition.digest(),
        terminal: Terminal::Recovery(Box::new(request.clone())),
        delivery,
    };
    authorize()?;
    let wait = reply_wait(frozen.targets.len());
    if let Some(local) = local {
        let received = tokio::time::timeout(wait, local.release(release.clone()))
            .await
            .map_err(|_| Error::Unavailable)?
            .map_err(|_| Error::Unavailable)?;
        let proof = received.evidence().ok_or(Error::Unavailable)?;
        let confirm = || {
            authorize()?;
            received.authorize(state).map_err(|_| Error::Denied)
        };
        let _turn = confirmations.lock().await;
        context
            .store
            .confirm_delivery(frozen, &release, &owner, Some((decision, proof)), &confirm)
            .await?;
    } else {
        let mut ticket = state
            .management
            .offer_release(context.snapshot.clone(), release.clone())
            .map_err(|_| Error::Unavailable)?;
        let received = tokio::time::timeout(wait, ticket.receive())
            .await
            .map_err(|_| Error::Unavailable)?
            .map_err(|_| Error::Unavailable)?;
        if !received.closed || received.result.is_some() {
            return Err(Error::Conflict);
        }
        let proof = received.evidence.as_ref().ok_or(Error::Unavailable)?;
        let confirm = || {
            authorize()?;
            ticket.authorize().map_err(|_| Error::Denied)
        };
        // 回报可以并行到达，同一请求逐个核实原租约，避免互相争抢工作流推进锁。
        let _turn = confirmations.lock().await;
        context
            .store
            .confirm_delivery(frozen, &release, &owner, Some((decision, proof)), &confirm)
            .await?;
        // 共享事务明确完成才能解除节点等待。确认中断时不得重新执行原正向或补偿。
        received.confirm();
    }
    Ok(())
}

/// 业务作用：仅对未在共享库确认的原目标继续封闭，失联或证据变化不妨碍保存其它节点的真实收据。
///
/// 参数说明:
/// - `state`：本次管理发行进程。
/// - `context`：独立授权的原作用域请求。
/// - `frozen`：原操作的有序目标。
/// - `request`：原项目和本次认证人员。
/// - `status`：先前已经确认的收据及复核决定。
/// - `decision`：客户端明确确认的唯一审批。
///
/// 返回：按共享库回读的实际进度，只有全量确认才报告封闭终态。部分进度必须继续按原身份重查。
pub(super) async fn finish(
    state: &Arc<AdminState>,
    context: &Context<'_>,
    frozen: &Frozen,
    request: &Request,
    status: &Inspection,
    decision: &Decision,
) -> Result<Value, Error> {
    let confirmations = Mutex::new(());
    let mut pending = frozen
        .targets
        .iter()
        .zip(&status.closed)
        .filter_map(|(intent, confirmed)| confirmed.is_none().then_some(intent));
    let mut work = FuturesUnordered::new();
    let mut fault = None;
    loop {
        if fault.is_none() {
            for intent in pending.by_ref().take(CONCURRENCY - work.len()) {
                work.push(Box::pin(target(
                    state,
                    context,
                    frozen,
                    request,
                    decision,
                    intent,
                    &confirmations,
                )));
            }
        }
        let Some(result) = work.next().await else {
            break;
        };
        // 失权或出现不确定提交后停止发出新命令，已在途的确认仍须逐笔核实。
        if let Err(error @ (Error::Denied | Error::Expired | Error::OutcomeUnknown)) = result {
            if fault.is_none() || matches!(error, Error::OutcomeUnknown) {
                fault = Some(error);
            }
        }
    }
    if let Some(error) = fault {
        return Err(error);
    }
    let after = context.store.inspect_recovery(frozen).await?;
    let current = after
        .approved
        .as_ref()
        .filter(|entry| entry.digest == decision.digest)
        .ok_or(Error::Conflict)?;
    pair(context, request, current)?;
    let mut summary = current.summary(frozen)?;
    summary["closed_count"] =
        Value::from(after.closed.iter().filter(|entry| entry.is_some()).count());
    summary["target_count"] = Value::from(frozen.targets.len());
    summary["pending"] = Value::Array(
        frozen
            .targets
            .iter()
            .zip(after.closed)
            .filter_map(|(intent, closed)| {
                closed
                    .is_none()
                    .then_some(Value::String(intent.node_id.clone()))
            })
            .collect(),
    );
    Ok(summary)
}
