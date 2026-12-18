//! 发行端先取得明确持久发送权，再进入真实节点工作，完整报告提交之前不确认节点RPC。

use super::{advance::Sending, authority};
use crate::{
    admin::{
        management::runtime_actions::Local,
        operations::{model::Error, Store},
        AdminState,
    },
    config::GatewaySnapshot,
};
use nasa::outbox::OutboxEvent;
use std::{sync::Arc, time::Duration};

/// 业务作用：投递独立运行态事件，旧事件只退场，未知发送只排查询而不重复原不可逆效果。
///
/// 参数说明：
/// - `state`：同一真实管理owner。
/// - `store`：唯一 operations 数据源与固定父操作存储。
/// - `owner`：本进程固定随机发送身份。
/// - `event`：NASA 实际领取的原独立聚合事件。
///
/// 返回：已明确保存原报告或已明确记录未知并退场时成功；未知事务保持原事件待接管。
pub(in crate::admin::operations) async fn deliver(
    state: &Arc<AdminState>,
    store: &Store,
    owner: &[u8; 16],
    event: &OutboxEvent,
) -> Result<(), Error> {
    let snapshot = state.snap.load_full();
    let running = || authority::running(state, store, &snapshot).map(|_| ());
    let authorize = |frozen: &super::model::Frozen, intent: &_, phase| {
        authority::phase(
            state,
            store,
            &snapshot,
            intent,
            phase,
            &frozen.ingress_authority,
        )
    };
    let Some(mut sending) = store
        .prepare_runtime_send(event, owner, &running, &authorize)
        .await?
    else {
        return Ok(());
    };
    let plan = authority::running(state, store, &snapshot)?;
    let local = if sending.intent.target.node_id == plan.node_id {
        match Local::new(
            state.clone(),
            snapshot.clone(),
            &store.plan.config.cluster_id,
        ) {
            Ok(local) => Some(local),
            Err(_) => return unknown(state, store, &snapshot, &sending).await,
        }
    } else {
        None
    };
    let address = match &local {
        Some(local) => local.address(),
        None => match state.management.remote_runtime_action_session(
            &snapshot,
            &sending.intent,
            sending.phase,
        ) {
            Ok(address) => address,
            Err(_) => return unknown(state, store, &snapshot, &sending).await,
        },
    };
    let command = match sending.command(plan.node_id.clone(), address.boot, address.token) {
        Ok(command) => command,
        Err(_) => return unknown(state, store, &snapshot, &sending).await,
    };
    if authority::phase(
        state,
        store,
        &snapshot,
        &sending.intent,
        sending.phase,
        &sending.ingress_authority,
    )
    .is_err()
    {
        return unknown(state, store, &snapshot, &sending).await;
    }
    if let Some(local) = local {
        let received =
            match tokio::time::timeout(Duration::from_secs(12), local.execute(command)).await {
                Ok(Ok(received)) => received,
                _ => return unknown(state, store, &snapshot, &sending).await,
            };
        let confirm = || {
            authority::phase(
                state,
                store,
                &snapshot,
                &sending.intent,
                sending.phase,
                &sending.ingress_authority,
            )?;
            received.authorize(state).map_err(|_| Error::Denied)
        };
        store
            .accept_runtime_report(&sending, &received.report, &confirm)
            .await?;
        confirm()?;
    } else {
        let mut ticket = match state
            .management
            .offer_runtime_action(snapshot.clone(), command)
        {
            Ok(ticket) => ticket,
            Err(_) => return unknown(state, store, &snapshot, &sending).await,
        };
        let received = match tokio::time::timeout(Duration::from_secs(12), ticket.receive()).await {
            Ok(Ok(received)) => received,
            _ => {
                // 等待失败时先释放原节点槽，再落库核实未知结果，避免存储等待阻塞后继投递。
                drop(ticket);
                return unknown(state, store, &snapshot, &sending).await;
            }
        };
        let confirm = || {
            authority::phase(
                state,
                store,
                &snapshot,
                &sending.intent,
                sending.phase,
                &sending.ingress_authority,
            )?;
            ticket.authorize().map_err(|_| Error::Denied)
        };
        store
            .accept_runtime_report(&sending, &received.report, &confirm)
            .await?;
        confirm()?;
        // 完整原报告、首次稳定结果和旧队列退场全部明确提交后，才允许节点RPC收到ACK。
        received.confirm();
    }
    Ok(())
}

/// 业务作用：把发送后的依赖或网络失败保存为原未知责任，下一事件必须按原持久标记查询。
///
/// 参数说明：
/// - `state`：本轮真实管理owner。
/// - `store`：原共享存储。
/// - `snapshot`：本轮始终使用的精确活动实例。
/// - `sending`：已经明确提交的原发送身份。
///
/// 返回：未知记录及旧事件退场明确提交时成功；撤权或未知提交继续保留原事件。
async fn unknown(
    state: &AdminState,
    store: &Store,
    snapshot: &Arc<GatewaySnapshot>,
    sending: &Sending,
) -> Result<(), Error> {
    store
        .fail_runtime_send(sending, &|| {
            authority::running(state, store, snapshot).map(|_| ())
        })
        .await
}
