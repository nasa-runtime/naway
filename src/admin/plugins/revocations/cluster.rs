//! 集群操作与本机应急共用身份校验，但请求、确认和外送都使用独立的持久事实。
use super::{
    destination, hex, json, plain, AdminState, BoxBody, Command, Delivery, GatewaySnapshot,
};
use crate::{
    admin::operations::plugin_revocations::{Authority, Decision},
    control::ownership::Owner,
};
use hyper::{Response, StatusCode};
use std::{
    sync::{Arc, Weak},
    time::Duration,
};
use tokio::sync::{Notify, Semaphore};

pub(super) static WRITES: Semaphore = Semaphore::const_new(4);

/// 业务作用：取得原发行集群上已验证的撤权存储，禁止静默降级为单机记录。
///
/// 参数说明:
/// - `state`：管理生命周期及实际打开的操作存储。
/// - `active`：完成身份与工作区校验的当前配置代。
///
/// 返回：当前接收端和迁移合同均支持撤权时提供持久服务，否则不受理。
pub(super) fn authority<'a>(
    state: &'a AdminState,
    active: &GatewaySnapshot,
) -> Option<&'a Authority> {
    let receiver = active.admin_management.as_ref()?;
    if !receiver.plugin_revocations_enabled() {
        return None;
    }
    state.operations.get()?.revocations.as_ref()
}

/// 业务作用：核查已保存的集群应急身份，不按当前在线节点重建历史确认范围。
///
/// 参数说明:
/// - `state`：当前管理服务。
/// - `active`：本次读取所属的配置代。
/// - `owner`：认证工作区的完整身份，无值表示平台权限。
/// - `id`：精确操作身份，省略时只列出近期身份。
///
/// 返回：有界操作身份或逐节点证据。失权、读失败和确实没有记录分别报告。
pub(super) async fn lookup(
    state: &AdminState,
    active: &Arc<GatewaySnapshot>,
    owner: Option<&Owner>,
    id: Option<&str>,
) -> Response<BoxBody> {
    let Some(ledger) = authority(state, active) else {
        return plain(
            StatusCode::SERVICE_UNAVAILABLE,
            "cluster plugin revocation unavailable\n",
        );
    };
    let result = match id {
        Some(value) if hex(value).is_ok() => ledger.status(value, owner).await,
        Some(_) => return plain(StatusCode::NOT_FOUND, "not found\n"),
        None => ledger.recent(owner).await.map(Some),
    };
    // 等待数据库期间配置可能换代，旧授权不再有权查看目标身份与租约上界。
    if !Arc::ptr_eq(active, &state.snap.load_full()) {
        return plain(StatusCode::CONFLICT, "plugin generation changed\n");
    }
    match result {
        Ok(Some(value)) => json(StatusCode::OK, value),
        Ok(None) => plain(StatusCode::NOT_FOUND, "unknown plugin revocation\n"),
        Err(_) => plain(
            StatusCode::SERVICE_UNAVAILABLE,
            "cluster plugin revocation read unavailable\n",
        ),
    }
}

/// 业务作用：在独立撤权通道冻结全部原目标，提交后只以数据库回读确认是否受理。
///
/// 参数说明:
/// - `state`：当前管理运行态。
/// - `active`：已完成应急权限校验的配置代。
/// - `command`：原操作身份、目标和审计意图。
/// - `owner`：可见范围，项目侧不可取得平台顺序。
///
/// 返回：明确持久保存后交付回执。没有完整确认时保留原操作号，不能推断已经回滚。
pub(super) async fn publish(
    state: &AdminState,
    active: &Arc<GatewaySnapshot>,
    command: Command,
    owner: Option<&Owner>,
) -> Response<BoxBody> {
    let Some(ledger) = authority(state, active) else {
        return plain(
            StatusCode::SERVICE_UNAVAILABLE,
            "cluster plugin revocation unavailable\n",
        );
    };
    let Ok(nodes) = ledger.members(active, command.binding.as_ref().map(|b| &b.owner)) else {
        return plain(
            StatusCode::CONFLICT,
            "plugin revocation targets unavailable\n",
        );
    };
    let current = || Arc::ptr_eq(active, &state.snap.load_full());
    let known = active.plugins.recognizes_revocation(&command);
    let id = command.id.clone();
    let result = tokio::time::timeout(
        Duration::from_secs(8),
        ledger.issue(command, &nodes, known, current),
    )
    .await;
    // 连接中断时事务仍可能提交，唤醒外送线程回读持久事实，不以内存结果决定是否撤权。
    state.plugin_delivery.notify.notify_one();
    match result {
        Ok(Ok(Decision::Committed)) => {
            if let Ok(Some(status)) = ledger.status(&id, owner).await {
                if current() {
                    return json(StatusCode::ACCEPTED, status);
                }
            }
        }
        Ok(Ok(Decision::Conflict)) => {
            return plain(StatusCode::CONFLICT, "revocation operation changed\n")
        }
        Ok(Ok(Decision::Unknown)) => {
            return plain(StatusCode::NOT_FOUND, "unknown revocation object\n")
        }
        Ok(Ok(Decision::Full)) => {
            return plain(
                StatusCode::INSUFFICIENT_STORAGE,
                "plugin revocation capacity exhausted\n",
            )
        }
        _ => {}
    }
    json(
        StatusCode::SERVICE_UNAVAILABLE,
        json!({
            "operation_id":id,"operation_may_have_completed":true,"error":"cluster_revocation_unconfirmed"
        }),
    )
}

/// 业务作用：按原审计出口恢复已持久化的共享外送，普通审计等待不占用撤权请求或水位签发能力。
///
/// 参数说明:
/// - `owner`：管理服务弱引用，退出时不延长服务寿命。
/// - `notify`：本机追加或未知提交时的提前唤醒通知。
///
/// 返回：管理服务退休时结束。外送失败或接管发生时保留操作，等租约过期后重新取得投递权。
pub(super) async fn deliver(owner: Weak<AdminState>, notify: Arc<Notify>) {
    while let Some(state) = owner.upgrade() {
        let active = state.snap.load_full();
        let mut delay = 5;
        if let Some(ledger) = authority(&state, &active) {
            match ledger.claim(&destination(&active)).await {
                Ok(Some(claim)) => {
                    // 外部响应丢失不能抹去已成立的阻断。完成标记只属于本次拿到的短租约。
                    if Arc::ptr_eq(&active, &state.snap.load_full())
                        && Delivery::audit(
                            &state,
                            &active,
                            &claim.command,
                            "/api/plugins/revocations/cluster",
                        )
                        .await
                        .is_ok()
                        && ledger.confirm(&claim).await.is_ok()
                    {
                        continue;
                    }
                    tracing::warn!("plugin revocation audit awaiting confirmation");
                }
                Ok(None) => {}
                Err(_) => {
                    delay = 15;
                    tracing::warn!("plugin revocation audit store unavailable");
                }
            }
        }
        drop(active);
        drop(state);
        tokio::select! {
            _=notify.notified()=>{},
            _=tokio::time::sleep(Duration::from_secs(delay))=>{},
        }
    }
}
