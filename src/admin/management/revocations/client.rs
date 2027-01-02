//! 客户端只在固定的独立通道上串行同步。连接失败不删除旧水位，也不延长截止时间。

use super::super::{
    protocol::plugin_revocations_client::PluginRevocationsClient, reporter, runtime, Plan,
    RPC_TIMEOUT,
};
use crate::{
    admin::AdminState, config::GatewaySnapshot, extensions::platform::revocation::sync::Delivery,
};
use anyhow::{ensure, Context, Result};
use nasa::grpc::Channel;
use std::{
    sync::{Arc, Weak},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

struct Route {
    index: usize,
    client: PluginRevocationsClient<Channel>,
}

/// 业务作用：为撤权单独维护有界连接，配置换代后弃用旧通道，普通管理操作无法占用此并发槽。
///
/// 参数说明:
/// - `owner`：本进程管理状态的弱引用，停止时不阻塞释放。
///
/// 返回：管理面停止后退出，短期错误在同一受信域内轮换目标，许可到期由数据面独立判断。
pub(in crate::admin::management) async fn run(owner: Weak<AdminState>) {
    let mut generation = Weak::<Plan>::new();
    let mut routes = Vec::new();
    let mut index = 0;
    let mut delay = Duration::ZERO;
    let mut last_error = None::<Instant>;
    loop {
        tokio::time::sleep(delay).await;
        let Some(state) = owner.upgrade() else {
            return;
        };
        if state.management.stopping.is_cancelled() {
            return;
        }
        let active = state.snap.load_full();
        delay = Duration::from_secs(1);
        let Some(plan) = &active.admin_management else {
            routes.clear();
            generation = Weak::new();
            continue;
        };
        if !generation.ptr_eq(&Arc::downgrade(plan)) {
            routes = plan
                .targets
                .iter()
                .enumerate()
                .filter_map(|(index, target)| {
                    let endpoint = target.revocations.as_ref()?;
                    Some(Route {
                        index,
                        client: PluginRevocationsClient::new(endpoint.connect_lazy())
                            .max_encoding_message_size(1024)
                            .max_decoding_message_size(24 * 1024),
                    })
                })
                .collect();
            generation = Arc::downgrade(plan);
            index = 0;
        }
        let Some(route) = routes.get_mut(index) else {
            continue;
        };
        match exchange(&state, active.clone(), plan, route).await {
            Ok(more) => {
                last_error = None;
                // 数据页不授予租约，连续拉取至权威确认完整前缀，空闲时保留心跳余量。
                delay = if more {
                    Duration::from_millis(20)
                } else {
                    Duration::from_millis(750)
                };
                #[cfg(any(
                    feature = "lua-scripts",
                    all(unix, feature = "wasm-plugins"),
                    feature = "plugin-processor"
                ))]
                if !more {
                    active.plugins.warm_if_waiting();
                }
            }
            Err(_) => {
                // 仅轮换同域且预先验证的目标，错误文本和证书细节不得进入全局日志。
                index = (index + 1) % routes.len();
                delay = Duration::from_millis(400);
                if last_error.is_none_or(|last| last.elapsed() >= Duration::from_secs(30)) {
                    tracing::warn!("plugin revocation synchronization unavailable");
                    last_error = Some(Instant::now());
                }
            }
        }
    }
}

/// 业务作用：对当前节点发出一次独立挑战，验证签发者、整帧和快照身份后再交给本机持久层。
///
/// 参数说明:
/// - `state`：当前启动身份和已发布快照来源。
/// - `active`：发送前固定的配置与本机确认材料。
/// - `plan`：该快照对应的管理计划。
/// - `route`：已绑定到计划中唯一目标的复用客户端。
///
/// 返回：尚有记录时要求立即继续。换代、超时、证书到期或证明不可核实时不续租。
async fn exchange(
    state: &Arc<AdminState>,
    active: Arc<GatewaySnapshot>,
    plan: &Plan,
    route: &mut Route,
) -> Result<bool> {
    let target = &plan.targets[route.index];
    let issuer = target.issuer.as_ref().context("plugin issuer missing")?;
    let expires = target.expires_at;
    let mut challenge = vec![0u8; 32];
    getrandom::getrandom(&mut challenge)
        .map_err(|_| anyhow::anyhow!("plugin challenge unavailable"))?;
    let request = active
        .plugins
        .revocation_cursor(state.monitor.boot_id(), challenge)
        .context("plugin replica missing")?;
    ensure!(
        request.node_id == plan.node_id && runtime::unix_seconds() < expires,
        "plugin management identity changed"
    );
    let sent = Instant::now();
    let wall = SystemTime::now()
        .duration_since(UNIX_EPOCH)?
        .as_millis()
        .try_into()?;
    let deadline = tokio::time::Instant::from_std(sent + RPC_TIMEOUT);
    let message = reporter::timed_request(request.clone(), deadline)?;
    let answer = tokio::time::timeout_at(deadline, route.client.sync(message))
        .await??
        .into_inner();
    // RPC 成功不代表签发成功，先验证挑战和签名再接触节点权威。
    issuer.verify_revocations(&request, &answer)?;
    let manager = state.management.clone();
    let history = state.config_history.clone();
    let listeners = state.ready.clone();
    tokio::task::spawn_blocking(move || {
        let current = || {
            !manager.stopping.is_cancelled()
                && runtime::unix_seconds() < expires
                && Arc::ptr_eq(&manager.snapshots.load_full(), &active)
        };
        let more = active.plugins.accept_revocations(
            Delivery {
                request,
                answer,
                sent,
                wall,
            },
            &active.admin_audit.signing_key,
            current,
        )?;
        // 分页、等待监听和异步预热时只更新管理事实，不得提前确认为可接流的原操作效果。
        let publishable = || current() && listeners.load(std::sync::atomic::Ordering::Acquire);
        if !more && !active.startup_open() && publishable() && active.plugins.prepared() {
            history.complete_plugin_startup(&active, publishable)?;
        }
        Ok(more)
    })
    .await?
}
