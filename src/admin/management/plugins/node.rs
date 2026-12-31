//! 被动回应单次插件读取。数据节点在本地重新解析主体，读取过程不会调用业务处理器。

use super::{encode, fingerprint, CHUNK, MAX_BYTES};
use crate::admin::management::{
    protocol::{
        node_management_client::NodeManagementClient, PluginEvidence, PluginInventoryFrame,
        PluginInventoryOutcome as Outcome, PluginInventoryQuery,
    },
    reporter::timed_request,
    FRESHNESS,
};
use crate::admin::{
    caller::Caller,
    plugins::{traces, workspace},
    AdminAction, AdminResource, AdminState,
};
use crate::config::GatewaySnapshot;
use nasa::grpc::{Channel, Status};
use sha2::{Digest, Sha256};
use std::sync::Arc;

/// 业务作用：在受信目标按当前 RBAC 和归属重建调用方，避免使用签发端的本地权限位。
///
/// 参数说明:
/// - `state`：目标节点当前管理状态。
/// - `active`：本次心跳所依据的不可变配置。
/// - `query`：已校验发行者、管理会话和序号的请求。
///
/// 返回：平台可读时为空，委托读取返回精确所有者。目标不在范围或本机未授权时拒绝。
fn authorize(
    state: &AdminState,
    active: &GatewaySnapshot,
    query: &PluginInventoryQuery,
) -> Result<Option<crate::control::ownership::Owner>, Outcome> {
    let authority: Option<[u8; 32]> = if query.scope_authority.is_empty() {
        None
    } else {
        Some(
            query
                .scope_authority
                .as_slice()
                .try_into()
                .map_err(|_| Outcome::Denied)?,
        )
    };
    let scope = if authority.is_some() {
        format!("workspace.{}", query.workspace)
    } else {
        "platform".into()
    };
    let caller = Caller::issued(query.principal.clone(), scope, authority, active.version);
    let (parts, _) = http::Request::new(()).into_parts();
    let identity = caller.resolve(&parts, state).map_err(|_| Outcome::Denied)?;
    // 委托请求只接受本节点对同一主体的工作区授权，不能回退到平台身份。
    let (who, owner) = if authority.is_some() {
        let binding = active
            .ownership
            .binding(&query.workspace)
            .ok_or(Outcome::Denied)?;
        (
            workspace::identity(active, &identity, &query.workspace),
            Some(binding.owner),
        )
    } else {
        (identity, None)
    };
    if !who.allows(AdminResource::Plugins, AdminAction::Read) {
        return Err(Outcome::Denied);
    }
    // 查询过程不能继承签发端的管理员身份，平台必须另有集群读取权，项目只可查看本节点所属域。
    if query.trace.is_some()
        && (!traces::available(active, &who)
            || owner.as_ref().map_or_else(
                || !who.allows(AdminResource::Cluster, AdminAction::Read),
                |scope| {
                    !active
                        .ownership
                        .cluster_scope(&scope.workspace)
                        .is_some_and(|(config, _)| config.cluster_nodes.contains(&query.node_id))
                },
            ))
    {
        return Err(Outcome::Denied);
    }
    Ok(owner)
}

/// 业务作用：在完整采样前后复核插件摘要和调用资格，阻止在换代、撤权或旧租约离开时交付拼接清单。
///
/// 参数说明:
/// - `state`：目标节点管理状态。
/// - `active`：已上报摘要的活动快照。
/// - `proof`：此次报告的插件证据。
/// - `query`：通过管理签名和会话核对的固定请求。
///
/// 返回：未超预算的完整投影。条件变化、权限不足和容量不足各有独立的无正文回执。
async fn collect(
    state: &AdminState,
    active: &Arc<GatewaySnapshot>,
    proof: &PluginEvidence,
    query: &PluginInventoryQuery,
) -> Result<Vec<u8>, Outcome> {
    let current = || {
        active
            .admin_management
            .as_ref()
            .and_then(|plan| {
                active
                    .plugins
                    .fleet_evidence()
                    .map(|value| encode(value, plan))
            })
            .as_ref()
            == Some(proof)
            && Arc::ptr_eq(&state.snap.load_full(), active)
            && !state.management.stopping.is_cancelled()
    };
    // 节点重启、换代或报告更新时，只能等待下一次明确取证，不能代用最新清单。
    if !state.mode.runs_data()
        || !active
            .admin_management
            .as_ref()
            .is_some_and(|plan| plan.report_plugins && plan.node_id == query.node_id)
        || query.boot_id != state.monitor.boot_id()
        || query.generation != active.version
        || query.evidence_sha256 != fingerprint(proof)
        || crate::admin::approval_now_ms().abs_diff(query.issued_at_ms.into())
            >= FRESHNESS.as_millis()
        || !current()
    {
        return Err(Outcome::Changed);
    }
    let owner = authorize(state, active, query)?;
    let window = query.rollout_window_seconds;
    // 不接受临时缩短的取样要求，也不能把普通清单当成有观察窗的放行凭据。
    if window != 0
        && window
            != active
                .ownership
                .plugin_rollout(&query.workspace)
                .window_seconds
    {
        return Err(Outcome::Changed);
    }
    let bytes = if let Some(selection) = &query.trace {
        use nasa::grpc::codegen::prost::Message;
        // 每个出具证据的节点先独立登记签发目标与查询用途，拒绝把审计失败解释为空记录。
        if !proof.trace_query || window != 0 || !selection.valid() {
            return Err(Outcome::Denied);
        }
        let binding = owner
            .as_ref()
            .and_then(|scope| active.ownership.binding(&scope.workspace));
        if binding.as_ref().map(|item| &item.owner) != owner.as_ref()
            || !traces::audit(
                state,
                &query.principal,
                active.version,
                binding.as_ref(),
                naway_plugin::digest(&query.encode_to_vec()),
            )
            .await
        {
            return Err(Outcome::Denied);
        }
        if !current() {
            return Err(Outcome::Changed);
        }
        let page = selection.project(active, owner.as_ref());
        serde_json::to_vec(&page).map_err(|_| Outcome::Capacity)?
    } else {
        let page = active
            .plugins
            .plugin_directory(&query.workspace, owner.as_ref(), window)
            .map_err(|_| Outcome::Capacity)?;
        serde_json::to_vec(&page).map_err(|_| Outcome::Capacity)?
    };
    if bytes.len() > MAX_BYTES {
        return Err(Outcome::Capacity);
    }
    // 参数、计数和路由映射读取期间也可能发生权限切换，复核通过后才允许传出正文。
    if !current() || authorize(state, active, query)? != owner {
        return Err(Outcome::Changed);
    }
    Ok(bytes)
}

/// 业务作用：复用当前管理连接和目录传输时限，把一份已签发请求的结果分为限长连续帧。
///
/// 参数说明:
/// - `client`：当前已认证的管理目标客户端。
/// - `state`：目标节点核验本机权限所需的状态。
/// - `active`：本次报告的原快照。
/// - `proof`：与取证命令匹配的插件心跳。
/// - `query`：已经通过签发者和会话验证的声明。
/// - `deadline`：本轮心跳剩余传输预算。
///
/// 返回：只接受原请求的确认。失败不缓存或重传旧页，不触发配置或动作。
pub(in crate::admin::management) async fn send(
    client: &mut NodeManagementClient<Channel>,
    state: &AdminState,
    active: &Arc<GatewaySnapshot>,
    proof: &PluginEvidence,
    query: PluginInventoryQuery,
    deadline: tokio::time::Instant,
) -> Result<(), Status> {
    let (outcome, bytes) = match collect(state, active, proof, &query).await {
        Ok(bytes) => (Outcome::Complete, bytes),
        Err(reason) => (reason, Vec::new()),
    };
    let digest = Sha256::digest(&bytes).to_vec();
    let request_id = query.request_id.clone();
    let chunks = futures::stream::iter((0..bytes.len().max(1)).step_by(CHUNK).map(move |offset| {
        PluginInventoryFrame {
            node_id: query.node_id.clone(),
            session: query.session.clone(),
            request_id: query.request_id.clone(),
            outcome: outcome as i32,
            offset: offset as u32,
            total_bytes: bytes.len() as u32,
            data_sha256: digest.clone(),
            data: bytes[offset..(offset + CHUNK).min(bytes.len())].to_vec(),
        }
    }));
    let ack = client
        .plugin_inventory(timed_request(chunks, deadline)?)
        .await?
        .into_inner();
    if ack.request_id != request_id {
        return Err(Status::data_loss(
            "plugin inventory acknowledgement mismatch",
        ));
    }
    Ok(())
}
