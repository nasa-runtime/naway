//! 紧急撤权只追加阻断，不编辑配置。外送方从同一条持久记录取得原主体与原目标。

use super::{
    authenticate_admin_request, collect_bounded_admin_body, json, plain,
    reject_untrusted_admin_browser_origin, request_content_type, request_key, AdminAction,
    AdminIdentity, AdminRequest, AdminResource, AdminState, BoxBody, GatewaySnapshot,
};
use crate::{
    admin::audit::AdminAuditPayload,
    extensions::platform::{
        distribution::hex,
        revocation::{Command, Receipt, Refusal, Target},
    },
};
use anyhow::{ensure, Result};
use hyper::{Method, Response, StatusCode};
use naway_plugin::digest;
use serde::Deserialize;
use std::{
    sync::{Arc, OnceLock, Weak},
    time::Duration,
};
use tokio::sync::{Notify, Semaphore};
use tokio_util::task::AbortOnDropHandle;

#[cfg(all(feature = "admin-grpc", feature = "admin-operations-pgsql"))]
mod cluster;

const PATH: &str = "/api/plugins/revocations";
static EMERGENCY: Semaphore = Semaphore::const_new(4);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Intent {
    target: Target,
    reason: String,
}

#[derive(Default)]
pub(in crate::admin) struct Delivery {
    #[cfg(all(feature = "admin-grpc", feature = "admin-operations-pgsql"))]
    shared: OnceLock<AbortOnDropHandle<()>>,
    #[cfg(all(feature = "admin-grpc", feature = "admin-operations-pgsql"))]
    notify: Arc<Notify>,
    wake: Arc<Notify>,
    task: OnceLock<AbortOnDropHandle<()>>,
}

/// 业务作用：固定审计目的地，不能在外部待确认时改用本地记录冒充送达。
///
/// 参数说明:
/// - `active`：本次准备投递的管理审计配置。
///
/// 返回：不含端点原文的身份摘要，本地模式与外部模式互不相同。
fn destination(active: &GatewaySnapshot) -> String {
    digest(
        active
            .admin_audit
            .endpoint
            .as_deref()
            .unwrap_or_default()
            .as_bytes(),
    )
}

impl Delivery {
    /// 业务作用：按管理进程唯一启动撤权审计外送，启动时先接管原来未确认的操作。
    ///
    /// 参数说明:
    /// - `state`：管理面持有的快照和审计出口。
    ///
    /// 返回：外送任务随管理状态释放，不延长监听生命周期。
    pub(in crate::admin) fn start(&self, state: &Arc<AdminState>) {
        #[cfg(all(feature = "admin-grpc", feature = "admin-operations-pgsql"))]
        self.shared.get_or_init(|| {
            AbortOnDropHandle::new(tokio::spawn(cluster::deliver(
                Arc::downgrade(state),
                self.notify.clone(),
            )))
        });
        self.task.get_or_init(|| {
            AbortOnDropHandle::new(tokio::spawn(Self::run(
                Arc::downgrade(state),
                self.wake.clone(),
            )))
        });
    }

    /// 业务作用：按签发顺序外送不可变审计意图，慢接收者不占用撤权提交门或持久目录。
    ///
    /// 参数说明:
    /// - `owner`：不阻止关闭的节点状态引用。
    /// - `wake`：新操作已取得持久确认的通知。
    ///
    /// 返回：无待办时停止工作，外送缺失时保留原操作并退避重试。
    async fn run(owner: Weak<AdminState>, wake: Arc<Notify>) {
        let mut delay = 1;
        while let Some(state) = owner.upgrade() {
            let active = state.snap.load_full();
            let Some(receipt) = active.plugins.pending_revocation() else {
                drop(active);
                drop(state);
                wake.notified().await;
                continue;
            };
            let sequence = receipt.sequence;
            let result = Self::deliver(&state, active, receipt).await;
            drop(state);
            if let Err(error) = result {
                // 外送失败不能撤回阻断；按原身份至少一次投递，接收者通过操作号去重。
                tracing::warn!(sequence,%error,"plugin revocation audit pending");
                tokio::time::sleep(Duration::from_secs(delay)).await;
                delay = (delay * 2).min(60);
            } else {
                delay = 1;
            }
        }
    }

    /// 业务作用：将原操作号和持久意图摘要交付管理审计链，满足原指定外部要求后才记录送达。
    ///
    /// 参数说明:
    /// - `state`：已启用耐久审计的管理状态。
    /// - `active`：当前配置与已核验的本机阻断顺序。
    /// - `receipt`：从持久撤权记录中取得的原始受理凭据。
    ///
    /// 返回：本机和部署要求的外部确认都成功才标记完成。外部确认丢失可能导致同一操作再次投递。
    async fn deliver(
        state: &AdminState,
        active: Arc<GatewaySnapshot>,
        receipt: Receipt,
    ) -> Result<()> {
        Self::audit(state, &active, &receipt.command, PATH).await?;
        // 外部确认先于本地完成标记，等待远端时不能持有任何撤权锁。
        tokio::task::spawn_blocking(move || {
            active
                .plugins
                .confirm_revocation(&receipt, &active.admin_audit.signing_key)
        })
        .await?
    }

    /// 业务作用：对单机与共享撤权采用相同的持久审计要求，不以其它出口的成功代替原目的地确认。
    ///
    /// 参数说明:
    /// - `state`：持有审计写入和目标连接的管理运行态。
    /// - `active`：本次外送的有效审计配置。
    /// - `command`：持久受理的原命令。
    /// - `path`：区分单机和集群应急动作的审计入口。
    ///
    /// 返回：完成原定持久化和必要外部确认后成功，失败不删除待送动作。
    async fn audit(
        state: &AdminState,
        active: &GatewaySnapshot,
        command: &Command,
        path: &str,
    ) -> Result<()> {
        ensure!(
            destination(active) == command.destination
                && (!command.external_required || active.admin_audit.endpoint.is_some()),
            "plugin revocation audit destination changed"
        );
        let payload = AdminAuditPayload {
            workspace: command
                .binding
                .clone()
                .map(|binding| crate::admin::audit::WorkspaceAudit {
                    binding,
                    candidate_sha256: command.id.clone(),
                    approved_by: None,
                }),
            ts_ms: u128::from(command.at_ms),
            principal: command.principal.clone(),
            method: "POST".into(),
            path: format!("{path}/{}", command.id),
            resource: "plugin-grants".into(),
            action: "emergency-kill".into(),
            phase: "completed".into(),
            status: Some(202),
            query_sha256: Some(digest(&serde_json::to_vec(command)?)),
            config_version: command.generation,
        };
        state.audit.record_required(payload).await
    }
}

/// 业务作用：单向应急权限必须独立授予，不能由普通配置写入、插件审批或兼容管理员继承。
///
/// 参数说明:
/// - `active`：本机固定来源和审计部署事实。
/// - `identity`：本次认证出的操作主体。
///
/// 返回：仅具备受支持的节点目录、持久审计及显式应急与许可读权时可执行。
pub(super) fn available(active: &GatewaySnapshot, identity: &AdminIdentity) -> bool {
    super::imports::available(active)
        && active.admin_auth.enabled
        && active.admin_audit.enabled
        && active.admin_audit.fsync
        && identity.permissions.is_some()
        && identity.allows(AdminResource::PluginGrants, AdminAction::Read)
        && identity.allows(AdminResource::PluginGrants, AdminAction::EmergencyKill)
}

/// 业务作用：按当前管理存储、发行者、操作权限和项目成员表决定是否展示集群应急入口。
///
/// 参数说明:
/// - `state`：持有实际已打开的管理存储和当前服务角色。
/// - `active`：权限和插件目录共同使用的配置代。
/// - `identity`：已经按平台或项目裁剪的认证主体。
/// - `owner`：项目入口固定的完整归属，平台入口为空。
///
/// 返回：仅在集群操作可受理且有可确认的目标时提供入口，执行时仍须重新验权。
#[cfg(all(feature = "admin-grpc", feature = "admin-operations-pgsql"))]
pub(super) fn clustered(
    state: &AdminState,
    active: &GatewaySnapshot,
    identity: &AdminIdentity,
    owner: Option<&crate::control::ownership::Owner>,
) -> bool {
    state.mode.full_control_plane()
        && available(active, identity)
        && (owner.is_some() || identity.allows(AdminResource::Cluster, AdminAction::Read))
        && cluster::authority(state, active)
            .is_some_and(|ledger| ledger.members(active, owner).is_ok())
}

/// 业务作用：验明应急操作者并取得有界意图，按原操作号查询时不接受临时改换目标。
///
/// 参数说明:
/// - `request`：单向阻断操作或其收据读取请求。
/// - `state`：本机管理权威和同代插件目录。
///
/// 返回：本机持久收据、原操作的实时回收状态或明确错误；不能将受理解释为全网已撤权。
pub(super) async fn handle(request: AdminRequest, state: Arc<AdminState>) -> Response<BoxBody> {
    let active = state.snap.load_full();
    let (parts, body) = request.into_parts();
    let identity = match authenticate_admin_request(&parts, &state) {
        Ok(value) => value,
        Err(response) => return *response,
    };
    if let Some(response) = reject_untrusted_admin_browser_origin(&parts, &state) {
        return response;
    }
    if !state.mode.full_control_plane() || parts.uri.query().is_some() {
        return plain(StatusCode::NOT_FOUND, "not found\n");
    }
    let scope = parts.extensions.get::<super::workspace::Scope>();
    let identity = if let Some(scope) = scope {
        let Some(scoped) = scope.resolve(&active, &identity) else {
            return plain(StatusCode::CONFLICT, "workspace changed\n");
        };
        scoped
    } else {
        identity
    };
    let owner = scope.map(|s| &s.binding.owner);
    let path = owner.map_or_else(
        || PATH.to_owned(),
        |owner| format!("/api/workspaces/{}/plugins/revocations", owner.workspace),
    );
    if identity.permissions.is_none()
        || !identity.allows(AdminResource::PluginGrants, AdminAction::Read)
    {
        return plain(StatusCode::FORBIDDEN, "grant read required\n");
    }
    #[cfg(all(feature = "admin-grpc", feature = "admin-operations-pgsql"))]
    let cluster_path = format!("{path}/cluster");
    #[cfg(all(feature = "admin-grpc", feature = "admin-operations-pgsql"))]
    let shared = parts.uri.path() == cluster_path
        || parts.uri.path().starts_with(&format!("{cluster_path}/"));
    #[cfg(all(feature = "admin-grpc", feature = "admin-operations-pgsql"))]
    let path = if shared {
        // 集群清单包含节点身份，项目委派只允许本域读取，平台主体需单独取得集群读权。
        if owner.is_none() && !identity.allows(AdminResource::Cluster, AdminAction::Read) {
            return plain(StatusCode::FORBIDDEN, "cluster read required\n");
        }
        if parts.method == Method::GET {
            let id = parts.uri.path().strip_prefix(&format!("{cluster_path}/"));
            return cluster::lookup(&state, &active, owner, id).await;
        }
        cluster_path
    } else {
        path
    };
    if parts.method == Method::GET {
        if parts.uri.path() == path {
            let records = active.plugins.recent_revocations(owner);
            if state.snap.load().version != active.version {
                return plain(StatusCode::CONFLICT, "plugin generation changed\n");
            }
            return json(
                StatusCode::OK,
                json!({"scope":"local","boot_id":state.monitor.boot_id(),"records":records}),
            );
        }
        let Some(id) = parts
            .uri
            .path()
            .strip_prefix(&path)
            .and_then(|tail| tail.strip_prefix('/'))
            .filter(|id| hex(id).is_ok())
        else {
            return plain(StatusCode::NOT_FOUND, "not found\n");
        };
        let Some(mut status) = active.plugins.revocation(id, owner) else {
            return plain(StatusCode::NOT_FOUND, "unknown plugin revocation\n");
        };
        if state.snap.load().version != active.version {
            return plain(StatusCode::CONFLICT, "plugin generation changed\n");
        }
        status["boot_id"] = json!(state.monitor.boot_id());
        if owner.is_some() {
            restrict(&mut status);
        }
        return json(StatusCode::OK, status);
    }
    if parts.method != Method::POST || parts.uri.path() != path {
        return plain(StatusCode::NOT_FOUND, "not found\n");
    }
    if !available(&active, &identity) {
        return plain(
            StatusCode::FORBIDDEN,
            "emergency permission and durable local authority required\n",
        );
    }
    let Some(id) = request_key(&parts, &identity) else {
        return plain(StatusCode::BAD_REQUEST, "idempotency key required\n");
    };
    if !request_content_type(&parts, "application/json")
        || parts
            .headers
            .get_all(hyper::header::CONTENT_TYPE)
            .iter()
            .count()
            != 1
        || parts.headers.contains_key(hyper::header::CONTENT_ENCODING)
    {
        return plain(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "expected application/json\n",
        );
    }
    #[cfg(all(feature = "admin-grpc", feature = "admin-operations-pgsql"))]
    let capacity = if shared {
        &cluster::WRITES
    } else {
        &EMERGENCY
    };
    #[cfg(not(all(feature = "admin-grpc", feature = "admin-operations-pgsql")))]
    let capacity = &EMERGENCY;
    let Ok(permit) = capacity.try_acquire() else {
        return plain(
            StatusCode::SERVICE_UNAVAILABLE,
            "emergency capacity exhausted\n",
        );
    };
    let bytes = match tokio::time::timeout(
        Duration::from_secs(5),
        collect_bounded_admin_body(&parts, body, 4096),
    )
    .await
    {
        Ok(Ok(bytes)) => bytes,
        Ok(Err(response)) => return *response,
        Err(_) => {
            return plain(
                StatusCode::REQUEST_TIMEOUT,
                "revocation request timed out\n",
            )
        }
    };
    let Ok(intent) = serde_json::from_slice::<Intent>(&bytes) else {
        return plain(StatusCode::BAD_REQUEST, "invalid emergency request\n");
    };
    if intent.target.validate().is_err()
        || intent.reason.trim().is_empty()
        || intent.reason.len() > 512
        || intent.reason.chars().any(char::is_control)
        || naway_plugin::document(&bytes).is_err()
    {
        return plain(StatusCode::BAD_REQUEST, "invalid revocation intent\n");
    }
    // 委派的应急动作不得扩大到共享发布者、服务或制品，也不能用项目名称选择另一租户。
    let project = match &intent.target {
        Target::Workspace {
            workspace,
        }
        | Target::Grant {
            workspace,
            ..
        } => Some(workspace.as_str()),
        _ => None,
    };
    if owner.is_some_and(|owner| project != Some(&owner.workspace)) {
        return plain(
            StatusCode::FORBIDDEN,
            "outside workspace revocation authority\n",
        );
    }
    let delegated = scope.is_some();
    let command = Command {
        binding: project.and_then(|id| active.ownership.binding(id)),
        id: id.clone(),
        principal: identity.principal_id.to_string(),
        at_ms: super::super::approval_now_ms() as u64,
        boot_id: state.monitor.boot_id().to_owned(),
        generation: active.version,
        target: intent.target,
        reason_digest: digest(intent.reason.as_bytes()),
        external_required: active.admin_audit.endpoint.is_some(),
        destination: destination(&active),
    };
    // 持久提交任务独立于请求等待者，客户端断开后也必须完成封闭、同步与审计交接。
    #[cfg(all(feature = "admin-grpc", feature = "admin-operations-pgsql"))]
    if shared {
        // 应急通道不可降级到本机；共享提交确认丢失时必须复用原操作身份核查。
        return cluster::publish(&state, &active, command, owner).await;
    }
    let result = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let result = active
            .plugins
            .revoke(command, &active.admin_audit.signing_key, || {
                state.snap.load().version == active.version
            });
        state.plugin_delivery.wake.notify_one();
        result
    })
    .await;
    match result {
        Ok(Ok(mut status)) => {
            if delegated {
                restrict(&mut status);
            }
            json(StatusCode::ACCEPTED, status)
        }
        Ok(Err(Refusal::Changed)) => plain(StatusCode::CONFLICT, "revocation operation changed\n"),
        Ok(Err(Refusal::Stale)) => plain(StatusCode::CONFLICT, "plugin generation changed\n"),
        Ok(Err(Refusal::Unknown)) => plain(StatusCode::NOT_FOUND, "unknown revocation target\n"),
        _ => json(
            StatusCode::SERVICE_UNAVAILABLE,
            json!({
                "operation_id":id,"operation_may_have_completed":true,"error":"revocation confirmation unavailable"
            }),
        ),
    }
}

/// 业务作用：项目只能按本域操作号核对进度，节点全局顺序会泄露其它项目的动作频率。
///
/// 参数说明:
/// - `status`：已验证归属的本机应急回执。
///
/// 返回：原地移除跨域计数，仅保留该目标的本机确认和回收证据。
fn restrict(status: &mut serde_json::Value) {
    if let Some(row) = status.as_object_mut() {
        row.remove("sequence");
        row.remove("watermark");
    }
}
