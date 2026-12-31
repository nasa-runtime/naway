//! 集群运行态入口与接入进程原生入口分别授权，未知提交只按原幂等身份读取，不自动重发动作。

use super::{
    authority,
    control::Control,
    model::{MAX_ACTIVE, MAX_RETAINED},
    preview,
    records::Stored,
    view,
};
use crate::{
    admin::{
        self, audit,
        operations::{connection::Reading, model::Error, Store},
        AdminRequest, AdminState, BoxBody,
    },
    config::{
        model::{AdminAction, AdminResource},
        GatewaySnapshot,
    },
    control::{
        ownership::config::Action as WorkspaceAction,
        runtime_actions::{
            authorization::{self, Access},
            command::hex,
            input::{Action, Kind},
        },
    },
};
use http::{Method, Response, StatusCode};
use serde::Deserialize;
use serde_json::{json, Value};
use std::{
    collections::BTreeSet,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

const PREFIX: &str = "/api/cluster/runtime-actions";

struct Query {
    scope: String,
    kind: Option<Kind>,
    after: String,
}

struct Context<'a> {
    state: &'a Arc<AdminState>,
    store: &'a Store,
    snapshot: &'a Arc<GatewaySnapshot>,
    principal: &'a str,
    query: &'a Query,
    request: &'a http::request::Parts,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ConditionRequest {
    action: Action,
    operation_ms: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Submission {
    action: Action,
    operation_ms: String,
    condition_sha256: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Decision {
    condition_sha256: String,
}

/// 业务作用：认证后为完整集群条件、持久受理、原进度和显式控制提供有界入口，不接受远端地址或在线子集。
///
/// 参数说明：
/// - `request`：独立管理监听的同源请求。
/// - `state`：当前权限、审计和唯一operations存储owner。
///
/// 返回：原完整分母的私有JSON；未知提交明确要求原键读取，异步换代后不交付旧授权结果。
pub(in crate::admin) async fn handle(
    request: AdminRequest,
    state: Arc<AdminState>,
) -> Response<BoxBody> {
    if !state.mode.full_control_plane() {
        return failure(Error::Missing);
    }
    let snapshot = state.snap.load_full();
    let (request, body) = request.into_parts();
    let identity = match admin::authenticate_admin_request(&request, &state) {
        Ok(identity) => identity,
        Err(response) => return private(*response),
    };
    if let Some(response) = admin::reject_untrusted_admin_browser_origin(&request, &state) {
        return private(response);
    }
    let Some(store) = state.operations.get() else {
        return failure(Error::Missing);
    };
    let query = match parse_query(request.uri.query()) {
        Ok(query) => query,
        Err(error) => return failure(error),
    };
    let context = Context {
        state: &state,
        store,
        snapshot: &snapshot,
        principal: &identity.principal_id,
        query: &query,
        request: &request,
    };
    if let Err(error) = context.frame() {
        return failure(error);
    }
    let Ok(_permit) = store.admission.try_acquire() else {
        return failure(Error::Capacity);
    };
    let _workspace_permit = if let Some(workspace) = query.scope.strip_prefix("workspace.") {
        match state
            .workspace_operations
            .acquire_admin(&snapshot.ownership, workspace, 2)
        {
            Ok(permit) => Some(permit),
            Err(_) => return failure(Error::Capacity),
        }
    } else {
        None
    };
    let suffix = request.uri.path().strip_prefix(PREFIX).unwrap_or("invalid");
    let result = if request.method == Method::GET {
        drop(body);
        read(&context, suffix).await
    } else if request.method == Method::POST
        && admin::request_content_type(&request, "application/json")
    {
        match tokio::time::timeout(
            Duration::from_secs(2),
            axum::body::to_bytes(body, 16 * 1024),
        )
        .await
        {
            Ok(Ok(bytes)) => write(&context, suffix, &bytes).await,
            _ => Err(Error::Invalid),
        }
    } else {
        Err(Error::Invalid)
    };
    match result {
        Ok((status, value)) => match context.frame() {
            Ok(()) => private(admin::json(status, value)),
            // 受理已经持久提交时，权限换代只能停止结果交付，不能把原请求描述为未受理。
            Err(_) if status == StatusCode::ACCEPTED => failure(Error::OutcomeUnknown),
            Err(error) => failure(error),
        },
        Err(error) => failure(error),
    }
}

impl Context<'_> {
    /// 业务作用：读写始终绑定同一活动实例和已挂接资源，内容相同的新快照不能延续旧请求资格。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：当前认证、范围和资源仍有效时成功；停机、跨域资源或实例变化拒绝。
    fn frame(&self) -> Result<(), Error> {
        if self.store.stopping.is_cancelled()
            || !Arc::ptr_eq(&self.state.snap.load_full(), self.snapshot)
            || !self.snapshot.admin_auth.enabled
            || !self.snapshot.admin_auth.rbac_enabled
            || !self
                .snapshot
                .admin_operations
                .as_ref()
                .is_some_and(|plan| plan.same_bootstrap(&self.store.plan))
            || authorization::authority(self.snapshot, &self.query.scope).is_none()
            || !self
                .snapshot
                .admin_auth
                .principals
                .iter()
                .any(|principal| principal.id.as_ref() == self.principal)
        {
            return Err(Error::Denied);
        }
        if ![
            Kind::Blacklist(false),
            Kind::InterfaceDisable(false),
            Kind::Connections,
            Kind::CacheInvalidate,
        ]
        .iter()
        .any(|kind| kind_read(self, *kind))
        {
            return Err(Error::Denied);
        }
        if self.query.scope == "platform"
            && !self.snapshot.admin_auth.principals.iter().any(|principal| {
                principal.id.as_ref() == self.principal
                    && principal.allows(AdminResource::Cluster, AdminAction::Read)
            })
        {
            // 集群读取位与具体风险动作同时成立才允许平台治理，本机动作位不能隐式升级为集群目录权。
            return Err(Error::Denied);
        }
        Ok(())
    }

    /// 业务作用：按实际动作检查当前请求主体，工作区角色不能代替原生紧急风险位。
    ///
    /// 参数说明：
    /// - `action`：本次原完整类型化动作。
    /// - `access`：当前读取或新增效果用途。
    ///
    /// 返回：精确资源动作和范围均成立才成功，写入还要求当前独立发行运行权。
    fn check(&self, action: &Action, access: Access) -> Result<(), Error> {
        self.frame()?;
        authorization::check_action(
            self.snapshot,
            self.principal,
            &self.query.scope,
            action,
            access,
        )
        .map_err(|_| Error::Denied)?;
        if access != Access::Read {
            authority::running(self.state, self.store, self.snapshot)?;
        }
        Ok(())
    }

    /// 业务作用：原操作只在当前相同范围交付，不因知道随机身份而扩大目录读取资格。
    ///
    /// 参数说明：
    /// - `id`：规范原操作身份。
    ///
    /// 返回：精确范围且当前动作Read有效的完整事实；跨范围按缺席拒绝。
    async fn original(&self, id: &str) -> Result<Stored, Error> {
        if !hex(id, 32) {
            return Err(Error::Invalid);
        }
        if !self.store.runtime_installed {
            return Err(Error::Unavailable);
        }
        let metadata: Option<(String, String)> = self
            .store
            .read_query(async {
                let mut connection = Reading::acquire(&self.store.pool).await?;
                let row = sqlx::query_as("SELECT scope,action_kind FROM naway_runtime_parents WHERE cluster_id=$1 AND operation_id=$2")
                    .bind(&self.store.plan.config.cluster_id)
                    .bind(id)
                    .fetch_optional(connection.as_mut())
                    .await?;
                connection.release().await;
                Ok(row)
            })
            .await?;
        let (scope, kind) = metadata.ok_or(Error::Missing)?;
        if scope != self.query.scope {
            return Err(Error::Missing);
        }
        let kind = match kind.as_str() {
            "blacklist" => Kind::Blacklist(false),
            "interface_disable" => Kind::InterfaceDisable(false),
            "connections" => Kind::Connections,
            "cache_invalidate" => Kind::CacheInvalidate,
            _ => return Err(Error::Unavailable),
        };
        // 精确资源Read先于完整原文装载；随机操作身份不能让其它领域的读取者探测动作正文。
        if !kind_read(self, kind) {
            return Err(Error::Denied);
        }
        let stored = self.store.read_runtime(id).await?;
        if stored.frozen.scope != self.query.scope {
            return Err(Error::Missing);
        }
        self.check(&stored.frozen.action, Access::Read)?;
        Ok(stored)
    }

    /// 业务作用：在持久改变前等待原请求审计确认，完成审计异常不否认已经提交的父操作。
    ///
    /// 参数说明：
    /// - `action`：原完整动作，只提取固定资源风险位。
    /// - `digest`：原条件摘要，不保存动作正文或请求头。
    /// - `access`：只读核实或原动作风险用途，核实不冒充紧急副作用。
    /// - `completed`：明确提交后为真，首次尝试为假。
    ///
    /// 返回：审计已持久确认；写后异常保持原键读取语义。
    async fn record(
        &self,
        action: &Action,
        digest: &str,
        access: Access,
        completed: bool,
    ) -> Result<(), Error> {
        self.frame()?;
        let (resource, mutation) = action.kind().permission();
        let workspace = self
            .query
            .scope
            .strip_prefix("workspace.")
            .map(|workspace| {
                self.snapshot
                    .ownership
                    .binding(workspace)
                    .map(|binding| audit::WorkspaceAudit {
                        binding,
                        candidate_sha256: digest.into(),
                        approved_by: None,
                    })
                    .ok_or(Error::Denied)
            })
            .transpose()?;
        self.state
            .audit
            .record_required(audit::AdminAuditPayload {
                workspace,
                ts_ms: SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map_err(|_| Error::Unavailable)?
                    .as_millis(),
                principal: self.principal.into(),
                method: "POST".into(),
                path: self.request.uri.path().into(),
                resource: audit::resource_name(resource).into(),
                action: audit::action_name(if access == Access::Read {
                    AdminAction::Read
                } else {
                    mutation
                })
                .into(),
                phase: if completed {
                    "completed"
                } else {
                    "attempt"
                }
                .into(),
                status: if completed {
                    Some(202)
                } else {
                    None
                },
                query_sha256: Some(digest.into()),
                config_version: self.snapshot.version,
            })
            .await
            .map_err(|_| {
                if completed {
                    Error::OutcomeUnknown
                } else {
                    Error::Unavailable
                }
            })
    }
}

/// 业务作用：把原业务证据和当前操作者控制资格分别交付，读取权限不能冒充创建者取消权。
///
/// 参数说明：
/// - `context`：当前认证和活动实例。
/// - `stored`：已经复验的原完整事实。
///
/// 返回：原证据保持不变，仅追加当前创建者可用的取消或只读核实入口。
fn project(context: &Context<'_>, stored: &Stored) -> Value {
    let mut value = view::record(stored);
    let creator = stored.frozen.principal == context.principal;
    let ready = authority::running(context.state, context.store, context.snapshot).is_ok();
    value["controls"] = json!({
        "cancel": creator
            && ready
            && stored.state != "complete"
            && !stored.cancel_requested
            && context.check(&stored.frozen.action, Access::Release).is_ok(),
        "recheck": creator
            && ready
            && stored.state == "unknown"
            && context.check(&stored.frozen.action, Access::Read).is_ok(),
    });
    value
}

/// 业务作用：处理当前能力、固定动作目录和原键读取，所有路径只返回当前主体有权读取的动作。
///
/// 参数说明：
/// - `context`：当前精确认证与范围。
/// - `suffix`：固定集群入口之后的原路径。
///
/// 返回：有界低敏事实，读取缺席不证明并发创建已经回滚。
async fn read(context: &Context<'_>, suffix: &str) -> Result<(StatusCode, Value), Error> {
    let value = if suffix.is_empty() {
        capabilities(context)?
    } else if suffix == "/records" {
        let kind = context.query.kind.ok_or(Error::Invalid)?;
        if !kind_read(context, kind) {
            return Err(Error::Denied);
        }
        let ids: Vec<String> = context.store.read_query(async {
            let mut connection = Reading::acquire(&context.store.pool).await?;
            let ids = sqlx::query_scalar("SELECT operation_id FROM naway_runtime_parents WHERE cluster_id=$1 AND scope=$2 AND action_kind=$3 AND operation_id>$4 ORDER BY operation_id LIMIT 17")
                .bind(&context.store.plan.config.cluster_id).bind(&context.query.scope).bind(kind.name()).bind(&context.query.after).fetch_all(connection.as_mut()).await?;
            connection.release().await;
            Ok(ids)
        }).await?;
        let more = ids.len() > 16;
        let mut records = Vec::new();
        let mut after = String::new();
        for id in ids.into_iter().take(16) {
            after = id.clone();
            let stored = match context.store.read_runtime(&id).await {
                Ok(stored) => stored,
                // 有限列表游标不是保留锁；已按明确策略回收的完整终态从本页缺席，不拼接半份记录。
                Err(Error::Missing) => continue,
                Err(error) => return Err(error),
            };
            if stored.frozen.scope != context.query.scope {
                return Err(Error::Unavailable);
            }
            if context.check(&stored.frozen.action, Access::Read).is_ok() {
                records.push(project(context, &stored));
            }
        }
        json!({
            "execution_scope": "cluster",
            "records": records,
            "next_after": if more {
                Some(after)
            } else {
                None
            },
        })
    } else if suffix == "/resolve" {
        let key = client_key(context.request)?;
        let id: Option<String> = context.store.read_query(async {
            let mut connection = Reading::acquire(&context.store.pool).await?;
            let id = sqlx::query_scalar("SELECT operation_id FROM naway_runtime_parents WHERE cluster_id=$1 AND scope=$2 AND principal=$3 AND client_key=$4")
                .bind(&context.store.plan.config.cluster_id).bind(&context.query.scope).bind(context.principal).bind(key).fetch_optional(connection.as_mut()).await?;
            connection.release().await;
            Ok(id)
        }).await?;
        project(
            context,
            &context.original(&id.ok_or(Error::Missing)?).await?,
        )
    } else {
        let id = suffix
            .strip_prefix('/')
            .filter(|id| hex(id, 32))
            .ok_or(Error::Missing)?;
        project(context, &context.original(id).await?)
    };
    Ok((StatusCode::OK, value))
}

/// 业务作用：先复核当前独立条件和审计，再创建原父操作或保存明确控制，不接受客户端提供节点分母。
///
/// 参数说明：
/// - `context`：当前认证、独立范围和原请求头。
/// - `suffix`：固定条件、创建、取消或核实路径。
/// - `bytes`：已经受十六KiB和两秒预算限制的正文。
///
/// 返回：条件或已受理父操作；已提交与实际效果分别报告，任何未知不自动重发。
async fn write(
    context: &Context<'_>,
    suffix: &str,
    bytes: &[u8],
) -> Result<(StatusCode, Value), Error> {
    if suffix == "/conditions" {
        let input: ConditionRequest = serde_json::from_slice(bytes).map_err(|_| Error::Invalid)?;
        context.check(&input.action, Access::Execute)?;
        let preview = preview::collect(
            context.state,
            context.store,
            context.snapshot,
            context.principal,
            &context.query.scope,
            &input.action,
            &input.operation_ms,
        )
        .await?;
        return Ok((StatusCode::OK, view::condition(&preview)?));
    }
    if suffix.is_empty() {
        let input: Submission = serde_json::from_slice(bytes).map_err(|_| Error::Invalid)?;
        context.check(&input.action, Access::Execute)?;
        if !context
            .snapshot
            .admin_operations
            .as_ref()
            .is_some_and(|plan| plan.config.runtime_actions.accept_requests)
        {
            return Err(Error::Unavailable);
        }
        if !hex(&input.condition_sha256, 64) {
            return Err(Error::Invalid);
        }
        let key = client_key(context.request)?;
        let preview = preview::collect(
            context.state,
            context.store,
            context.snapshot,
            context.principal,
            &context.query.scope,
            &input.action,
            &input.operation_ms,
        )
        .await?;
        // 独立检查不会写入节点，只有入口审计明确确认后才允许父操作、占位、幂等和首事件共同提交。
        context
            .record(
                &input.action,
                &input.condition_sha256,
                Access::Execute,
                false,
            )
            .await?;
        let authorize = || context.check(&input.action, Access::Execute);
        let id = context
            .store
            .submit_runtime(preview, &input.condition_sha256, key, &authorize)
            .await?;
        // 原父操作已提交，后续审计、资格复验或读取异常都只能要求按原键核实，避免客户端另建动作。
        context
            .record(
                &input.action,
                &input.condition_sha256,
                Access::Execute,
                true,
            )
            .await
            .map_err(|_| Error::OutcomeUnknown)?;
        return Ok((
            StatusCode::ACCEPTED,
            project(
                context,
                &context
                    .original(&id)
                    .await
                    .map_err(|_| Error::OutcomeUnknown)?,
            ),
        ));
    }
    let path = suffix.strip_prefix('/').ok_or(Error::Missing)?;
    let (id, choice) = path.split_once('/').ok_or(Error::Missing)?;
    let control = match choice {
        "cancel" => Control::Cancel,
        "recheck" => Control::Recheck,
        _ => return Err(Error::Missing),
    };
    let input: Decision = serde_json::from_slice(bytes).map_err(|_| Error::Invalid)?;
    let original = context.original(id).await?;
    if input.condition_sha256 != original.frozen.condition_sha256 {
        return Err(Error::Conflict);
    }
    let access = if matches!(control, Control::Recheck) {
        Access::Read
    } else {
        Access::Release
    };
    let authorize = |frozen: &super::model::Frozen| {
        context.check(&frozen.action, access)?;
        authority::running(context.state, context.store, context.snapshot)?;
        if frozen.scope != context.query.scope || frozen.principal != context.principal {
            return Err(Error::Denied);
        }
        authorization::check_action(
            context.snapshot,
            &frozen.principal,
            &frozen.scope,
            &frozen.action,
            access,
        )
        .map_err(|_| Error::Denied)
    };
    authorize(&original.frozen)?;
    context
        .record(
            &original.frozen.action,
            &input.condition_sha256,
            access,
            false,
        )
        .await?;
    let owner = context.store.execution_owner()?;
    context
        .store
        .control_runtime(id, &owner, control, &authorize)
        .await?;
    // 控制决定提交后沿用同一原操作核实；任何后置拒绝都不能触发第二次控制提交。
    context
        .record(
            &original.frozen.action,
            &input.condition_sha256,
            access,
            true,
        )
        .await
        .map_err(|_| Error::OutcomeUnknown)?;
    Ok((
        StatusCode::ACCEPTED,
        project(
            context,
            &context
                .original(id)
                .await
                .map_err(|_| Error::OutcomeUnknown)?,
        ),
    ))
}

/// 业务作用：只展示当前主体明确可读的固定动作能力，关闭写入时仍允许读取原持久责任。
///
/// 参数说明：
/// - `context`：同一认证和范围。
///
/// 返回：当前业务能力、固定容量和成员声明，不读取业务正文或装载节点执行任务。
fn capabilities(context: &Context<'_>) -> Result<Value, Error> {
    let kinds = [
        Kind::Blacklist(false),
        Kind::InterfaceDisable(false),
        Kind::Connections,
        Kind::CacheInvalidate,
    ];
    if !kinds.iter().any(|kind| kind_read(context, *kind)) {
        return Err(Error::Denied);
    }
    let principal = context
        .snapshot
        .admin_auth
        .principals
        .iter()
        .find(|principal| principal.id.as_ref() == context.principal)
        .ok_or(Error::Denied)?;
    let ready = authority::running(context.state, context.store, context.snapshot).is_ok();
    let plan = context
        .snapshot
        .admin_operations
        .as_ref()
        .ok_or(Error::Unavailable)?;
    let actions: Vec<_> = kinds
        .iter()
        .filter(|kind| kind_read(context, **kind))
        .map(|kind| {
            let (resource, mutation) = kind.permission();
            json!({
                "kind": kind.name(),
                "read": true,
                "execute": ready
                    && plan.config.runtime_actions.accept_requests
                    && principal.allows(resource, mutation),
            })
        })
        .collect();
    let nodes: Vec<_> = context
        .snapshot
        .admin_management
        .as_ref()
        .and_then(|plan| plan.receiver.as_ref())
        .map(|receiver| receiver.runtime_targets.iter().cloned().collect())
        .unwrap_or_default();
    Ok(json!({
        "execution_scope": "cluster",
        "cluster_id": context.store.plan.config.cluster_id,
        "scope": context.query.scope,
        "execution_supported": true,
        "execution_enabled": plan.config.runtime_actions.enabled,
        "accept_requests": plan.config.runtime_actions.accept_requests,
        "execution_ready": ready,
        "records_available": context.store.runtime_installed,
        "local_target": plan.config.runtime_actions.local_target,
        "declared_nodes": nodes,
        "actions": actions,
        "limits": {
            "active_operations": MAX_ACTIVE,
            "retained_operations": MAX_RETAINED,
            "targets_per_operation": crate::config::operations::MAX_TARGETS,
        },
    }))
}

/// 业务作用：在查询动作目录之前验证固定资源Read及工作区读取角色，不给全局动作隐式委派。
///
/// 参数说明：
/// - `context`：当前主体和范围。
/// - `kind`：四种固定业务动作之一。
///
/// 返回：当前主体可读该动作目录时为真，工作区只允许精确缓存记录继续逐对象复验。
fn kind_read(context: &Context<'_>, kind: Kind) -> bool {
    context
        .snapshot
        .admin_auth
        .principals
        .iter()
        .find(|principal| principal.id.as_ref() == context.principal)
        .is_some_and(|principal| principal.allows(kind.permission().0, AdminAction::Read))
        && (context.query.scope == "platform"
            || (kind == Kind::CacheInvalidate
                && context
                    .query
                    .scope
                    .strip_prefix("workspace.")
                    .is_some_and(|workspace| {
                        context.snapshot.ownership.allows(
                            context.principal,
                            workspace,
                            WorkspaceAction::Read,
                        )
                    })))
}

/// 业务作用：限定范围和有界游标，拒绝重复参数、未知筛选和URL注入节点选择。
///
/// 参数说明：
/// - `raw`：管理入口原查询串。
///
/// 返回：平台或明确工作区、固定动作和规范游标；未知参数拒绝。
fn parse_query(raw: Option<&str>) -> Result<Query, Error> {
    let raw = raw.unwrap_or_default();
    if raw.len() > 1024 {
        return Err(Error::Invalid);
    }
    let mut query = Query {
        scope: "platform".into(),
        kind: None,
        after: String::new(),
    };
    let mut seen = BTreeSet::new();
    for (key, value) in form_urlencoded::parse(raw.as_bytes()) {
        if !seen.insert(key.to_string()) {
            return Err(Error::Invalid);
        }
        match key.as_ref() {
            "scope" if crate::control::runtime_actions::identity::scope(&value) => {
                query.scope = value.into_owned()
            }
            "kind" => {
                query.kind = Some(match value.as_ref() {
                    "blacklist" => Kind::Blacklist(false),
                    "interface_disable" => Kind::InterfaceDisable(false),
                    "connections" => Kind::Connections,
                    "cache_invalidate" => Kind::CacheInvalidate,
                    _ => return Err(Error::Invalid),
                })
            }
            "after" if hex(&value, 32) => query.after = value.into_owned(),
            _ => return Err(Error::Invalid),
        }
    }
    Ok(query)
}

/// 业务作用：原请求身份只来自唯一规范幂等头，不从正文或重复代理合并值推导另一个请求。
///
/// 参数说明：
/// - `request`：当前管理请求元数据。
///
/// 返回：有界原ASCII键；缺失、重复、非法字符拒绝进入数据库。
fn client_key(request: &http::request::Parts) -> Result<&str, Error> {
    let mut values = request.headers.get_all("idempotency-key").iter();
    let key = values
        .next()
        .and_then(|value| value.to_str().ok())
        .filter(|value| crate::config::operations::token(value, 128))
        .ok_or(Error::Invalid)?;
    if values.next().is_some() {
        return Err(Error::Invalid);
    }
    Ok(key)
}

/// 业务作用：用封闭错误区分原键冲突、当前资格不足和提交未知，不回显数据库或底层节点错误。
///
/// 参数说明：
/// - `error`：当前操作的稳定业务分类。
///
/// 返回：禁止缓存的固定JSON；未知结果明确保留按原键读取的要求。
fn failure(error: Error) -> Response<BoxBody> {
    let (status, name) = match error {
        Error::Invalid => (StatusCode::BAD_REQUEST, "invalid_runtime_action"),
        Error::Conflict => (StatusCode::CONFLICT, "runtime_action_condition_changed"),
        #[cfg(all(feature = "node-actions", feature = "admin-operations-workflow-pgsql"))]
        Error::Rollout(..)
        | Error::Recovery(..)
        | Error::Threshold {
            ..
        } => (StatusCode::CONFLICT, "runtime_action_condition_changed"),
        Error::Capacity => (StatusCode::TOO_MANY_REQUESTS, "runtime_action_capacity"),
        Error::Missing => (StatusCode::NOT_FOUND, "not_found"),
        Error::Denied => (StatusCode::FORBIDDEN, "forbidden"),
        Error::Expired => (StatusCode::GONE, "runtime_action_expired"),
        Error::Unavailable => (
            StatusCode::SERVICE_UNAVAILABLE,
            "runtime_action_unavailable",
        ),
        Error::OutcomeUnknown => (
            StatusCode::SERVICE_UNAVAILABLE,
            "runtime_action_outcome_unknown",
        ),
    };
    private(admin::json(
        status,
        json!({
            "error": name,
            "execution_scope": "cluster",
            "resolve_original_key": error == Error::OutcomeUnknown,
        }),
    ))
}

/// 业务作用：防止不同主体或范围复用运行态条件和原操作记录。
///
/// 参数说明：
/// - `response`：已经按当前权限投影的管理响应。
///
/// 返回：带no-store和nosniff的原响应。
fn private(mut response: Response<BoxBody>) -> Response<BoxBody> {
    response.headers_mut().insert(
        http::header::CACHE_CONTROL,
        http::HeaderValue::from_static("no-store"),
    );
    response.headers_mut().insert(
        "x-content-type-options",
        http::HeaderValue::from_static("nosniff"),
    );
    response
}
