//! 插件中心只使用本机已发布事实和同一套配置事务。所有响应均禁止缓存。

pub(super) mod approval;
#[cfg(feature = "node-actions")]
pub(super) mod change;
mod drafts;
mod edit;
#[cfg(feature = "admin-grpc")]
mod fleet;
mod impact;
mod imports;
mod inventory;
mod revocations;
pub(super) mod simulations;
pub(super) mod traces;
pub(super) mod workspace;

pub(super) use revocations::Delivery;

use super::{
    authenticate_admin_request, collect_bounded_admin_body, config_etag, json, plain,
    reject_untrusted_admin_browser_origin, request_content_type, AdminAction, AdminIdentity,
    AdminRequest, AdminRequestParts, AdminResource, AdminState, BoxBody, GatewaySnapshot,
};
use hyper::{Method, Response, StatusCode};
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Explanation {
    workspace: String,
    proxy: String,
    route: String,
    method: String,
    request_path: Option<String>,
    #[serde(default)]
    status: Option<u16>,
    #[serde(default)]
    plan_sha256: Option<String>,
    #[serde(default)]
    include_parameters: bool,
    binding: Option<String>,
    candidate: Option<edit::Intent>,
}

/// 业务作用：规范本机操作键，使另一个操作者或另一动作不能借同名键取走原收据。
///
/// 参数说明:
/// - `parts`：请求路径及明确的一次操作键。
/// - `identity`：会话中实际认证的主体。
///
/// 返回：合法的单值键返回作用域摘要，缺失、重复和超出限制的输入均为空。
fn request_key(parts: &AdminRequestParts, identity: &AdminIdentity) -> Option<String> {
    let mut values = parts.headers.get_all("idempotency-key").iter();
    let key = values.next()?.to_str().ok()?;
    if values.next().is_some()
        || !(8..=128).contains(&key.len())
        || !key
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-_.".contains(&byte))
    {
        return None;
    }
    Some(naway_plugin::digest(
        &serde_json::to_vec(&(identity.principal_id.as_ref(), parts.uri.path(), key)).ok()?,
    ))
}

/// 业务作用：对插件读面与模拟接口统一执行管理身份、来源、部署角色和动作检查。
///
/// 参数说明:
/// - `request`：插件管理请求。
/// - `state`：冻结身份、当前运行计划和候选容量。
///
/// 返回：只交付已授权的本机事实，敏感内容和错误响应均不得缓存。
pub(super) async fn serve(request: AdminRequest, state: Arc<AdminState>) -> Response<BoxBody> {
    let mut response = handle(request, state).await;
    response.headers_mut().insert(
        http::header::CACHE_CONTROL,
        http::HeaderValue::from_static("private, no-store"),
    );
    response
}

/// 业务作用：精确分派插件中心读请求和有界模拟，拒绝未知路径或未生效的查询条件。
///
/// 参数说明:
/// - `request`：已经匹配插件路径前缀的请求。
/// - `state`：管理运行态。
///
/// 返回：本地事实、无副作用的模拟结果或明确拒绝。
async fn handle(request: AdminRequest, state: Arc<AdminState>) -> Response<BoxBody> {
    if request.uri().path() == "/api/plugins/revocations"
        || request
            .uri()
            .path()
            .starts_with("/api/plugins/revocations/")
    {
        return revocations::handle(request, state).await;
    }
    if request.method() == Method::POST && request.uri().path() == "/api/plugins/artifacts" {
        return imports::handle(request, state).await;
    }
    if request.method() == Method::POST
        && matches!(
            request.uri().path(),
            "/api/plugins/preflight" | "/api/plugins/drafts"
        )
    {
        return drafts::handle(request, state).await;
    }
    let (parts, body) = request.into_parts();
    let generation = state.snap.load().version;
    let identity = match super::caller::Caller::Http.resolve(&parts, &state) {
        Ok(identity) => identity,
        Err(response) => return *response,
    };
    if let Some(response) = reject_untrusted_admin_browser_origin(&parts, &state) {
        return response;
    }
    if !state.mode.full_control_plane() {
        return plain(StatusCode::NOT_FOUND, "not found\n");
    }
    let path = parts.uri.path();
    let artifact_read = path == "/api/plugins/artifacts"
        || path.starts_with("/api/plugins/artifacts/")
        || path.starts_with("/api/plugins/imports/");
    let permission = match path {
        _ if artifact_read => AdminResource::PluginArtifacts,
        _ if path == "/api/plugins/grants" || path.starts_with("/api/plugins/grants/") => {
            AdminResource::PluginGrants
        }
        _ => AdminResource::Plugins,
    };
    if !identity.allows(permission, AdminAction::Read) {
        return plain(StatusCode::FORBIDDEN, "forbidden\n");
    }
    if path == "/api/plugins/simulations" || path.starts_with("/api/plugins/simulations/") {
        return simulations::handle(parts, body, &state, &identity, generation).await;
    }
    if parts.method == Method::GET {
        let target = path
            .strip_prefix("/api/plugins/nodes/")
            .and_then(|name| name.strip_suffix("/traces"));
        if path == "/api/plugins/traces" || target.is_some() {
            return traces::read(
                &state,
                &identity,
                generation,
                None,
                target,
                parts.uri.query(),
            )
            .await;
        }
    }
    #[cfg(feature = "admin-grpc")]
    if parts.method == Method::GET && path == "/api/plugins/nodes" {
        // 节点成员和启动信息属于集群视图，插件目录读取权不能扩大成节点发现权限。
        if !identity.allows(AdminResource::Cluster, AdminAction::Read) {
            return plain(StatusCode::FORBIDDEN, "cluster read permission required\n");
        }
        if parts.uri.query().is_some() {
            return plain(StatusCode::BAD_REQUEST, "unsupported plugin query\n");
        }
        return fleet::nodes(&state, generation);
    }
    #[cfg(feature = "admin-grpc")]
    if parts.method == Method::GET {
        if let Some(node) = path
            .strip_prefix("/api/plugins/nodes/")
            .and_then(|tail| tail.strip_suffix("/installations"))
            .filter(|node| *node != state.monitor.boot_id())
        {
            if state
                .snap
                .load()
                .admin_management
                .as_ref()
                .is_some_and(|plan| plan.receiver.is_some())
            {
                return inventory::remote::list(
                    &state,
                    &identity,
                    generation,
                    node,
                    None,
                    parts.uri.query(),
                )
                .await;
            }
        }
    }
    let impact = path.starts_with("/api/plugins/installations/")
        || ((artifact_read || path.starts_with("/api/plugins/grants/"))
            && path.ends_with("/impact"));
    if parts.method == Method::GET
        && (impact
            || path.starts_with("/api/plugins/nodes/")
            || matches!(path, "/api/plugins/installations" | "/api/plugins/bindings"))
    {
        // 读取对象关系必须同时具有插件读权。归档分页不能借制品库权限枚举项目路由。
        if !identity.allows(AdminResource::Plugins, AdminAction::Read) {
            return plain(StatusCode::FORBIDDEN, "forbidden\n");
        }
        static READERS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(4);
        let Ok(permit) = READERS.try_acquire() else {
            return plain(StatusCode::SERVICE_UNAVAILABLE, "plugin inventory busy\n");
        };
        let shared = state.clone();
        let result = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            if impact {
                impact::inspect(&shared, &identity, parts.uri.path(), parts.uri.query())
            } else {
                inventory::list(&shared, &identity, parts.uri.path(), parts.uri.query())
            }
        })
        .await;
        // 从身份校验到响应形成期间若发生角色或配置切换，不交付旧授权范围内的结果。
        if state.snap.load().version != generation {
            return plain(StatusCode::CONFLICT, "plugin generation changed\n");
        }
        return result.unwrap_or_else(|_| {
            plain(
                StatusCode::SERVICE_UNAVAILABLE,
                "plugin inventory unavailable\n",
            )
        });
    }
    if artifact_read && parts.method == Method::GET {
        return imports::query(&state, path, parts.uri.query()).await;
    }
    if parts.uri.query().is_some() {
        return plain(StatusCode::BAD_REQUEST, "unsupported plugin query\n");
    }
    let snapshot = state.snap.load_full();
    // 获取配置和认证主体之间发生换代时不允许混用两份权限。
    if snapshot.version != generation {
        return plain(StatusCode::CONFLICT, "plugin generation changed\n");
    }
    if parts.method == Method::GET {
        return read(&snapshot, &identity, path, &state);
    }
    if parts.method != Method::POST || path != "/api/plugins/explain" {
        return plain(StatusCode::NOT_FOUND, "not found\n");
    }
    explain(&state, &snapshot, &identity, parts, body, None).await
}

/// 业务作用：用固定归属和已发布计划做无副作用模拟，工作区调用不能指定其他项目。
///
/// 参数说明:
/// - `state`：复验管理身份和计划所属的配置代。
/// - `snapshot`：本次只读模拟依据的活动快照。
/// - `identity`：已按平台或工作区裁剪的权限。
/// - `parts`：带请求类型的管理请求头。
/// - `body`：目标、方法、状态、计划摘要、绑定选择和可选的已预检草稿。
/// - `workspace`：工作区路径强制限定的归属，平台调用不设置。
///
/// 返回：只返回计划上的静态结论，越界或不存在的计划不交付。
async fn explain(
    state: &Arc<AdminState>,
    snapshot: &GatewaySnapshot,
    identity: &AdminIdentity,
    mut parts: AdminRequestParts,
    body: axum::body::Body,
    workspace: Option<&str>,
) -> Response<BoxBody> {
    if !identity.allows(AdminResource::Plugins, AdminAction::DryRun) {
        return plain(StatusCode::FORBIDDEN, "forbidden\n");
    }
    if !request_content_type(&parts, "application/json") {
        return plain(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "expected application/json\n",
        );
    }
    let bytes = match collect_bounded_admin_body(&parts, body, 128 * 1024).await {
        Ok(bytes) => bytes,
        Err(response) => return *response,
    };
    let Ok(input) = serde_json::from_slice::<Explanation>(&bytes) else {
        return plain(StatusCode::BAD_REQUEST, "invalid simulation\n");
    };
    if workspace.is_some_and(|id| id != input.workspace) {
        return plain(StatusCode::NOT_FOUND, "plan not found\n");
    }
    if input.candidate.is_some()
        && (input.plan_sha256.is_none() || naway_plugin::document(&bytes).is_err())
    {
        return plain(StatusCode::BAD_REQUEST, "invalid draft explanation\n");
    }
    if input.include_parameters || input.candidate.is_some() {
        // 配置来源可供静态解释。只有另获查看权并可持久追溯的请求才能读取投影值。
        if !parameters_available(snapshot, identity) {
            return plain(
                StatusCode::FORBIDDEN,
                "plugin parameter permission and audit required\n",
            );
        }
        if !audit_simulation(state, identity, &parts, snapshot.version, "read", &bytes).await {
            return plain(
                StatusCode::SERVICE_UNAVAILABLE,
                "plugin parameter audit unavailable\n",
            );
        }
    }
    let Ok(method) = input.method.parse::<Method>() else {
        return plain(StatusCode::BAD_REQUEST, "invalid HTTP method\n");
    };
    let status = match input.status {
        None => None,
        Some(code @ 100..=599) => StatusCode::from_u16(code).ok(),
        Some(_) => return plain(StatusCode::BAD_REQUEST, "invalid response status\n"),
    };
    // 请求正文可能跨越撤权或热更，不能在新身份权限下交付旧计划。
    if state.snap.load().version != snapshot.version {
        return plain(StatusCode::CONFLICT, "plugin generation changed\n");
    }
    let draft = input.candidate.is_some();
    let watermark = snapshot.plugins.revocation_watermark();
    let (catalog, expiry) = if let Some(intent) = input.candidate {
        if intent.workspace != input.workspace {
            return plain(StatusCode::NOT_FOUND, "plan not found\n");
        }
        match drafts::trial_catalog(state, &mut parts, intent, snapshot.version).await {
            Ok((catalog, expiry)) => (catalog, Some(expiry)),
            Err(response) => return *response,
        }
    } else {
        (snapshot.plugins.clone(), None)
    };
    let result = catalog
        .explain(
            &input.workspace,
            &input.proxy,
            &input.route,
            &method,
            (input.request_path.as_deref(), status),
            input.include_parameters,
        )
        .and_then(|mut plan| {
            if plan["reason"] == "invalid_request_path" {
                return Some(plan);
            }
            if let Some(binding) = input.binding.as_deref() {
                plan["selection"] = catalog.binding_explanation(&plan, binding)?;
            }
            Some(plan)
        });
    match result {
        Some(ref result) if result["reason"] == "invalid_request_path" => {
            plain(StatusCode::BAD_REQUEST, "invalid request path\n")
        }
        // 拒绝在过期页面中把新计划的条件解释误当成原版，生成解释期间换代也要重查。
        Some(ref result)
            if state.snap.load().version != snapshot.version
                || snapshot.plugins.revocation_watermark() != watermark
                || expiry.is_some_and(|end| super::approval_now_ms() >= end)
                || input
                    .plan_sha256
                    .as_deref()
                    .is_some_and(|digest| result["plan_digest"] != digest) =>
        {
            plain(StatusCode::CONFLICT, "plugin plan changed\n")
        }
        Some(ref result)
            if !serde_json::to_vec(result).is_ok_and(|bytes| bytes.len() <= 896 * 1024) =>
        {
            plain(
                StatusCode::PAYLOAD_TOO_LARGE,
                "plugin explanation exceeds budget\n",
            )
        }
        Some(result) => json(
            StatusCode::OK,
            json!({
                "scope":"local","generation":snapshot.version,"draft":draft,"simulation":result
            }),
        ),
        None => plain(StatusCode::NOT_FOUND, "plan not found\n"),
    }
}

/// 业务作用：限定可查看参数的主体，避免普通元数据读取自动取得执行输入的内容。
///
/// 参数说明:
/// - `active`：当前生效的配置和审计计划。
/// - `identity`：入口或工作区已展开的显式动作权限。
///
/// 返回：启用持久审计且同时拥有插件解释和试跑查看权时开放。
fn parameters_available(active: &GatewaySnapshot, identity: &AdminIdentity) -> bool {
    active.plugins.unified()
        && active.admin_audit.enabled
        && active.admin_audit.fsync
        && identity.permissions.is_some()
        && identity.allows(AdminResource::Plugins, AdminAction::Read)
        && identity.allows(AdminResource::Plugins, AdminAction::DryRun)
        && identity.allows(AdminResource::PluginSimulations, AdminAction::Read)
}

/// 业务作用：先持久记录受限读取和试跑的范围，再允许交付参数或使用独立执行配额。
///
/// 参数说明:
/// - `state`：负责强制落盘的管理面。
/// - `identity`：经过当前作用域裁剪的主体。
/// - `parts`：提供真实请求路径和已经冻结的工作区归属。
/// - `generation`：作出授权判定的配置代。
/// - `action`：查看详情或发起试算的授权动作。
/// - `input`：绑定到请求摘要的查询条件或样本原文，不随审计记录存储。
///
/// 返回：只有审计落盘成功才允许继续，调用方在等待结束后仍需复验配置代。
async fn audit_simulation(
    state: &AdminState,
    identity: &AdminIdentity,
    parts: &AdminRequestParts,
    generation: u64,
    action: &'static str,
    input: &[u8],
) -> bool {
    use super::audit::{AdminAuditPayload, WorkspaceAudit};

    let digest = naway_plugin::digest(input);
    let workspace = parts
        .extensions
        .get::<workspace::Scope>()
        .map(|scope| WorkspaceAudit {
            binding: scope.binding.clone(),
            candidate_sha256: digest.clone(),
            approved_by: None,
        });
    let payload = AdminAuditPayload {
        workspace,
        ts_ms: super::approval_now_ms(),
        principal: identity.principal_id.to_string(),
        method: parts.method.to_string(),
        path: parts.uri.path().to_owned(),
        resource: "plugin-simulations".into(),
        action: action.into(),
        phase: "authorized".into(),
        status: None,
        query_sha256: Some(digest),
        config_version: generation,
    };
    state.audit.record_required(payload).await.is_ok()
}

/// 业务作用：按独立职责裁剪制品与授权信息，区分节点具备能力、配置登记和实际业务调用。
///
/// 参数说明:
/// - `active`：本次读取固定的节点快照。
/// - `identity`：当前请求的资源动作位。
/// - `path`：管理入口固定路径。
/// - `state`：本进程启动身份及可用管理存储，供节点详情与集群能力复验。
///
/// 返回：只读安装清单或相应分项，所有内容都来自同一配置代。
fn read(
    active: &GatewaySnapshot,
    identity: &AdminIdentity,
    path: &str,
    state: &AdminState,
) -> Response<BoxBody> {
    let boot = state.monitor.boot_id();
    if path == "/api/plugins/drafts/context" {
        return drafts::context(active, identity, None);
    }
    if path == "/api/plugins/templates" {
        if !identity.allows(AdminResource::PluginArtifacts, AdminAction::Read) {
            return plain(
                StatusCode::FORBIDDEN,
                "plugin artifact read permission required\n",
            );
        }
        return json(
            StatusCode::OK,
            json!({
                "generation": active.version, "templates": active.plugins.templates,
                "links": active.plugins.template_links,
            }),
        );
    }
    let mut report = active.plugins.describe(active.version, &active.scoped_log);
    report["boot_id"] = json!(boot);
    let can_edit = approval::available(active)
        && identity.allows(AdminResource::Config, AdminAction::Write)
        && identity.allows(AdminResource::Plugins, AdminAction::DryRun)
        && identity.allows(AdminResource::Plugins, AdminAction::Write);
    report["capabilities"]["reviewed_writes"] = Value::Bool(can_edit);
    #[cfg(feature = "admin-grpc")]
    {
        report["capabilities"]["node_inventory"] = Value::Bool(
            identity.allows(AdminResource::Cluster, AdminAction::Read)
                && active
                    .admin_management
                    .as_ref()
                    .and_then(|plan| plan.receiver.as_ref())
                    .is_some_and(|receiver| receiver.plugins),
        );
    }
    report["capabilities"]["emergency_kill"] =
        Value::Bool(revocations::available(active, identity));
    #[cfg(all(feature = "admin-grpc", feature = "admin-operations-pgsql"))]
    {
        report["capabilities"]["cluster_emergency"] =
            Value::Bool(revocations::clustered(state, active, identity, None));
    }
    report["capabilities"]["explain"] =
        Value::Bool(identity.allows(AdminResource::Plugins, AdminAction::DryRun));
    report["capabilities"]["traces"] = Value::Bool(traces::available(active, identity));
    report["capabilities"]["parameters"] = Value::Bool(parameters_available(active, identity));
    report["capabilities"]["simulate"] = Value::Bool(simulations::available(active, identity));
    report["etag"] = json!(active.config_fingerprint.map(config_etag));
    // 未分配目录或许可读取职责时仅保留当前实例与计划的引用，禁止交付完整字段范围和包 Schema。
    if !identity.allows(AdminResource::PluginArtifacts, AdminAction::Read) {
        report["artifacts"] = Value::Null;
    } else {
        let sources = active.plugins.import_sources(super::approval_now_ms());
        report["capabilities"]["import"] = Value::Bool(
            imports::available(active)
                && identity.allows(AdminResource::PluginArtifacts, AdminAction::Write)
                && !sources.is_empty(),
        );
        report["capabilities"]["sources"] = Value::Array(sources);
    }
    if !identity.allows(AdminResource::PluginGrants, AdminAction::Read) {
        report["grants"] = Value::Null;
    }
    let section = match path {
        "/api/plugins" => return json(StatusCode::OK, report),
        "/api/plugins/capabilities" => "capabilities",
        "/api/plugins/grants" => "grants",
        "/api/plugins/plans" => "routes",
        _ => return plain(StatusCode::NOT_FOUND, "not found\n"),
    };
    json(
        StatusCode::OK,
        json!({
            "scope":"local","generation":active.version,"unified":active.plugins.unified(),
            (section):report[section].take()
        }),
    )
}
