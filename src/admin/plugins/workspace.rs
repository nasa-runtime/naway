//! 工作区插件入口保留平台部署边界，只接受本域结构化意图，不向项目交付主配置原文。

use super::{
    approval, drafts, json, plain, revocations, AdminAction, AdminIdentity, AdminRequest,
    AdminResource, AdminState, BoxBody, GatewaySnapshot,
};
use crate::control::ownership::Binding;
use hyper::{Method, Response, StatusCode};
use serde_json::Value;
use std::{collections::BTreeSet, sync::Arc};

#[derive(Clone)]
pub(in crate::admin) struct Scope {
    pub(in crate::admin) binding: Binding,
    version: u64,
}

/// 业务作用：选择指定工作区显式委派的动作，不得把同一主体在其它入口的权限带入本域。
///
/// 参数说明:
/// - `snapshot`：生成权限判定的活动配置代。
/// - `who`：完成认证的实际操作者。
/// - `workspace`：路径指定且已经核验成员关系的工作区。
///
/// 返回：只具有本工作区动作位的同一主体，空授权不会回退到兼容管理员。
pub(in crate::admin) fn identity(
    snapshot: &GatewaySnapshot,
    who: &AdminIdentity,
    workspace: &str,
) -> AdminIdentity {
    AdminIdentity {
        principal_id: who.principal_id.clone(),
        permissions: Some(
            snapshot
                .ownership
                .plugin_permissions(workspace, &who.principal_id),
        ),
    }
}

impl Scope {
    /// 业务作用：在读取配置或持久化之前复验路径上冻结的完整工作区归属。
    ///
    /// 参数说明:
    /// - `active`：本次实际执行动作时所见的活动快照。
    /// - `who`：该动作重新认证的主体。
    ///
    /// 返回：仅原工作区、同一权限代可返回本域权限，换代后必须重新取得上下文。
    pub(in crate::admin) fn resolve(
        &self,
        active: &GatewaySnapshot,
        who: &AdminIdentity,
    ) -> Option<AdminIdentity> {
        let id = &self.binding.owner.workspace;
        (active.version == self.version
            && active.ownership.binding(id).as_ref() == Some(&self.binding))
        .then(|| identity(active, who, id))
    }
}

/// 业务作用：对本工作区的安装、路由和许可做同域投影，目录只提供该项目获批使用的版本。
///
/// 参数说明:
/// - `active`：身份判断和清单必须共用的发布代。
/// - `who`：仅包含项目权限的认证主体。
/// - `binding`：经路径和成员关系固定的工作区。
/// - `state`：本机启动身份与项目可用的持久管理服务。
///
/// 返回：本域运行清单与可用操作，不交付其他项目明细、全局撤权序号或仓库来源。
fn overview(
    active: &GatewaySnapshot,
    who: &AdminIdentity,
    binding: &Binding,
    state: &AdminState,
) -> Value {
    let id = &binding.owner.workspace;
    let mut report = active.plugins.describe(active.version, &active.scoped_log);
    for section in ["installations", "bindings", "routes", "grants"] {
        if let Some(rows) = report[section].as_array_mut() {
            rows.retain(|row| row["workspace"] == *id);
        }
    }
    // 排空中的旧计划必须同时证明原租户和环境，工作区名称相同不能作为可见依据。
    let owner = json!(&binding.owner);
    if let Some(retired) = report["draining"].as_array_mut() {
        retired.retain(|row| row["owner"] == owner);
    }
    // 同步进度与复合水位都包含跨项目活动，不能用作本域的版本或离线证据。
    let overview = report.as_object_mut().expect("plugin overview");
    overview.remove("revocation_watermark");
    overview.remove("revocation_sync");
    if who.allows(AdminResource::PluginArtifacts, AdminAction::Read) {
        let visible = report["grants"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|row| row["artifact"].as_str().map(str::to_owned))
            .collect::<BTreeSet<_>>();
        if let Some(rows) = report["artifacts"].as_array_mut() {
            rows.retain(|row| {
                row["artifact"]
                    .as_str()
                    .is_some_and(|value| visible.contains(value))
            });
        }
    } else {
        report["artifacts"] = Value::Null;
    }
    if !who.allows(AdminResource::PluginGrants, AdminAction::Read) {
        report["grants"] = Value::Null;
    }
    let can_preview = who.allows(AdminResource::Plugins, AdminAction::DryRun);
    let can_edit = can_preview
        && who.allows(AdminResource::Plugins, AdminAction::Write)
        && approval::available(active);
    report["capabilities"]["reviewed_writes"] = json!(can_edit);
    #[cfg(feature = "admin-grpc")]
    {
        report["capabilities"]["node_inventory"] = json!(
            active
                .admin_management
                .as_ref()
                .and_then(|plan| plan.receiver.as_ref())
                .is_some_and(|receiver| receiver.plugins)
                && active
                    .ownership
                    .cluster_scope(&binding.owner.workspace)
                    .is_some_and(|(scope, _)| !scope.cluster_nodes.is_empty())
        );
    }
    report["capabilities"]["emergency_kill"] = json!(revocations::available(active, who));
    #[cfg(all(feature = "admin-grpc", feature = "admin-operations-pgsql"))]
    {
        report["capabilities"]["cluster_emergency"] = json!(revocations::clustered(
            state,
            active,
            who,
            Some(&binding.owner)
        ));
    }
    report["capabilities"]["explain"] = json!(can_preview);
    report["capabilities"]["traces"] = json!(super::traces::available(active, who));
    report["capabilities"]["parameters"] = json!(super::parameters_available(active, who));
    report["capabilities"]["simulate"] = json!(super::simulations::available(active, who));
    report["capabilities"]["route_write"] =
        json!(who.allows(AdminResource::Routes, AdminAction::Write));
    report["capabilities"]["rollback"] =
        json!(who.allows(AdminResource::Plugins, AdminAction::Rollback));
    report["owner"] = json!(&binding.owner);
    report["boot_id"] = json!(state.monitor.boot_id());
    report["etag"] = json!(active.config_fingerprint.map(super::config_etag));
    report
}

/// 业务作用：把工作区身份附到唯一的本机处理链，预检、登记和应急动作仍须通过各自的事务门禁。
///
/// 参数说明:
/// - `request`：仅来自已认证且已占用项目名额的工作区入口。
/// - `state`：本机管理状态和配置权威。
/// - `active`：成员资格核对时的配置代。
/// - `who`：已认证的平台主体，此处只取其身份。
/// - `workspace`：路径指定且已核验的项目。
/// - `endpoint`：路径中工作区之后的固定动作。
///
/// 返回：裁剪后的本域清单或同域动作结果，未知动作、过期身份和无权访问均拒绝。
pub(in crate::admin) async fn handle(
    mut request: AdminRequest,
    state: Arc<AdminState>,
    active: &GatewaySnapshot,
    who: &AdminIdentity,
    workspace: &str,
    endpoint: &str,
) -> Response<BoxBody> {
    let Some(binding) = active.ownership.binding(workspace) else {
        return plain(StatusCode::NOT_FOUND, "not found\n");
    };
    if (request.uri().query().is_some()
        && endpoint != "plugins/traces"
        && !endpoint.starts_with("plugins/simulations/")
        && !(cfg!(feature = "admin-grpc") && endpoint.starts_with("plugins/nodes/")))
        || !active.plugins.unified()
        || state.snap.load().version != active.version
    {
        return plain(StatusCode::NOT_FOUND, "not found\n");
    }
    let who = identity(active, who, workspace);
    let scope = Scope {
        binding,
        version: active.version,
    };
    request.extensions_mut().insert(scope.clone());
    if endpoint == "plugins/revocations" || endpoint.starts_with("plugins/revocations/") {
        return revocations::handle(request, state).await;
    }
    if !who.allows(AdminResource::Plugins, AdminAction::Read) {
        return plain(StatusCode::FORBIDDEN, "workspace plugin read required\n");
    }
    if endpoint == "plugins/simulations" || endpoint.starts_with("plugins/simulations/") {
        let (parts, body) = request.into_parts();
        return super::simulations::handle(parts, body, &state, &who, active.version).await;
    }
    #[cfg(feature = "admin-grpc")]
    if request.method() == Method::GET {
        if let Some(node) = endpoint
            .strip_prefix("plugins/nodes/")
            .and_then(|tail| tail.strip_suffix("/traces"))
        {
            return super::traces::read(
                &state,
                &who,
                active.version,
                Some(&scope.binding),
                Some(node),
                request.uri().query(),
            )
            .await;
        }
        if endpoint == "plugins/nodes" {
            return super::fleet::workspace_nodes(&state, active, workspace);
        }
        if let Some(node) = endpoint
            .strip_prefix("plugins/nodes/")
            .and_then(|tail| tail.strip_suffix("/installations"))
        {
            // 只允许原工作区在其明确节点集合内查询，不能从参数重新选择权限范围。
            return super::inventory::remote::list(
                &state,
                &who,
                active.version,
                node,
                Some(workspace),
                request.uri().query(),
            )
            .await;
        }
    }
    match (request.method(), endpoint) {
        (&Method::GET, "plugins/traces") => {
            super::traces::read(
                &state,
                &who,
                active.version,
                Some(&scope.binding),
                None,
                request.uri().query(),
            )
            .await
        }
        (&Method::GET, "plugins") => {
            let report = overview(active, &who, &scope.binding, &state);
            if state.snap.load().version != active.version {
                return plain(StatusCode::CONFLICT, "workspace changed\n");
            }
            json(StatusCode::OK, report)
        }
        (&Method::GET, "plugins/drafts/context") => {
            drafts::context(active, &who, Some(&scope.binding))
        }
        (&Method::POST, "plugins/preflight" | "plugins/drafts") => {
            drafts::handle(request, state).await
        }
        (&Method::POST, "plugins/explain") => {
            let (parts, body) = request.into_parts();
            super::explain(&state, active, &who, parts, body, Some(workspace)).await
        }
        _ => plain(StatusCode::NOT_FOUND, "not found\n"),
    }
}
