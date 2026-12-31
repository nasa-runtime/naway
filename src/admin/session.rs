//! 管理主体的低敏能力读面；按钮状态来自已编译权限，凭据不进入响应。

use super::{AdminIdentity, AdminState, BoxBody};
use crate::config::model::{AdminAction, AdminResource};
use http::{Response, StatusCode};

/// 业务作用：返回当前已认证主体的实际权限与部署能力，支持页面按权展示。
///
/// 参数说明：
/// - `state`：当前已发布配置与部署模式。
/// - `identity`：认证阶段冻结的主体及权限位。
///
/// 返回：不含认证材料的私有JSON；工作区列表仅包含该主体获授权的域。
pub(super) fn read(state: &AdminState, identity: &AdminIdentity) -> Response<BoxBody> {
    let snapshot = state.snap.load();
    let resources = [
        ("config", AdminResource::Config),
        ("routes", AdminResource::Routes),
        ("interface-guard", AdminResource::InterfaceGuard),
        ("sentinel", AdminResource::Sentinel),
        ("acl", AdminResource::Acl),
        ("secrets", AdminResource::Secrets),
        ("consumers", AdminResource::Consumers),
        ("certs", AdminResource::Certs),
        ("cluster", AdminResource::Cluster),
        ("cache", AdminResource::Cache),
        ("connections", AdminResource::Connections),
        ("upstreams", AdminResource::Upstreams),
        ("audit", AdminResource::Audit),
        ("diagnostics", AdminResource::Diagnostics),
        ("certificate-proposals", AdminResource::CertificateProposals),
        ("plugins", AdminResource::Plugins),
        ("plugin-artifacts", AdminResource::PluginArtifacts),
        ("plugin-grants", AdminResource::PluginGrants),
        ("plugin-reviews", AdminResource::PluginReviews),
        ("plugin-recovery", AdminResource::PluginRecovery),
        ("plugin-traces", AdminResource::PluginTraces),
        ("plugin-simulations", AdminResource::PluginSimulations),
    ];
    let actions = [
        ("read", AdminAction::Read),
        ("dry-run", AdminAction::DryRun),
        ("write", AdminAction::Write),
        ("emergency-kill", AdminAction::EmergencyKill),
        ("rollback", AdminAction::Rollback),
    ];
    let permissions = resources
        .into_iter()
        .map(|(name, resource)| {
            let allowed: Vec<_> = actions
                .iter()
                .filter_map(|(name, action)| identity.allows(resource, *action).then_some(*name))
                .collect();
            (name.to_owned(), serde_json::json!(allowed))
        })
        .collect::<serde_json::Map<_, _>>();
    let workspaces = snapshot.ownership.list(&identity.principal_id);
    let workspaces = workspaces.as_array().map(Vec::as_slice).unwrap_or_default();
    let visible: Vec<_> = workspaces
        .iter()
        .take(256)
        .map(|workspace| {
            // 同一主体在不同项目中的角色和授权可以不同，页面切换时仅使用该项目自己的动作。
            let scoped = super::plugins::workspace::identity(
                &snapshot,
                identity,
                workspace["id"].as_str().unwrap_or_default(),
            );
            let delegated = resources
                .iter()
                .filter_map(|(name, resource)| {
                    let permitted = actions
                        .iter()
                        .filter_map(|(action, operation)| {
                            scoped.allows(*resource, *operation).then_some(*action)
                        })
                        .collect::<Vec<_>>();
                    (!permitted.is_empty())
                        .then(|| ((*name).to_owned(), serde_json::json!(permitted)))
                })
                .collect::<serde_json::Map<_, _>>();
            serde_json::json!({
                "id": workspace["id"],
                "tenant": workspace["tenant"],
                "environment": workspace["environment"],
                "role": workspace["role"],
                "plugin_permissions":delegated,
            })
        })
        .collect();
    let operations = snapshot
        .admin_operations
        .as_ref()
        .filter(|_| state.mode.full_control_plane());
    #[cfg(feature = "admin-operations-pgsql")]
    let materials_enabled = state.operations.get().is_some()
        && operations.is_some_and(|plan| plan.config.certificates.enabled);
    #[cfg(not(feature = "admin-operations-pgsql"))]
    let materials_enabled = false;
    #[cfg(all(feature = "node-actions", feature = "admin-operations-workflow-pgsql"))]
    let plugin_proposals = state
        .operations
        .get()
        .is_some_and(|store| store.accepts_plugin_proposals());
    #[cfg(not(all(feature = "node-actions", feature = "admin-operations-workflow-pgsql")))]
    let plugin_proposals = false;
    let operations = match operations {
        Some(plan) => serde_json::json!({
            "enabled": true,
            "materials_enabled": materials_enabled,
            "plugin_proposals": plugin_proposals,
            "accept_proposals": plan.config.accept_proposals,
            "cluster_id": plan.config.cluster_id,
            "max_candidate_bytes": plan.config.max_candidate_bytes,
            "max_targets": crate::config::operations::MAX_TARGETS,
            "min_ttl_seconds": 60,
            "max_ttl_seconds": 86400,
        }),
        None => serde_json::json!({
            "enabled": false,
            "materials_enabled": false,
        }),
    };
    #[cfg(feature = "telemetry-otlp")]
    let diagnostics_enabled =
        state.mode.full_control_plane() && crate::observability::telemetry::tap::enabled(&snapshot);
    #[cfg(not(feature = "telemetry-otlp"))]
    let diagnostics_enabled = false;
    #[cfg(all(feature = "admin-grpc", feature = "config-providers"))]
    let cluster_sources = state.mode.full_control_plane()
        && state
            .management
            .console_issuance(
                &snapshot,
                super::management::console::model::Family::Sources,
            )
            .is_some();
    #[cfg(not(all(feature = "admin-grpc", feature = "config-providers")))]
    let cluster_sources = false;
    #[cfg(all(feature = "admin-grpc", feature = "telemetry-otlp"))]
    let cluster_diagnostics = state.mode.full_control_plane()
        && state
            .management
            .console_issuance(
                &snapshot,
                super::management::console::model::Family::Diagnostics,
            )
            .is_some();
    #[cfg(not(all(feature = "admin-grpc", feature = "telemetry-otlp")))]
    let cluster_diagnostics = false;
    // 本机来源接口同时要求完整管理面和活动来源配置，编译能力本身不能开放导航。
    #[cfg(feature = "config-providers")]
    let providers_enabled = state.mode.full_control_plane() && snapshot.providers.is_some();
    #[cfg(not(feature = "config-providers"))]
    let providers_enabled = false;
    let mut response = super::json(
        StatusCode::OK,
        serde_json::json!({
            "schema_version": 1,
            "principal": identity.principal_id.as_ref(),
            "plugin_boot_id": identity.allows(AdminResource::Plugins, AdminAction::Read).then(|| state.monitor.boot_id()),
            "mode": super::admin_mode_name(state.mode),
            "permissions": permissions,
            "ownership_enabled": snapshot.ownership.enabled(),
            "operations": operations,
            "providers": {
                "enabled": providers_enabled,
            },
            "diagnostics": {
                "enabled": diagnostics_enabled,
            },
            "node_console": {
                "sources": cluster_sources,
                "diagnostics": cluster_diagnostics,
            },
            "monitor": {
                "enabled": snapshot.admin_monitor.enabled,
                "sampling_period_ms": snapshot.admin_monitor.period.as_millis(),
                "cluster_enabled": super::monitor::cluster_enabled(&snapshot),
            },
            "workspaces": visible,
            "workspaces_truncated": workspaces.len() > 256,
            "features": {
                "config_providers": cfg!(feature = "config-providers"),
                "telemetry": cfg!(feature = "telemetry-otlp"),
                "grpc_edge": cfg!(feature = "grpc-edge"),
                "admin_grpc": cfg!(feature = "admin-grpc"),
                "admin_operations_pgsql": cfg!(feature = "admin-operations-pgsql"),
                "redis_runtime": cfg!(feature = "redis-runtime"),
                "http3": cfg!(feature = "http3"),
            },
        }),
    );
    response.headers_mut().insert(
        http::header::CACHE_CONTROL,
        http::HeaderValue::from_static("no-store"),
    );
    response
}
