//! 管理台静态资源白名单；页面壳公开可加载，所有状态由认证API提供。

use super::{AdminState, BoxBody};
use bytes::Bytes;
use http::Response;

/// 业务作用：从编译进制品的固定资源提供管理壳，不按请求路径访问文件系统。
///
/// 参数说明：
/// - `path`：已由HTTP解析器分离的请求路径。
/// - `state`：决定该进程是否允许完整管理界面。
///
/// 返回：控制节点已知资源或None；数据/sidecar节点始终不开放页面。
pub(super) fn asset(path: &str, state: &AdminState) -> Option<Response<BoxBody>> {
    if !state.mode.full_control_plane() {
        return None;
    }
    let (mime, content): (&str, &[u8]) = match path {
        "/providers" if cfg!(feature = "config-providers") => (
            "text/html; charset=utf-8",
            include_bytes!("assets/index.html"),
        ),
        "/monitor"
        | "/cluster"
        | "/catalog"
        | "/plugins"
        | "/configuration"
        | "/bootstrap-configuration"
        | "/observability-configuration"
        | "/interface-guard-configuration"
        | "/security-configuration"
        | "/certificate-configuration"
        | "/workspace-configuration"
        | "/portal-configuration"
        | "/ai-configuration"
        | "/sentinel-proposals"
        | "/proxy-proposals"
        | "/approvals"
        | "/sentinel"
        | "/proxy-configuration"
        | "/operations"
        | "/traffic"
        | "/ingress"
        | "/diagnostics"
        | "/runtime-actions"
        | "/streams"
        | "/services"
        | "/consumers"
        | "/certificates"
        | "/certificate-proposals" => (
            "text/html; charset=utf-8",
            include_bytes!("assets/index.html"),
        ),
        "/ui/shell.css" => (
            "text/css; charset=utf-8",
            include_bytes!("assets/shell.css"),
        ),
        "/ui/core/http.js" => (
            "application/javascript; charset=utf-8",
            include_bytes!("assets/core/http.js"),
        ),
        "/ui/core/dom.js" => (
            "application/javascript; charset=utf-8",
            include_bytes!("assets/core/dom.js"),
        ),
        "/ui/core/yaml_editor.js" => (
            "application/javascript; charset=utf-8",
            include_bytes!("assets/core/yaml_editor.js"),
        ),
        "/ui/core/app.js" => (
            "application/javascript; charset=utf-8",
            include_bytes!("assets/core/app.js"),
        ),
        "/ui/views/monitor.js" => (
            "application/javascript; charset=utf-8",
            include_bytes!("assets/views/monitor.js"),
        ),
        "/ui/views/routes.js" => (
            "application/javascript; charset=utf-8",
            include_bytes!("assets/views/routes.js"),
        ),
        "/ui/views/approvals.js" => (
            "application/javascript; charset=utf-8",
            include_bytes!("assets/views/approvals.js"),
        ),
        "/ui/views/plugins.js" => (
            "application/javascript; charset=utf-8",
            include_bytes!("assets/views/plugins.js"),
        ),
        "/ui/views/plugin-traces.js" => (
            "application/javascript; charset=utf-8",
            include_bytes!("assets/views/plugin-traces.js"),
        ),
        "/ui/views/plugin-simulations.js" => (
            "application/javascript; charset=utf-8",
            include_bytes!("assets/views/plugin-simulations.js"),
        ),
        "/ui/views/plugin-nodes.js" => (
            "application/javascript; charset=utf-8",
            include_bytes!("assets/views/plugin-nodes.js"),
        ),
        "/ui/views/plugin-release.js" => (
            "application/javascript; charset=utf-8",
            include_bytes!("assets/views/plugin-release.js"),
        ),
        "/ui/views/plugin-library.js" => (
            "application/javascript; charset=utf-8",
            include_bytes!("assets/views/plugin-library.js"),
        ),
        "/ui/views/plugin-emergency.js" => (
            "application/javascript; charset=utf-8",
            include_bytes!("assets/views/plugin-emergency.js"),
        ),
        "/ui/views/configuration.js" => (
            "application/javascript; charset=utf-8",
            include_bytes!("assets/views/configuration.js"),
        ),
        "/ui/views/ingress.js" => (
            "application/javascript; charset=utf-8",
            include_bytes!("assets/views/ingress.js"),
        ),
        "/ui/views/providers.js" => (
            "application/javascript; charset=utf-8",
            include_bytes!("assets/views/providers.js"),
        ),
        "/ui/views/node_console.js" => (
            "application/javascript; charset=utf-8",
            include_bytes!("assets/views/node_console.js"),
        ),
        "/ui/views/node_console_model.js" => (
            "application/javascript; charset=utf-8",
            include_bytes!("assets/views/node_console_model.js"),
        ),
        "/ui/views/diagnostics.js" => (
            "application/javascript; charset=utf-8",
            include_bytes!("assets/views/diagnostics.js"),
        ),
        "/ui/views/runtime_actions.js" => (
            "application/javascript; charset=utf-8",
            include_bytes!("assets/views/runtime_actions.js"),
        ),
        "/ui/views/runtime_cluster_actions.js" => (
            "text/javascript; charset=utf-8",
            include_bytes!("assets/views/runtime_cluster_actions.js"),
        ),
        "/ui/views/diagnostics/model.js" => (
            "application/javascript; charset=utf-8",
            include_bytes!("assets/views/diagnostics/model.js"),
        ),
        "/ui/views/streams.js" => (
            "application/javascript; charset=utf-8",
            include_bytes!("assets/views/streams.js"),
        ),
        "/ui/views/services.js" => (
            "text/javascript; charset=utf-8",
            include_bytes!("assets/views/services.js"),
        ),
        "/ui/views/nodes.js" => (
            "application/javascript; charset=utf-8",
            include_bytes!("assets/views/nodes.js"),
        ),
        "/ui/views/nodes/publication.js" => (
            "application/javascript; charset=utf-8",
            include_bytes!("assets/views/nodes/publication.js"),
        ),
        "/ui/views/certificates.js" => (
            "application/javascript; charset=utf-8",
            include_bytes!("assets/views/certificates.js"),
        ),
        "/ui/views/certificates/render.js" => (
            "application/javascript; charset=utf-8",
            include_bytes!("assets/views/certificates/render.js"),
        ),
        "/ui/views/materials.js" => (
            "application/javascript; charset=utf-8",
            include_bytes!("assets/views/materials.js"),
        ),
        "/ui/views/materials/api.js" => (
            "application/javascript; charset=utf-8",
            include_bytes!("assets/views/materials/api.js"),
        ),
        "/ui/views/materials/common.js" => (
            "application/javascript; charset=utf-8",
            include_bytes!("assets/views/materials/common.js"),
        ),
        "/ui/views/materials/conditions.js" => (
            "application/javascript; charset=utf-8",
            include_bytes!("assets/views/materials/conditions.js"),
        ),
        "/ui/views/materials/targets.js" => (
            "application/javascript; charset=utf-8",
            include_bytes!("assets/views/materials/targets.js"),
        ),
        "/ui/views/materials/form.js" => (
            "application/javascript; charset=utf-8",
            include_bytes!("assets/views/materials/form.js"),
        ),
        "/ui/views/materials/detail.js" => (
            "application/javascript; charset=utf-8",
            include_bytes!("assets/views/materials/detail.js"),
        ),
        "/ui/views/materials/impact.js" => (
            "application/javascript; charset=utf-8",
            include_bytes!("assets/views/materials/impact.js"),
        ),
        "/ui/views/materials/execution.js" => (
            "application/javascript; charset=utf-8",
            include_bytes!("assets/views/materials/execution.js"),
        ),
        "/ui/views/materials/recovery.js" => (
            "application/javascript; charset=utf-8",
            include_bytes!("assets/views/materials/recovery.js"),
        ),
        "/ui/views/consumers.js" => (
            "application/javascript; charset=utf-8",
            include_bytes!("assets/views/consumers.js"),
        ),
        "/ui/views/consumers/render.js" => (
            "application/javascript; charset=utf-8",
            include_bytes!("assets/views/consumers/render.js"),
        ),
        "/ui/views/catalog.js" => (
            "application/javascript; charset=utf-8",
            include_bytes!("assets/views/catalog.js"),
        ),
        "/ui/views/operations.js" => (
            "application/javascript; charset=utf-8",
            include_bytes!("assets/views/operations.js"),
        ),
        "/ui/views/operations/form.js" => (
            "application/javascript; charset=utf-8",
            include_bytes!("assets/views/operations/form.js"),
        ),
        "/ui/views/operations/plugins.js" => (
            "application/javascript; charset=utf-8",
            include_bytes!("assets/views/operations/plugins.js"),
        ),
        "/ui/views/operations/recovery.js" => (
            "application/javascript; charset=utf-8",
            include_bytes!("assets/views/operations/recovery.js"),
        ),
        "/ui/views/operations/draft/editor.js" => (
            "text/javascript; charset=utf-8",
            include_bytes!("assets/views/operations/draft/editor.js"),
        ),
        "/ui/views/operations/draft/fields.js" => (
            "text/javascript; charset=utf-8",
            include_bytes!("assets/views/operations/draft/fields.js"),
        ),
        "/ui/views/operations/draft/schema.js" => (
            "text/javascript; charset=utf-8",
            include_bytes!("assets/views/operations/draft/schema.js"),
        ),
        "/ui/views/operations/draft/ip_policy.js" => (
            "text/javascript; charset=utf-8",
            include_bytes!("assets/views/operations/draft/ip_policy.js"),
        ),
        "/ui/views/operations/draft/mqtt.js" => (
            "text/javascript; charset=utf-8",
            include_bytes!("assets/views/operations/draft/mqtt.js"),
        ),
        "/ui/views/operations/draft/kafka.js" => (
            "text/javascript; charset=utf-8",
            include_bytes!("assets/views/operations/draft/kafka.js"),
        ),
        "/ui/views/operations/draft/stream.js" => (
            "text/javascript; charset=utf-8",
            include_bytes!("assets/views/operations/draft/stream.js"),
        ),
        "/ui/views/operations/draft/upstream_tls.js" => (
            "text/javascript; charset=utf-8",
            include_bytes!("assets/views/operations/draft/upstream_tls.js"),
        ),
        "/ui/views/operations/draft/upstream_retry.js" => (
            "text/javascript; charset=utf-8",
            include_bytes!("assets/views/operations/draft/upstream_retry.js"),
        ),
        "/ui/views/operations/draft/upstream_capacity.js" => (
            "text/javascript; charset=utf-8",
            include_bytes!("assets/views/operations/draft/upstream_capacity.js"),
        ),
        "/ui/views/operations/draft/upstream_affinity.js" => (
            "text/javascript; charset=utf-8",
            include_bytes!("assets/views/operations/draft/upstream_affinity.js"),
        ),
        "/ui/views/operations/draft/upstream_locality.js" => (
            "text/javascript; charset=utf-8",
            include_bytes!("assets/views/operations/draft/upstream_locality.js"),
        ),
        "/ui/views/operations/draft/upstream_feedback.js" => (
            "text/javascript; charset=utf-8",
            include_bytes!("assets/views/operations/draft/upstream_feedback.js"),
        ),
        "/ui/views/operations/draft/upstream_catalog.js" => (
            "text/javascript; charset=utf-8",
            include_bytes!("assets/views/operations/draft/upstream_catalog.js"),
        ),
        "/ui/views/operations/draft/route_deadline.js" => (
            "text/javascript; charset=utf-8",
            include_bytes!("assets/views/operations/draft/route_deadline.js"),
        ),
        "/ui/views/operations/draft/route_waf.js" => (
            "text/javascript; charset=utf-8",
            include_bytes!("assets/views/operations/draft/route_waf.js"),
        ),
        "/ui/views/operations/draft/route_waf_pack.js" => (
            "text/javascript; charset=utf-8",
            include_bytes!("assets/views/operations/draft/route_waf_pack.js"),
        ),
        "/ui/views/operations/draft/route_bot.js" => (
            "text/javascript; charset=utf-8",
            include_bytes!("assets/views/operations/draft/route_bot.js"),
        ),
        "/ui/views/operations/draft/route_bot_rate.js" => (
            "text/javascript; charset=utf-8",
            include_bytes!("assets/views/operations/draft/route_bot_rate.js"),
        ),
        "/ui/views/operations/draft/route_bot_trusted.js" => (
            "text/javascript; charset=utf-8",
            include_bytes!("assets/views/operations/draft/route_bot_trusted.js"),
        ),
        "/ui/views/operations/draft/route_dlp.js" => (
            "text/javascript; charset=utf-8",
            include_bytes!("assets/views/operations/draft/route_dlp.js"),
        ),
        "/ui/views/operations/draft/route_csrf.js" => (
            "text/javascript; charset=utf-8",
            include_bytes!("assets/views/operations/draft/route_csrf.js"),
        ),
        "/ui/views/operations/draft/route_geoip.js" => (
            "text/javascript; charset=utf-8",
            include_bytes!("assets/views/operations/draft/route_geoip.js"),
        ),
        "/ui/views/operations/draft/route_request_validation.js" => (
            "text/javascript; charset=utf-8",
            include_bytes!("assets/views/operations/draft/route_request_validation.js"),
        ),
        "/ui/views/operations/draft/route_response_contract.js" => (
            "text/javascript; charset=utf-8",
            include_bytes!("assets/views/operations/draft/route_response_contract.js"),
        ),
        "/ui/views/operations/draft/route_body_transform.js" => (
            "text/javascript; charset=utf-8",
            include_bytes!("assets/views/operations/draft/route_body_transform.js"),
        ),
        "/ui/views/operations/draft/route_graphql_guard.js" => (
            "text/javascript; charset=utf-8",
            include_bytes!("assets/views/operations/draft/route_graphql_guard.js"),
        ),
        "/ui/views/operations/draft/route_degraphql.js" => (
            "text/javascript; charset=utf-8",
            include_bytes!("assets/views/operations/draft/route_degraphql.js"),
        ),
        "/ui/views/operations/draft/route_casbin.js" => (
            "text/javascript; charset=utf-8",
            include_bytes!("assets/views/operations/draft/route_casbin.js"),
        ),
        "/ui/views/operations/draft/route_opa.js" => (
            "text/javascript; charset=utf-8",
            include_bytes!("assets/views/operations/draft/route_opa.js"),
        ),
        "/ui/views/operations/draft/route_external_plugin.js" => (
            "text/javascript; charset=utf-8",
            include_bytes!("assets/views/operations/draft/route_external_plugin.js"),
        ),
        "/ui/views/operations/draft/route_ext_proc.js" => (
            "text/javascript; charset=utf-8",
            include_bytes!("assets/views/operations/draft/route_ext_proc.js"),
        ),
        "/ui/views/operations/draft/route_grpc_transcoding.js" => (
            "text/javascript; charset=utf-8",
            include_bytes!("assets/views/operations/draft/route_grpc_transcoding.js"),
        ),
        "/ui/views/operations/draft/route_grpc_edge.js" => (
            "text/javascript; charset=utf-8",
            include_bytes!("assets/views/operations/draft/route_grpc_edge.js"),
        ),
        "/ui/views/operations/draft/route_wasm.js" => (
            "text/javascript; charset=utf-8",
            include_bytes!("assets/views/operations/draft/route_wasm.js"),
        ),
        "/ui/views/operations/draft/route_script.js" => (
            "text/javascript; charset=utf-8",
            include_bytes!("assets/views/operations/draft/route_script.js"),
        ),
        "/ui/views/operations/draft/route_bff.js" => (
            "text/javascript; charset=utf-8",
            include_bytes!("assets/views/operations/draft/route_bff.js"),
        ),
        "/ui/views/operations/draft/route_mock.js" => (
            "text/javascript; charset=utf-8",
            include_bytes!("assets/views/operations/draft/route_mock.js"),
        ),
        "/ui/views/operations/draft/route_fault.js" => (
            "text/javascript; charset=utf-8",
            include_bytes!("assets/views/operations/draft/route_fault.js"),
        ),
        "/ui/views/operations/draft/route_dubbo.js" => (
            "text/javascript; charset=utf-8",
            include_bytes!("assets/views/operations/draft/route_dubbo.js"),
        ),
        "/ui/views/operations/draft/route_redirect.js" => (
            "text/javascript; charset=utf-8",
            include_bytes!("assets/views/operations/draft/route_redirect.js"),
        ),
        "/ui/views/operations/draft/route_ws_frame.js" => (
            "text/javascript; charset=utf-8",
            include_bytes!("assets/views/operations/draft/route_ws_frame.js"),
        ),
        "/ui/views/operations/draft/route_forward_proxy.js" => (
            "text/javascript; charset=utf-8",
            include_bytes!("assets/views/operations/draft/route_forward_proxy.js"),
        ),
        "/ui/views/operations/draft/route_webtransport.js" => (
            "text/javascript; charset=utf-8",
            include_bytes!("assets/views/operations/draft/route_webtransport.js"),
        ),
        "/ui/views/operations/draft/route_early_data.js" => (
            "text/javascript; charset=utf-8",
            include_bytes!("assets/views/operations/draft/route_early_data.js"),
        ),
        "/ui/views/operations/draft/route_llm.js" => (
            "text/javascript; charset=utf-8",
            include_bytes!("assets/views/operations/draft/route_llm.js"),
        ),
        "/ui/views/operations/draft/route_ai_security.js" => (
            "text/javascript; charset=utf-8",
            include_bytes!("assets/views/operations/draft/route_ai_security.js"),
        ),
        "/ui/views/operations/draft/route_rag.js" => (
            "text/javascript; charset=utf-8",
            include_bytes!("assets/views/operations/draft/route_rag.js"),
        ),
        "/ui/views/operations/draft/route_output_moderation.js" => (
            "text/javascript; charset=utf-8",
            include_bytes!("assets/views/operations/draft/route_output_moderation.js"),
        ),
        "/ui/views/operations/draft/identity_security.js" => (
            "text/javascript; charset=utf-8",
            include_bytes!("assets/views/operations/draft/identity_security.js"),
        ),
        "/ui/views/operations/draft/route_agent.js" => (
            "text/javascript; charset=utf-8",
            include_bytes!("assets/views/operations/draft/route_agent.js"),
        ),
        "/ui/views/operations/draft/route_agent_tools.js" => (
            "text/javascript; charset=utf-8",
            include_bytes!("assets/views/operations/draft/route_agent_tools.js"),
        ),
        "/ui/views/operations/draft/route_agent_servers.js" => (
            "text/javascript; charset=utf-8",
            include_bytes!("assets/views/operations/draft/route_agent_servers.js"),
        ),
        "/ui/views/operations/draft/route_agent_openapi.js" => (
            "text/javascript; charset=utf-8",
            include_bytes!("assets/views/operations/draft/route_agent_openapi.js"),
        ),
        "/ui/views/operations/draft/route_agent_a2a.js" => (
            "text/javascript; charset=utf-8",
            include_bytes!("assets/views/operations/draft/route_agent_a2a.js"),
        ),
        "/ui/views/operations/draft/route_traffic_limit.js" => (
            "text/javascript; charset=utf-8",
            include_bytes!("assets/views/operations/draft/route_traffic_limit.js"),
        ),
        "/ui/views/operations/draft/route_traffic_quota.js" => (
            "text/javascript; charset=utf-8",
            include_bytes!("assets/views/operations/draft/route_traffic_quota.js"),
        ),
        "/ui/views/operations/draft/route_static_serve.js" => (
            "text/javascript; charset=utf-8",
            include_bytes!("assets/views/operations/draft/route_static_serve.js"),
        ),
        "/ui/views/operations/draft/route_layer.js" => (
            "text/javascript; charset=utf-8",
            include_bytes!("assets/views/operations/draft/route_layer.js"),
        ),
        "/ui/views/operations/draft/route_layer_context.js" => (
            "text/javascript; charset=utf-8",
            include_bytes!("assets/views/operations/draft/route_layer_context.js"),
        ),
        "/ui/views/operations/draft/route_cgi.js" => (
            "text/javascript; charset=utf-8",
            include_bytes!("assets/views/operations/draft/route_cgi.js"),
        ),
        "/ui/views/operations/draft/route_webdav.js" => (
            "text/javascript; charset=utf-8",
            include_bytes!("assets/views/operations/draft/route_webdav.js"),
        ),
        "/ui/views/operations/draft/product.js" => (
            "text/javascript; charset=utf-8",
            include_bytes!("assets/views/operations/draft/product.js"),
        ),
        "/ui/views/operations/draft/portal_team_roles.js" => (
            "text/javascript; charset=utf-8",
            include_bytes!("assets/views/operations/draft/portal_team_roles.js"),
        ),
        "/ui/views/operations/draft/portal_application.js" => (
            "text/javascript; charset=utf-8",
            include_bytes!("assets/views/operations/draft/portal_application.js"),
        ),
        "/ui/views/operations/draft/portal_oidc_budget.js" => (
            "text/javascript; charset=utf-8",
            include_bytes!("assets/views/operations/draft/portal_oidc_budget.js"),
        ),
        "/ui/views/operations/draft/portal_oidc_client.js" => (
            "text/javascript; charset=utf-8",
            include_bytes!("assets/views/operations/draft/portal_oidc_client.js"),
        ),
        "/ui/views/operations/draft/portal_oidc_endpoints.js" => (
            "text/javascript; charset=utf-8",
            include_bytes!("assets/views/operations/draft/portal_oidc_endpoints.js"),
        ),
        "/ui/views/operations/draft/portal_saml.js" => (
            "text/javascript; charset=utf-8",
            include_bytes!("assets/views/operations/draft/portal_saml.js"),
        ),
        "/ui/views/operations/draft/route_media.js" => (
            "text/javascript; charset=utf-8",
            include_bytes!("assets/views/operations/draft/route_media.js"),
        ),
        "/ui/views/operations/draft/listener.js" => (
            "text/javascript; charset=utf-8",
            include_bytes!("assets/views/operations/draft/listener.js"),
        ),
        "/ui/views/operations/draft/http3.js" => (
            "text/javascript; charset=utf-8",
            include_bytes!("assets/views/operations/draft/http3.js"),
        ),
        "/ui/views/operations/draft/acme.js" => (
            "text/javascript; charset=utf-8",
            include_bytes!("assets/views/operations/draft/acme.js"),
        ),
        "/ui/views/operations/draft/tls.js" => (
            "text/javascript; charset=utf-8",
            include_bytes!("assets/views/operations/draft/tls.js"),
        ),
        "/ui/views/operations/draft/controls.js" => (
            "text/javascript; charset=utf-8",
            include_bytes!("assets/views/operations/draft/controls.js"),
        ),
        "/ui/views/operations/draft/nested.js" => (
            "text/javascript; charset=utf-8",
            include_bytes!("assets/views/operations/draft/nested.js"),
        ),
        "/ui/views/operations/draft/sequence.js" => (
            "text/javascript; charset=utf-8",
            include_bytes!("assets/views/operations/draft/sequence.js"),
        ),
        "/ui/views/operations/draft/keys.js" => (
            "text/javascript; charset=utf-8",
            include_bytes!("assets/views/operations/draft/keys.js"),
        ),
        "/ui/views/operations/detail.js" => (
            "application/javascript; charset=utf-8",
            include_bytes!("assets/views/operations/detail.js"),
        ),
        "/ui/views/operations/preview.js" => (
            "text/javascript; charset=utf-8",
            include_bytes!("assets/views/operations/preview.js"),
        ),
        "/ui/views/operations/execution.js" => (
            "application/javascript; charset=utf-8",
            include_bytes!("assets/views/operations/execution.js"),
        ),
        "/ui/views/operations/targets.js" => (
            "application/javascript; charset=utf-8",
            include_bytes!("assets/views/operations/targets.js"),
        ),
        "/ui/workspaces/catalog.js" => (
            "application/javascript; charset=utf-8",
            include_bytes!("assets/workspaces/catalog.js"),
        ),
        _ => return None,
    };
    Some(super::admin_ui_asset(mime, Bytes::from_static(content)))
}
