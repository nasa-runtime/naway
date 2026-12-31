//! 轨迹按启动身份定位。交付前必须完成独立授权、项目归属检查和持久审计。

#[cfg(feature = "admin-grpc")]
pub(in crate::admin) mod remote;

use super::{
    json, plain, AdminAction, AdminIdentity, AdminResource, AdminState, BoxBody, GatewaySnapshot,
};
use crate::{
    admin::audit::{AdminAuditPayload, WorkspaceAudit},
    control::ownership::Binding,
};
use hyper::{Response, StatusCode};
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Query {
    request_id: Option<String>,
    plan_sha256: Option<String>,
    cluster_id: Option<String>,
    node_id: Option<String>,
    boot_id: Option<String>,
}

/// 业务作用：确认查询仅使用网关生成的请求号编码，避免把路径和调用方文本写入诊断条件。
///
/// 参数说明:
/// - `id`：未规范化的请求号。
///
/// 返回：恰为固定长度小写十六进制时为真。
fn internal_id(id: &str) -> bool {
    id.len() == 16
        && id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

impl Query {
    /// 业务作用：拒绝模糊定位和重复参数，避免精确查询意外降级成全域浏览。
    ///
    /// 参数说明:
    /// - `raw`：原始查询串，仅接受规范 ASCII 标识。
    ///
    /// 返回：无筛选或有效的联合定位条件，部分节点坐标和未知条件均拒绝。
    fn parse(raw: Option<&str>) -> Option<Self> {
        let mut query = Self::default();
        let Some(raw) = raw else {
            return Some(query);
        };
        if raw.len() > 512 {
            return None;
        }
        for item in raw.split('&') {
            let (key, value) = item.split_once('=')?;
            let field = match key {
                "request_id" => &mut query.request_id,
                "plan_sha256" => &mut query.plan_sha256,
                "cluster_id" => &mut query.cluster_id,
                "node_id" => &mut query.node_id,
                "boot_id" => &mut query.boot_id,
                _ => return None,
            };
            // 计划页给出的摘要带算法名，URLSearchParams 会把分隔符编码成 %3A。
            let value = if key == "plan_sha256" {
                let suffix = value
                    .strip_prefix("sha256:")
                    .or_else(|| value.strip_prefix("sha256%3A"))
                    .or_else(|| value.strip_prefix("sha256%3a"))
                    .unwrap_or(value);
                format!("sha256:{suffix}")
            } else {
                value.to_owned()
            };
            if field.replace(value).is_some() {
                return None;
            }
        }
        query.valid().then_some(query)
    }

    /// 业务作用：约束内部请求号和计划摘要的编码，并要求精确节点坐标完整出现。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：请求号和计划允许单独筛选；跨启动定位必须同时给出请求号。
    fn valid(&self) -> bool {
        let position = match (&self.cluster_id, &self.node_id, &self.boot_id) {
            (None, None, None) => true,
            (Some(cluster), Some(node), Some(boot)) => {
                self.request_id.is_some()
                    && [cluster, node, boot]
                        .iter()
                        .all(|name| crate::config::operations::token(name, 128))
            }
            _ => false,
        };
        position
            && self.request_id.as_deref().is_none_or(internal_id)
            && self
                .plan_sha256
                .as_deref()
                .is_none_or(|id| crate::extensions::platform::distribution::hex(id).is_ok())
    }
}

/// 业务作用：逐请求观察要求显式动作位与持久审计，兼容管理员不能隐式取得诊断权。
///
/// 参数说明:
/// - `active`：本次查询的活动权限代。
/// - `who`：平台主体或已限定到工作区的主体。
///
/// 返回：仅启用统一插件目录且具备全部必要授权和审计条件时开放。
pub(in crate::admin) fn available(active: &GatewaySnapshot, who: &AdminIdentity) -> bool {
    active.plugins.unified()
        && active.admin_audit.enabled
        && active.admin_audit.fsync
        && who.permissions.is_some()
        && who.allows(AdminResource::Plugins, AdminAction::Read)
        && who.allows(AdminResource::PluginTraces, AdminAction::Read)
}

/// 业务作用：按节点实际身份读取近期观察，防止旧启动编号被当作当前请求。
///
/// 参数说明:
/// - `state`：持有本次进程的启动编号与审计写入器。
/// - `who`：已通过入口认证的有效权限。
/// - `generation`：入口核对权限的配置代。
/// - `binding`：路径限定的完整项目身份，平台入口为空。
/// - `target`：明确要求向指定远端取证时的成员名。
/// - `raw`：客户端传入的定位条件。
///
/// 返回：同一配置代下可见的短时记录，审计不可用或期间发生换代时不交付。
pub(super) async fn read(
    state: &AdminState,
    who: &AdminIdentity,
    generation: u64,
    binding: Option<&Binding>,
    target: Option<&str>,
    raw: Option<&str>,
) -> Response<BoxBody> {
    static READERS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(4);
    let active = state.snap.load_full();
    if active.version != generation || !available(&active, who) {
        return plain(
            StatusCode::FORBIDDEN,
            "plugin trace permission and audit required\n",
        );
    }
    let Some(query) = Query::parse(raw) else {
        return plain(StatusCode::BAD_REQUEST, "invalid plugin trace query\n");
    };
    let Ok(_permit) = READERS.try_acquire() else {
        return plain(StatusCode::TOO_MANY_REQUESTS, "plugin trace readers busy\n");
    };
    let cluster = active
        .admin_operations
        .as_ref()
        .map(|plan| plan.config.cluster_id.as_str());
    #[cfg(feature = "admin-grpc")]
    let (cluster, node) = if let Some(plan) = active.admin_management.as_ref() {
        (
            cluster.or_else(|| plan.trace_cluster()),
            plan.node_id.as_str(),
        )
    } else {
        (cluster, "local")
    };
    #[cfg(not(feature = "admin-grpc"))]
    let node = "local";
    let cluster = cluster.unwrap_or("local");
    let boot = state.monitor.boot_id();
    let selected = target.or_else(|| query.node_id.as_deref().filter(|name| *name != node));
    // 请求号仅在实际启动内定位。路径节点和精确坐标冲突时不能改查同号请求。
    if query
        .cluster_id
        .as_deref()
        .is_some_and(|value| value != cluster)
        || target
            .zip(query.node_id.as_deref())
            .is_some_and(|(a, b)| a != b)
        || selected.is_none() && query.boot_id.as_deref().is_some_and(|value| value != boot)
        || !cfg!(feature = "admin-grpc") && selected.is_some()
    {
        return plain(StatusCode::NOT_FOUND, "plugin trace origin not found\n");
    }
    let digest = naway_plugin::digest(
        &serde_json::to_vec(&(cluster, node, boot, selected, &query)).expect("trace selector"),
    );
    // 先持久登记查询范围，写入失败时不读取请求记录，也不把查询条件原文送入审计。
    if !audit(state, &who.principal_id, generation, binding, digest).await {
        return plain(
            StatusCode::SERVICE_UNAVAILABLE,
            "plugin trace audit unavailable\n",
        );
    }
    #[cfg(feature = "admin-grpc")]
    let candidates = {
        let context = remote::Context {
            state,
            active: &active,
            who,
            binding,
            cluster,
            query: &query,
        };
        if let Some(node) = selected {
            return context.one(node).await;
        }
        if query.request_id.is_some() && query.node_id.is_none() {
            context.candidates().await
        } else {
            Vec::new()
        }
    };
    // 多节点等待结束后再读本机。远端的等待时间不延长本机轨迹的保留期限。
    let mut page = active.plugins.traces(
        &active,
        binding.map(|item| &item.owner),
        query.request_id.as_deref(),
        query.plan_sha256.as_deref(),
    );
    page["scope"] = Value::from("local");
    page["as_of_ms"] = json!(super::super::approval_now_ms());
    page["cluster_id"] = json!(cluster);
    page["node_id"] = json!(node);
    page["boot_id"] = json!(boot);
    page["generation"] = json!(generation.to_string());
    #[cfg(feature = "admin-grpc")]
    if !candidates.is_empty() {
        page["nodes"] = Value::Array(candidates);
    }
    // 审计等待期间项目可能已经移交；旧代选出的记录不能越过这个交付边界。
    if state.snap.load().version != generation {
        return plain(StatusCode::CONFLICT, "plugin authority changed\n");
    }
    json(StatusCode::OK, page)
}

/// 业务作用：在控制端和实际出具观察的节点分别持久登记调用主体与选择范围。
///
/// 参数说明:
/// - `state`：当前节点审计服务。
/// - `principal`：当前节点核实的操作人。
/// - `generation`：本次审计依据的权限代。
/// - `binding`：完整工作区身份，平台取证为空。
/// - `digest`：绑定查询用途和节点身份的请求摘要。
///
/// 返回：本机审计完成时才允许继续取证。
pub(in crate::admin) async fn audit(
    state: &AdminState,
    principal: &str,
    generation: u64,
    binding: Option<&Binding>,
    digest: String,
) -> bool {
    let payload = AdminAuditPayload {
        workspace: binding.cloned().map(|binding| WorkspaceAudit {
            binding,
            candidate_sha256: digest.clone(),
            approved_by: None,
        }),
        ts_ms: super::super::approval_now_ms(),
        principal: principal.to_owned(),
        method: "GET".into(),
        path: "/api/plugins/traces".into(),
        resource: "plugin-traces".into(),
        action: "read".into(),
        phase: "authorized".into(),
        status: None,
        query_sha256: Some(digest),
        config_version: generation,
    };
    state.audit.record_required(payload).await.is_ok()
}
