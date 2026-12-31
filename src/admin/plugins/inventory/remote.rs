//! 节点安装清单在受限内存中固定完整投影，HTTP 只按同一份清单分页。

use super::{
    json, plain, AdminAction, AdminIdentity, AdminResource, AdminState, BoxBody, Filter, Response,
    StatusCode,
};
use crate::admin::management::PluginReader;
use serde_json::Value;

struct Query {
    filter: Filter,
    limit: usize,
    cursor: Option<String>,
}

impl Query {
    /// 业务作用：复用本地安装筛选合同，额外限制远端分页大小并锁定工作区。
    ///
    /// 参数说明:
    /// - `node`：路径中的唯一目标节点。
    /// - `workspace`：项目路由固定的工作区，平台路由须在查询中指定。
    /// - `query`：调用方提交的选择条件及可选续页凭据。
    ///
    /// 返回：唯一且完整的条件。重名参数、跨域替换或无界页大小一律拒绝。
    fn parse(node: &str, workspace: Option<&str>, query: Option<&str>) -> Option<Self> {
        let mut fields = form_urlencoded::Serializer::new(String::new());
        let mut limit = None;
        let mut cursor = None;
        if let Some(workspace) = workspace {
            fields.append_pair("workspace", workspace);
        }
        for (key, value) in form_urlencoded::parse(query.unwrap_or_default().as_bytes()) {
            match key.as_ref() {
                "limit" => {
                    let size = value.parse::<usize>().ok()?;
                    if !(1..=32).contains(&size) || limit.replace(size).is_some() {
                        return None;
                    }
                }
                "cursor" => {
                    if value.is_empty()
                        || value.len() > 128
                        || cursor.replace(value.into_owned()).is_some()
                    {
                        return None;
                    }
                }
                _ => {
                    fields.append_pair(&key, &value);
                }
            }
        }
        let filter = Filter::parse(Some(&fields.finish()), false, Some(node))?;
        Some(Self {
            filter,
            limit: limit.unwrap_or(16),
            cursor,
        })
    }
}

/// 业务作用：明确区分未知、越权、超量和读取条件失效，保留未知集合与空集合的差别。
///
/// 参数说明:
/// - `node`：已通过本机范围校验的目标节点。
/// - `reason`：读取流程产生的固定失败原因。
/// - `continuation`：是否在续读原视图。
///
/// 返回：失败时所有版本集合均为空值，不能据此确认卸载。
fn unavailable(node: &str, reason: &str, continuation: bool) -> Response<BoxBody> {
    let status = match reason {
        "node_denied" => StatusCode::FORBIDDEN,
        "inventory_over_budget" => StatusCode::PAYLOAD_TOO_LARGE,
        "query_busy" => StatusCode::TOO_MANY_REQUESTS,
        "generation_changed" | "view_expired" => StatusCode::CONFLICT,
        _ if continuation => StatusCode::CONFLICT,
        _ => StatusCode::OK,
    };
    json(
        status,
        json!({
            "scope":"management","node":node,"status":"unknown","reason":reason,
            "installations":null,"draining":null,"complete":false
        }),
    )
}

/// 业务作用：为平台或委托项目从目标节点取回同一视图中的安装、引用及排空情况。
///
/// 参数说明:
/// - `state`：已认证且带管理接收端的本地服务。
/// - `identity`：实际用户在本次作用域的授权结果。
/// - `generation`：本地校验用户时的配置代。
/// - `node`：路径中的目标管理节点名。
/// - `workspace`：委托入口的固定工作区，平台入口为空。
/// - `query`：安装筛选与续页条件。
///
/// 返回：交付前仍然新鲜的原始观察页。权限不足、节点失联或旧页失效时不推断明细。
pub(in crate::admin::plugins) async fn list(
    state: &AdminState,
    identity: &AdminIdentity,
    generation: u64,
    node: &str,
    workspace: Option<&str>,
    query: Option<&str>,
) -> Response<BoxBody> {
    static READERS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(8);
    if !crate::admin::management::valid_node_id(node) {
        return plain(StatusCode::NOT_FOUND, "not found\n");
    }
    let active = state.snap.load_full();
    if active.version != generation {
        return plain(StatusCode::CONFLICT, "plugin authority changed\n");
    }
    let authority = if let Some(id) = workspace {
        // 委托人不能向未获授权的节点发起取证，也不允许用同名工作区替代别的租户或环境。
        let Some((_, scope)) = active
            .ownership
            .cluster_scope(id)
            .filter(|(scope, _)| scope.cluster_nodes.iter().any(|name| name == node))
        else {
            return plain(StatusCode::NOT_FOUND, "not found\n");
        };
        Some(*scope)
    } else {
        if !identity.allows(AdminResource::Cluster, AdminAction::Read) {
            return plain(StatusCode::FORBIDDEN, "cluster read permission required\n");
        }
        None
    };
    let Some(query) = Query::parse(node, workspace, query) else {
        return plain(StatusCode::BAD_REQUEST, "invalid plugin inventory query\n");
    };
    let Ok(_permit) = READERS.try_acquire() else {
        return unavailable(node, "query_busy", query.cursor.is_some());
    };
    let reader = PluginReader {
        node: node.into(),
        principal: identity.principal_id.to_string(),
        workspace: query.filter.workspace.clone().expect("validated workspace"),
        authority,
        filter: serde_json::to_string(&(&query.filter, query.limit)).expect("inventory filters"),
        local_generation: generation,
        rollout_window_seconds: 0,
        trace: None,
    };
    let (view, offset) = match state
        .management
        .plugin_inventory(&active, reader, query.cursor.as_deref())
        .await
    {
        Ok(page) => page,
        Err(reason) => {
            return unavailable(node, reason, query.cursor.is_some());
        }
    };
    let mut result = view.metadata();
    let ready = result["ready"] == true;
    let mut current = Vec::new();
    let mut retired = Vec::new();
    let mut total = 0;
    let mut append = |row: Value, draining: bool| {
        if !query.filter.includes(&row, draining) {
            return;
        }
        if (offset..offset + query.limit).contains(&total) {
            if draining {
                retired.push(row);
            } else {
                current.push(row);
            }
        }
        total += 1;
    };
    let Some(directory) = view.directory() else {
        return unavailable(node, "observation_changed", query.cursor.is_some());
    };
    for row in &directory.installations {
        append(row.describe(ready), false);
    }
    for row in &directory.draining {
        append(json!(row), true);
    }
    let end = offset.saturating_add(query.limit).min(total);
    result["installations"] = Value::Array(current);
    result["draining"] = Value::Array(retired);
    result["total"] = json!(total);
    result["offset"] = json!(offset);
    result["complete"] = Value::Bool(end == total);
    result["next_cursor"] = json!((end < total).then(|| view.cursor(end)));
    // 筛选和生成页面时若换代或会话证据中断，任何部分都不能继续展示为当前观察。
    if !state.management.current_plugin_view(&active, &view) {
        return unavailable(node, "view_expired", true);
    }
    json(StatusCode::OK, result)
}
