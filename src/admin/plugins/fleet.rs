//! 远端只展示管理接收端验证过的事实。期望配置和操作收据均不能填补节点观察的缺口。

use super::{json, plain, AdminState, BoxBody, Response, StatusCode};
use crate::admin::management::FRESHNESS;
use serde_json::Value;

/// 业务作用：按配置的成员集合列出插件观察，包括从未上报、已过期和存在身份冲突的节点。
/// 参数说明:
/// - `state`：已同时验证集群读取权和插件读取权的管理状态。
/// - `generation`：身份认证所依据的本地配置代。
///
/// 返回：各节点有期限的摘要或明确的未知原因。接收配置或授权发生变化时撤回整次结果。
pub(super) fn nodes(state: &AdminState, generation: u64) -> Response<BoxBody> {
    let active = state.snap.load_full();
    let Some(plan) = active.admin_management.as_ref() else {
        return plain(StatusCode::NOT_FOUND, "management unavailable\n");
    };
    let Some(receiver) = plan.receiver.as_ref() else {
        return plain(StatusCode::NOT_FOUND, "management receiver unavailable\n");
    };
    let observations = state.management.observations(plan);
    let now = super::super::approval_now_ms();
    let ttl = FRESHNESS.as_millis();
    let mut nodes = Vec::with_capacity(receiver.nodes.len());
    for item in observations {
        let observed = item
            .at
            .map(|at| now.saturating_sub(at.elapsed().as_millis()));
        let expires = observed.map(|at| at.saturating_add(ttl));
        let proof = if !receiver.plugins {
            Err("receiver_disabled")
        } else if !matches!(item.availability, "available" | "not_ready") {
            Err(item.availability)
        } else if expires.is_none_or(|end| end <= now) {
            Err("stale")
        } else if item
            .facts
            .as_ref()
            .is_some_and(|facts| facts.mode == "admin")
        {
            Err("admin_only")
        } else {
            item.plugins
                .as_ref()
                .ok_or("evidence_unavailable")
                .and_then(|head| head.describe())
        };
        // 状态、计划和基线应一起失效，避免把上次启动的版本归给当前离线节点。
        let mut row = json!({
            "node":item.id, "status":"unknown","reason":proof.as_ref().err(),
            "evidence":null, "observed_at_ms":observed, "expires_at_ms":expires
        });
        if let (Ok(head), Some(facts)) = (proof, item.facts) {
            row["status"] = Value::String("observed".to_owned());
            row["ready"] = Value::Bool(facts.ready);
            row["boot_id"] = json!(facts.boot_id);
            row["generation"] = json!(facts.config_version.to_string());
            row["mode"] = json!(facts.mode);
            row["baseline_status"] = json!(item.action_baseline.availability);
            row["node_baseline"] = json!(item.action_baseline.node_baseline.as_deref());
            row["evidence"] = head;
        }
        nodes.push(row);
    }
    // 接收端换代可能清空成员观察，不能将中间空集呈现为全部节点已确认。
    if nodes.len() != receiver.nodes.len() || state.snap.load().version != generation {
        return plain(StatusCode::CONFLICT, "plugin observation changed\n");
    }
    json(
        StatusCode::OK,
        json!({
            "scope":"management","receiver":plan.node_id,"enabled":receiver.plugins,
            "as_of_ms":now,"freshness_ms":ttl,"nodes":nodes,
        }),
    )
}

/// 业务作用：仅展示工作区明确授权的节点和取证能力，避免通过整机摘要泄露其它租户的安装情况。
///
/// 参数说明:
/// - `state`：已按项目成员资格和插件读取权完成校验的管理状态。
/// - `active`：本地工作区的授权快照。
/// - `workspace`：经过路径验证的工作区。
///
/// 返回：按配置成员列出可查询性。对端目录缺失、成员范围不一致或观察过期时只返回未知原因。
pub(super) fn workspace_nodes(
    state: &AdminState,
    active: &super::GatewaySnapshot,
    workspace: &str,
) -> Response<BoxBody> {
    let Some((scope, authority)) = active.ownership.cluster_scope(workspace) else {
        return plain(StatusCode::NOT_FOUND, "not found\n");
    };
    let Some(plan) = active.admin_management.as_ref() else {
        return plain(StatusCode::NOT_FOUND, "management unavailable\n");
    };
    let enabled = plan
        .receiver
        .as_ref()
        .is_some_and(|receiver| receiver.plugins);
    let observations = state.management.observations(plan);
    let mut nodes = Vec::with_capacity(scope.cluster_nodes.len());
    let now = super::super::approval_now_ms();
    for node in &scope.cluster_nodes {
        let item = observations.iter().find(|item| item.id == *node);
        let proof = item.ok_or("unknown_node").and_then(|item| {
            if !enabled {
                return Err("receiver_disabled");
            }
            if !matches!(item.availability, "available" | "not_ready") {
                return Err(item.availability);
            }
            // 当前目录和原工作区必须对同一租户、成员及授权节点范围达成一致。
            if !item.catalog.as_ref().is_some_and(|catalog| {
                catalog.scope_supported
                    && catalog
                        .scopes
                        .iter()
                        .any(|entry| entry.workspace == workspace && entry.digest == *authority)
            }) {
                return Err("scope_unconfirmed");
            }
            let head = item
                .plugins
                .as_ref()
                .ok_or("evidence_unavailable")?
                .describe()?;
            if head["capabilities"]["inventory_query"] != true {
                return Err("query_unsupported");
            }
            Ok(())
        });
        let observed = item
            .and_then(|item| item.at)
            .map(|at| now.saturating_sub(at.elapsed().as_millis()));
        nodes.push(json!({
            "node":node,"reason":proof.as_ref().err(),
            "status":if proof.is_ok() {"queryable"} else {"unknown"},
            "observed_at_ms":observed,"expires_at_ms":observed.map(|at|at+FRESHNESS.as_millis())
        }));
    }
    if state.snap.load().version != active.version {
        return plain(StatusCode::CONFLICT, "workspace changed\n");
    }
    json(
        StatusCode::OK,
        json!({
            "scope":"management","workspace":workspace,"enabled":enabled,
            "as_of_ms":now,"freshness_ms":FRESHNESS.as_millis(),"nodes":nodes
        }),
    )
}
