//! 来源与诊断复用现有节点目录，未知、未协商和未受信成员保留分母但不取得请求资格。

use super::Error;
use crate::{
    admin::{
        self,
        management::console::model::{Family, NodeView, Target},
        AdminState,
    },
    config::GatewaySnapshot,
};
use serde_json::{json, Value};
use std::{collections::BTreeSet, sync::Arc};

/// 业务作用：列出完整授权成员和实际固定通道能力，平台中心开关不作为已连接证据。
///
/// 参数说明：
/// - `state`：唯一共享节点目录与管理接收槽。
/// - `snapshot`：已授权的当前完整实例。
/// - `scope`：平台或精确工作区。
/// - `family`：来源或诊断领域。
/// - `authority`：当前工作区完整权限摘要。
/// - `cluster`：本机显式发行集群。
/// - `issuer`：接入管理节点身份。
///
/// 返回：至多128节点的完整原分母和有限当前能力；缺证明不交付元数据，超量拒绝而不裁成健康子集。
pub(super) fn read(
    state: &AdminState,
    snapshot: &Arc<GatewaySnapshot>,
    scope: &str,
    family: Family,
    authority: Option<[u8; 32]>,
    cluster: &str,
    issuer: &str,
) -> Result<Value, Error> {
    let plan = snapshot
        .admin_management
        .as_ref()
        .ok_or(Error::Unavailable)?;
    let publication = admin::cluster::current(state, snapshot).ok();
    let mut ids = BTreeSet::new();
    if let Some(workspace) = scope.strip_prefix("workspace.") {
        let (workspace, digest) = snapshot
            .ownership
            .cluster_scope(workspace)
            .ok_or(Error::Denied)?;
        if Some(*digest) != authority {
            return Err(Error::Denied);
        }
        ids.extend(workspace.cluster_nodes.iter().cloned());
    } else {
        ids.insert(plan.node_id.clone());
        if let Some(receiver) = &plan.receiver {
            ids.extend(receiver.nodes.keys().cloned());
        }
        if let Some(publication) = &publication {
            ids.extend(publication.nodes.iter().map(|node| node.id.clone()));
        }
    }
    if ids.len() > 128 {
        return Err(Error::Capacity);
    }
    let mut nodes = Vec::with_capacity(ids.len());
    for node in ids {
        if node == plan.node_id {
            let facts = admin::cluster::facts::collect(state, snapshot);
            let configured = match family {
                Family::Sources => {
                    #[cfg(feature = "config-providers")]
                    {
                        snapshot.providers.is_some()
                    }
                    #[cfg(not(feature = "config-providers"))]
                    {
                        false
                    }
                }
                Family::Diagnostics => {
                    #[cfg(feature = "telemetry-otlp")]
                    {
                        crate::observability::telemetry::tap::enabled(snapshot)
                    }
                    #[cfg(not(feature = "telemetry-otlp"))]
                    {
                        false
                    }
                }
            };
            nodes.push(NodeView {
                node_id: node.clone(),
                availability: if !facts.ready {
                    "not_ready"
                } else if configured {
                    "available"
                } else {
                    "unconfigured"
                },
                target: Some(Target {
                    node_id: node,
                    boot_id: facts.boot_id,
                    config_version: facts.config_version.to_string(),
                }),
                role: Some(facts.mode),
                valid_for_ms: 6000,
                discovery_enabled: (scope == "platform").then_some(facts.discovery_enabled),
                configuration_enabled: (scope == "platform").then_some(facts.configuration_enabled),
                config_fingerprint: if scope == "platform" {
                    facts.config_fingerprint
                } else {
                    None
                },
                center_observations: (scope == "platform")
                    .then(|| snapshot.upstreams.center_observations(snapshot)),
                can_request: facts.ready && configured,
            });
        } else {
            nodes.push(
                state
                    .management
                    .console_node(snapshot, &node, family, scope, authority),
            );
        }
    }
    let available = nodes.iter().filter(|node| node.can_request).count();
    let local_only = scope == "platform"
        && nodes.len() == 1
        && nodes[0].node_id == issuer
        && publication
            .as_ref()
            .is_none_or(|value| value.coverage.limited_to_local);
    let ttl = nodes
        .iter()
        .filter(|node| node.valid_for_ms > 0)
        .map(|node| node.valid_for_ms)
        .min()
        .unwrap_or(1000)
        .min(6000);
    Ok(json!({
        "schema_version":1,"execution_scope":"cluster","family":family,"scope":scope,
        "cluster_id":cluster,"ingress_node_id":issuer,"server_time_ms":super::clock::now_ms().map_err(|_|Error::Unavailable)?.to_string(),
        "valid_for_ms":ttl,"target_count":nodes.len(),"available_count":available,
        "directory_available":publication.is_some(),
        "limited_to_local":local_only,
        "nodes":nodes,"node_authorization":"independently_checked_per_request",
        "center_connection_evidence":"actual_background_query_results_with_age_not_continuous_connection"
    }))
}
