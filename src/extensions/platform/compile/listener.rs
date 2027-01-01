//! 监听器只使用与协议和真实工作区一致的授权，生命周期随业务快照一起切换。

use super::{
    digest, identifier, OwnershipCatalog, Plan, Registry, RouteRecord, Stats, Step, MAX_REFERENCES,
    PLATFORM,
};
use crate::config::model::{StreamListenerCfg, StreamProtocolCfg};
use anyhow::{ensure, Context, Result};
use serde_json::json;
use std::{collections::BTreeSet, sync::Arc};

const TCP: [&str; 5] = [
    "connection_open",
    "stream_preread",
    "stream_route",
    "stream_close",
    "connection_close",
];
const UDP: [&str; 3] = ["udp_session_open", "udp_datagram", "udp_session_close"];

/// 业务作用: 为授权校验区分传输监听器入口与普通 HTTP 入口。
///
/// 参数说明:
/// - `name`：待核对的协议动作。
///
/// 返回: 仅由监听器拥有的动作返回真。
pub(super) fn phase(name: &str) -> bool {
    UDP.contains(&name) || TCP.contains(&name)
}

/// 业务作用: 根据实际流监听器解析其准入工作区，不从客户端或插件请求中推断归属。
///
/// 参数说明:
/// - `ownership`：与业务快照一同冻结的归属表。
/// - `listener`：已配置的监听器名称。
///
/// 返回: 未启用工作区时使用平台域，启用后缺少真实对象即拒绝。
pub(super) fn owner<'a>(ownership: &'a OwnershipCatalog, listener: &str) -> Result<&'a str> {
    if !ownership.enabled() {
        return Ok(PLATFORM);
    }
    Ok(&ownership
        .object_owner(&format!("stream_listener:{listener}"))
        .context("missing stream plugin listener owner")?
        .workspace)
}

impl Registry<'_> {
    /// 业务作用: 在发布前核对每个监听器的协议、动作、授权和执行顺序，并登记同代运行状态。
    ///
    /// 参数说明:
    /// - `listeners`：已经过来源物化的监听器配置。
    /// - `ownership`：对应的工作区目录。
    ///
    /// 返回: 编译全部显式引用。跨协议引用、错用授权、重名或超出容量时阻断候选。
    pub(super) fn listeners(
        &mut self,
        listeners: &[StreamListenerCfg],
        ownership: &OwnershipCatalog,
    ) -> Result<()> {
        for listener in listeners {
            let Some(references) = &listener.plugins else {
                continue;
            };
            let id = &listener.id;
            identifier(id)?;
            let workspace = owner(ownership, id)?;
            // 同一管理坐标不能代表两种业务对象，禁用的引用同样必须核对工作区和传输类型。
            ensure!(
                self.catalog.routes.len() < 4096
                    && !self
                        .catalog
                        .routes
                        .iter()
                        .any(|route| route.proxy == "stream" && route.route == *id)
                    && !self
                        .catalog
                        .unbound
                        .keys()
                        .any(|(_, proxy, route)| proxy == "stream" && route == id),
                "ambiguous or excessive stream plugin targets"
            );
            let (method, phases) = match listener.protocol {
                StreamProtocolCfg::Udp => ("UDP", UDP.as_slice()),
                StreamProtocolCfg::Tcp => ("TCP", TCP.as_slice()),
            };
            ensure!(
                !references.is_empty()
                    && references
                        .keys()
                        .all(|name| phases.contains(&name.as_str())),
                "invalid listener hooks"
            );
            let mut used = BTreeSet::new();
            let mut steps = Vec::new();
            let mut records = Vec::new();
            let mut identities = Vec::new();
            for &name in phases {
                let Some(selections) = references.get(name) else {
                    continue;
                };
                let mut active = Vec::new();
                for selection in selections {
                    ensure!(
                        used.insert(&selection.binding) && used.len() <= MAX_REFERENCES,
                        "duplicate or excessive listener binding"
                    );
                    let bound = self
                        .bindings
                        .get(&(workspace.to_owned(), selection.binding.clone()))
                        .context("listener binding not found")?;
                    ensure!(
                        bound.binding.phase == name
                            && bound.grant.scope.proxy == "stream"
                            && bound.grant.scope.routes.contains(id)
                            && bound.methods.len() == 1
                            && bound.methods.contains(method),
                        "binding outside approved listener, protocol or phase"
                    );
                    records.push(json!({"binding": selection.binding, "enabled": selection.enabled, "phase": name}));
                    identities.push((&bound.identity, selection.enabled));
                    if selection.enabled {
                        active.push(bound.clone());
                    }
                }
                ensure!(
                    active.iter().filter(|b| b.contract.event_choice).count() <= 1,
                    "multiple listener selectors"
                );
                active.sort_by_key(|bound| (bound.binding.order, bound.binding.id.clone()));
                for binding in active {
                    steps.push(Step {
                        binding,
                        reservations: Arc::default(),
                        inputs: Default::default(),
                        explicit_requirement: false,
                        can_require: false,
                        metrics: Stats::default(),
                    });
                }
            }
            let pre = &listener.preread;
            ensure!(
                steps.iter().any(|s| s.binding.contract.prefix) == (pre.prefix_bytes > 0),
                "TCP prefix requires explicit size and grant"
            );
            let targets: Vec<_> = listener
                .routes
                .iter()
                .map(|route| {
                    (
                        &route.id,
                        &route.sni,
                        &route.mqtt_client_id,
                        route.terminate_tls,
                        &route.upstream,
                        route.default,
                        route
                            .weighted_upstreams
                            .iter()
                            .map(|target| (&target.upstream, target.weight))
                            .collect::<Vec<_>>(),
                    )
                })
                .collect();
            let digest = digest(&serde_json::to_vec(&(
                workspace,
                (
                    method,
                    pre.prefix_bytes,
                    pre.ssl_preread,
                    pre.mqtt_connect,
                    pre.max_bytes,
                    pre.timeout_ms,
                ),
                id,
                &listener.listen,
                &listener.upstream,
                targets,
                listener.timeout_ms,
                listener.udp.idle_timeout_ms,
                listener.udp.max_datagram_bytes,
                listener.udp.queue_capacity,
                listener.udp.max_sessions,
                identities,
            ))?);
            let mut plan = Plan::empty(self.catalog.generation.clone(), digest);
            plan.references = records;
            plan.steps = steps;
            let plan = Arc::new(plan);
            self.catalog.inventory.record(
                super::super::Kind::Route,
                workspace,
                "stream",
                id,
                &plan.digest,
            )?;
            // 运行入口只查监听器索引，管理记录复用同一计划以共享撤权、排空和观察计数。
            self.catalog.listeners.insert(id.clone(), plan.clone());
            self.catalog.routes.push(RouteRecord {
                proxy: "stream".to_owned(),
                route: id.clone(),
                workspace: workspace.to_owned(),
                principal_traffic: false,
                plan,
            });
        }
        Ok(())
    }
}
