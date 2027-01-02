//! 监听器只使用与协议和真实工作区一致的授权，生命周期随业务快照一起切换。

use super::{
    digest, identifier, OwnershipCatalog, Plan, Registry, RouteRecord, Stats, Step, MAX_REFERENCES,
    PLATFORM,
};
use crate::config::model::{StreamListenerCfg, StreamProtocolCfg};
use anyhow::{ensure, Context, Result};
use serde_json::json;
use std::{collections::BTreeSet, sync::Arc};

const TCP: &[&str] = &[
    "connection_open",
    "tls_client_hello",
    "tls_established",
    "stream_preread",
    "stream_route",
    #[cfg(all(feature = "plugin-processor", feature = "mqtt-governance"))]
    "protocol_operation_admit",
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
pub(in crate::extensions::platform) fn owner<'a>(
    ownership: &'a OwnershipCatalog,
    listener: &str,
) -> Result<&'a str> {
    if !ownership.enabled() {
        return Ok(PLATFORM);
    }
    Ok(&ownership
        .object_owner(&format!("stream_listener:{listener}"))
        .context("missing stream plugin listener owner")?
        .workspace)
}

pub(super) const CONNECTION: [&str; 4] = [
    "connection_open",
    "tls_client_hello",
    "tls_established",
    "connection_close",
];

/// HTTP 物理入口只接受代理所有者授权，禁止按同名业务路由取权。
pub(super) fn proxy_owner<'a>(ownership: &'a OwnershipCatalog, id: &str) -> Result<&'a str> {
    if !ownership.enabled() {
        return Ok(PLATFORM);
    }
    Ok(&ownership
        .object_owner(&format!("proxy:{id}"))
        .context("missing proxy owner")?
        .workspace)
}

type ListenerSteps = (Vec<Step>, Vec<serde_json::Value>, Vec<(String, bool)>);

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
                StreamProtocolCfg::Tcp => ("TCP", TCP),
            };
            ensure!(
                !references.is_empty()
                    && references
                        .keys()
                        .all(|name| phases.contains(&name.as_str())),
                "invalid listener hooks"
            );
            ensure!(
                listener.tls.is_some()
                    || !references
                        .keys()
                        .any(|p| matches!(p.as_str(), "tls_client_hello" | "tls_established")),
                "stream handshake hooks require local TLS termination"
            );
            let (steps, records, identities) =
                self.listener_steps(workspace, "stream", id, references, phases, &[method])?;
            #[cfg(all(feature = "plugin-processor", feature = "mqtt-governance"))]
            let steps = {
                let mut steps = steps;
                self.protocol_operations.link(listener, &mut steps)?;
                steps
            };
            ensure!(
                !references.contains_key("stream_route")
                    || listener
                        .routes
                        .iter()
                        .all(|r| r.weighted_upstreams.len() <= 64
                            && r.weighted_upstreams.iter().all(|t| t.weight > 0)),
                "invalid stream route candidates"
            );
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
            self.publish_listener(workspace, "stream", id, digest, steps, records)?;
        }
        Ok(())
    }

    /// 冻结监听器按阶段排序的引用、授权摘要和执行槽。停用条目也必须合法。
    fn listener_steps(
        &self,
        workspace: &str,
        scope: &str,
        id: &str,
        references: &super::References,
        phases: &[&str],
        methods: &[&str],
    ) -> Result<ListenerSteps> {
        let mut used = BTreeSet::new();
        let mut steps = Vec::new();
        let mut records = Vec::new();
        let mut identities = Vec::new();
        ensure!(
            references.keys().all(|name| phases.contains(&name.as_str())
                && naway_plugin::stages::find(name).is_some()),
            "unsupported listener stage"
        );
        for stage in naway_plugin::stages::STAGES {
            let name = stage.name;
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
                        && bound.grant.scope.proxy == scope
                        && bound.grant.scope.routes.iter().any(|target| target == id)
                        && !bound.methods.is_empty()
                        && bound.methods.iter().all(|method| (scope == "ingress"
                            || methods.contains(&method.as_str()))
                            && match name {
                                "tls_client_hello" => method == "HTTPS" || method == "TCP",
                                "tls_established" => method != "HTTP",
                                _ => true,
                            }),
                    "binding outside approved listener, protocol or phase"
                );
                records.push(json!({"binding": selection.binding, "enabled": selection.enabled, "phase": name}));
                identities.push((bound.identity.clone(), selection.enabled));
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

        Ok((steps, records, identities))
    }

    /// 管理视图和物理入口引用同一计划，保证同代计数和排空。
    fn publish_listener(
        &mut self,
        workspace: &str,
        scope: &str,
        id: &str,
        digest: String,
        steps: Vec<Step>,
        records: Vec<serde_json::Value>,
    ) -> Result<Arc<Plan>> {
        let mut plan = Plan::empty(self.catalog.generation.clone(), digest);
        plan.references = records;
        for step in &steps {
            if step.explicit_requirement {
                plan.required.insert(step.binding.binding.id.clone());
            }
        }
        plan.steps = steps;
        let plan = Arc::new(plan);
        self.catalog.inventory.record(
            super::super::Kind::Route,
            workspace,
            scope,
            id,
            &plan.digest,
        )?;
        // 运行入口只查监听器索引，管理记录复用同一计划以共享撤权、排空和观察计数。
        match scope {
            "stream" => {
                self.catalog.listeners.insert(id.to_owned(), plan.clone());
            }
            "listener" => {
                self.catalog.connections.insert(id.to_owned(), plan.clone());
            }
            _ => {}
        }
        self.catalog.routes.push(RouteRecord {
            proxy: scope.to_owned(),
            route: id.to_owned(),
            workspace: workspace.to_owned(),
            principal_traffic: false,
            plan: plan.clone(),
            #[cfg(feature = "lua-scripts")]
            variants: None,
        });

        Ok(plan)
    }

    /// 仅为已启用的监听协议编译准入、握手及释放回调。
    pub(super) fn connections(
        &mut self,
        proxies: &[crate::config::model::ProxyCfg],
        ownership: &OwnershipCatalog,
    ) -> Result<()> {
        for proxy in proxies {
            let Some(references) = &proxy.connection_plugins else {
                continue;
            };
            let id = &proxy.id;
            let workspace = proxy_owner(ownership, id)?;
            ensure!(
                !references.is_empty()
                    && references
                        .keys()
                        .all(|name| CONNECTION.contains(&name.as_str()))
                    && self.catalog.routes.len() < 4096
                    && !self
                        .catalog
                        .routes
                        .iter()
                        .any(|r| r.proxy == "listener" && r.route == *id)
                    && !self
                        .catalog
                        .unbound
                        .keys()
                        .any(|(_, scope, route)| scope == "listener" && route == id),
                "invalid connection hooks or conflicting listener"
            );
            let mut methods = Vec::new();
            if proxy.plain_enabled {
                methods.push("HTTP");
            }
            if proxy.tls.is_some() {
                methods.push("HTTPS");
            }
            if proxy.http3.enabled {
                methods.push("QUIC");
            }
            let (steps, records, identities) =
                self.listener_steps(workspace, "listener", id, references, &CONNECTION, &methods)?;
            ensure!(
                !proxy.http3.zero_rtt
                    || !steps
                        .iter()
                        .any(|step| step.binding.methods.contains("QUIC")),
                "QUIC connection policies require completed handshake"
            );
            let digest = digest(&serde_json::to_vec(&(
                workspace,
                "listener",
                id,
                &proxy.listen,
                proxy.tls.as_ref().map(|tls| &tls.listen),
                methods,
                identities,
            ))?);
            self.publish_listener(workspace, "listener", id, digest, steps, records)?;
        }
        Ok(())
    }
}

impl Registry<'_> {
    /// 按真实入口所有者核对分组和分层选择。分组只影响公开根路由，不能授予访问其它工作区的权利。
    pub(super) fn ingress(
        &mut self,
        proxies: &[crate::config::model::ProxyCfg],
        ownership: &OwnershipCatalog,
    ) -> Result<()> {
        for proxy in proxies {
            let id = &proxy.id;
            let mut groups = BTreeSet::new();
            let mut members = Vec::new();
            let selectors: BTreeSet<_> = proxy
                .routes
                .iter()
                .filter(|r| {
                    r.plugins
                        .as_ref()
                        .is_some_and(|refs| refs.contains_key("select_route"))
                })
                .map(|r| r.id.as_str())
                .collect();
            for route in &proxy.routes {
                let parent = route
                    .layer
                    .as_ref()
                    .and_then(|layer| layer.parent_ref.as_deref());
                if let Some(parent) = parent.filter(|id| selectors.contains(id)) {
                    identifier(&route.id)?;
                    ensure!(
                        super::owner(ownership, id, parent)?
                            == super::owner(ownership, id, &route.id)?,
                        "cross-workspace child selection"
                    );
                }
                if let Some(group) = &route.entry_group {
                    identifier(group)?;
                    ensure!(
                        parent.is_none()
                            && proxy.ingress_plugins.is_some()
                            && super::owner(ownership, id, &route.id)?
                                == proxy_owner(ownership, id)?,
                        "invalid entry group scope"
                    );
                    groups.insert(group.clone());
                    members.push((&route.id, group, &route.predicates));
                }
            }
            let Some(refs) = &proxy.ingress_plugins else {
                continue;
            };
            let workspace = proxy_owner(ownership, id)?;
            let phases = ["ingress", "before_route"];
            ensure!(
                groups.len() <= 64
                    && !refs.is_empty()
                    && refs.keys().all(|phase| phases.contains(&phase.as_str()))
                    && self.catalog.routes.len() < 4096
                    && !self
                        .catalog
                        .routes
                        .iter()
                        .any(|r| r.proxy == "ingress" && r.route == *id)
                    && !self
                        .catalog
                        .unbound
                        .keys()
                        .any(|(_, scope, route)| scope == "ingress" && route == id),
                "invalid ingress plugin scope"
            );
            let (steps, records, identities) =
                self.listener_steps(workspace, "ingress", id, refs, &phases, &[])?;
            ensure!(
                groups.is_empty()
                    || steps
                        .iter()
                        .any(|s| s.binding.binding.phase == "before_route"
                            && s.binding.contract.event_choice),
                "entry group requires a selector"
            );
            let digest = digest(&serde_json::to_vec(&(
                workspace, "ingress", id, identities, members,
            ))?);
            let plan = self.publish_listener(workspace, "ingress", id, digest, steps, records)?;
            self.catalog
                .ingress
                .insert(id.clone(), (plan, groups.into_iter().collect()));
        }
        Ok(())
    }
}

impl Registry<'_> {
    /// 一个代理拥有一个局部目录。仅批准有限的公开路由声明，禁止从请求绑定借用控制面能力。
    pub(super) fn catalogs(
        &mut self,
        proxies: &[crate::config::model::ProxyCfg],
        ownership: &OwnershipCatalog,
    ) -> Result<()> {
        let phases = ["discover", "validate_config"];
        for proxy in proxies {
            let Some(source) = &proxy.plugin_catalog else {
                continue;
            };
            let id = &proxy.id;
            let workspace = proxy_owner(ownership, id)?;
            ensure!(
                source.revision <= i64::MAX as u64
                    && source.variants.len() <= 32
                    && !source.plugins.is_empty()
                    && source.plugins.keys().all(|p| phases.contains(&p.as_str()))
                    && self.catalog.catalogs.len() < 16
                    && self.catalog.routes.len() < 4096
                    && !self
                        .catalog
                        .routes
                        .iter()
                        .any(|r| r.proxy == "catalog" && r.route == *id)
                    && !self
                        .catalog
                        .unbound
                        .keys()
                        .any(|(_, scope, route)| scope == "catalog" && route == id),
                "invalid catalog source"
            );
            let (steps, records, identities) = self.listener_steps(
                workspace,
                "catalog",
                id,
                &source.plugins,
                &phases,
                &["CONTROL"],
            )?;
            ensure!(
                steps.len() == source.plugins.len()
                    && records.len() == steps.len()
                    && steps.iter().all(|s| s.binding.grant.scope.routes.len() == 1
                        && s.binding.grant.limits.max_in_flight == 1)
                    && (!source.plugins.contains_key("discover") || !source.variants.is_empty())
                    && (source.variants.is_empty()
                        || steps.iter().any(|s| s.binding.contract.event_choice)),
                "catalog requires one dedicated enabled binding per phase"
            );
            let mut members = BTreeSet::new();
            for (variant, targets) in &source.variants {
                identifier(variant)?;
                naway_plugin::unique(targets, 64)?;
                members.extend(targets.iter().cloned());
            }
            ensure!(members.len() <= 64, "excessive catalog declarations");
            let mut targets = Vec::new();
            for member in &members {
                identifier(member)?;
                let route = proxy
                    .routes
                    .iter()
                    .find(|r| r.id == *member)
                    .context("unknown catalog route")?;
                ensure!(
                    route.layer.is_none()
                        && !route
                            .filters
                            .iter()
                            .any(|filter| filter.trim() == "internal")
                        && !route
                            .predicates
                            .iter()
                            .any(|p| p.trim_start().starts_with("Weight"))
                        && super::owner(ownership, id, member)? == workspace,
                    "invalid catalog owner or layer"
                );
                targets.push((
                    &route.id,
                    &route.uri,
                    &route.predicates,
                    &route.filters,
                    &route.entry_group,
                ));
            }
            let fingerprint = digest(&serde_json::to_vec(&(
                workspace, "catalog", id, source, identities, targets,
            ))?);
            let plan =
                self.publish_listener(workspace, "catalog", id, fingerprint, steps, records)?;
            let release =
                super::super::candidate::Release::new(plan, source, members, workspace, proxy)?;
            self.catalog.catalogs.insert(id.clone(), release);
        }
        Ok(())
    }
}
