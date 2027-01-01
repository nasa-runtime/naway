//! 将会话和应用子流的派发权留在同一代批准范围内。

use super::{
    super::{model, Bound, Catalog, Plan},
    host_builtin,
};
use crate::{config::model::RouteCfg, control::ownership::OwnershipCatalog};
use anyhow::{ensure, Context, Result};
use naway_builtin_boundary_policy::TUNNEL;
use naway_plugin::{digest, identifier};
use std::collections::BTreeMap;

#[cfg(feature = "http3")]
use {
    super::super::{trace::Trace, HeaderPermit},
    http::request::Parts,
    naway_plugin::tunnel_stream_admit::{Input, Stream},
    std::sync::{atomic::Ordering, Arc},
};

pub(in crate::extensions::platform) struct Rules(BTreeMap<(String, String), model::TunnelPolicy>);

pub(in crate::extensions::platform) struct Operation {
    position: usize,
    rule: model::TunnelPolicy,
}

impl Rules {
    /// 业务作用: 建立有限的隧道策略目录，关联部署方已批准的会话出口。
    ///
    /// 参数说明:
    /// - `spec`：本候选的隧道授权声明。
    ///
    /// 返回: 目标身份和寿命有效且绑定唯一时返回独立配置目录。
    pub(in crate::extensions::platform) fn new(spec: &model::Extensions) -> Result<Self> {
        ensure!(
            spec.tunnel_policies.len() <= 128,
            "too many tunnel policies"
        );
        let mut rules = BTreeMap::new();
        for rule in &spec.tunnel_policies {
            for id in [&rule.id, &rule.proxy, &rule.route, &rule.binding] {
                identifier(id)?;
            }
            ensure!(
                (100..=3_600_000).contains(&rule.max_lifetime_ms)
                    && rules
                        .insert((rule.workspace.clone(), rule.binding.clone()), rule.clone())
                        .is_none(),
                "invalid tunnel lifetime or binding"
            );
        }
        Ok(Self(rules))
    }

    /// 业务作用: 给指定工作区与固定 CONNECT 入口签发可撤销的本地隧道授权。
    ///
    /// 参数说明:
    /// - `binding`：节点启用的固定隧道入口。
    /// - `catalog`：同代撤权与资源权限目录。
    /// - `ownership`：代理和路由归属权威。
    ///
    /// 返回: 宿主支持真实 WebTransport 派发且配置归属匹配时返回许可。
    pub(in crate::extensions::platform) fn builtin(
        &self,
        binding: &model::Binding,
        catalog: &Catalog,
        ownership: &OwnershipCatalog,
    ) -> Result<Bound> {
        ensure!(cfg!(feature = "http3"), "tunnel admission requires http3");
        let policy = self
            .0
            .get(&(binding.workspace.clone(), binding.id.clone()))
            .context("tunnel policy missing")?;
        host_builtin::Contract {
            id: TUNNEL.id,
            api: TUNNEL.api,
            entry: TUNNEL.entry,
            implementation: TUNNEL.implementation,
            proxy: &policy.proxy,
            route: &policy.route,
            methods: &["CONNECT".to_owned()],
            max_in_flight: 128,
        }
        .issue(binding, policy, catalog, ownership)
    }

    /// 业务作用: 在真实 WebTransport 会话路由上将独立策略绑定到固定 HTTPS 上游。
    ///
    /// 参数说明:
    /// - `route`：主路由编译结果的来源。
    /// - `requirement`：即使禁用插件仍需满足的保护条目。
    /// - `plan`：同一入口的宿主执行计划。
    ///
    /// 返回: 精确 CONNECT、完整固定出口和唯一准入点同时满足时冻结策略。
    pub(in crate::extensions::platform) fn link(
        &mut self,
        route: &RouteCfg,
        requirement: Option<&model::RouteRequirement>,
        plan: &mut Plan,
    ) -> Result<()> {
        let expected = requirement.and_then(|rule| rule.tunnel_policy.as_deref());
        let mut steps = plan
            .steps
            .iter()
            .enumerate()
            .filter(|(_, step)| step.binding.binding.phase == "tunnel_stream_admit");
        let Some((position, step)) = steps.next() else {
            ensure!(expected.is_none(), "required tunnel admission missing");
            return Ok(());
        };
        let binding = &step.binding.binding;
        let rule = self
            .0
            .remove(&(binding.workspace.clone(), binding.id.clone()))
            .context("tunnel policy not independently approved")?;
        let resource = requirement
            .and_then(|entry| entry.resource.as_ref())
            .context("tunnel resource missing")?;
        let path = route
            .predicates
            .iter()
            .find_map(|predicate| predicate.strip_prefix("PathExact="))
            .context("tunnel admission requires exact path")?;
        let tunnel = route
            .webtransport
            .as_ref()
            .context("WebTransport route required")?;
        ensure!(
            binding.builtin.is_some()
                && expected == Some(rule.id.as_str())
                && steps.next().is_none()
                && resource.proxy == rule.proxy
                && resource.path_prefix == path
                && resource.methods == ["CONNECT"]
                && route.predicates.len() == 2
                && route.predicates.iter().any(|item| item == "Method=CONNECT")
                && super::policy::literal(path)
                && tunnel.upstream == rule.upstream
                && route.early_data.is_none()
                && route.layer.is_none()
                && route.entry_group.is_none()
                && route
                    .filters
                    .iter()
                    .all(|filter| filter.split_ascii_whitespace().next() == Some("auth_basic"))
                && plan.steps.iter().all(|step| matches!(
                    step.binding.binding.phase.as_str(),
                    "route_matched" | "tunnel_stream_admit"
                )),
            "tunnel admission requires an exact fixed WebTransport route"
        );
        plan.digest = digest(&serde_json::to_vec(&(
            &plan.digest,
            &rule,
            &tunnel.allowed_origins,
            tunnel.max_bidi_streams,
            tunnel.max_uni_streams,
            tunnel.max_lifetime_ms,
        ))?);
        plan.required.insert(binding.id.clone());
        plan.tunnels = Some(Operation {
            position,
            rule,
        });
        Ok(())
    }

    /// 业务作用: 防止没有真实会话路径的策略被发布为有效保护。
    ///
    /// 参数说明: 无。
    ///
    /// 返回: 全部策略都已锁定入口时成功。
    pub(in crate::extensions::platform) fn finish(&self) -> Result<()> {
        ensure!(self.0.is_empty(), "tunnel policy not attached");
        Ok(())
    }
}

#[cfg(feature = "http3")]
#[derive(Clone)]
pub(crate) struct Permit {
    header: HeaderPermit,
    trace: Trace,
}

#[cfg(feature = "http3")]
impl Permit {
    /// 业务作用: 每次在对端建立会话或应用子流之前独立核对该方向和原资格。
    ///
    /// 参数说明:
    /// - `stream`：本次物理操作的会话或应用子流类型。
    ///
    /// 返回: 原代授权、执行容量和本操作的方向均获准时可以创建对端资源。
    pub(crate) fn authorize(&self, stream: Stream) -> bool {
        let op = self
            .header
            .lease
            .plan
            .tunnels
            .as_ref()
            .expect("compiled tunnel");
        let step = &self.header.lease.plan.steps[op.position];
        let span = self.trace.span("binding", Some(op.position), None);
        step.metrics.calls.fetch_add(1, Ordering::Relaxed);
        let allow = {
            // 不复制其它子流的裁决结果。失权后在启动对端任务前关闭本操作。
            let gate = self.header.lease.validate_active(&self.header.send);
            let capacity = self.header.lease.slots[op.position]
                .as_ref()
                .and_then(|slot| slot.permit().ok());
            if gate.is_ok() && capacity.is_some() {
                span.dispatched();
                (TUNNEL.admit)(Input {
                    stream,
                    allow_session: op.rule.allow_session,
                    allow_uni: op.rule.allow_uni,
                    allow_upstream: op.rule.allow_upstream,
                })
            } else {
                false
            }
        };
        if allow {
            step.metrics.continued.fetch_add(1, Ordering::Relaxed);
            span.finish("continued");
        } else {
            step.metrics.denied.fetch_add(1, Ordering::Relaxed);
            span.finish("denied");
        }
        allow
    }

    /// 业务作用: 核对异步连接或子流打开时持有的原许可仍可用于移交。
    ///
    /// 参数说明: 无。
    ///
    /// 返回: 仍在同一活动授权范围内时返回真。
    pub(crate) fn valid(&self) -> bool {
        self.header.lease.validate_active(&self.header.send).is_ok()
    }

    /// 业务作用: 对比原隧道设置和独立批准的绝对寿命。
    ///
    /// 参数说明:
    /// - `host_max`：节点原本配置的寿命，零表示节点未额外限制。
    ///
    /// 返回: 约束后的非零寿命毫秒数。
    pub(crate) fn lifetime(&self, host_max: u64) -> u64 {
        let registered = self
            .header
            .lease
            .plan
            .tunnels
            .as_ref()
            .expect("compiled tunnel")
            .rule
            .max_lifetime_ms;
        if host_max == 0 {
            registered
        } else {
            registered.min(host_max)
        }
    }

    /// 业务作用: 监听会话必要授权，明确撤权时取消已等待的对端任务。
    ///
    /// 参数说明: 无。
    ///
    /// 返回: 原授权失效时完成。
    pub(crate) async fn closed(&self) {
        self.header.closed().await;
    }
}

/// 业务作用: 在创建 WebTransport 对端连接之前取得独立会话准入。
///
/// 参数说明:
/// - `plan`：已匹配并固定归属的请求计划。
/// - `parts`：完成 Origin 验证和入口授权的 CONNECT head。
///
/// 返回: 无受管策略时沿用原传输。有策略时只在原许可有效且会话获准时返回凭据。
#[cfg(feature = "http3")]
pub(crate) fn prepare(plan: &Arc<Plan>, parts: &Parts) -> Result<Option<Permit>> {
    let Some(op) = &plan.tunnels else {
        return Ok(None);
    };
    let lease = Arc::new(plan.generation.acquire_for(
        plan,
        &parts.method,
        Some("tunnel_stream_admit"),
    )?);
    let mut used = vec![false; plan.steps.len()];
    used[op.position] = true;
    let trace = parts.extensions.get::<Trace>().cloned().unwrap_or_default();
    trace.enter();
    let permit = Permit {
        header: HeaderPermit {
            lease,
            send: Arc::from(used),
        },
        trace,
    };
    ensure!(permit.authorize(Stream::Session), "tunnel admission denied");
    Ok(Some(permit))
}
