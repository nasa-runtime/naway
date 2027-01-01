//! 结算只引用一次成功准入的原账本预留与已交付实体事实。

use super::{
    super::{lifecycle::Lease, model, trace::Trace, Bound, Catalog, Plan},
    host_builtin,
};
use crate::{config::model::RouteCfg, control::ownership::OwnershipCatalog};
use anyhow::{ensure, Context, Result};
use naway_builtin_boundary_policy::USAGE;
use naway_plugin::{digest, identifier, usage_settle::Usage};
use std::{
    collections::BTreeMap,
    sync::{atomic::Ordering, Arc},
};

pub(in crate::extensions::platform) struct Rules(
    BTreeMap<(String, String), model::UsageSettlement>,
);

pub(in crate::extensions::platform) struct Operation {
    position: usize,
    reserved: u64,
    bytes_per_unit: u64,
    surcharge: u64,
    max_bytes: u64,
}

impl Rules {
    /// 业务作用: 建立独立结算策略目录，保留部署方批准的路由归属。
    ///
    /// 参数说明:
    /// - `spec`：本候选的扩展目录。
    ///
    /// 返回: 所有结算策略都具有唯一绑定时成功，重复或无效身份使候选失败。
    pub(in crate::extensions::platform) fn new(spec: &model::Extensions) -> Result<Self> {
        ensure!(
            spec.usage_settlements.len() <= 128,
            "too many usage settlement policies"
        );
        let mut entries = BTreeMap::new();
        for policy in &spec.usage_settlements {
            for id in [&policy.id, &policy.proxy, &policy.route, &policy.binding] {
                identifier(id)?;
            }
            ensure!(
                entries
                    .insert(
                        (policy.workspace.clone(), policy.binding.clone()),
                        policy.clone()
                    )
                    .is_none(),
                "duplicate usage settlement binding"
            );
        }
        Ok(Self(entries))
    }

    /// 业务作用: 为结算器签发独立额度操作权限，避免日志通知取得扣账资格。
    ///
    /// 参数说明:
    /// - `binding`：启用的本地结算入口声明。
    /// - `catalog`：权限登记目录。
    /// - `ownership`：当前路由归属权威。
    ///
    /// 返回: 归属、入口和失败合同一致时签发固定 GET 许可。
    pub(in crate::extensions::platform) fn builtin(
        &self,
        binding: &model::Binding,
        catalog: &Catalog,
        ownership: &OwnershipCatalog,
    ) -> Result<Bound> {
        let policy = self
            .0
            .get(&(binding.workspace.clone(), binding.id.clone()))
            .context("usage settlement policy missing")?;
        host_builtin::Contract {
            id: USAGE.id,
            api: USAGE.api,
            entry: USAGE.entry,
            implementation: USAGE.implementation,
            proxy: &policy.proxy,
            route: &policy.route,
            methods: &["GET".to_owned()],
            max_in_flight: 64,
        }
        .issue(binding, policy, catalog, ownership)
    }

    /// 业务作用: 将结算授权绑定到真实的本机额度账本和精确 HTTP 路由。
    ///
    /// 参数说明:
    /// - `route`：参与接流的候选路由。
    /// - `requirement`：保留结算下限的独立保护要求。
    /// - `plan`：同一路由的有序执行计划。
    ///
    /// 返回: 预留足以覆盖允许交付的表示时冻结一次终态操作，缺少资源或有多条解释路径时拒绝。
    pub(in crate::extensions::platform) fn link(
        &mut self,
        route: &RouteCfg,
        requirement: Option<&model::RouteRequirement>,
        plan: &mut Plan,
    ) -> Result<()> {
        let expected = requirement.and_then(|rule| rule.usage_settlement.as_deref());
        let mut steps = plan
            .steps
            .iter()
            .enumerate()
            .filter(|(_, step)| step.binding.binding.phase == "usage_settle");
        let Some((position, step)) = steps.next() else {
            ensure!(expected.is_none(), "required usage settlement missing");
            return Ok(());
        };
        let binding = &step.binding.binding;
        let rule = self
            .0
            .remove(&(binding.workspace.clone(), binding.id.clone()))
            .context("usage settlement lacks an independent policy")?;
        let resource = requirement
            .and_then(|rule| rule.resource.as_ref())
            .context("usage settlement resource missing")?;
        let path = route
            .predicates
            .iter()
            .find_map(|item| item.strip_prefix("PathExact="))
            .context("usage settlement requires an exact path")?;
        let traffic = route
            .traffic_limit
            .as_ref()
            .context("usage settlement traffic quota missing")?;
        let quota = traffic
            .quota
            .as_ref()
            .context("usage settlement quota missing")?;
        let origin: http::Uri = route.uri.parse()?;
        super::policy::direct_route(route)?;
        // 交付与退款只能使用原路由预留。未确认的共享账本、缓存和其它实体执行路径不能取得同一资格。
        ensure!(
            binding.builtin.is_some()
                && steps.next().is_none()
                && expected == Some(rule.id.as_str())
                && resource.proxy == rule.proxy
                && resource.path_prefix == path
                && resource.methods == ["GET"]
                && route.predicates.len() == 2
                && route.predicates.iter().any(|item| item == "Method=GET")
                && super::policy::literal(path)
                && matches!(origin.scheme_str(), Some("http" | "https"))
                && origin
                    .authority()
                    .is_some_and(|authority| !authority.as_str().contains('@'))
                && origin.query().is_none()
                && origin.path() == "/"
                && route.early_data.is_none()
                && route.entry_group.is_none()
                && traffic.backend == "local"
                && traffic.scope == "route"
                && traffic.fail_mode == "fail_closed"
                && quota.cost_source == "response_bytes"
                && quota.overflow == "reject"
                && rule.surcharge_units < quota.reserve
                && quota.bytes_per_unit > 0
                && plan.steps.iter().all(|step| matches!(
                    step.binding.binding.phase.as_str(),
                    "route_matched"
                        | "request_headers"
                        | "response_headers"
                        | "response_body"
                        | "response_body_stream"
                        | "response_trailers"
                        | "on_error"
                        | "complete"
                        | "usage_settle"
                )),
            "usage settlement requires an exact ordinary HTTP GET with local response quota"
        );
        let max_bytes = (quota.reserve - rule.surcharge_units)
            .checked_mul(quota.bytes_per_unit)
            .context("usage settlement byte limit out of range")?;
        plan.digest = digest(&serde_json::to_vec(&(
            &plan.digest,
            &rule,
            &route.uri,
            quota.reserve,
            quota.bytes_per_unit,
            &quota.algorithm,
            &traffic.key,
        ))?);
        plan.required.insert(binding.id.clone());
        plan.usage_settlement = Some(Operation {
            position,
            reserved: quota.reserve,
            bytes_per_unit: quota.bytes_per_unit,
            surcharge: rule.surcharge_units,
            max_bytes,
        });
        Ok(())
    }

    /// 业务作用: 拒绝没有真实预留归属的结算配置进入活动快照。
    ///
    /// 参数说明: 无。
    ///
    /// 返回: 全部结算策略都关联路由时通过。
    pub(in crate::extensions::platform) fn finish(&self) -> Result<()> {
        ensure!(self.0.is_empty(), "usage settlement not attached");
        Ok(())
    }
}

pub(crate) struct Permit {
    lease: Arc<Lease>,
    used: Vec<bool>,
    trace: Trace,
}

impl Permit {
    /// 业务作用: 将已通过的计划权限传给持有真实预留的响应生命周期。
    ///
    /// 参数说明:
    /// - `lease`：原请求的同代许可。
    /// - `used`：已经通过的请求步骤。
    /// - `trace`：原请求诊断链。
    ///
    /// 返回: 存在结算保护且当前仍具备许可时返回凭据，不能成立时返回空。
    pub(in crate::extensions::platform) fn capture(
        lease: &Arc<Lease>,
        used: &[bool],
        trace: &Trace,
    ) -> Option<Self> {
        let operation = lease.plan.usage_settlement.as_ref()?;
        let mut used = used.to_vec();
        used[operation.position] = true;
        // 预留之前先确认终态操作可达，已对账的原始请求可用原许可正常排空。
        let _gate = lease.validate(&used).ok()?;
        Some(Self {
            lease: lease.clone(),
            used,
            trace: trace.clone(),
        })
    }

    /// 业务作用: 提供由原预留上界反算的可交付字节预算。
    ///
    /// 参数说明: 无。
    ///
    /// 返回: 固定成本预留后能覆盖的实体总字节数。
    pub(crate) fn max_bytes(&self) -> u64 {
        self.lease
            .plan
            .usage_settlement
            .as_ref()
            .expect("compiled settlement")
            .max_bytes
    }

    /// 业务作用: 在原授权复验内完成一次结算，失败时保留预留并记录未知。
    ///
    /// 参数说明:
    /// - `delivered`：宿主已经移交的累计响应实体字节数。
    /// - `exact`：宿主能否证明送达该阶段的累计事实。
    /// - `commit`：唯一持有准入预留的本地账本提交入口。
    ///
    /// 返回: 执行一次提交，失权和无合法提议时不退款。
    pub(crate) fn settle(self, delivered: u64, exact: bool, commit: impl FnOnce(u64, bool)) {
        let operation = self
            .lease
            .plan
            .usage_settlement
            .as_ref()
            .expect("compiled settlement");
        let step = &self.lease.plan.steps[operation.position];
        let span = self.trace.span("binding", Some(operation.position), None);
        span.dispatched();
        step.metrics.calls.fetch_add(1, Ordering::Relaxed);
        if exact {
            // 原许可必须持续到实际账本写入。失权时不能按照脱离授权的插件提议退款。
            if let Ok(_gate) = self.lease.validate(&self.used) {
                if let Some(_capacity) = self.lease.slots[operation.position]
                    .as_ref()
                    .and_then(|slot| slot.permit().ok())
                {
                    if let Some(units) = (USAGE.settle)(Usage {
                        delivered_bytes: delivered,
                        bytes_per_unit: operation.bytes_per_unit,
                        surcharge_units: operation.surcharge,
                        reserved_units: operation.reserved,
                    })
                    .filter(|value| *value <= operation.reserved)
                    {
                        commit(units, true);
                        step.metrics.continued.fetch_add(1, Ordering::Relaxed);
                        span.finish("continued");
                        return;
                    }
                }
            }
        }
        // 保守预留仍属于原账本，留下未知事实供观测核对，禁止推断退款。
        commit(operation.reserved, false);
        step.metrics.errors.fetch_add(1, Ordering::Relaxed);
        span.finish("unavailable");
    }
}
