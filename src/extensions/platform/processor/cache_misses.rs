//! 公共缓存的真实未命中和独立刷新分别取得回源授权。

use super::{
    super::{model, Bound, Catalog, Plan},
    host_builtin,
};
use crate::{config::model::RouteCfg, control::ownership::OwnershipCatalog};
use anyhow::{ensure, Context, Result};
use naway_builtin_boundary_policy::CACHE_MISS;
use naway_plugin::{cache_miss_admit::Miss, digest, identifier};
use std::{collections::BTreeMap, sync::Arc};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

pub(in crate::extensions::platform) struct Rules(
    BTreeMap<(String, String), model::CacheMissPolicy>,
);

pub(in crate::extensions::platform) struct Operation {
    pub(in crate::extensions::platform) position: usize,
    pub(in crate::extensions::platform) bypass: Option<model::CacheMissBypassMode>,
    approved: bool,
    refresh_approved: bool,
    capacity: Arc<Semaphore>,
}

/// 业务作用: 解析独立批准的缓存方法，保持 GET 为公共实体的唯一填充来源。
///
/// 参数说明:
/// - `rule`：独立登记的回填策略。
///
/// 返回: 返回明确获准的 GET 或 GET 和 HEAD；未配置时沿用 GET。
fn methods(rule: &model::CacheMissPolicy) -> Result<Vec<String>> {
    let methods = rule.methods.clone().unwrap_or_else(|| vec!["GET".into()]);
    ensure!(
        methods == ["GET"] || methods == ["GET", "HEAD"] || methods == ["HEAD", "GET"],
        "cache miss admission supports only GET or GET and HEAD"
    );
    Ok(methods)
}

impl Rules {
    /// 业务作用: 收集各工作区对固定公共表示前台回填的授权。
    ///
    /// 参数说明:
    /// - `spec`：候选版本配置的回填批准目录。
    ///
    /// 返回: 配置受限且绑定唯一时返回索引。
    pub(in crate::extensions::platform) fn new(spec: &model::Extensions) -> Result<Self> {
        ensure!(
            spec.cache_miss_policies.len() <= 128,
            "too many cache miss policies"
        );
        let mut rules = BTreeMap::new();
        for rule in &spec.cache_miss_policies {
            methods(rule)?;
            for id in [&rule.id, &rule.proxy, &rule.route, &rule.binding] {
                identifier(id)?;
            }
            ensure!(
                (1..=128).contains(&rule.max_in_flight)
                    && rules
                        .insert((rule.workspace.clone(), rule.binding.clone()), rule.clone())
                        .is_none(),
                "invalid cache miss capacity or binding"
            );
        }
        Ok(Self(rules))
    }

    /// 业务作用: 为指定路由签发唯一的本机回填裁决入口。
    ///
    /// 参数说明:
    /// - `binding`：节点将调用的确定入口。
    /// - `catalog`：本代权限与撤权目录。
    /// - `ownership`：共享的入口和路由归属权威。
    ///
    /// 返回: 批准入口与实际资源拥有者一致时得到绑定。
    pub(in crate::extensions::platform) fn builtin(
        &self,
        binding: &model::Binding,
        catalog: &Catalog,
        ownership: &OwnershipCatalog,
    ) -> Result<Bound> {
        let rule = self
            .0
            .get(&(binding.workspace.clone(), binding.id.clone()))
            .context("cache miss policy missing")?;
        let methods = methods(rule)?;
        host_builtin::Contract {
            id: CACHE_MISS.id,
            api: CACHE_MISS.api,
            entry: CACHE_MISS.entry,
            implementation: CACHE_MISS.implementation,
            proxy: &rule.proxy,
            route: &rule.route,
            methods: &methods,
            max_in_flight: 128,
        }
        .issue(binding, rule, catalog, ownership)
    }

    /// 业务作用: 将缓存回源限制在独立批准的方法和本机公共表示，旧表示须有独立声明。
    ///
    /// 参数说明:
    /// - `route`：提供该公共表示的普通入口。
    /// - `requirement`：独立于绑定启用的资源批准。
    /// - `plan`：将进入活动代的有序阶段计划。
    ///
    /// 返回: 固定入口能使每次真实回填经过同一门禁时关联规则。
    pub(in crate::extensions::platform) fn link(
        &mut self,
        route: &RouteCfg,
        requirement: Option<&model::RouteRequirement>,
        plan: &mut Plan,
    ) -> Result<()> {
        let expected = requirement.and_then(|rule| rule.cache_miss_policy.as_deref());
        let mut steps = plan
            .steps
            .iter()
            .enumerate()
            .filter(|(_, step)| step.binding.binding.phase == "cache_miss_admit");
        let Some((position, step)) = steps.next() else {
            ensure!(expected.is_none(), "required cache miss admission missing");
            return Ok(());
        };
        let binding = &step.binding.binding;
        let rule = self
            .0
            .remove(&(binding.workspace.clone(), binding.id.clone()))
            .context("cache miss admission not independently approved")?;
        let resource = requirement
            .and_then(|rule| rule.resource.as_ref())
            .context("cache miss resource missing")?;
        let path = route
            .predicates
            .iter()
            .find_map(|item| item.strip_prefix("PathExact="))
            .context("cache miss admission requires an exact path")?;
        let mut route_methods = route
            .predicates
            .iter()
            .find_map(|item| item.strip_prefix("Method="))
            .context("cache miss admission requires explicit route methods")?
            .split(',')
            .map(str::trim)
            .collect::<Vec<_>>();
        route_methods.sort_unstable();
        let mut requirement_methods = resource
            .methods
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>();
        requirement_methods.sort_unstable();
        let approved = &step.binding.methods;
        let origin: http::Uri = route.uri.parse()?;
        super::policy::check_direct_target(route)?;
        let [filter] = route.filters.as_slice() else {
            anyhow::bail!("cache miss admission requires one fixed public cache filter");
        };
        ensure!(
            filter.split_ascii_whitespace().next() == Some("proxy_cache"),
            "cache miss admission requires one fixed public cache filter"
        );
        let cache = crate::routing::parse_proxy_cache(filter)?
            .context("cache miss admission requires one fixed public cache filter")?;
        ensure!(
            binding.builtin.is_some()
                && expected == Some(rule.id.as_str())
                && steps.next().is_none()
                && resource.proxy == rule.proxy
                && resource.path_prefix == path
                && requirement_methods
                    .into_iter()
                    .eq(approved.iter().map(String::as_str))
                && route.predicates.len() == 2
                && route_methods
                    .into_iter()
                    .eq(approved.iter().map(String::as_str))
                && super::policy::literal(path)
                && matches!(origin.scheme_str(), Some("http" | "https"))
                && origin
                    .authority()
                    .is_some_and(|authority| !authority.as_str().contains('@'))
                && !route.uri.contains(['$', '{', '}'])
                && route.entry_group.is_none()
                && route.early_data.is_none()
                && !cache.l2_enabled()
                && cache.stale_enabled() == rule.stale.is_some()
                && (!cache.stale_enabled() || cache.public_refresh_vary())
                && plan.steps.iter().all(|step| matches!(
                    step.binding.binding.phase.as_str(),
                    "cache_miss_admit"
                        | "response_headers"
                        | "complete"
                        | "on_error"
                        | "circuit_acquire"
                        | "circuit_record"
                        | "fallback_select"
                )),
            "cache miss admission requires exact approved methods and one public local cache"
        );
        plan.digest = digest(&serde_json::to_vec(&(&plan.digest, &rule, &route.uri))?);
        plan.cache_miss = Some(Operation {
            position,
            bypass: rule.bypass,
            approved: rule.approved,
            refresh_approved: rule.stale.is_some_and(|stale| stale.refresh_approved),
            capacity: Arc::new(Semaphore::new(rule.max_in_flight)),
        });
        Ok(())
    }

    /// 业务作用: 拒绝发布未关联到真实公共缓存的回填批准。
    ///
    /// 参数说明: 无。
    ///
    /// 返回: 所有声明均已连接到批准的路由时通过。
    pub(in crate::extensions::platform) fn finish(&self) -> Result<()> {
        ensure!(self.0.is_empty(), "cache miss policy not attached");
        Ok(())
    }
}

impl Operation {
    /// 业务作用: 分开裁决前台请求和独立刷新，在真实回源前共享本机并发上限。
    ///
    /// 参数说明:
    /// - `refresh`：本次动作是否由旧表示派生的独立刷新。
    ///
    /// 返回: 获准且有余量时分配持续到填充终态的守卫，否则立即拒绝本次填充。
    pub(in crate::extensions::platform) fn reserve(
        &self,
        refresh: bool,
    ) -> Option<OwnedSemaphorePermit> {
        let approved = if refresh {
            self.refresh_approved
        } else {
            self.approved
        };
        if !(CACHE_MISS.admit)(Miss {
            approved,
        }) {
            return None;
        }
        self.capacity.clone().try_acquire_owned().ok()
    }
}
