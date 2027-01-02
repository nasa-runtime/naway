//! 路由执行方案先逐支静态复核，再以独立许可选择，选定之前不启动分支执行器。

use super::{
    digest, freeze_route_plan, identifier, plan, PathLimits, Plan, References, Registry, RouteCfg,
    RouteRequirement, Stats, Step, MAX_REFERENCES,
};
use crate::config::model::ProxyCfg;
use crate::extensions::platform::{candidate, execute::InputFacts, model::VariantPlan, worker};
use anyhow::{ensure, Context, Result};
use naway_plugin::{unique, Package, Runtime};
use serde::Serialize;
use serde_json::json;
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

const MAX_VARIANT_ROUTES: usize = 64;
const MAX_CASES: usize = 16;

/// 管理面只呈现声明的方案名称和实际选择，配置原值仅进入入口投影。
#[derive(Serialize)]
pub(in crate::extensions::platform) struct Summary {
    selector: String,
    candidates: Vec<String>,
    pub(in crate::extensions::platform) selected: Option<String>,
}

pub(super) struct Draft {
    selector: Step,
    first: String,
    plans: BTreeMap<String, Arc<Plan>>,
    record: usize,
}

impl Draft {
    /// 业务作用：审批固定完整方案集合与实际选择权限，普通预览可展示代表计划和待确认状态。
    /// 参数说明：
    /// - `representative`：已经由常规路由构建核对的代表方案。
    /// - `record`：同代管理目录中的真实路由位置。
    ///
    /// 返回：覆盖全部分支的审批摘要、脱敏视图和已冻结的候选集合。
    pub(super) fn seal(
        mut self,
        representative: Arc<Plan>,
        record: usize,
    ) -> Result<(String, Summary, Self)> {
        self.plans.insert(self.first.clone(), representative);
        self.record = record;
        let plans = self
            .plans
            .iter()
            .map(|(name, plan)| (name, &plan.digest))
            .collect::<Vec<_>>();
        let approval = digest(&serde_json::to_vec(&(
            "route-variants",
            &self.selector.binding.identity,
            plans,
        ))?);
        let summary = Summary {
            selector: self.selector.binding.binding.id.clone(),
            candidates: self.plans.keys().cloned().collect(),
            selected: None,
        };
        Ok((approval, summary, self))
    }

    /// 业务作用：在只读准备许可内执行一次选择，只将批准集合中的方案交还给发布方。
    /// 参数说明：
    /// - `packages`：本次候选冻结的已核验包及入口源码。
    ///
    /// 返回：通过校验的方案标识和完整业务计划。任何拒绝、失权或未知方案均丢弃候选。
    fn select(mut self, packages: &BTreeMap<String, Package>) -> Result<(String, Arc<Plan>)> {
        let bound = &self.selector.binding;
        // 选择代码使用独立的准备许可和进程，不继承现役业务入口的权限和运行状态。
        ensure!(!bound.blocked(), "route variant grant unavailable");
        let opening = bound.access.preparing()?;
        let script = packages[&bound.artifact].lua_source(&bound.binding.entry)?;
        let mut worker = worker::prepare(bound, script)?;
        let candidates = self.plans.keys().collect::<Vec<_>>();
        let input = self.selector.encode(
            None,
            &http::HeaderMap::new(),
            &[],
            InputFacts {
                event: Some(json!({"phase":"validate_config", "kind":"route_variant", "candidates":candidates})),
                ..Default::default()
            },
        )?;
        opening.validate()?;
        let action = worker.evaluate(&input, bound.grant.limits.max_output_bytes)?;
        // 回包等待可能跨越撤权或到期。迟到的选择与诊断都不能改变候选。
        opening.validate()?;
        let choice = candidate::accepted_choice(action)?.context("missing route variant choice")?;
        let plan = self
            .plans
            .remove(&choice)
            .context("unapproved route variant choice")?;
        // 已选方案仍须能取得实际入口权限，失权不能悄然退化为空的可选分支。
        ensure!(
            plan.steps.iter().all(|step| !step.binding.blocked()),
            "selected route variant grant unavailable"
        );
        Ok((choice, plan))
    }
}

impl Registry<'_> {
    /// 业务作用：使用同一编译器校验同一路由的每套声明，不允许选择器缩小必需保护或引入新绑定。
    /// 参数说明：
    /// - `workspace`：实际路由拥有者。
    /// - `proxy`：真实监听入口标识。
    /// - `route`：固定匹配条件和目标的业务路由。
    /// - `references`：路由明确声明的绑定与开关。
    /// - `required`：独立保存的路由保护合同。
    /// - `limits`：该入口固定的路径预算。
    /// - `source`：选择器、公共绑定和获准方案。
    ///
    /// 返回：代表方案和其它完整分支。任一分支缺失保护、具有歧义或不适用时整组拒绝。
    #[allow(clippy::too_many_arguments)]
    pub(super) fn compile_variants(
        &self,
        workspace: &str,
        proxy: &str,
        route: &RouteCfg,
        references: &References,
        required: Option<&RouteRequirement>,
        limits: PathLimits,
        source: &VariantPlan,
    ) -> Result<(Plan, Draft)> {
        // 仅在相同匹配和固定 HTTP 出口上变化普通头部步骤。禁止通过其他终端或路由层绕过公共保护。
        ensure!(
            self.route_variants.len() < MAX_VARIANT_ROUTES
                && (2..=MAX_CASES).contains(&source.cases.len())
                && route.layer.is_none()
                && route.entry_group.is_none()
                && route.filters.is_empty()
                && !route
                    .predicates
                    .iter()
                    .any(|value| value.trim_start().starts_with("Weight"))
                && ["http://", "https://", "lb://"]
                    .iter()
                    .any(|prefix| route.uri.starts_with(prefix))
                && !route.uri.contains(['{', '}', '$'])
                && references.values().map(Vec::len).sum::<usize>() <= MAX_REFERENCES,
            "route variants require ordinary fixed HTTP forwarding and a bounded case table"
        );
        identifier(&source.selector)?;
        let selector = self
            .bindings
            .get(&(workspace.to_owned(), source.selector.clone()))
            .context("route variant selector not found in workspace")?;
        // 目录校验授权与业务路由授权各自限定目标，不能把跨路由或请求期权限交给这里的选择器。
        ensure!(
            proxy != "catalog"
                && selector.binding.phase == "validate_config"
                && selector.contract.event_choice
                && selector.grant.scope.proxy == proxy
                && selector.grant.scope.routes == [route.id.as_str()]
                && selector.grant.scope.methods == ["CONTROL"]
                && selector.grant.limits.max_in_flight == 1
                && matches!(
                    self.packages[&selector.artifact].manifest.runtime,
                    Runtime::Lua { .. }
                ),
            "route variant selector requires its own single route CONTROL grant"
        );
        let enabled: BTreeSet<&str> = references
            .values()
            .flatten()
            .filter(|r| r.enabled)
            .map(|r| r.binding.as_str())
            .collect();
        unique(&source.always, MAX_REFERENCES)?;
        let always: BTreeSet<&str> = source.always.iter().map(String::as_str).collect();
        let mut covered = always.clone();
        let mut branches = BTreeMap::new();
        #[cfg(feature = "plugin-processor")]
        let mut issuance = None;
        for (name, branch) in &source.cases {
            identifier(name)?;
            unique(branch, MAX_REFERENCES)?;
            let case: BTreeSet<&str> = branch.iter().map(String::as_str).collect();
            // 方案只能从启用全集做减法，公共步骤不能被某个方案重新声明或关闭。
            ensure!(
                always.is_disjoint(&case) && case.is_subset(&enabled),
                "invalid enabled route variant references"
            );
            covered.extend(&case);
            let mut active = references.clone();
            for reference in active.values_mut().flatten() {
                reference.enabled &= always.contains(reference.binding.as_str())
                    || case.contains(reference.binding.as_str());
            }
            let branch = plan(
                &self.bindings,
                self.catalog.generation.clone(),
                workspace,
                proxy,
                route,
                &active,
                required,
            )
            .with_context(|| format!("route {proxy}/{} variant {name}", route.id))?;
            ensure!(
                !branch.conditional_http,
                "route variants require unconditional HTTP headers"
            );
            for step in &branch.steps {
                let bound = &step.binding;
                ensure!(
                    matches!(
                        bound.binding.phase.as_str(),
                        "authenticate" | "authorize" | "request_headers" | "response_headers"
                    ),
                    "unsupported phase on route with variants"
                );
                if case.contains(bound.binding.id.as_str()) {
                    #[cfg(feature = "plugin-processor")]
                    if bound.binding.phase == "authenticate" {
                        self.check_variant_issuance(&branch, bound, &mut issuance)?;
                        continue;
                    }
                    // 授权与主体传出必须留在公共计划，其他条件步骤只能处理批准的普通头部。
                    ensure!(matches!(bound.binding.phase.as_str(), "request_headers" | "response_headers")
                        && bound.when.is_none() && bound.contract.principal.is_none() && !bound.contract.reject
                        && bound.grant.principal_output.is_none() && !branch.required.contains(&bound.binding.id)
                        && matches!(self.packages[&bound.artifact].manifest.runtime, Runtime::Lua { .. }),
                        "route variant cases allow only optional Lua headers without principal access");
                }
            }
            branches.insert(name.clone(), branch);
        }
        ensure!(
            covered == enabled,
            "all enabled route bindings must appear in a variant case or always"
        );
        let (first, representative) = branches.pop_first().context("no route variants")?;
        let mut plans = BTreeMap::new();
        for (name, mut branch) in branches {
            freeze_route_plan(&mut branch, route, proxy, limits)?;
            plans.insert(name, Arc::new(branch));
        }
        Ok((
            representative,
            Draft {
                selector: Step {
                    binding: selector.clone(),
                    reservations: Arc::default(),
                    inputs: Default::default(),
                    explicit_requirement: false,
                    can_require: false,
                    metrics: Stats::default(),
                },
                first,
                plans,
                record: 0,
            },
        ))
    }

    /// 业务作用：替代认证入口只能履行同一独立保护合同，选源不能改变主体的获准结构、类型和有效期。
    /// 参数说明：
    /// - `plan`：已经通过常规必需认证与授权检查的候选分支。
    /// - `bound`：分支内的唯一主体发行入口。
    /// - `expected`：其余分支共同遵守的主体发行合同串行化结果。
    ///
    /// 返回：具备必需签发资格且与其它分支等价时成功，否则阻断整个方案集合。
    #[cfg(feature = "plugin-processor")]
    fn check_variant_issuance(
        &self,
        plan: &Plan,
        bound: &super::Bound,
        expected: &mut Option<Vec<u8>>,
    ) -> Result<()> {
        let package = &self.packages[&bound.artifact];
        // 每个分支都必须由同一独立路由策略要求认证。允许切换部署的许可不能解释为允许匿名。
        ensure!(
            plan.protection
                .as_ref()
                .is_some_and(|policy| policy.requirement.authentication.is_some())
                && plan.required.contains(&bound.binding.id)
                && matches!(package.manifest.runtime, Runtime::Grpc { .. }),
            "route variant authentication requires a mandatory gRPC Processor"
        );
        let grant = bound
            .grant
            .principal
            .as_ref()
            .context("route variant principal grant missing")?;
        let proposal = package
            .manifest
            .hooks
            .iter()
            .find(|hook| hook.entry == bound.binding.entry && hook.phase == "authenticate")
            .and_then(|hook| hook.proposes.as_ref())
            .context("route variant principal proposal missing")?;
        let kinds = grant.kinds.iter().collect::<BTreeSet<_>>();
        let contract = serde_json::to_vec(&(
            &grant.issuer,
            kinds,
            grant.max_age_ms,
            &grant.data,
            proposal,
        ))?;
        // 读取依赖与节点可以各自审批，主体边界变化则需要新的路由保护合同。
        ensure!(
            expected
                .as_ref()
                .is_none_or(|existing| *existing == contract),
            "route variant authenticators require an identical principal contract"
        );
        *expected = Some(contract);
        Ok(())
    }

    /// 业务作用：在任何选择器启动之前核算候选全集，确保不同路径的组合也处在节点进程额度内。
    /// 参数说明: 无。
    /// 返回：所有 Lua 业务绑定的并集及准备槽总量合法时成功。
    pub(super) fn check_variant_capacity(&self) -> Result<()> {
        if self.route_variants.is_empty() {
            return Ok(());
        }
        let plans = self
            .catalog
            .routes
            .iter()
            .map(|record| record.plan.as_ref())
            .chain(
                self.route_variants
                    .values()
                    .flat_map(|draft| draft.plans.values().map(Arc::as_ref)),
            );
        let mut seen = BTreeSet::new();
        let mut capacity = self.route_variants.len();
        for step in plans.flat_map(|plan| &plan.steps) {
            let bound = &step.binding;
            if self
                .packages
                .get(&bound.artifact)
                .is_some_and(|p| matches!(p.manifest.runtime, Runtime::Lua { .. }))
                && seen.insert((&bound.binding.workspace, &bound.binding.id))
            {
                capacity += bound.grant.limits.max_in_flight;
            }
        }
        ensure!(capacity <= 128, "route variant Lua capacity exceeded");
        Ok(())
    }

    /// 业务作用：用同一个选中计划更新真实数据面和管理目录，随后业务执行器只读取这个结果。
    /// 参数说明：
    /// - `root`：默认入口的实际路由配置。
    /// - `proxies`：具名入口及各自的实际路由配置。
    ///
    /// 返回：全部选择器成功时更新候选。任一失败时由调用方丢弃整代，不发布部分选择。
    pub(super) fn select_variants(
        &mut self,
        root: &mut [RouteCfg],
        proxies: &mut [ProxyCfg],
    ) -> Result<()> {
        let mut pending = std::mem::take(&mut self.route_variants);
        for (proxy, routes) in std::iter::once(("default", root)).chain(
            proxies
                .iter_mut()
                .map(|proxy| (proxy.id.as_str(), proxy.routes.as_mut_slice())),
        ) {
            for route in routes {
                let Some(draft) = pending.remove(&(proxy.to_owned(), route.id.clone())) else {
                    continue;
                };
                let index = draft.record;
                let (choice, plan) = draft.select(&self.packages)?;
                let record = &mut self.catalog.routes[index];
                record
                    .variants
                    .as_mut()
                    .context("missing route variant record")?
                    .selected = Some(choice);
                // 路由和其管理坐标引用同一个发布对象，未选分支不进入执行器注册列表。
                record.plan = plan.clone();
                route.plugin_plan = Some(plan);
            }
        }
        ensure!(
            pending.is_empty(),
            "route variant missing from candidate routes"
        );
        Ok(())
    }
}

/// 业务作用：保留普通路由受管动作的槽位约束，准备前拒绝无法逐支复验的受管组合。
/// 参数说明：
/// - `plan`：已经通过常规资源关联的代表方案。
///
/// 返回：存在任何带独立资源或动作位置的运行策略时为真。
#[cfg(feature = "plugin-processor")]
pub(super) fn uses_managed_actions(plan: &Plan) -> bool {
    #[cfg(feature = "http3")]
    if plan.tunnels.is_some() {
        return true;
    }
    #[cfg(feature = "grpc-edge")]
    if plan.fanout.is_some() {
        return true;
    }
    !plan.rates.is_empty()
        || plan.circuit.is_some()
        || plan.claim.is_some()
        || plan.response_seal.is_some()
        || plan.subrequests.is_some()
        || plan.usage_settlement.is_some()
        || plan.session_revalidation.is_some()
        || plan.pre_auth.is_some()
        || plan.dependencies.is_some()
        || plan.body_work.is_some()
        || plan.delivery.is_some()
        || plan.cache_miss.is_some()
        || plan.pressure.is_some()
}
