//! 封存聚合窗口后只允许对下一窗口的新增路由工作施加限制。

use super::{
    super::{lifecycle::Granted, model, Bound, Catalog, Plan},
    host_builtin,
};
use crate::{config::model::RouteCfg, control::ownership::OwnershipCatalog};
use anyhow::{ensure, Context, Result};
use arc_swap::ArcSwapOption;
use http::Method;
use naway_builtin_boundary_policy::PRESSURE;
use naway_plugin::{
    digest, identifier,
    pressure_policy::{Action, Sample},
};
use std::{
    collections::BTreeMap,
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc,
    },
    time::Duration,
};
use tokio::time::{Instant, MissedTickBehavior};

pub(in crate::extensions::platform) struct Rules(BTreeMap<(String, String), model::PressurePolicy>);

pub(in crate::extensions::platform) struct Operation {
    position: usize,
    threshold: u64,
    window_ms: u64,
    running: AtomicBool,
    observed: AtomicU64,
    advice: ArcSwapOption<Advice>,
}

struct Advice {
    until_ms: u64,
    granted: Granted,
}

impl Rules {
    /// 业务作用: 准备每个隔离路由的压力窗口和独立门槛。
    ///
    /// 参数说明:
    /// - `spec`：受控压力策略的配置目录。
    ///
    /// 返回: 所有窗口、门槛和绑定范围有界且唯一时构造索引。
    pub(in crate::extensions::platform) fn new(spec: &model::Extensions) -> Result<Self> {
        ensure!(
            spec.pressure_policies.len() <= 128,
            "too many pressure policies"
        );
        let mut rules = BTreeMap::new();
        for rule in &spec.pressure_policies {
            for id in [&rule.id, &rule.proxy, &rule.route, &rule.binding] {
                identifier(id)?;
            }
            ensure!(
                (100..=60_000).contains(&rule.window_ms)
                    && (1..=1_000_000).contains(&rule.threshold)
                    && rules
                        .insert((rule.workspace.clone(), rule.binding.clone()), rule.clone())
                        .is_none(),
                "invalid pressure window or binding"
            );
        }
        Ok(Self(rules))
    }

    /// 业务作用: 为后台窗口赋予固定路由的本地策略权限，禁止在请求线程中调用外部运行器。
    ///
    /// 参数说明:
    /// - `binding`：部署方批准的后台操作。
    /// - `catalog`：本代撤权目录。
    /// - `ownership`：路由实际归属的权威。
    ///
    /// 返回: 后台操作仅能收紧指定入口时签发独立绑定。
    pub(in crate::extensions::platform) fn builtin(
        &self,
        binding: &model::Binding,
        catalog: &Catalog,
        ownership: &OwnershipCatalog,
    ) -> Result<Bound> {
        let rule = self
            .0
            .get(&(binding.workspace.clone(), binding.id.clone()))
            .context("pressure policy missing")?;
        host_builtin::Contract {
            id: PRESSURE.id,
            api: PRESSURE.api,
            entry: PRESSURE.entry,
            implementation: PRESSURE.implementation,
            proxy: &rule.proxy,
            route: &rule.route,
            methods: &["GET".to_owned()],
            max_in_flight: 1,
        }
        .issue(binding, rule, catalog, ownership)
    }

    /// 业务作用: 将本路由的新增请求观测与允许暂停的资源范围锁定到同一个活动代。
    ///
    /// 参数说明:
    /// - `route`：实际请求使用的路由定义。
    /// - `requirement`：独立批准的保护要求。
    /// - `plan`：准备进入活动代的阶段计划。
    ///
    /// 返回: 唯一普通入口准备成功，歧义路由和隐藏协议路径拒绝发布。
    pub(in crate::extensions::platform) fn link(
        &mut self,
        route: &RouteCfg,
        requirement: Option<&model::RouteRequirement>,
        plan: &mut Plan,
    ) -> Result<()> {
        let expected = requirement.and_then(|rule| rule.pressure_policy.as_deref());
        let mut steps = plan
            .steps
            .iter()
            .enumerate()
            .filter(|(_, step)| step.binding.binding.phase == "pressure_policy");
        let Some((position, step)) = steps.next() else {
            ensure!(expected.is_none(), "required pressure policy missing");
            return Ok(());
        };
        let binding = &step.binding.binding;
        let rule = self
            .0
            .remove(&(binding.workspace.clone(), binding.id.clone()))
            .context("pressure policy not independently approved")?;
        let resource = requirement
            .and_then(|rule| rule.resource.as_ref())
            .context("pressure resource missing")?;
        let path = route
            .predicates
            .iter()
            .find_map(|item| item.strip_prefix("PathExact="))
            .context("pressure policy requires an exact path")?;
        let uri: http::Uri = route.uri.parse()?;
        super::policy::direct_route(route)?;
        ensure!(
            binding.builtin.is_some()
                && expected == Some(rule.id.as_str())
                && steps.next().is_none()
                && resource.proxy == rule.proxy
                && resource.path_prefix == path
                && resource.methods == ["GET"]
                && route.predicates.len() == 2
                && route.predicates.iter().any(|item| item == "Method=GET")
                && super::policy::literal(path)
                && matches!(uri.scheme_str(), Some("http" | "https"))
                && uri
                    .authority()
                    .is_some_and(|authority| !authority.as_str().contains('@'))
                && !route.uri.contains(['$', '{', '}'])
                && route.entry_group.is_none()
                && route.early_data.is_none(),
            "pressure policy requires an exact local ordinary HTTP route"
        );
        plan.digest = digest(&serde_json::to_vec(&(&plan.digest, &rule, &route.uri))?);
        plan.pressure = Some(Operation {
            position,
            threshold: rule.threshold,
            window_ms: rule.window_ms,
            running: AtomicBool::new(false),
            observed: AtomicU64::new(0),
            advice: ArcSwapOption::empty(),
        });
        Ok(())
    }

    /// 业务作用: 防止未接入活动数据面的压力规则被运维误认为已生效。
    ///
    /// 参数说明: 无。
    ///
    /// 返回: 所有策略绑定成功时通过。
    pub(in crate::extensions::platform) fn finish(&self) -> Result<()> {
        ensure!(self.0.is_empty(), "pressure policy not attached");
        Ok(())
    }
}

impl Operation {
    /// 业务作用: 封存一次实际观察窗口并复核原代权限后发布下一窗口建议。
    ///
    /// 参数说明:
    /// - `plan`：与观察计数同代的路由计划。
    /// - `lateness`：封存动作相对于原采样窗口边界的迟到量。
    ///
    /// 返回: 活动代持续采样。失权或迟到时清空建议，退役时结束窗口任务。
    fn close_window(&self, plan: &Arc<Plan>, lateness: Duration) -> bool {
        if !plan.generation.accepts_advice() {
            self.advice.store(None);
            return false;
        }
        let observed = self.observed.swap(0, Ordering::AcqRel);
        let step = &plan.steps[self.position];
        let period = Duration::from_millis(self.window_ms);
        if lateness > period / 2 {
            // 迟到的聚合可能横跨两个采样窗口，清空建议以免限制一个未获批准的时段。
            self.advice.store(None);
            step.metrics.skipped.fetch_add(1, Ordering::Relaxed);
            return true;
        }
        let leased = plan
            .generation
            .acquire_for(plan, &Method::GET, Some("pressure_policy"));
        if let Ok(lease) = leased {
            let mut used = vec![false; plan.steps.len()];
            used[self.position] = true;
            if let (Ok(_gate), Some(granted)) = (
                lease.validate_active(&used),
                lease.slots[self.position].as_ref(),
            ) {
                self.publish(step, granted, observed, period - lateness);
                return true;
            }
        }
        // 后台建议失权不替代请求原有门禁。清除旧建议，后续窗口可按当前权威重新采样。
        self.advice.store(None);
        step.metrics.skipped.fetch_add(1, Ordering::Relaxed);
        true
    }

    /// 业务作用: 在原后台权限仍有效时提交下一窗口的本地收紧建议。
    ///
    /// 参数说明:
    /// - `step`：封存窗口的当前管理计数。
    /// - `granted`：当前工作区可持续撤回的建议权限。
    /// - `observed`：原窗口内收到的路由请求量。
    /// - `remaining`：按固定采样时钟计算的下一窗口剩余时间。
    ///
    /// 返回: 按提供的权限与绝对期限更新或清除建议。
    fn publish(
        &self,
        step: &super::super::Step,
        granted: &Granted,
        observed: u64,
        remaining: Duration,
    ) {
        step.metrics.calls.fetch_add(1, Ordering::Relaxed);
        // 在原代权限复核后只写下一窗口的建议。基础限额、手工封禁和其它路由不受此建议影响。
        let advice = match (PRESSURE.decide)(Sample {
            observed,
            threshold: self.threshold,
        }) {
            Action::PauseNew => Some(Arc::new(Advice {
                until_ms: crate::upstream::load::monotonic_ms()
                    .saturating_add(remaining.as_millis() as u64),
                granted: granted.clone(),
            })),
            Action::Preserve => None,
        };
        self.advice.store(advice);
        step.metrics.continued.fetch_add(1, Ordering::Relaxed);
    }
}

/// 业务作用: 记录当前路由的真实请求压力，并读取上一窗口已发布的有限建议。
///
/// 参数说明:
/// - `plan`：命中路由的当前活动计划。
///
/// 返回: 已批准的暂停建议尚未过期且仍属于本活动期时限制新输入。
pub(crate) fn pauses_new(plan: &Arc<Plan>) -> bool {
    let Some(op) = &plan.pressure else {
        return false;
    };
    let _ = op
        .observed
        .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |observed| {
            Some(observed.saturating_add(1))
        });
    if !op.running.swap(true, Ordering::AcqRel) {
        let scope = Arc::downgrade(plan);
        let period = Duration::from_millis(op.window_ms);
        // 任务只持有弱引用。请求退出和代际退役无需等待后台线程释放计划。
        tokio::spawn(async move {
            let mut ticks = tokio::time::interval_at(Instant::now() + period, period);
            ticks.set_missed_tick_behavior(MissedTickBehavior::Skip);
            loop {
                let scheduled = ticks.tick().await;
                let Some(plan) = scope.upgrade() else {
                    break;
                };
                let Some(op) = &plan.pressure else {
                    break;
                };
                if !op.close_window(&plan, scheduled.elapsed()) {
                    break;
                }
            }
        });
    }
    op.advice.load().as_ref().is_some_and(|advice| {
        advice.until_ms > crate::upstream::load::monotonic_ms()
            && plan.generation.accepts_advice()
            && advice.granted.valid()
    })
}
