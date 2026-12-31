//! 在每个变更入口上独立核对新旧样本，禁止用高流量路由掩盖未被实际调用的入口。

use super::Error;
use crate::{
    admin::plugins::change::Proof,
    control::ownership::config::PluginRollout,
    extensions::platform::{Directory, Samples},
};
use std::collections::BTreeMap;

type Key = (String, String, String);

pub(super) struct Reading {
    target: u16,
    applied: bool,
    key: Key,
    recent: Samples,
    free_percent: u64,
    quota: Option<(String, Samples)>,
}

/// 业务作用：从完整且已认证的节点视图提取受本次变更影响的执行入口，同时验证只安装与停用结果。
///
/// 参数说明:
/// - `directory`：原工作区在本次签名读取中返回的完整清单。
/// - `proof`：该节点获批的差异和计划。
/// - `target`：原节点在父审批中的固定位置。
/// - `applied`：该节点属于已放行组时为真。
///
/// 返回：只保留用于比较的有限指标，安装锁不符、停用后仍调用或启用后没有准备则拒绝放行。
pub(super) fn capture(
    directory: &Directory,
    proof: &Proof,
    target: u16,
    applied: bool,
) -> Result<Vec<Reading>, Error> {
    let blocked = |reason| Error::Rollout(reason, Some(target));
    if !proof.matches_installations(directory, applied) {
        return Err(blocked("installation_lock_differs"));
    }
    let mut readings = Vec::new();
    for instance in &directory.installations {
        for link in &instance.routes {
            if !proof.affects(&instance.id, &link.binding, &link.proxy, &link.route) {
                continue;
            }
            // 只有确实未启用且没有执行过业务的引用可以免除样本要求。
            if !link.enabled {
                if link.calls != 0 || link.prepared || link.observation.is_some() {
                    return Err(blocked("disabled_binding_called"));
                }
                continue;
            }
            let view = link
                .observation
                .as_ref()
                .filter(|_| link.prepared && !link.revoked)
                .ok_or(blocked("binding_not_ready"))?;
            let free = view.limit.saturating_sub(view.in_flight);
            let free_percent = ((free as u128) * 100 / view.limit as u128) as u64;
            readings.push(Reading {
                target,
                applied,
                key: (link.proxy.clone(), link.route.clone(), link.binding.clone()),
                recent: view.recent,
                free_percent,
                quota: view.quota.clone(),
            });
        }
    }
    Ok(readings)
}

/// 业务作用：把观测比率向上取整至百万分之一，避免低频失败在整数换算时消失。
///
/// 参数说明:
/// - `part`：已确认属于此类的业务结果数。
/// - `all`：已经复核非零的总样本数。
///
/// 返回：不低估失败概率的整数比例。
fn ppm(part: u64, all: u64) -> u64 {
    (u128::from(part) * 1_000_000).div_ceil(u128::from(all)) as u64
}

impl Reading {
    /// 业务作用：分别执行绝对业务门槛和额度结果检查，不把健康心跳升格为业务成功。
    ///
    /// 参数说明:
    /// - `policy`：本提案固定的工作区策略。
    ///
    /// 返回：完整窗口、样本量、错误率、耗时、并发余量和额度判定均满足时通过，否则指出目标和首项阻断。
    fn check(&self, policy: PluginRollout) -> Result<(), Error> {
        let metric = |reason, observed, limit| Error::Threshold {
            target: self.target,
            reason,
            observed,
            limit,
        };
        let row = self.recent;
        if row.window_seconds != policy.window_seconds || !row.full_window {
            return Err(Error::Rollout(
                "observation_window_incomplete",
                Some(self.target),
            ));
        }
        let minimum = u64::from(policy.min_samples);
        if row.completed < minimum {
            return Err(metric("insufficient_samples", row.completed, minimum));
        }
        let errors = ppm(row.errors, row.completed);
        if errors > u64::from(policy.max_error_ppm) {
            return Err(metric("error_ppm", errors, policy.max_error_ppm.into()));
        }
        let latency = row.p99_upper_us.ok_or(Error::Unavailable)?;
        if latency > policy.max_p99_us {
            return Err(metric("p99_us", latency.into(), policy.max_p99_us.into()));
        }
        if self.free_percent < u64::from(policy.min_spare_percent) {
            return Err(metric(
                "spare_percent",
                self.free_percent,
                policy.min_spare_percent.into(),
            ));
        }
        if let Some((_, quota)) = &self.quota {
            // 额度决定有独立于插件返回的结果，任何未确认扣减都不能通过扩大统计分母稀释。
            if !quota.full_window
                || quota.window_seconds != policy.window_seconds
                || quota.completed < minimum
            {
                return Err(metric(
                    "insufficient_quota_samples",
                    quota.completed,
                    minimum,
                ));
            }
            if quota.errors != 0 {
                return Err(metric("unknown_quota_outcomes", quota.errors, 0));
            }
        }
        Ok(())
    }

    /// 业务作用：与未升级节点的同一路由、同一入口逐一对照，首次启用时仍执行绝对门槛。
    ///
    /// 参数说明:
    /// - `previous`：未升级且同一入口已启用的基准节点。
    /// - `policy`：获批时冻结的差值上限。
    ///
    /// 返回：额度身份相同、拒绝率和 P99 增幅未超标时成功，否则拒绝本次推进。
    fn compare(&self, previous: &Self, policy: PluginRollout) -> Result<(), Error> {
        let bound = |reason, observed, limit: u32| {
            if observed > u64::from(limit) {
                return Err(Error::Threshold {
                    target: self.target,
                    reason,
                    observed,
                    limit: limit.into(),
                });
            }
            Ok(())
        };
        let growth = |current: Samples, old: Samples| {
            ppm(current.denied, current.completed).saturating_sub(ppm(old.denied, old.completed))
        };
        bound(
            "denial_increase_ppm",
            growth(self.recent, previous.recent),
            policy.max_denial_increase_ppm,
        )?;
        let latency = self.recent.p99_upper_us.ok_or(Error::Unavailable)?;
        let prior = previous.recent.p99_upper_us.ok_or(Error::Unavailable)?;
        bound(
            "p99_increase_us",
            latency.saturating_sub(prior).into(),
            policy.max_p99_increase_us,
        )?;
        match (&self.quota, &previous.quota) {
            (Some((key, now)), Some((prior, old))) if key == prior => bound(
                "quota_denial_increase_ppm",
                growth(*now, *old),
                policy.max_denial_increase_ppm,
            ),
            (None, None) => Ok(()),
            _ => Err(Error::Rollout("quota_identity_changed", Some(self.target))),
        }
    }
}

/// 业务作用：先核对各个已启用入口，再按固定身份寻找对应基准，任何一台不满足即阻止后续整批。
///
/// 参数说明:
/// - `readings`：按原审批位置汇集的节点事实。
/// - `policy`：提案绑定的工作区业务条件。
///
/// 返回：全部已放行入口及对应基准符合门槛时通过。仅安装或停用不强求额外流量。
pub(super) fn evaluate(readings: &[Reading], policy: PluginRollout) -> Result<(), Error> {
    let mut groups = BTreeMap::new();
    for row in readings.iter().filter(|row| !row.applied) {
        groups.entry(&row.key).or_insert_with(Vec::new).push(row);
    }
    for row in readings.iter().filter(|row| row.applied) {
        row.check(policy)?;
        if let Some(baseline) = groups.get(&row.key) {
            for prior in baseline {
                prior.check(policy)?;
                row.compare(prior, policy)?;
            }
        }
    }
    Ok(())
}
