//! 带外订阅只投影唯一上游目录，不自行发现地址或创建第二份实例表。

use super::{subscription, LoadFeedbackPolicy};
use crate::upstream::{
    dynamic::BindingIdentity, UpstreamDirectory, UpstreamInstance, UpstreamInstances,
};
use std::sync::Arc;

/// 已获准订阅的具名来源及其当前发布身份。
#[derive(Clone)]
struct Source {
    alias: Arc<str>,
    binding: BindingIdentity,
}

#[derive(Clone)]
pub(crate) struct Target {
    pub service: Arc<str>,
    pub instance: Arc<UpstreamInstance>,
    pub policy: LoadFeedbackPolicy,
    source: Option<Source>,
}

impl Target {
    /// 业务作用：用服务、来源反馈身份和入场代际标识订阅，防止同地址重建复用旧任务。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：只复制共享字符串引用的控制面键，不进入业务请求热路径。
    pub(crate) fn key(&self) -> (Arc<str>, Arc<str>, u64) {
        (
            self.service.clone(),
            self.instance.feedback_key.clone(),
            self.instance.feedback_generation,
        )
    }
}

impl UpstreamDirectory {
    /// 业务作用：按各来源仍有效的目录事实生成有界带外订阅，不借另一来源的同名节点继续订阅。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：最多固定数量的共享实例引用；总体超限则拒绝整批反馈，业务调度仍回落基础算法。
    pub(crate) fn orca_targets(&self) -> anyhow::Result<Vec<Target>> {
        let mut targets = Vec::new();
        for (service, snapshot) in &self.services {
            let Some(subscription) = &snapshot.load_feedback.out_of_band else {
                continue;
            };
            let mut append = |instances: UpstreamInstances<'_>, source: Option<Source>| {
                for instance in instances
                    .as_slice()
                    .iter()
                    .filter(|instance| instance.is_selectable())
                {
                    // 所有来源共用进程预算，超量不能只保留部分反馈并扭曲调度样本覆盖率。
                    anyhow::ensure!(
                        targets.len() < subscription::MAX_SUBSCRIPTIONS,
                        "ORCA subscription capacity exceeded"
                    );
                    subscription.validate_transport(
                        instance.protocol,
                        instance.uri.starts_with("http://"),
                        false,
                    )?;
                    targets.push(Target {
                        service: Arc::from(service.as_str()),
                        instance: instance.clone(),
                        policy: snapshot.load_feedback.clone(),
                        source: source.clone(),
                    });
                }
                Ok::<(), anyhow::Error>(())
            };
            if let Some(sources) = &snapshot.managed_sources {
                for candidate in &sources.candidates {
                    let identity = Source {
                        alias: Arc::from(candidate.alias.as_str()),
                        binding: candidate.binding,
                    };
                    append(
                        self.selection_instances(service, snapshot, Some(&candidate.alias)),
                        Some(identity),
                    )?;
                }
            } else {
                append(self.instances_for(service, snapshot), None)?;
            }
        }
        Ok(targets)
    }

    /// 业务作用：写入报告前复验原来源、实例和传输身份，跨源迟到反馈不能重新取得调度影响。
    ///
    /// 参数说明：
    /// - `target`：订阅启动时固定的目录投影。
    ///
    /// 返回：身份、入场代际、策略及可用性仍一致时为 true，不修改健康或发现状态。
    pub(crate) fn orca_target_current(&self, target: &Target) -> bool {
        let Some(service) = self.services.get(target.service.as_ref()) else {
            return false;
        };
        if service.load_feedback.out_of_band != target.policy.out_of_band {
            return false;
        }
        let alias = if let Some(source) = &target.source {
            // 更换别名映射或来源证据失效时必须撤销旧订阅，即使新旧服务登记了同一地址。
            let Some(active) = service.registry_source(Some(&source.alias)) else {
                return false;
            };
            if active.binding != source.binding {
                return false;
            }
            Some(source.alias.as_ref())
        } else if service.managed_sources.is_none() {
            None
        } else {
            return false;
        };
        self.selection_instances(&target.service, service, alias)
            .as_slice()
            .iter()
            .any(|instance| {
                instance.is_selectable()
                    && instance.feedback_key == target.instance.feedback_key
                    && instance.feedback_generation == target.instance.feedback_generation
                    && instance.protocol == target.instance.protocol
                    && instance
                        .tls_profile
                        .as_ref()
                        .is_none_or(|profile| profile.allows_new_requests())
            })
    }
}
