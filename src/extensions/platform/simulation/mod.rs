//! 合成样本使用冻结计划和独立进程。业务池、流量计数及真实上游不进入试跑执行路径。

mod execute;
#[cfg(any(feature = "lua-scripts", all(unix, feature = "wasm-plugins")))]
mod local;
mod sample;

use super::{Catalog, Plan};
use anyhow::{ensure, Context, Result};
pub(crate) use sample::Suite;
use serde_json::{json, Value};
use std::sync::Arc;
use std::time::Instant;
use tokio_util::sync::CancellationToken;

/// 每一侧计划独立持有本组样本的临时额度，任务退出时一并释放。
#[derive(Default)]
pub(crate) struct Ledger {
    #[cfg(feature = "plugin-processor")]
    entries: std::collections::BTreeMap<(String, String, u64), u64>,
}

pub(crate) struct Trial {
    plan: Arc<Plan>,
    eligible: Vec<bool>,
    paths: Vec<Option<String>>,
    #[cfg(any(feature = "lua-scripts", all(unix, feature = "wasm-plugins")))]
    sources: Vec<Option<super::worker::Source>>,
    pub(crate) manifest: Value,
}

pub(crate) struct Control {
    pub(crate) cancel: CancellationToken,
    pub(crate) deadline: Instant,
    pub(crate) current: Box<dyn Fn() -> bool + Send + Sync>,
}

impl Control {
    /// 业务作用：每次派发和结果提交前检查任务租期、显式取消和原授权代。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：许可还有效时成功，失效时返回不含样本内容的终止原因。
    pub(crate) fn check(&self) -> Result<(), &'static str> {
        if self.cancel.is_cancelled() {
            return Err("cancelled");
        }
        if Instant::now() >= self.deadline {
            return Err("deadline");
        }
        // 换代或撤权后旧输入不能沿用先前的授权。
        if !(self.current)() {
            return Err("authority_changed");
        }
        Ok(())
    }

    /// 业务作用：在入口未返回期间及时停止已失去许可的等待，不依赖下一条样本触发检查。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：需要终止执行的稳定原因，回收进程仍由调用者确认。
    #[cfg(any(feature = "lua-scripts", all(unix, feature = "wasm-plugins")))]
    async fn stopped(&self) -> &'static str {
        loop {
            if let Err(reason) = self.check() {
                return reason;
            }
            tokio::select! {
                _ = self.cancel.cancelled() => return "cancelled",
                _ = tokio::time::sleep(std::time::Duration::from_millis(25)) => {}
            }
        }
    }
}

impl Catalog {
    /// 业务作用：用完整路由坐标和精确计划摘要冻结试跑范围，禁止任务运行时换用新制品。
    ///
    /// 参数说明:
    /// - `workspace`：已获得访问授权的工作区。
    /// - `proxy`：目标代理。
    /// - `route`：目标路由。
    /// - `digest`：发起人查看的计划摘要。
    /// - `suite`：锁定的样本和可选的单绑定选择。
    ///
    /// 返回：可用于独立执行的计划和来源说明，路由不匹配、许可失效或选择无效时拒绝。
    pub(crate) fn trial(
        &self,
        workspace: &str,
        proxy: &str,
        route: &str,
        digest: &str,
        suite: &Suite,
    ) -> Result<Trial> {
        let record = self
            .routes
            .iter()
            .find(|item| item.workspace == workspace && item.proxy == proxy && item.route == route);
        let plan = record
            .map(|record| record.plan.clone())
            .or_else(|| {
                let key = (workspace.into(), proxy.into(), route.into());
                self.unbound
                    .get(&key)
                    .map(|digest| Arc::new(Plan::empty(self.generation.clone(), digest.clone())))
            })
            .context("route missing")?;
        ensure!(plan.digest == digest, "plan changed");
        #[cfg(feature = "plugin-processor")]
        ensure!(
            plan.rates.is_empty(),
            "rate_limit requires an isolated rate simulation"
        );
        if let Some(reason) = self.candidate_denial(proxy, route, record) {
            anyhow::bail!(reason);
        }
        ensure!(
            !plan
                .steps
                .iter()
                .any(|s| s.binding.contract.event.is_some()),
            "live event required"
        );
        for sample in &suite.samples {
            ensure!(
                if plan.udp() {
                    sample.method == "UDP" && suite.binding.is_none() && sample.upstream.is_empty()
                } else {
                    sample.udp.is_none()
                },
                "UDP samples require a listener plan and complete session"
            );
            if let Some(edge) = &sample.edge {
                // 不允许用其它动作、方法或未绑定的消费者替代本次要观察的裁决。
                ensure!(
                    plan.steps.iter().any(|step| {
                        step.binding.binding.phase == edge.phase
                            && step.binding.methods.contains(&sample.method)
                            && suite
                                .binding
                                .as_ref()
                                .is_none_or(|id| *id == step.binding.binding.id)
                    }),
                    "Edge sample requires matching route action and method"
                );
            }
        }
        ensure!(
            plan.sse() || suite.samples.iter().all(|sample| sample.sse.is_none()),
            "event sample requires an SSE plan"
        );
        ensure!(
            plan.websocket()
                || suite
                    .samples
                    .iter()
                    .all(|sample| sample.websocket.is_none()),
            "WebSocket sample requires a WebSocket plan"
        );
        ensure!(
            plan.grpc() || suite.samples.iter().all(|sample| sample.grpc.is_none()),
            "RPC sample requires an RPC plan"
        );
        if let Some(id) = &suite.binding {
            let step = plan
                .steps
                .iter()
                .find(|step| step.binding.binding.id == *id)
                .context("entry missing")?;
            ensure!(
                suite.samples.iter().all(|sample| sample
                    .inputs
                    .keys()
                    .all(|name| step.inputs.contains_key(name))),
                "unexpected entry input"
            );
        }
        // 路径明确不匹配的绑定不参与试跑。响应状态尚未知时保留所有潜在发送约束。
        let paths = suite
            .samples
            .iter()
            .map(|sample| plan.sample_path(sample.request_path.as_deref()))
            .collect::<Result<Vec<_>>>()?;
        let mut eligible = plan
            .steps
            .iter()
            .map(|step| {
                suite.samples.iter().zip(&paths).any(|(sample, path)| {
                    !matches!(
                        step.binding.select(&sample.method, path.as_deref(), None),
                        super::Selection::MethodMismatch | super::Selection::PathMismatch
                    )
                })
            })
            .collect::<Vec<_>>();
        for (step, needed) in plan.steps.iter().zip(&mut eligible) {
            if *needed && step.binding.blocked() {
                ensure!(
                    matches!(
                        step.binding.binding.phase.as_str(),
                        "request_headers" | "response_headers"
                    ),
                    "grant unavailable"
                );
                // 已失权的头部步骤只交付拒绝证据，不能再取得脚本。
                *needed = false;
            }
        }
        let steps = (0..plan.steps.len())
            .map(|position| self.explain_step(&plan, position, true, "pending"))
            .collect::<Vec<_>>();
        let manifest = json!({
            "workspace":workspace,"proxy":proxy,"route":route,"plan_sha256":digest,
            "steps":steps,"references":plan.references,
        });
        ensure!(
            serde_json::to_vec(&manifest)?.len() <= 128 * 1024,
            "plan description exceeds budget"
        );
        Ok(Trial {
            paths,
            #[cfg(any(feature = "lua-scripts", all(unix, feature = "wasm-plugins")))]
            sources: plan
                .steps
                .iter()
                .zip(&eligible)
                .map(|(step, needed)| {
                    if *needed {
                        self.trial_sources.get(&step.binding.worker_key()).cloned()
                    } else {
                        None
                    }
                })
                .collect(),
            eligible,
            plan,
            manifest,
        })
    }
}

impl Trial {
    /// 业务作用：试算进程与正式池分离，但不允许忽略任一选中入口的停用或期限信号。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：所有参与执行的授权仍有效时为真。
    pub(crate) fn available(&self) -> bool {
        self.plan
            .steps
            .iter()
            .zip(&self.eligible)
            .all(|(step, eligible)| !eligible || !step.binding.blocked())
    }
}

impl Catalog {
    /// 业务作用：让发起人选择此次预检真正改变的路由，随后用精确摘要锁定同一候选。
    ///
    /// 参数说明:
    /// - `active`：静态预检对应的活动目录。
    /// - `workspace`：本次草稿允许访问的工作区。
    ///
    /// 返回：同一工作区有变化的计划坐标和前后摘要，不交付其他工作区或配置原文。
    pub(crate) fn trial_plans(&self, active: &Self, workspace: &str) -> Vec<Value> {
        let previous = active.trial_index(workspace);
        self.trial_index(workspace)
            .into_iter()
            .filter_map(|((proxy, route), digest)| {
                let before = previous.get(&(proxy, route))?;
                (*before != digest).then(|| {
                    json!({
                        "proxy":proxy,"route":route,"baseline":before,"candidate":digest,
                    })
                })
            })
            .collect()
    }

    /// 业务作用：按路由合并在用计划与零引用摘要，使首次挂载和最后一次解绑可参与比较。
    ///
    /// 参数说明:
    /// - `workspace`：当前授权的工作区。
    ///
    /// 返回：同一工作区内，以代理和路由为键的稳定摘要索引。
    fn trial_index(&self, workspace: &str) -> std::collections::BTreeMap<(&str, &str), &str> {
        let mut index: std::collections::BTreeMap<_, _> = self
            .routes
            .iter()
            .filter(|route| route.workspace == workspace)
            .map(|route| {
                (
                    (route.proxy.as_str(), route.route.as_str()),
                    route.plan.digest.as_str(),
                )
            })
            .collect();
        for ((owner, proxy, route), digest) in &self.unbound {
            if owner == workspace {
                index.insert((proxy, route), digest);
            }
        }
        index
    }
}
