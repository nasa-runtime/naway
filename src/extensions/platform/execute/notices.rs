//! 版本通知只在宿主确认发布后投递，独立于请求的处理许可。

use super::super::{diagnostics, supervision::Fault, Catalog};
use super::{InputFacts, Lease, Trace};
use http::HeaderMap;
use naway_plugin::headers::LifecycleView;
use std::collections::BTreeSet;
use std::sync::atomic::Ordering;
use std::time::Duration;
use tokio::sync::Semaphore;

static PENDING: Semaphore = Semaphore::const_new(64);

impl Catalog {
    /// 业务作用: 当前快照成为可接流版本后，为每个获准绑定安排一次独立通知。
    ///
    /// 参数说明:
    /// - `generation`：宿主实际开放的快照编号。
    ///
    /// 返回: 成功登记的回调在独立容量内执行，不等待通知结束才开放网关。
    pub(crate) fn notify_activation(&self, generation: u64) {
        if !self.traffic_ready() || self.activated.swap(true, Ordering::AcqRel) {
            return;
        }
        let mut seen = BTreeSet::new();
        for record in &self.routes {
            for (position, step) in record.plan.steps.iter().enumerate() {
                let entry = &step.binding.binding;
                if entry.phase != "activate" || !seen.insert((&entry.workspace, &entry.id)) {
                    continue;
                }
                // 快照已发布。通知拥塞只计为跳过，不能占满代际发布或请求执行额度。
                let Ok(permit) = PENDING.try_acquire() else {
                    step.metrics.skipped.fetch_add(1, Ordering::Relaxed);
                    continue;
                };
                let Ok(lease) = self.generation.acquire_activation(&record.plan) else {
                    step.metrics.skipped.fetch_add(1, Ordering::Relaxed);
                    continue;
                };
                tokio::spawn(async move {
                    let _permit = permit;
                    deliver(lease, position, generation).await;
                });
            }
        }
    }
}

/// 业务作用: 向准备就绪的隔离入口提供已开放的版本号，在撤权时取消通知。
///
/// 参数说明:
/// - `lease`：本次版本通知使用的独立授权。
/// - `position`：该绑定在已发布计划中的位置。
/// - `generation`：已获宿主许可的实际快照编号。
///
/// 返回: 完成或记录本次通知的故障，版本开放决定由宿主管理。
async fn deliver(lease: Lease, position: usize, generation: u64) {
    let step = &lease.plan.steps[position];
    let Some(slot) = &lease.slots[position] else {
        step.metrics.skipped.fetch_add(1, Ordering::Relaxed);
        return;
    };
    let mut used = vec![false; lease.slots.len()];
    used[position] = true;
    let input = {
        // 生成视图与授权检查处于同一个同步边界，等待 Lua 的过程中允许独立撤权。
        let Ok(_gate) = lease.validate(&used) else {
            step.metrics.denied.fetch_add(1, Ordering::Relaxed);
            return;
        };
        step.encode(
            None,
            &HeaderMap::new(),
            &[],
            InputFacts {
                lifecycle: Some(LifecycleView::Activated {
                    generation,
                }),
                ..InputFacts::default()
            },
        )
    };
    let Ok(input) = input else {
        step.metrics.errors.fetch_add(1, Ordering::Relaxed);
        return;
    };
    step.metrics.calls.fetch_add(1, Ordering::Relaxed);
    let trace = Trace::default();
    let event = trace.span("binding", Some(position), None);
    let result = tokio::select! {
        biased;
        _ = slot.revoked() => {
            step.metrics.denied.fetch_add(1, Ordering::Relaxed);
            return;
        }
        result = tokio::time::timeout(
            Duration::from_millis(step.binding.binding.timeout_ms),
            step.invoke(slot, &input, &event),
        ) => result.unwrap_or(Err(Fault::Timeout)),
    };
    // 通知执行结束后仍要重验版本观察授权，旧代的诊断不能穿过应急撤权。
    let Ok(_gate) = lease.validate(&used) else {
        step.metrics.denied.fetch_add(1, Ordering::Relaxed);
        return;
    };
    let request = format!("generation-{generation}");
    let context = diagnostics::Context {
        request: &request,
        generation,
        position,
        attempt: None,
    };
    match result {
        Ok(reply) => {
            step.diagnostics(&reply, context);
            step.metrics.continued.fetch_add(1, Ordering::Relaxed);
        }
        Err(fault) => {
            step.metrics.errors.fetch_add(1, Ordering::Relaxed);
            step.metrics.faults.record(fault);
            step.runtime(fault, context);
        }
    }
}
