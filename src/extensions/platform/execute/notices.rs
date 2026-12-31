//! 版本通知只在宿主确认发布后投递，独立于请求的处理许可。

use super::super::{diagnostics, lifecycle::NoticeLease, supervision::Fault, Bound, Catalog, Plan};
use super::{InputFacts, Trace};
use futures::{stream::FuturesUnordered, StreamExt};
use http::HeaderMap;
use naway_plugin::headers::LifecycleView;
use std::collections::BTreeSet;
use std::sync::{atomic::Ordering, Arc};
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
        for notice in Notice::collect(self, "activate", |bound| {
            self.generation.activation_notice(bound)
        }) {
            // 快照已发布。通知拥塞只计为跳过，不能占满代际发布或请求执行额度。
            let Some(permit) = notice.reserve() else {
                continue;
            };
            tokio::spawn(async move {
                let _permit = permit;
                notice
                    .deliver(LifecycleView::Activated {
                        generation,
                    })
                    .await;
            });
        }
    }
}

pub(in crate::extensions::platform) struct Notice {
    plan: Arc<Plan>,
    position: usize,
    lease: NoticeLease,
}

impl Notice {
    /// 业务作用: 同一版本内每个绑定只登记一次通知，不因被多个路由引用而重复执行。
    ///
    /// 参数说明:
    /// - `catalog`：需要投递通知的已发布目录。
    /// - `phase`：本次版本事件的绑定阶段。
    /// - `acquire`：只从该版本冻结许可的函数。
    ///
    /// 返回: 当前阶段仍获准的绑定和其独立通知许可。
    pub(in crate::extensions::platform) fn collect(
        catalog: &Catalog,
        phase: &str,
        acquire: impl Fn(&Bound) -> Option<NoticeLease>,
    ) -> Vec<Self> {
        let mut seen = BTreeSet::new();
        let mut notices = Vec::new();
        for record in &catalog.routes {
            for (position, step) in record.plan.steps.iter().enumerate() {
                let entry = &step.binding.binding;
                if entry.phase != phase || !seen.insert((&entry.workspace, &entry.id)) {
                    continue;
                }
                let Some(lease) = acquire(&step.binding) else {
                    step.metrics.skipped.fetch_add(1, Ordering::Relaxed);
                    continue;
                };
                notices.push(Self {
                    plan: record.plan.clone(),
                    position,
                    lease,
                });
            }
        }
        notices
    }

    /// 业务作用: 使用独立容量投递一次通知，使回调负载不会改变宿主生命周期转换。
    /// 参数说明: 无。
    /// 返回: 可用的通知名额。已耗尽时登记跳过。
    fn reserve(&self) -> Option<tokio::sync::SemaphorePermit<'static>> {
        PENDING.try_acquire().ok().or_else(|| {
            self.plan.steps[self.position]
                .metrics
                .skipped
                .fetch_add(1, Ordering::Relaxed);
            None
        })
    }

    /// 业务作用: 并行交付同一版本阶段的授权通知，在整个阶段结算后才允许后续生命周期通知。
    ///
    /// 参数说明:
    /// - `notices`：该阶段去重后的通知许可。
    /// - `view`：宿主冻结的同一阶段版本事实。
    ///
    /// 返回: 本阶段调用均已结束、取消或按容量跳过。
    pub(in crate::extensions::platform) async fn dispatch(notices: Vec<Self>, view: LifecycleView) {
        let mut pending = FuturesUnordered::new();
        for notice in notices {
            let Some(permit) = notice.reserve() else {
                continue;
            };
            pending.push(async move {
                let _permit = permit;
                notice.deliver(view).await;
            });
        }
        while pending.next().await.is_some() {}
    }

    /// 业务作用: 向准备就绪的隔离入口提供宿主版本事实，在撤权时取消通知。
    ///
    /// 参数说明:
    /// - `view`：由实际发布或退役边界产生的版本事件。
    ///
    /// 返回: 完成一次通知或记录故障，业务请求仍由按原许可运行的宿主管理。
    async fn deliver(self, view: LifecycleView) {
        let position = self.position;
        let generation = view.generation();
        let step = &self.plan.steps[position];
        let slot = &self.lease.granted;
        let input = {
            // 生成视图与授权检查处于同一个同步边界，等待 Lua 的过程中允许独立撤权。
            let Ok(_gate) = self.lease.validate() else {
                step.metrics.denied.fetch_add(1, Ordering::Relaxed);
                return;
            };
            step.encode(
                None,
                &HeaderMap::new(),
                &[],
                InputFacts {
                    lifecycle: Some(view),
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
        let Ok(_gate) = self.lease.validate() else {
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
}
