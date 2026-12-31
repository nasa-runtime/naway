//! 用业务租约确认旧代排空，观察任务不能加入所等待的租约集合。

use super::{Catalog, Registry};
use crate::extensions::platform::execute::notices::Notice;
use naway_plugin::headers::LifecycleView;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use tokio::sync::{Notify, Semaphore, SemaphorePermit};

static RETIRING: Semaphore = Semaphore::const_new(16);

#[derive(Default)]
pub(super) struct Counter {
    live: AtomicUsize,
    drained: Notify,
}

impl Counter {
    /// 业务作用: 在代登记表的准入读门内记录一项使用执行器的业务租约。
    /// 参数说明: 无。
    /// 返回: 计数增加一次，退役通知据此等待真实在途请求。
    pub(super) fn enter(&self) {
        self.live.fetch_add(1, Ordering::AcqRel);
    }

    /// 业务作用: 归还一项已经释放执行器的租约，并唤醒等待最后一次归还的通知任务。
    /// 参数说明: 无。
    /// 返回: 当本次释放使数量归零时登记唤醒。
    pub(super) fn leave(&self) {
        if self.live.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.drained.notify_one();
        }
    }

    /// 业务作用: 等待已经封闭的代归还所有请求租约。
    /// 参数说明: 无。
    /// 返回: 确认没有任何业务仍持有本代的执行器。
    async fn wait(&self) {
        while self.live.load(Ordering::Acquire) != 0 {
            self.drained.notified().await;
        }
    }
}

pub(super) struct Batch {
    capacity: SemaphorePermit<'static>,
    counter: Arc<Counter>,
    generation: u64,
    pending: usize,
    drain: Vec<Notice>,
    dispose: Vec<Notice>,
}

impl Batch {
    /// 业务作用: 在旧代关闭新租约的同一同步边界中冻结退役事实和原代通知资格。
    ///
    /// 参数说明:
    /// - `catalog`：即将关闭的已启用目录。
    /// - `old`：持有写门的原代登记表。
    /// - `generation`：宿主确认的原代快照编号。
    ///
    /// 返回: 在独立保留额度内构造退役通知，缺少额度时业务资源仍按原方式释放。
    pub(super) fn capture(catalog: &Catalog, old: &Registry, generation: u64) -> Option<Self> {
        let counter = old.retirement.as_ref()?.clone();
        let capacity = RETIRING.try_acquire().ok()?;
        let drain = Notice::collect(catalog, "drain", |bound| old.notice(bound));
        let dispose = Notice::collect(catalog, "dispose", |bound| old.notice(bound));
        if drain.is_empty() && dispose.is_empty() {
            return None;
        }
        let pending = counter.live.load(Ordering::Acquire);
        Some(Self {
            capacity,
            counter,
            generation,
            pending,
            drain,
            dispose,
        })
    }

    /// 业务作用: 业务切换已经提交后投递排空信号，只在旧代全部请求释放后投递结束信号。
    /// 参数说明: 无。
    /// 返回: 在后台安排有界任务，通知失败不阻止新代提供服务或旧代回收。
    pub(super) fn schedule(self) {
        tokio::spawn(async move {
            let _capacity = self.capacity;
            Notice::dispatch(
                self.drain,
                LifecycleView::Draining {
                    generation: self.generation,
                    pending: self.pending,
                },
            )
            .await;
            if !self.dispose.is_empty() {
                // 必须先等旧代的最后一个业务租约释放，不能把换版成功当成资源已经结束。
                self.counter.wait().await;
                Notice::dispatch(
                    self.dispose,
                    LifecycleView::Disposed {
                        generation: self.generation,
                    },
                )
                .await;
            }
        });
    }
}
