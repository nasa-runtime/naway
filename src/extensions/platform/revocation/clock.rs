//! 连续有效的租期共享一次接流资格。到期后，旧请求不能借下一次续租恢复。

use super::now;
use anyhow::{ensure, Context, Result};
use arc_swap::ArcSwapOption;
use parking_lot::RwLock;
use std::{
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};
use tokio_util::sync::CancellationToken;

#[derive(Default)]
pub(in crate::extensions::platform) struct Clock {
    current: ArcSwapOption<Epoch>,
    pub(in crate::extensions::platform) published: AtomicBool,
}

pub(in crate::extensions::platform) struct Epoch {
    deadline: RwLock<Deadline>,
    stop: CancellationToken,
}

struct Deadline {
    issued: u64,
    end: u64,
    monotonic: Instant,
}

impl Deadline {
    /// 业务作用：墙钟回退、跨越截止或单调计时耗尽均中止授权，休眠不能增加剩余时长。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：两个时钟均证明当前时刻在本次授权区间内时为真。
    fn live(&self) -> bool {
        (self.issued..self.end).contains(&now()) && Instant::now() < self.monotonic
    }
}

impl Epoch {
    /// 业务作用：让发送前和最终提交共享同一份不可复活的许可。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：有效时允许继续，首次观察到过期即通知当前所有等待者。
    pub(in crate::extensions::platform) fn valid(&self) -> bool {
        let deadline = self.deadline.read();
        // 过期和续租由同一把锁排序，不能先发现间隙再被并发续租覆盖。
        if !deadline.live() {
            self.stop.cancel();
        }
        !self.stop.is_cancelled()
    }

    /// 业务作用：取消已失去许可的在途执行，续租只延长持续有效的同一批请求。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：主动失权或到期后结束，等待期间的连续续租按新的剩余期限复验。
    pub(in crate::extensions::platform) async fn cancelled(&self) {
        while self.valid() {
            let end = self.deadline.read().monotonic;
            tokio::select! {
                _=self.stop.cancelled()=>return,
                _=tokio::time::sleep_until(end.into())=>{}
            }
        }
    }
}

impl Clock {
    /// 业务作用：将执行器预热许可和本次启动的业务准入分开，未确认原方向前不给请求签发许可。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：已完成首次持久确认且租约仍连续有效时返回本次请求的许可，其他情况拒绝。
    pub(in crate::extensions::platform) fn business(&self) -> Result<Arc<Epoch>> {
        ensure!(
            self.published.load(Ordering::Acquire),
            "plugin startup publication pending"
        );
        self.ticket()
    }

    /// 业务作用：只在持久前缀相同且源端签名有效时发布本机短期资格。
    ///
    /// 参数说明:
    /// - `sent`：发出挑战前的单调时刻，传输、排队和刷盘均消耗租期。
    /// - `wall`：发出挑战前的墙钟毫秒。
    /// - `checked`：权威锁定水位时的数据库墙钟毫秒。
    /// - `seconds`：经本机和签发者共同核对的最大离线秒数。
    ///
    /// 返回：连续续租保留原请求，跨越失效间隙时仅允许新请求。时间不可信时拒绝。
    pub(super) fn renew(&self, sent: Instant, wall: u64, checked: i64, seconds: u32) -> Result<()> {
        let checked = u64::try_from(checked)?;
        ensure!(
            wall.abs_diff(checked) <= 3000,
            "plugin authority clock differs"
        );
        let span = Duration::from_secs(u64::from(seconds));
        let next = Deadline {
            issued: wall,
            end: wall.min(checked).saturating_add(u64::from(seconds) * 1000),
            monotonic: sent
                .checked_add(span)
                .context("plugin lease deadline overflow")?,
        };
        ensure!(next.live(), "plugin lease already expired");
        if let Some(active) = self.current.load_full() {
            let mut limit = active.deadline.write();
            // 只有前一份凭据到现在仍有效才可延长，避免断线期间积压的结果重新入站。
            if !active.stop.is_cancelled() && limit.live() && wall >= limit.issued {
                *limit = next;
                return Ok(());
            }
            active.stop.cancel();
        }
        self.current.store(Some(Arc::new(Epoch {
            deadline: RwLock::new(next),
            stop: CancellationToken::new(),
        })));
        Ok(())
    }

    /// 业务作用：发现权威不一致或快照缺页时立即关闭旧接流资格。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：撤下当前凭据并唤醒所有持有旧许可的执行者。
    pub(super) fn close(&self) {
        if let Some(old) = self.current.swap(None) {
            old.stop.cancel();
        }
    }

    /// 业务作用：请求按进入当前计划的时刻绑定本轮许可。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：未首次同步或已经失效时拒绝分配执行资格。
    pub(in crate::extensions::platform) fn ticket(&self) -> Result<Arc<Epoch>> {
        self.current
            .load_full()
            .filter(|epoch| epoch.valid())
            .context("plugin revocation lease unavailable")
    }

    /// 业务作用：向管理端区分已落盘阻断与当前是否仍可接流。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：仅对仍然有效的本机资格给出最迟墙钟截止时间。
    pub(super) fn until(&self) -> Option<u64> {
        self.ticket().ok().map(|epoch| epoch.deadline.read().end)
    }
}
