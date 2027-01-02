//! 许可与容量分开存续。普通换代共享并发预算，紧急停用同时覆盖预热、当前与排空中的执行器。

use super::{now, Command, Grant};
#[cfg(any(
    feature = "lua-scripts",
    all(unix, feature = "wasm-plugins"),
    feature = "plugin-processor"
))]
use anyhow::{ensure, Result};
use parking_lot::{Mutex, RwLock};
use std::{
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Weak,
    },
    time::{Duration, Instant},
};
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;

#[derive(Default)]
pub(in crate::extensions::platform) struct Channels {
    #[cfg(any(feature = "lua-scripts", all(unix, feature = "wasm-plugins")))]
    pub(in crate::extensions::platform) worker: arc_swap::ArcSwapOption<super::super::worker::Pool>,
    #[cfg(feature = "plugin-processor")]
    pub(in crate::extensions::platform) processor:
        arc_swap::ArcSwapOption<super::super::processor::Client>,
}

struct Deadline {
    issued: u64,
    end: u64,
    monotonic: Instant,
}

pub(in crate::extensions::platform) struct Access {
    #[cfg(all(
        feature = "admin-grpc",
        any(
            feature = "lua-scripts",
            all(unix, feature = "wasm-plugins"),
            feature = "plugin-processor"
        )
    ))]
    clock: Option<Arc<super::clock::Clock>>,
    #[cfg(feature = "admin-grpc")]
    pub(super) markers: Vec<String>,
    pub(super) grant: Arc<Grant>,
    pub(in crate::extensions::platform) owner: Option<crate::control::ownership::Owner>,
    pub(super) namespace: String,
    deadline: Option<Deadline>,
    stop: CancellationToken,
    pub(in crate::extensions::platform) held: AtomicUsize,
    opening: AtomicUsize,
    channels: Mutex<Vec<Weak<Channels>>>,
    processes: Mutex<Vec<Weak<Semaphore>>>,
}

#[cfg(any(
    feature = "lua-scripts",
    all(unix, feature = "wasm-plugins"),
    feature = "plugin-processor"
))]
pub(in crate::extensions::platform) struct Preparing {
    access: Arc<Access>,
    #[cfg(feature = "admin-grpc")]
    epoch: Option<Arc<super::clock::Epoch>>,
}

#[cfg(any(
    feature = "lua-scripts",
    all(unix, feature = "wasm-plugins"),
    feature = "plugin-processor"
))]
impl Preparing {
    /// 业务作用：在准备结束时核对开始时取得的许可，跨失权间隙的握手不能进入执行槽。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：原授权与原租约持续有效时允许交付，否则拒绝尚未发布的资源。
    pub(in crate::extensions::platform) fn validate(&self) -> Result<()> {
        #[cfg(feature = "admin-grpc")]
        ensure!(
            self.epoch.as_ref().is_none_or(|epoch| epoch.valid()),
            "plugin preparation expired"
        );
        ensure!(!self.access.blocked(), "plugin grant revoked");
        Ok(())
    }

    /// 业务作用：让等待远端和原生启动握手的任务在失权时立即退出。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：明确撤权、授权到期或租期中断任一发生时结束。
    #[cfg(feature = "plugin-processor")]
    pub(in crate::extensions::platform) async fn cancelled(&self) {
        #[cfg(feature = "admin-grpc")]
        if let Some(epoch) = &self.epoch {
            tokio::select! {
                _=self.access.cancelled()=>{},
                _=epoch.cancelled()=>{},
            }
            return;
        }
        self.access.cancelled().await;
    }
}

impl Access {
    /// 业务作用：把本次许可锁定到原制品与绝对截止时刻，时钟倒退不能延长已取得的执行资格。
    ///
    /// 参数说明:
    /// - `grant`：已核验的入口许可。
    /// - `namespace`：制品发布域。
    /// - `owner`：授权签发时的完整项目归属，平台授权不携带。
    /// - `blocked`：登记前已经命中的持久撤权。
    /// - `commit`：发送、结果提交与主动停用共用的同步边界。
    /// - `markers`：当前授权在平台及所属项目中的撤权匹配摘要。
    /// - `clock`：当前节点的短期接流许可，独立部署时为空。
    ///
    /// 返回：已撤销或过期的许可只保留拒绝状态，不授予准备资格。
    pub(super) fn new(
        grant: Arc<Grant>,
        namespace: &str,
        owner: Option<crate::control::ownership::Owner>,
        blocked: bool,
        commit: Arc<RwLock<()>>,
        #[cfg(feature = "admin-grpc")] markers: Vec<String>,
        #[cfg(all(
            feature = "admin-grpc",
            any(
                feature = "lua-scripts",
                all(unix, feature = "wasm-plugins"),
                feature = "plugin-processor"
            )
        ))]
        clock: Option<Arc<super::clock::Clock>>,
    ) -> Arc<Self> {
        let deadline = grant.expires_at_ms.map(|end| {
            let issued = now();
            let start = Instant::now();
            let monotonic = start
                .checked_add(Duration::from_millis(end.saturating_sub(issued)))
                .unwrap_or(start);
            Deadline {
                issued,
                end,
                monotonic,
            }
        });
        let access = Arc::new(Self {
            #[cfg(all(
                feature = "admin-grpc",
                any(
                    feature = "lua-scripts",
                    all(unix, feature = "wasm-plugins"),
                    feature = "plugin-processor"
                )
            ))]
            clock,
            #[cfg(feature = "admin-grpc")]
            markers,
            grant,
            owner,
            namespace: namespace.to_owned(),
            deadline,
            stop: CancellationToken::new(),
            held: AtomicUsize::default(),
            opening: AtomicUsize::default(),
            channels: Mutex::default(),
            processes: Mutex::default(),
        });
        if blocked || access.expired() {
            access.block();
        } else if let Some(limit) = &access.deadline {
            if let Ok(runtime) = tokio::runtime::Handle::try_current() {
                let deadline = limit.monotonic;
                let weak = Arc::downgrade(&access);
                let stop = access.stop.clone();
                // 无流量时也回收已过期的进程，计时任务不持有许可，候选放弃后可立即退出。
                runtime.spawn(async move {
                    tokio::select! {
                        _ = stop.cancelled() => {},
                        _ = tokio::time::sleep_until(deadline.into()) => {},
                    }
                    if let Some(access) = weak.upgrade() {
                        {
                            let _gate = commit.write();
                            access.block();
                        }
                        access.release();
                    }
                });
            }
        }
        access
    }

    /// 业务作用：在每个保护边界复核墙钟和单调时限，拒绝异常时钟和已经过期的操作。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：任一时限用尽、时钟早于登记时间或无法取得时间时为真。
    fn expired(&self) -> bool {
        self.deadline.as_ref().is_some_and(|limit| {
            let wall = now();
            wall < limit.issued || wall >= limit.end || Instant::now() >= limit.monotonic
        })
    }

    /// 业务作用：对投影、调用与发送统一检查停用信号，拒绝已超时但计时任务尚未得到调度的窗口。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：许可失效后保持阻断，时钟再变化也不会复活。
    pub(in crate::extensions::platform) fn blocked(&self) -> bool {
        if !self.stop.is_cancelled() && self.expired() {
            self.block();
        }
        self.stop.is_cancelled()
    }

    /// 业务作用：用最早可观察到的撤权或到期打断等待中的执行器调用。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：收到停用信号后完成，未设置截止的本地许可等待明确撤销。
    pub(in crate::extensions::platform) async fn cancelled(&self) {
        if let Some(limit) = &self.deadline {
            tokio::select! {
                _ = self.stop.cancelled() => {},
                _ = tokio::time::sleep_until(limit.monotonic.into()) => {
                    self.block();
                },
            }
        } else {
            self.stop.cancelled().await;
        }
    }

    /// 业务作用：判定一份撤权记录覆盖的完整许可，不能按工作区内的同名绑定推断。
    ///
    /// 参数说明:
    /// - `command`：包含原始项目身份与具体撤权范围的权威操作。
    ///
    /// 返回：命中该许可的任一目标域时为真。
    pub(super) fn matches(&self, command: &Command) -> bool {
        command
            .binding
            .as_ref()
            .is_none_or(|binding| self.owner.as_ref() == Some(&binding.owner))
            && command.target.covers(&self.grant, &self.namespace)
    }

    /// 业务作用：同步取消已有许可并禁止随后开始的投影和发送，回收资源不影响阻断结论。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：永久触发该许可的取消信号。
    pub(in crate::extensions::platform) fn block(&self) {
        self.stop.cancel();
    }

    /// 业务作用：封闭已停用的所有通道，仍被调用持有的资源保留至实际退出。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：解除池的登记引用，重复回收不重复占用资源。
    pub(in crate::extensions::platform) fn release(&self) {
        for _channel in self
            .channels
            .lock()
            .drain(..)
            .filter_map(|entry| entry.upgrade())
        {
            #[cfg(any(feature = "lua-scripts", all(unix, feature = "wasm-plugins")))]
            _channel.worker.store(None);
            #[cfg(feature = "plugin-processor")]
            _channel.processor.store(None);
        }
    }

    /// 业务作用：以准备中的调用、请求持有数和子进程实际归还的名额判断资源回收。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：全部资源均已归还才为真，不能以取消通知或某个瞬间没有业务调用代替。
    pub(super) fn reclaimed(&self) -> bool {
        self.opening.load(Ordering::Acquire) == 0
            && self.held.load(Ordering::Acquire) == 0
            && self
                .channels
                .lock()
                .iter()
                .all(|entry| entry.strong_count() == 0)
            && self
                .processes
                .lock()
                .iter()
                .all(|entry| entry.strong_count() == 0)
    }

    /// 业务作用：为尚未获得执行槽的候选保留准备凭据，使撤权回执覆盖握手和资源创建。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：许可有效才可开始准备，守卫释放前不能声称所有资源均已退出。
    #[cfg(any(
        feature = "lua-scripts",
        all(unix, feature = "wasm-plugins"),
        feature = "plugin-processor"
    ))]
    pub(in crate::extensions::platform) fn preparing(self: &Arc<Self>) -> Result<Preparing> {
        #[cfg(feature = "admin-grpc")]
        let epoch = self
            .clock
            .as_ref()
            .map(|clock| clock.ticket())
            .transpose()?;
        self.opening.fetch_add(1, Ordering::AcqRel);
        let guard = Preparing {
            access: self.clone(),
            #[cfg(feature = "admin-grpc")]
            epoch,
        };
        guard.validate()?;
        Ok(guard)
    }

    /// 业务作用：在启动子进程前登记实际容量的弱引用，进程退出前被监督器持有的名额仍计为占用。
    ///
    /// 参数说明:
    /// - `capacity`：负责跟踪该池全部工作进程的独立信号量。
    ///
    /// 返回：登记后再次复验许可，已失权时不得使用这份容量。
    #[cfg(any(
        feature = "lua-scripts",
        all(unix, feature = "wasm-plugins"),
        feature = "native-plugins"
    ))]
    pub(in crate::extensions::platform) fn watch(&self, capacity: &Arc<Semaphore>) -> Result<()> {
        self.processes.lock().push(Arc::downgrade(capacity));
        ensure!(!self.blocked(), "plugin grant revoked");
        Ok(())
    }

    /// 业务作用：在预热完成时复验许可，禁止晚到的准备结果恢复已关闭的通道。
    ///
    /// 参数说明:
    /// - `channels`：新候选为当前授权建立的专属资源。
    ///
    /// 返回：许可仍有效时登记弱引用，否则拒绝交付并由调用方释放未采用的资源。
    #[cfg(any(
        feature = "lua-scripts",
        all(unix, feature = "wasm-plugins"),
        feature = "plugin-processor"
    ))]
    pub(in crate::extensions::platform) fn attach(&self, channels: &Arc<Channels>) -> Result<()> {
        let mut registrations = self.channels.lock();
        ensure!(!self.blocked(), "plugin grant revoked");
        registrations.push(Arc::downgrade(channels));
        Ok(())
    }
}

impl Drop for Access {
    /// 业务作用：最后一个候选或执行代离开后唤醒不再相关的许可计时器。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：结束该许可剩余的等待，不修改其它代的授权状态。
    fn drop(&mut self) {
        self.stop.cancel();
    }
}

#[cfg(any(
    feature = "lua-scripts",
    all(unix, feature = "wasm-plugins"),
    feature = "plugin-processor"
))]
impl Drop for Preparing {
    /// 业务作用：保证准备失败、取消和正常交付均归还该许可的准备计数。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：仅释放本次准备占用。
    fn drop(&mut self) {
        self.access.opening.fetch_sub(1, Ordering::AcqRel);
    }
}
