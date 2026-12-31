//! 受控日志沿用选定输出的格式与文件队列。追踪投递结果时不保留请求、业务上下文或原始内容。

use std::sync::{Arc, OnceLock};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

pub(crate) enum Stage {
    Queued,
    Written,
    Full,
    Closed,
    Oversize,
    Revoked,
    Failed,
}

pub(crate) trait Delivery: Send + Sync {
    /// 业务作用：在后台取得目标文件写权后重新确认这条记录仍可交付。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：只有原授权仍然有效时允许交付，失效记录不得改送其他目录。
    fn permitted(&self) -> bool;

    /// 业务作用：将投递进度归入产生该事件的原统计域。
    ///
    /// 参数说明:
    /// - `stage`：本条记录已确知的入队、落盘或丢弃结果。
    ///
    /// 返回：只更新有界计数，不另发日志。
    fn observe(&self, stage: Stage);
}

tokio::task_local! {
    static CURRENT: Arc<dyn Delivery>;
}

/// 业务作用：在单条同步格式化期间附带投递检查，不能将它带入同线程的下一个请求。
///
/// 参数说明:
/// - `receipt`：仅含授权和计数的回执。
/// - `record`：向已选日志输出发送单个事件的动作。
///
/// 返回：格式化结束即恢复原作用域，后台只保留已提交记录的检查权。
pub(crate) fn record(receipt: Arc<dyn Delivery>, record: impl FnOnce()) {
    CURRENT.sync_scope(receipt, record);
}

pub(super) struct Pending {
    pub(super) receipt: Arc<dyn Delivery>,
    _permit: OwnedSemaphorePermit,
}

impl Pending {
    /// 业务作用：受控日志最多同时占用四分之一的文件队列容量，为网关自身诊断保留余量。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：普通记录无需许可，受控记录随队列项持有额度。额度不足时只丢弃当前记录。
    pub(super) fn reserve() -> Result<Option<Self>, ()> {
        static LIMIT: OnceLock<Arc<Semaphore>> = OnceLock::new();
        let Ok(receipt) = CURRENT.try_with(Arc::clone) else {
            return Ok(None);
        };
        let permit = LIMIT
            .get_or_init(|| {
                Arc::new(Semaphore::new(
                    super::scoped_writer::MAX_PENDING_LOG_RECORDS / 4,
                ))
            })
            .clone()
            .try_acquire_owned()
            .map_err(|_| receipt.observe(Stage::Full))?;
        Ok(Some(Self {
            receipt,
            _permit: permit,
        }))
    }

    /// 业务作用：完整记录超过缓冲上限时把拒绝归入原写入者，不发送截断的诊断。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：对受控记录增加一次超限计数，普通记录继续沿用原输出的计数。
    pub(super) fn oversize() {
        let _ = CURRENT.try_with(|receipt| receipt.observe(Stage::Oversize));
    }
}
