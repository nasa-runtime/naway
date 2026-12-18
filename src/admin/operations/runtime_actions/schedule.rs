//! 后继事件等待旧事件真实确认，整体关闭等待原全目标的稳定结果及各自代际关闭。

use super::{advance, queue, records::Stored, store::database_error};
use crate::admin::operations::{
    model::Error,
    store::{Store, DATASOURCE},
};
use sqlx::PgConnection;

impl Store {
    /// 业务作用：在旧事件已由NASA确认后排入一个后继，满额父操作也不需要额外的第十七个槽才能前进。
    ///
    /// 参数说明：
    /// - `operation`：原完整父操作身份。
    /// - `owner`：当前进程固定随机owner。
    /// - `authorize`：等待和写入前后复验同一当前运行权。
    ///
    /// 返回：本轮实际追加事件时为真；尚未确认、未到时刻或未知休眠时保持原责任不新增事件。
    pub(super) async fn schedule_runtime(
        &self,
        operation: &str,
        owner: &[u8; 16],
        authorize: &(dyn Fn() -> Result<(), Error> + Send + Sync),
    ) -> Result<bool, Error> {
        authorize()?;
        let original = self.read_runtime(operation).await?;
        if original.queued || !matches!(original.state.as_str(), "running" | "settling") {
            return Ok(false);
        }
        self.transaction(Box::pin(async {
            authorize()?;
            let mut connection = nasa::tx::pgsql::mandatory_conn_for(DATASOURCE).await.map_err(|_| Error::Unavailable)?;
            acquire(connection.as_mut(), &original, owner).await?;
            let stored = Stored::load(connection.as_mut(), &self.plan.config.cluster_id, operation, true).await?;
            let now = advance::now(connection.as_mut()).await?;
            if stored.queued || !matches!(stored.state.as_str(), "running" | "settling") || stored.next_at_ms > now
                || advance::next_due(&stored) == i64::MAX as u64 || !acknowledged(connection.as_mut(), &stored).await? {
                return Ok(false);
            }
            if stored.event_sequence >= 4096 {
                // 预算耗尽必须保留原占位和未知，不得清零序号或用新身份继续同一业务效果。
                sqlx::query("UPDATE naway_runtime_parents SET state='unknown', next_at_ms=9223372036854775807 WHERE cluster_id=$1 AND operation_id=$2")
                    .bind(&stored.frozen.cluster).bind(operation).execute(connection.as_mut()).await.map_err(database_error)?;
                return Ok(false);
            }
            drop(connection);
            queue::append(&self.plan.config.cluster_id, operation, stored.event_sequence + 1).await?;
            authorize()?;
            Ok(true)
        })).await
    }

    /// 业务作用：全原目标已知结果后才开始释放，全部代际关闭且最后事件确认后才解除节点与共享域排他。
    ///
    /// 参数说明：
    /// - `operation`：原父操作身份，不来自后来在线集合。
    /// - `owner`：当前进程固定随机owner。
    /// - `authorize`：同一运行权的当前复验。
    ///
    /// 返回：本轮改变关闭阶段或完成释放时为真；任一未知目标继续保留全部排他键。
    pub(super) async fn settle_runtime(
        &self,
        operation: &str,
        owner: &[u8; 16],
        authorize: &(dyn Fn() -> Result<(), Error> + Send + Sync),
    ) -> Result<bool, Error> {
        authorize()?;
        let original = self.read_runtime(operation).await?;
        if original.queued
            || matches!(original.state.as_str(), "unknown" | "complete")
            || (original.state == "settling"
                && original.targets.iter().any(|target| {
                    target
                        .progress
                        .as_ref()
                        .is_some_and(|progress| !progress.released)
                }))
            || original.targets.iter().any(|target| {
                target
                    .progress
                    .as_ref()
                    .is_some_and(|progress| progress.terminal.is_none())
            })
        {
            return Ok(false);
        }
        self.transaction(Box::pin(async {
            authorize()?;
            let mut connection = nasa::tx::pgsql::mandatory_conn_for(DATASOURCE).await.map_err(|_| Error::Unavailable)?;
            acquire(connection.as_mut(), &original, owner).await?;
            let mut stored = Stored::load(connection.as_mut(), &self.plan.config.cluster_id, operation, true).await?;
            if stored.queued || stored.state == "unknown"
                || (stored.state == "settling" && stored.targets.iter().any(|target| target.progress.as_ref().is_some_and(|progress| !progress.released)))
                || stored.targets.iter().any(|target| target.progress.as_ref().is_some_and(|progress| progress.terminal.is_none())) {
                return Ok(false);
            }
            let now = advance::now(connection.as_mut()).await?;
            // 已知完成不能直接释放共享域；先显式进入整体关闭阶段，原每个观察者仍保留自己的责任。
            sqlx::query("UPDATE naway_runtime_parents SET state='settling', updated_at_ms=greatest(updated_at_ms,$3) WHERE cluster_id=$1 AND operation_id=$2")
                .bind(&stored.frozen.cluster).bind(operation).bind(now as i64).execute(connection.as_mut()).await.map_err(database_error)?;
            stored.state = "settling".into();
            let all_released = stored.targets.iter().all(|target| target.progress.as_ref().is_none_or(|progress| progress.released));
            if all_released {
                if !acknowledged(connection.as_mut(), &stored).await? {
                    return Ok(false);
                }
                // 最后一个原代际已关闭且旧事件不再投递后才解除占位，不能仅按过期时间或关闭水位推测效果。
                sqlx::query("DELETE FROM naway_runtime_exclusions WHERE cluster_id=$1 AND operation_id=$2")
                    .bind(&stored.frozen.cluster).bind(operation).execute(connection.as_mut()).await.map_err(database_error)?;
                sqlx::query("UPDATE naway_runtime_parents SET state='complete', next_at_ms=9223372036854775807 WHERE cluster_id=$1 AND operation_id=$2")
                    .bind(&stored.frozen.cluster).bind(operation).execute(connection.as_mut()).await.map_err(database_error)?;
            } else {
                for (index, target) in stored.targets.iter().enumerate() {
                    if let Some(progress) = target.progress.as_ref().filter(|progress| !progress.released) {
                        advance::save(connection.as_mut(), &stored, index, progress, now, now, None).await?;
                    }
                }
                sqlx::query("UPDATE naway_runtime_parents SET next_at_ms=$3 WHERE cluster_id=$1 AND operation_id=$2")
                    .bind(&stored.frozen.cluster).bind(operation).bind(now as i64).execute(connection.as_mut()).await.map_err(database_error)?;
            }
            authorize()?;
            Ok(true)
        })).await
    }
}

/// 业务作用：为调度或整体关闭取得同一永久水位下的当前父租约，不依赖Outbox内部owner来授予节点权。
///
/// 参数说明：
/// - `connection`：命名事务中的唯一物理连接。
/// - `stored`：原完整父操作及冻结SHA。
/// - `owner`：当前进程固定随机身份。
///
/// 返回：新fence已在本事务中保存；其它活跃owner或原意图不符拒绝。
pub(super) async fn acquire(
    connection: &mut PgConnection,
    stored: &Stored,
    owner: &[u8; 16],
) -> Result<(), Error> {
    sqlx::query("SELECT fence FROM naway_runtime_acquire($1,$2,$3,$4)")
        .bind(&stored.frozen.cluster)
        .bind(&stored.frozen.operation_id)
        .bind(stored.digest.as_slice())
        .bind(owner.as_slice())
        .fetch_one(connection)
        .await
        .map_err(database_error)?;
    Ok(())
}

/// 业务作用：只有同租户、同聚合的原事件确已确认或按保留规则消失，才允许占用后继配额。
///
/// 参数说明：
/// - `connection`：持原父锁的推进事务。
/// - `stored`：原父操作的最后队列头身份。
///
/// 返回：原事件明确确认或缺席时为真，待投递、死信或归属不符继续等待。
async fn acknowledged(connection: &mut PgConnection, stored: &Stored) -> Result<bool, Error> {
    sqlx::query_scalar("SELECT coalesce((SELECT dispatched AND NOT dead AND tenant=$1 AND aggregate_type='naway.runtime-actions' AND aggregate_id=$2 FROM outbox_event WHERE event_id=$3), TRUE)")
        .bind(&stored.frozen.cluster).bind(&stored.frozen.operation_id).bind(&stored.event_id)
        .fetch_one(connection).await.map_err(database_error)
}
