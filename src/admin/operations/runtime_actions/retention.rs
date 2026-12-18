//! 原全目标和旧事件均完整关闭后，父操作、目标、收据和仅含身份的事件沿同一明确保留事务回收。

use super::{records::Stored, store::database_error};
use crate::admin::operations::{model::Error, Store};
use sqlx::{PgConnection, Row};

/// 业务作用：复用原唯一保留任务回收完整关闭的运行态责任，任何未知、未关闭代际或未确认事件都继续占位。
///
/// 参数说明：
/// - `store`：已经通过当前结构门的同源资源owner。
/// - `connection`：已锁定原集群且复验显式保留合同的命名事务连接。
/// - `cutoff`：数据库当前时钟减去原明确保留期。
/// - `budget`：本批分配给运行态父操作的最大条数。
///
/// 返回：本事务待提交的删除父操作数；任何原收据、完整分母或安全终态不符使整笔回滚。
pub(in crate::admin::operations) async fn collect(
    store: &Store,
    connection: &mut PgConnection,
    cutoff: i64,
    budget: usize,
) -> Result<usize, Error> {
    if budget == 0 || !store.runtime_installed || !store.outbox_accounting_installed {
        return Ok(0);
    }
    let cluster = &store.plan.config.cluster_id;
    // 与首次受理共用永久域屏障，删除腾出的容量只能在父子和原幂等收据一起提交后再开放。
    let locked = sqlx::query(
        "UPDATE naway_runtime_fence SET watermark=watermark WHERE singleton AND cluster_id=$1",
    )
    .bind(cluster)
    .execute(&mut *connection)
    .await
    .map_err(database_error)?;
    if locked.rows_affected() != 1 {
        return Err(Error::Unavailable);
    }
    let rows = sqlx::query("SELECT operation_id,client_key,request_digest FROM naway_runtime_parents WHERE cluster_id=$1 AND state='complete' AND NOT queued AND updated_at_ms<=$2 ORDER BY operation_id LIMIT $3 FOR UPDATE")
        .bind(cluster).bind(cutoff).bind(budget as i64).fetch_all(&mut *connection).await.map_err(database_error)?;
    for row in &rows {
        let operation: String = row
            .try_get("operation_id")
            .map_err(|_| Error::Unavailable)?;
        let client_key: String = row.try_get("client_key").map_err(|_| Error::Unavailable)?;
        let fingerprint: Vec<u8> = row
            .try_get("request_digest")
            .map_err(|_| Error::Unavailable)?;
        let stored = Stored::load(connection, cluster, &operation, true).await?;
        let retained: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM naway_runtime_exclusions WHERE cluster_id=$1 AND operation_id=$2) OR EXISTS(SELECT 1 FROM outbox_event WHERE tenant=$1 AND aggregate_type='naway.runtime-actions' AND aggregate_id=$2 AND (NOT dispatched OR dead))")
            .bind(cluster).bind(&operation).fetch_one(&mut *connection).await.map_err(database_error)?;
        if retained
            || stored.state != "complete"
            || stored.queued
            || stored.targets.iter().any(|target| {
                target
                    .progress
                    .as_ref()
                    .is_some_and(|progress| !progress.released || progress.terminal.is_none())
            })
        {
            // Closed没有业务效果证明；只有已保存稳定结果且实际原代际全关闭的父操作才能进入删除。
            return Err(Error::Conflict);
        }
        let receipt = sqlx::query("DELETE FROM idempotency_record_v2 WHERE tenant=$1 AND subject=$2 AND route_id=$3 AND client_key=$4 AND fingerprint=$5 AND state=1 AND status=201 AND body=$6 AND headers=$7")
            .bind(cluster).bind(&stored.frozen.principal).bind(format!("runtime-actions:{}",stored.frozen.scope)).bind(client_key).bind(fingerprint).bind(operation.as_bytes()).bind(b"[]".as_slice())
            .execute(&mut *connection).await.map_err(database_error)?;
        if receipt.rows_affected() != 1 {
            return Err(Error::Conflict);
        }
        // 这些事件仅含原身份和序号；同一明确保留合同下随完整父责任删除，不触碰其它业务域或待确认队列。
        let events = sqlx::query("DELETE FROM outbox_event WHERE tenant=$1 AND aggregate_type='naway.runtime-actions' AND aggregate_id=$2 AND dispatched AND NOT dead")
            .bind(cluster).bind(&operation).execute(&mut *connection).await.map_err(database_error)?;
        if events.rows_affected() > stored.event_sequence {
            return Err(Error::Conflict);
        }
        let targets = sqlx::query("DELETE FROM naway_runtime_targets WHERE cluster_id=$1 AND operation_id=$2 AND released")
            .bind(cluster).bind(&operation).execute(&mut *connection).await.map_err(database_error)?;
        let parent = sqlx::query("DELETE FROM naway_runtime_parents WHERE cluster_id=$1 AND operation_id=$2 AND state='complete' AND NOT queued")
            .bind(cluster).bind(&operation).execute(&mut *connection).await.map_err(database_error)?;
        if targets.rows_affected() != u64::from(stored.frozen.target_count)
            || parent.rows_affected() != 1
        {
            return Err(Error::Conflict);
        }
    }
    Ok(rows.len())
}
