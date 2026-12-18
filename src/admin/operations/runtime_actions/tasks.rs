//! 运行态父操作共用原三个任务，游标只保存固定身份，不保留待办正文或逐目标后台任务。

use super::authority;
use crate::{
    admin::{
        operations::{connection::Reading, model::Error, Store},
        AdminState,
    },
    config::GatewaySnapshot,
};
use std::sync::Arc;

/// 业务作用：让原timer或释放任务每轮公平选择一个运行态父操作，独立授权失败不推进其它业务域。
///
/// 参数说明：
/// - `state`：当前真实管理owner。
/// - `store`：同一固定池和命名数据源。
/// - `snapshot`：本轮活动实例。
/// - `owner`：当前进程固定随机发送身份。
/// - `cursor`：该任务私有的上次原身份，只用于轮转不授予写权。
/// - `release`：为真选择整体关闭，为假只在旧ACK后排入下一事件。
///
/// 返回：本轮至多推进一个父操作；失败不丢弃游标后的其它操作，也不改变未知责任。
pub(in crate::admin::operations) async fn advance(
    state: &AdminState,
    store: &Store,
    snapshot: &Arc<GatewaySnapshot>,
    owner: &[u8; 16],
    cursor: &mut String,
    release: bool,
) -> Result<(), Error> {
    let authorize = || authority::running(state, store, snapshot).map(|_| ());
    authorize()?;
    let operation = store.read_query(async {
        let mut connection = Reading::acquire(&store.pool).await?;
        let query = "SELECT operation_id FROM naway_runtime_parents WHERE cluster_id=$1 AND state IN ('running','settling') AND NOT queued AND operation_id>$2 AND ($3 OR next_at_ms <= floor(extract(epoch FROM clock_timestamp())*1000)::bigint) ORDER BY operation_id LIMIT 1";
        let mut operation: Option<String> = sqlx::query_scalar(query).bind(&store.plan.config.cluster_id).bind(cursor.as_str()).bind(release).fetch_optional(connection.as_mut()).await?;
        if operation.is_none() && !cursor.is_empty() {
            operation = sqlx::query_scalar(query).bind(&store.plan.config.cluster_id).bind("").bind(release).fetch_optional(connection.as_mut()).await?;
        }
        connection.release().await;
        Ok(operation)
    }).await?;
    let Some(operation) = operation else {
        return Ok(());
    };
    // 游标在业务调用之前移动；一个操作等待旧owner或ACK时不能永久挡住后面的父操作。
    *cursor = operation.clone();
    if release {
        store.settle_runtime(&operation, owner, &authorize).await?;
    } else {
        store
            .schedule_runtime(&operation, owner, &authorize)
            .await?;
    }
    Ok(())
}
