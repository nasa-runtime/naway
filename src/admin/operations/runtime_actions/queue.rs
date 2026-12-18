//! 独立聚合事件只携带原父操作和序号，正文与实际节点阶段始终回读受管业务表。

use crate::admin::operations::{model::Error, store::DATASOURCE};
use naoutbox_core::OutboxWriteContext;
use nasa::outbox::OutboxEvent;
use serde::{Deserialize, Serialize};

pub(super) use super::AGGREGATE;
const EVENT: &str = "runtime-drive";

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Pending {
    pub(super) schema: u32,
    pub(super) operation_id: String,
    pub(super) sequence: String,
}

impl Pending {
    /// 业务作用：在读取业务正文前核对独立运行态事件的完整外层归属与严格递增身份。
    ///
    /// 参数说明：
    /// - `event`：NASA 实际领取的原持久事件。
    /// - `cluster`：当前 datasource 永久绑定的唯一集群。
    ///
    /// 返回：无正文的有限原事件；串租户、串聚合、未知字段和歧义序号拒绝。
    pub(super) fn decode(event: &OutboxEvent, cluster: &str) -> Result<Self, Error> {
        use crate::control::runtime_actions::{command::hex, input::decimal};
        if event.tenant != cluster
            || event.aggregate_type != AGGREGATE
            || event.event_type != EVENT
            || !hex(&event.event_id, 32)
            || event.payload.len() > 256
        {
            return Err(Error::Invalid);
        }
        let pending: Self = serde_json::from_slice(&event.payload).map_err(|_| Error::Invalid)?;
        let sequence = decimal(&pending.sequence).map_err(|_| Error::Invalid)?;
        if pending.schema != 1
            || !hex(&pending.operation_id, 32)
            || pending.operation_id != event.aggregate_id
            || !(1..=4096).contains(&sequence)
        {
            return Err(Error::Invalid);
        }
        Ok(pending)
    }
}

/// 业务作用：在当前命名事务内同时追加父操作队列身份和 NASA 受信租户事件，不提前唤醒派发器。
///
/// 参数说明：
/// - `cluster`：原受管集群，不接受正文自报租户。
/// - `operation`：当前锁住的原父操作。
/// - `sequence`：原队列头的唯一后继，首次固定为一。
///
/// 返回：队列头与事件共同待提交；配额、事件冲突或 SQL 失败令整个调用事务回滚。
pub(super) async fn append(cluster: &str, operation: &str, sequence: u64) -> Result<(), Error> {
    if !(1..=4096).contains(&sequence) {
        return Err(Error::Capacity);
    }
    // 共享配额缺席时库默认不计数；运行态业务不得把这种资源状态当成无限容量。
    if nasa::outbox::pgsql::outbox_tenant_quota_of(cluster) != Some(16) {
        return Err(Error::Unavailable);
    }
    let mut random = [0_u8; 16];
    getrandom::getrandom(&mut random).map_err(|_| Error::Unavailable)?;
    let id = crate::admin::operations::model::hex(&random);
    let payload = serde_json::to_vec(&Pending {
        schema: 1,
        operation_id: operation.into(),
        sequence: sequence.to_string(),
    })
    .map_err(|_| Error::Invalid)?;
    let event = OutboxEvent {
        event_id: id.clone(),
        aggregate_type: AGGREGATE.into(),
        aggregate_id: operation.into(),
        event_type: EVENT.into(),
        payload,
        traceparent: None,
        tenant: cluster.into(),
    };
    let mut connection = nasa::tx::pgsql::mandatory_conn_for(DATASOURCE)
        .await
        .map_err(|_| Error::Unavailable)?;
    let changed = sqlx::query("UPDATE naway_runtime_parents SET queued = TRUE, event_sequence = $3, event_id = $4 WHERE cluster_id = $1 AND operation_id = $2 AND NOT queued AND event_sequence = $3 - 1")
        .bind(cluster).bind(operation).bind(sequence as i64).bind(id)
        .execute(connection.as_mut()).await.map_err(super::store::database_error)?;
    if changed.rows_affected() != 1 {
        return Err(Error::Conflict);
    }
    // NASA 组件复用同一物理事务；先释放 ambient 借用，再预留共享配额，不能另开池或单独提交事件。
    drop(connection);
    let context = OutboxWriteContext::new(cluster).map_err(|_| Error::Invalid)?;
    nasa::outbox::pgsql::PgOutbox::with_datasource(DATASOURCE)
        .map_err(|_| Error::Unavailable)?
        .append_transactional_with_context(&context, &event)
        .await
        .map_err(|_| Error::Unavailable)
}
