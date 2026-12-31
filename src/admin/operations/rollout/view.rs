//! 父发布展示原始分母及每个子操作的真实结果，尚未开始的批次没有收据。

use super::{child, hex, plugin_reviews, Error};
use serde_json::{json, Value};
use sqlx::{PgConnection, Row};
use std::collections::BTreeMap;

/// 业务作用：在原执行读取事务的同一快照内核实父修订与全部已启动批次，未启动目标也保留完整位置。
///
/// 参数说明:
/// - `db`：已建立一致性只读快照的连接。
/// - `cluster`：管理端绑定的集群。
/// - `scope`：已授权的提案读取范围。
/// - `id`：当前请求的提案标识。
///
/// 返回：父记录存在时返回全量目标和实际批次；普通单批操作返回空，证据缺失或计数矛盾拒绝展示。
pub(in crate::admin::operations) async fn read(
    db: &mut PgConnection,
    cluster: &str,
    scope: &str,
    id: &str,
) -> Result<Option<Value>, Error> {
    type Latest = (i64, i16, i16, String, Vec<u8>, i64, i64);
    let last: Option<Latest> = sqlx::query_as(
        "SELECT revision,batch_count,batch,action,review_digest,created_at_ms,
           floor(extract(epoch FROM clock_timestamp())*1000)::bigint
         FROM naway_plugin_rollouts WHERE cluster_id=$1 AND proposal_id=$2 ORDER BY revision DESC LIMIT 1")
        .bind(cluster).bind(id).fetch_optional(&mut *db).await.map_err(|_| Error::Unavailable)?;
    let Some((revision, count, current, action, seal, updated, now)) = last else {
        return Ok(None);
    };
    let review = plugin_reviews::load(db, cluster, scope, id).await?;
    if review.seal.approved_at_ms.is_none() || review.seal.review_sha256 != hex(&seal) {
        return Err(Error::Unavailable);
    }
    let rows = sqlx::query(
        "SELECT r.batch,r.operation_id,e.state,t.node_id,t.target_index,t.released,t.prepare_outcome,
                (i.control_state='ACTIVE' AND i.status='COMPLETED') AS published,
                t.apply_outcome,t.prepare_compensation,t.apply_compensation,t.store_id,t.node_epoch::text AS epoch
         FROM naway_plugin_rollouts r
         JOIN naway_delivery_executions e ON r.cluster_id=e.cluster_id AND r.operation_id=e.operation_id
         JOIN naway_delivery_targets t ON t.cluster_id=e.cluster_id AND t.operation_id=e.operation_id
         JOIN saga_instance i ON i.tenant_id=e.cluster_id AND i.saga_id=e.operation_id
         WHERE r.cluster_id=$1 AND r.proposal_id=$2 ORDER BY r.batch,t.target_index LIMIT 129")
        .bind(cluster).bind(id).fetch_all(db).await.map_err(|_| Error::Unavailable)?;
    let mut ordered = BTreeMap::new();
    let mut batches = BTreeMap::new();
    let mut released = 0;
    let mut failed = false;
    let mut complete = true;
    for row in rows {
        let item = (|| -> Result<_, sqlx::Error> {
            let batch: i16 = row.try_get("batch")?;
            let operation: String = row.try_get("operation_id")?;
            let state: String = row.try_get("state")?;
            let node: String = row.try_get("node_id")?;
            let index: i16 = row.try_get("target_index")?;
            let closed: bool = row.try_get("released")?;
            let store: String = row.try_get("store_id")?;
            let epoch: String = row.try_get("epoch")?;
            let prepare: Option<String> = row.try_get("prepare_outcome")?;
            let apply: Option<String> = row.try_get("apply_outcome")?;
            let undo_prepare: Option<String> = row.try_get("prepare_compensation")?;
            let undo_apply: Option<String> = row.try_get("apply_compensation")?;
            Ok((
                batch,
                operation,
                state,
                node,
                index,
                closed,
                store,
                epoch,
                prepare,
                apply,
                undo_prepare,
                undo_apply,
            ))
        })()
        .map_err(|_| Error::Unavailable)?;
        let (
            batch,
            operation,
            state,
            node,
            index,
            closed,
            store,
            epoch,
            prepare,
            apply,
            undo_prepare,
            undo_apply,
        ) = item;
        let batch_targets = review
            .record
            .targets
            .iter()
            .filter(|row| row.target.plugin_batch == Some(batch as u16));
        let expected = batch_targets
            .into_iter()
            .nth(index as usize)
            .ok_or(Error::Unavailable)?;
        // 每个子工作流有独立的位置空间。错误的位置、存储或代际不能展示为另一个原目标的进度。
        if batch > current
            || batch <= 0
            || operation != child(id, &seal, batch as u16)
            || node != expected.target.node_id
            || expected
                .target
                .node_baseline
                .as_ref()
                .is_none_or(|baseline| {
                    baseline.store_id != store || baseline.node_admission_epoch != epoch
                })
            || ordered.contains_key(&node)
        {
            return Err(Error::Unavailable);
        }
        released += usize::from(closed);
        complete &= state == "complete" && closed;
        // 全部节点退还容量也可能源于封闭。只有原工作流完成，父发布才允许进入观察。
        let published: bool = row.try_get("published").map_err(|_| Error::Unavailable)?;
        failed |= state == "halted"
            || (state == "complete" && !published)
            || undo_prepare.is_some()
            || undo_apply.is_some()
            || prepare.as_deref().is_some_and(|v| v != "SUCCEEDED")
            || apply.as_deref().is_some_and(|v| v != "SUCCEEDED")
            || (state == "complete" && (prepare.is_none() || apply.is_none()));
        batches.entry(batch).or_insert_with(|| {
            json!({
                "batch": batch, "operation_id": operation, "lifecycle": state
            })
        });
        ordered.insert(
            node,
            json!({
                "operation_id": operation, "target_index": index, "released": closed,
                "prepare_outcome": prepare, "apply_outcome": apply,
                "prepare_compensation":undo_prepare, "apply_compensation": undo_apply
            }),
        );
    }
    let mut targets = Vec::with_capacity(review.record.targets.len());
    for row in &review.record.targets {
        let target = &row.target;
        let mut value = serde_json::to_value(target).map_err(|_| Error::Unavailable)?;
        let result = ordered.remove(&target.node_id);
        if result.is_some() != (target.plugin_batch.ok_or(Error::Unavailable)? <= current as u16) {
            return Err(Error::Unavailable);
        }
        value["result"] = result.unwrap_or(Value::Null);
        targets.push(value);
    }
    if batches.len() != current as usize || !ordered.is_empty() {
        return Err(Error::Unavailable);
    }
    // 末批已启动后，即使审批到期也须按原持久决定完成查证。暂停从来不撤销在途批次。
    let expired = now >= review.seal.expires_at_ms && current < count;
    let state = if failed {
        "blocked"
    } else if action == "freeze" || expired {
        "frozen"
    } else if action == "pause" {
        "paused"
    } else if !complete {
        "running"
    } else if current == count {
        "complete"
    } else {
        "observing"
    };
    Ok(Some(json!({
        "operation_id":id, "cluster_id":cluster, "execution_started":true,
        "lifecycle":state, "target_count":targets.len(), "released_count":released,
        "targets":targets,
        "rollout":{
            "revision":revision, "batch":current, "batch_count":count, "action":action,
            "batches":batches.into_values().collect::<Vec<_>>(),
            "batch_closed":complete, "expired":expired, "updated_at_ms":updated
        }
    })))
}
