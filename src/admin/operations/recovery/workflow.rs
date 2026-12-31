//! 冻结原工作流的最后可证状态。正常终态与封闭结论互斥，封闭不参与业务步骤计算。

use super::{Access, Error, Frozen, Review, Store, DATASOURCE};
use crate::control::actions::{receipt::Outcome, recovery::Evidence};
use nasa::saga::{SagaId, TenantId};
use nasaga_runtime_core::{
    SagaManagementContext, SagaManagementExpectation, SagaManagementPermission,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::PgConnection;

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(in crate::admin::operations) struct Version {
    pub instance: i64,
    pub control: i64,
    pub stopped: bool,
    pub workflow_sha256: String,
}

pub(super) struct Facts {
    pub version: Version,
    pub closed: Vec<Option<Evidence>>,
    pub effects: Vec<[Option<Outcome>; 4]>,
}

/// 业务作用：给每一行规范投影加上长度边界，避免不同步骤或尝试在摘要中产生相同的拼接。
///
/// 参数说明:
/// - `hash`：仅对本工作流的有序证据累积。
/// - `row`：已经排除易变显示时间的持久业务投影。
///
/// 返回：更新摘要状态，不保留数据库原文。
fn record(hash: &mut Sha256, row: &str) {
    hash.update((row.len() as u64).to_be_bytes());
    hash.update(row.as_bytes());
}

/// 业务作用：把投递表的稳定结果限制为节点能证明的有限效果，空项仍留给逐节点取证判断。
///
/// 参数说明:
/// - `result`：单一目标、步骤与方向的数据库结果。
///
/// 返回：已确认的效果或空位。未知枚举视为投影不一致，不能按空位处理。
fn outcome(result: Option<String>) -> Result<Option<Outcome>, Error> {
    match result.as_deref() {
        None => Ok(None),
        Some("SUCCEEDED") => Ok(Some(Outcome::Succeeded)),
        Some("REJECTED") => Ok(Some(Outcome::Rejected)),
        Some("HALTED") => Ok(Some(Outcome::Halted)),
        _ => Err(Error::Unavailable),
    }
}

/// 业务作用：对照原定义读取全部步骤和尝试，提交时锁定每一行。投递租约与处理时间不改变原业务证据的身份。
///
/// 参数说明:
/// - `db`：已读取原实例的同一事务。
/// - `frozen`：由原提案复算的定义、命令与目标集合。
/// - `hash`：原工作流证据的累积摘要。
/// - `access`：只读一致快照，或独占推进下的原行锁。
///
/// 返回：步骤数、名称、次序和尝试均属于原定义时加入摘要，缺失、冗余或超限拒绝处置。
async fn steps(
    db: &mut PgConnection,
    frozen: &Frozen,
    hash: &mut Sha256,
    access: Access,
) -> Result<(), Error> {
    let id = &frozen.targets[0].operation_id;
    let steps: Vec<(i64, String, String)> = sqlx::query_as(projection!(
        access,
        "SELECT ordinal,step_name,(to_jsonb(s)-ARRAY['started_at','finished_at'])::text
         FROM saga_step s WHERE saga_id=$1 ORDER BY ordinal LIMIT 257"
    ))
    .bind(id)
    .fetch_all(&mut *db)
    .await
    .map_err(|_| Error::Unavailable)?;
    let definition = frozen.definition.steps();
    if steps.len() != definition.len() {
        return Err(Error::Conflict);
    }
    for (index, ((ordinal, name, raw), step)) in steps.iter().zip(definition).enumerate() {
        if *ordinal != index as i64 + 1 || name != step.name().as_str() {
            return Err(Error::Conflict);
        }
        record(hash, raw);
    }
    let attempts: Vec<(String, String)> = sqlx::query_as(projection!(
        access,
        "SELECT step_name,(to_jsonb(a)-ARRAY['started_at','finished_at'])::text
         FROM saga_step_attempt a WHERE saga_id=$1
         ORDER BY step_name COLLATE \"C\",phase COLLATE \"C\",attempt_no LIMIT 16385"
    ))
    .bind(id)
    .fetch_all(&mut *db)
    .await
    .map_err(|_| Error::Unavailable)?;
    if attempts.len() > 16384 {
        return Err(Error::Capacity);
    }
    for (name, raw) in attempts {
        if !definition.iter().any(|step| step.name().as_str() == name) {
            return Err(Error::Conflict);
        }
        record(hash, &raw);
    }
    Ok(())
}

/// 业务作用：从同一事务读取原实例、全部步骤与投递表。任何已退还的目标必须仍有匹配收据。
///
/// 参数说明:
/// - `db`：已建立一致性快照或取得工作流推进锁的管理事务。
/// - `access`：取证不持有行锁，任何处置变更必须使用推进模式。
/// - `frozen`：经原提案与完整目标证明重建的操作。
///
/// 返回：可供复核的业务摘要、控制修订和每个原目标的事实。普通终态或部分身份不一致拒绝封闭。
pub(super) async fn project(
    db: &mut PgConnection,
    frozen: &Frozen,
    access: Access,
) -> Result<Facts, Error> {
    let first = frozen.targets.first().ok_or(Error::Unavailable)?;
    let id = &first.operation_id;
    let cluster = &first.baseline.cluster_id;
    let (instance,control,status,raw):(i64,i64,String,String)=sqlx::query_as(
        projection!(access, "SELECT version,control_version,control_state,
            (to_jsonb(i)-ARRAY['control_state','control_version','paused_at','created_at','updated_at'])::text
         FROM saga_instance i WHERE tenant_id=$1 AND saga_id=$2 AND business_key=$2
           AND definition_digest=$3 AND workflow_name=$4 AND definition_version=$5
           AND status IN ('RUNNING','COMPENSATING','WAITING_RESOLUTION','MANUAL_INTERVENTION','CANCELLING')"))
        .bind(cluster).bind(id).bind(frozen.definition.digest())
        .bind(frozen.definition.name().as_str()).bind(frozen.definition.version().get() as i64)
        .fetch_optional(&mut *db).await.map_err(|_|Error::Unavailable)?.ok_or(Error::Conflict)?;
    let mut hash = Sha256::new();
    hash.update(b"naway.plugin.recovery.workflow\0");
    record(&mut hash, &raw);
    steps(db, frozen, &mut hash, access).await?;
    // 所有投递都先锁永久水位，再检查目标与原槽，防止第二个 owner 改写已审阅的占位关系。
    sqlx::query(projection!(
        access,
        "SELECT watermark FROM naway_delivery_fence WHERE singleton AND cluster_id=$1"
    ))
    .bind(cluster)
    .fetch_one(&mut *db)
    .await
    .map_err(|_| Error::Unavailable)?;
    let stop: Option<(i64, i64, String)> = sqlx::query_as(projection!(
        access,
        "SELECT instance_version,control_version,workflow_sha256 FROM naway_plugin_stops
         WHERE cluster_id=$1 AND operation_id=$2"
    ))
    .bind(cluster)
    .bind(id)
    .fetch_optional(&mut *db)
    .await
    .map_err(|_| Error::Unavailable)?;
    let state:String=sqlx::query_scalar(
        projection!(access, "SELECT state FROM naway_delivery_executions WHERE cluster_id=$1 AND operation_id=$2
         AND target_count=$3 AND definition_digest=$4 AND candidate_digest=$5 AND scope=$6 AND domain='gateway'"))
        .bind(cluster).bind(id).bind(frozen.targets.len() as i16).bind(frozen.definition.digest())
        .bind(first.candidate_sha256.as_slice()).bind(&first.scope)
        .fetch_optional(&mut *db).await.map_err(|_|Error::Unavailable)?.ok_or(Error::Conflict)?;
    let stopped = stop.is_some();
    if !matches!(
        (stopped, status.as_str(), state.as_str()),
        (false, "ACTIVE", "running" | "halted") | (true, "PAUSED", "releasing" | "complete")
    ) {
        return Err(Error::Conflict);
    }
    type Target = (
        String,
        i16,
        Vec<u8>,
        String,
        String,
        Option<String>,
        Option<String>,
        Option<String>,
        Option<String>,
        bool,
        bool,
        Option<Vec<u8>>,
        String,
    );
    let targets:Vec<Target>=sqlx::query_as(
        projection!(access, "SELECT t.node_id,t.target_index,t.intent_digest,t.store_id,t.node_epoch::text,t.prepare_outcome,
                t.apply_outcome,t.prepare_compensation,t.apply_compensation,t.released,
                s.node_id IS NOT NULL,c.receipt,(to_jsonb(t)-'released')::text
         FROM naway_delivery_targets t
         LEFT JOIN naway_delivery_slots s USING(cluster_id,operation_id,node_id)
         LEFT JOIN naway_plugin_closed_nodes c USING(cluster_id,operation_id,node_id)
         WHERE t.cluster_id=$1 AND t.operation_id=$2 ORDER BY t.target_index LIMIT 129", " OF t"))
        .bind(cluster).bind(id).fetch_all(&mut *db).await.map_err(|_|Error::Unavailable)?;
    if targets.len() != frozen.targets.len() {
        return Err(Error::Conflict);
    }
    let mut closed = Vec::with_capacity(targets.len());
    let mut effects = Vec::with_capacity(targets.len());
    for (row, intent) in targets.into_iter().zip(&frozen.targets) {
        let (
            node,
            index,
            identity,
            store,
            epoch,
            prepare,
            apply,
            undo_prepare,
            undo_apply,
            released,
            occupied,
            receipt,
            raw,
        ) = row;
        if node != intent.node_id
            || index as usize != closed.len()
            || identity != intent.fingerprint().map_err(|_| Error::Unavailable)?
            || store != intent.baseline.store_id
            || epoch != intent.baseline.node_admission_epoch
            || released == occupied
            || released != receipt.is_some()
            || (released && !stopped)
        {
            return Err(Error::Conflict);
        }
        effects.push([
            outcome(prepare)?,
            outcome(apply)?,
            outcome(undo_prepare)?,
            outcome(undo_apply)?,
        ]);
        let proof = if let Some(bytes) = receipt {
            let evidence: Evidence = crate::control::actions::recovery::decode(&bytes)
                .map_err(|_| Error::Unavailable)?;
            evidence.digest(intent).map_err(|_| Error::Unavailable)?;
            if evidence.closed.is_none() {
                return Err(Error::Conflict);
            }
            Some(evidence)
        } else {
            None
        };
        closed.push(proof);
        record(&mut hash, &raw);
    }
    let workflow_sha256 = format!("{:x}", hash.finalize());
    // 已停发的原业务修订永不随续审改变，处置收据和槽归还只推进独立的释放进度。
    if stop.is_some_and(|(v, c, sha)| v != instance || c != control || sha != workflow_sha256) {
        return Err(Error::Conflict);
    }
    Ok(Facts {
        version: Version {
            instance,
            control,
            stopped,
            workflow_sha256,
        },
        closed,
        effects,
    })
}

/// 业务作用：用原业务和控制版本发起 NASA 暂停，并在同一事务建立永久停发与待释放状态。
///
/// 参数说明:
/// - `store`：已取得推进锁且已校验执行命名空间的管理存储。
/// - `review`：本次复核的原工作流与全部目标证据。
/// - `reviewer`：独立认证的复核人，作为 NASA 管理操作的审计主体。
///
/// 返回：首次批准完成暂停和停发，续审只能沿用原停发。任一处失败均由上层回滚，不产生节点动作。
pub(super) async fn stop(store: &Store, review: &Review, reviewer: &str) -> Result<(), Error> {
    let v = &review.version;
    if v.stopped {
        return Ok(());
    }
    let management = SagaManagementContext::new(
        reviewer,
        format!("plugin closure {}", review.reason_digest),
        [SagaManagementPermission::Pause],
    )
    .map_err(|_| Error::Invalid)?;
    let tenant = TenantId::new(&review.cluster_id).map_err(|_| Error::Invalid)?;
    let saga = SagaId::new(&review.operation_id).map_err(|_| Error::Invalid)?;
    // 管理暂停保留全部原步骤。不能用人工关单伪造成功或补偿，也不允许用旧控制版本恢复暂停。
    store
        .workflow
        .get()
        .ok_or(Error::Unavailable)?
        .engine
        .pause_with_expectation(
            &management,
            &tenant,
            &saga,
            &review.recovery_id,
            SagaManagementExpectation::new(Some(v.instance as u64), Some(v.control as u64)),
        )
        .await
        .map_err(|_| Error::Conflict)?;
    let mut db = nasa::tx::pgsql::mandatory_conn_for(DATASOURCE)
        .await
        .map_err(|_| Error::Unavailable)?;
    let next = v.control.checked_add(1).ok_or(Error::Conflict)?;
    // 永久停发约束先于投递状态变化。任一实例或版本不匹配会令本次批准连同暂停一起回滚。
    sqlx::query(
        "INSERT INTO naway_plugin_stops
        (cluster_id,operation_id,recovery_id,workflow_sha256,instance_version,control_version)
        VALUES ($1,$2,$3,$4,$5,$6)",
    )
    .bind(&review.cluster_id)
    .bind(&review.operation_id)
    .bind(&review.recovery_id)
    .bind(&v.workflow_sha256)
    .bind(v.instance)
    .bind(next)
    .execute(db.as_mut())
    .await
    .map_err(|_| Error::Unavailable)?;
    let changed=sqlx::query("UPDATE naway_delivery_executions SET state='releasing',
        updated_at_ms=greatest(updated_at_ms,floor(extract(epoch FROM clock_timestamp())*1000)::bigint)
        WHERE cluster_id=$1 AND operation_id=$2 AND state IN ('running','halted')")
        .bind(&review.cluster_id).bind(&review.operation_id)
        .execute(db.as_mut()).await.map_err(|_|Error::Unavailable)?;
    if changed.rows_affected() != 1 {
        return Err(Error::Conflict);
    }
    Ok(())
}
