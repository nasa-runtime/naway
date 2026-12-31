//! 保存和复核完整决定。网络与文件动作均在数据库事务之外，提交后重新取得原目标租约。

use super::{
    workflow, Access, Decision, Error, Frozen, Inspection, Review, Store, Submission, DATASOURCE,
};
use crate::admin::operations::{model::hex, workflow::results::database_now};
use crate::control::actions::recovery::Evidence;
use sqlx::PgConnection;

type Authorize<'a> = &'a (dyn Fn() -> Result<(), Error> + Send + Sync);

/// 业务作用：回读当前待复核与已批准的处置，整份重算摘要并核实原操作身份。
///
/// 参数说明:
/// - `db`：同一读快照或工作流推进事务中的连接。
/// - `access`：观察沿用只读快照，提交时锁定决议。
/// - `frozen`：包含原目标与精确候选的冻结记录。
///
/// 返回：最多一份待复核与一份有效或已关闭的决议，损坏或重复的权威拒绝使用。
async fn load(db: &mut PgConnection, frozen: &Frozen, access: Access) -> Result<Inspection, Error> {
    let first = frozen.targets.first().ok_or(Error::Unavailable)?;
    type Row = (
        String,
        String,
        String,
        String,
        Option<String>,
        String,
        String,
        Vec<u8>,
        i64,
        i64,
        Option<i64>,
        String,
    );
    let rows: Vec<Row> = sqlx::query_as(projection!(
        access,
        "SELECT scope,recovery_id,creator,reason_digest,reviewer,review_sha256,workflow_sha256,
           evidence,created_at_ms,expires_at_ms,approved_at_ms,state
         FROM naway_plugin_recoveries WHERE cluster_id=$1 AND operation_id=$2
            AND state IN ('proposed','approved','closed_blocked','restored') ORDER BY recovery_id LIMIT 3"
    ))
    .bind(&first.baseline.cluster_id)
    .bind(&first.operation_id)
    .fetch_all(&mut *db)
    .await
    .map_err(|_| Error::Unavailable)?;
    let mut result = Inspection {
        workflow_sha256: None,
        proposed: None,
        approved: None,
        closed: vec![None; frozen.targets.len()],
    };
    for (
        scope,
        id,
        creator,
        reason,
        reviewer,
        digest,
        workflow,
        bytes,
        created,
        expires,
        approved_at_ms,
        state,
    ) in rows
    {
        let review: Review = serde_json::from_slice(&bytes).map_err(|_| Error::Unavailable)?;
        if review.cluster_id != first.baseline.cluster_id
            || (state == "restored" && review.disposition.closure())
            || (state == "closed_blocked" && !review.disposition.closure())
            || review.operation_id != first.operation_id
            || review.scope != scope
            || first.scope != scope
            || review.recovery_id != id
            || review.creator != creator
            || review.reason_digest != reason
            || review.created_at_ms != created
            || review.expires_at_ms != expires
            || review.version.workflow_sha256 != workflow
            || review.targets.len() != frozen.targets.len()
            || review.encode()? != (bytes, digest.clone())
        {
            return Err(Error::Unavailable);
        }
        let target = if state == "proposed" {
            &mut result.proposed
        } else {
            &mut result.approved
        };
        if target.is_some() {
            return Err(Error::Unavailable);
        }
        *target = Some(Decision {
            review,
            digest,
            state,
            reviewer,
            approved_at_ms,
        });
    }
    Ok(result)
}

/// 业务作用：将唯一待审或旧批准标为失效。已停发的原操作永远保留停发，不能因审批换代恢复投递。
///
/// 参数说明:
/// - `db`：已锁原操作和当前恢复决定的事务连接。
/// - `decision`：明确被替换的原待审或过期批准。
///
/// 返回：原状态完全匹配才变更一行，否则整个上层事务回滚。
async fn supersede(db: &mut PgConnection, decision: &Decision) -> Result<(), Error> {
    let r = &decision.review;
    let result = sqlx::query(
        "UPDATE naway_plugin_recoveries SET state='superseded'
        WHERE cluster_id=$1 AND operation_id=$2 AND recovery_id=$3 AND state=$4",
    )
    .bind(&r.cluster_id)
    .bind(&r.operation_id)
    .bind(&r.recovery_id)
    .bind(&decision.state)
    .execute(db)
    .await
    .map_err(|_| Error::Unavailable)?;
    if result.rows_affected() != 1 {
        return Err(Error::Conflict);
    }
    Ok(())
}

impl Store {
    /// 业务作用：在原工作流仍可处置时读取同一事务的完整证据承诺与已确认的节点，供调用方显式确认。
    ///
    /// 参数说明:
    /// - `frozen`：调用人已获原作用域读取权的精确操作。
    ///
    /// 返回：未安装封闭存储时仅可继续普通取证。已结束操作只读回原关闭收据，不再请求新租约。
    pub(in crate::admin::operations) async fn inspect_recovery(
        &self,
        frozen: &Frozen,
    ) -> Result<Inspection, Error> {
        if !self.plugin_recovery_installed {
            return Ok(Inspection {
                workflow_sha256: None,
                proposed: None,
                approved: None,
                closed: vec![None; frozen.targets.len()],
            });
        }
        let transition = async {
            let mut db = nasa::tx::pgsql::mandatory_conn_for(DATASOURCE)
                .await
                .map_err(|_| Error::Unavailable)?;
            // 读取恢复面板不能占用推进权，也不因另一提案的定时器正在推进就丢失已确认收据。
            sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
                .execute(db.as_mut())
                .await
                .map_err(|_| Error::Unavailable)?;
            let mut inspection = load(db.as_mut(), frozen, Access::Observe).await?;
            let facts = workflow::project(db.as_mut(), frozen, Access::Observe).await?;
            if let Some(approved) = &inspection.approved {
                approved.review.check(frozen, &facts, true)?;
                if (approved.state != "approved") != facts.closed.iter().all(Option::is_some) {
                    return Err(Error::Conflict);
                }
            } else if facts.version.stopped {
                return Err(Error::Unavailable);
            }
            inspection.workflow_sha256 = Some(facts.version.workflow_sha256);
            inspection.closed = facts.closed;
            Ok(inspection)
        };
        self.transaction(Box::pin(transition)).await
    }

    /// 业务作用：提交原操作的双人封闭申请，只保留完整且仍与数据库投影一致的证据。
    ///
    /// 参数说明:
    /// - `frozen`：受当前管理身份范围约束的原执行。
    /// - `submission`：操作员显式确认且本次已重新核对的证据。
    /// - `authorize`：事务提交前复验主体、归属及运行开关。
    ///
    /// 返回：仅创建待审记录。相同提交重放原记录，审批仍有效、证据变化或目标不全时拒绝。
    pub(in crate::admin::operations) async fn propose_recovery(
        &self,
        frozen: &Frozen,
        submission: Submission,
        authorize: Authorize<'_>,
    ) -> Result<Decision, Error> {
        let mut random = [0; 16];
        getrandom::getrandom(&mut random).map_err(|_| Error::Unavailable)?;
        let transition = async {
            authorize()?;
            let now = database_now().await?;
            let mut db = nasa::tx::pgsql::mandatory_conn_for(DATASOURCE)
                .await
                .map_err(|_| Error::Unavailable)?;
            let records = load(db.as_mut(), frozen, Access::Transition).await?;
            // 有效期内的批准可能仍有已签发投递，不能在其执行中换发不同决议。
            if records
                .approved
                .as_ref()
                .is_some_and(|d| d.state != "approved" || d.review.expires_at_ms > now)
            {
                return Err(Error::Conflict);
            }
            let facts = workflow::project(db.as_mut(), frozen, Access::Transition).await?;
            if facts.version.workflow_sha256 != submission.workflow_sha256 {
                return Err(Error::Recovery("workflow_changed", None));
            }
            let first = &frozen.targets[0];
            let review = Review {
                disposition: submission.disposition,
                cluster_id: first.baseline.cluster_id.clone(),
                scope: first.scope.clone(),
                operation_id: first.operation_id.clone(),
                recovery_id: hex(&random),
                version: facts.version.clone(),
                creator: submission.creator,
                reason_digest: submission.reason_digest,
                authority_sha256: submission.authority_sha256,
                created_at_ms: now,
                expires_at_ms: now.checked_add(900_000).ok_or(Error::Unavailable)?,
                targets: submission.targets,
            };
            review.check(frozen, &facts, false)?;
            if let Some(previous) = records.proposed {
                let old = &previous.review;
                if old.expires_at_ms > now {
                    if old.creator != review.creator {
                        return Err(Error::Conflict);
                    }
                    if old.reason_digest == review.reason_digest
                        && old.disposition == review.disposition
                        && old.targets == review.targets
                        && old.version == review.version
                        && old.authority_sha256 == review.authority_sha256
                    {
                        authorize()?;
                        return Ok(previous);
                    }
                }
                // 旧的待审记录不能在新证据提交后重新被批准。
                supersede(db.as_mut(), &previous).await?;
            }
            let (bytes, digest) = review.encode()?;
            sqlx::query("INSERT INTO naway_plugin_recoveries
                (cluster_id,operation_id,recovery_id,scope,creator,reason_digest,review_sha256,workflow_sha256,
                 evidence,created_at_ms,expires_at_ms,state)
                 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,'proposed')")
                .bind(&review.cluster_id).bind(&review.operation_id).bind(&review.recovery_id)
                .bind(&review.scope).bind(&review.creator).bind(&review.reason_digest).bind(&digest)
                .bind(&review.version.workflow_sha256).bind(&bytes).bind(now).bind(review.expires_at_ms)
                .execute(db.as_mut()).await.map_err(|_|Error::Unavailable)?;
            authorize()?;
            Ok(Decision {
                review,
                digest,
                state: "proposed".into(),
                reviewer: None,
                approved_at_ms: None,
            })
        };
        self.recovery_transaction(Box::pin(transition)).await
    }

    /// 业务作用：按已确认的完整证据批准处置并永久停发原工作流，不创建第二个执行或补造业务收据。
    ///
    /// 参数说明:
    /// - `frozen`：原工作流和全部冻结目标。
    /// - `pending`：复核人已逐项确认的独立决议。
    /// - `reviewer`：当前已认证的另一位有权人员。
    /// - `targets`：本轮重新取得的完整目标证据。
    /// - `authorize`：在暂停和提交前核实两人权限与管理权威。
    ///
    /// 返回：同一事务同时确认审批、永久停发及待释放状态，任一版本变化导致全部回滚。
    pub(in crate::admin::operations) async fn approve_recovery(
        &self,
        frozen: &Frozen,
        pending: &Decision,
        reviewer: &str,
        targets: &[Evidence],
        authorize: Authorize<'_>,
    ) -> Result<Decision, Error> {
        if reviewer == pending.review.creator || pending.review.targets != targets {
            return Err(Error::Recovery("review_changed", None));
        }
        let transition = async {
            authorize()?;
            let now = database_now().await?;
            let mut decision = {
                let mut db = nasa::tx::pgsql::mandatory_conn_for(DATASOURCE)
                    .await
                    .map_err(|_| Error::Unavailable)?;
                let records = load(db.as_mut(), frozen, Access::Transition).await?;
                let original = records.proposed.ok_or(Error::Conflict)?;
                let review = &original.review;
                if !pending.matches(&review.recovery_id, &original.digest)
                    || review.expires_at_ms <= now
                {
                    return Err(Error::Conflict);
                }
                let facts = workflow::project(db.as_mut(), frozen, Access::Transition).await?;
                review.check(frozen, &facts, false)?;
                if let Some(previous) = records.approved {
                    if previous.review.expires_at_ms > now
                        || previous.state != "approved"
                        || !facts.version.stopped
                    {
                        return Err(Error::Conflict);
                    }
                    // 仅退役已到期的执行资格。首次停发和任何已确认的目标收据都不变。
                    supersede(db.as_mut(), &previous).await?;
                }
                let changed=sqlx::query("UPDATE naway_plugin_recoveries
                    SET state='approved',reviewer=$4,approved_at_ms=$5
                    WHERE cluster_id=$1 AND operation_id=$2 AND recovery_id=$3 AND state='proposed'")
                    .bind(&review.cluster_id).bind(&review.operation_id).bind(&review.recovery_id)
                    .bind(reviewer).bind(now).execute(db.as_mut()).await.map_err(|_|Error::Unavailable)?;
                if changed.rows_affected() != 1 {
                    return Err(Error::Conflict);
                }
                original
            };
            // 释放连接借用后再由 NASA 加入当前事务，禁止暂停单独提交。
            authorize()?;
            workflow::stop(self, &decision.review, reviewer).await?;
            let mut db = nasa::tx::pgsql::mandatory_conn_for(DATASOURCE)
                .await
                .map_err(|_| Error::Unavailable)?;
            let after = workflow::project(db.as_mut(), frozen, Access::Transition).await?;
            decision.review.check(frozen, &after, true)?;
            authorize()?;
            decision.state = "approved".into();
            decision.reviewer = Some(reviewer.to_owned());
            decision.approved_at_ms = Some(now);
            Ok(decision)
        };
        self.recovery_transaction(Box::pin(transition)).await
    }
}

/// 业务作用：在处置投递或确认的同一事务内检查批准未到期，工作流仍处于永久停发状态。
///
/// 参数说明:
/// - `db`：持有原执行权威的事务。
/// - `frozen`：原目标、候选及定义的一致快照。
/// - `decision`：当前双人批准的原操作处置。
///
/// 返回：复核记录、当前时刻与工作流全部相符时给出实际已关闭的节点，失权或漂移拒绝。
pub(in crate::admin::operations) async fn reconcile(
    db: &mut PgConnection,
    frozen: &Frozen,
    decision: &Decision,
) -> Result<Vec<bool>, Error> {
    let current = load(db, frozen, Access::Transition)
        .await?
        .approved
        .ok_or(Error::Conflict)?;
    if current.state != "approved"
        || !current.matches(&decision.review.recovery_id, &decision.digest)
        || current.reviewer != decision.reviewer
        || current.approved_at_ms != decision.approved_at_ms
    {
        return Err(Error::Conflict);
    }
    let facts = workflow::project(db, frozen, Access::Transition).await?;
    current.review.check(frozen, &facts, true)?;
    let now: i64 =
        sqlx::query_scalar("SELECT floor(extract(epoch FROM clock_timestamp())*1000)::bigint")
            .fetch_one(db)
            .await
            .map_err(|_| Error::Unavailable)?;
    if current.review.expires_at_ms <= now
        || current.approved_at_ms.is_none_or(|approved| approved > now)
    {
        return Err(Error::Expired);
    }
    Ok(facts
        .closed
        .into_iter()
        .map(|value| value.is_some())
        .collect())
}
