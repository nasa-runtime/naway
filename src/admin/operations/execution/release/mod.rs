//! 业务安全终态与节点代际关闭分别确认，全部冻结目标释放之前不归还执行容量。

mod delivery;
mod model;
mod state;

pub(super) use delivery::Cursor;

use super::frozen::Frozen;
use crate::{
    admin::operations::{
        model::Error,
        recovery::{self, Decision},
        store::DATASOURCE,
        Store,
    },
    control::actions::recovery::Evidence,
    control::actions::release::{Release, Terminal},
};
use sqlx::Row;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Lifecycle {
    Running,
    Releasing,
    Complete,
}

pub(in crate::admin::operations) struct Progress {
    pub(in crate::admin::operations) terminal: Terminal,
    pub(in crate::admin::operations) released: Vec<bool>,
    lifecycle: Lifecycle,
}

impl Store {
    /// 业务作用：在原推进锁内确认完整安全终态并进入释放阶段，不因单个目标缺席改变分母。
    ///
    /// 参数说明：
    /// - frozen：原审批的完整执行，不能使用当前在线目标替代。
    /// - authorize：同快照、同集群及当前双人权限的同步复验。
    ///
    /// 返回：事务明确提交后的完整释放进度；未收敛为空，缺证据、失权或未知提交均不签发释放。
    pub(in crate::admin::operations) async fn prepare_release(
        &self,
        frozen: &Frozen,
        authorize: &(dyn Fn() -> Result<(), Error> + Send + Sync),
    ) -> Result<Option<Progress>, Error> {
        self.workflow_transaction(Box::pin(async {
            authorize()?;
            let Some(mut progress) = state::load(self, frozen).await? else {
                authorize()?;
                return Ok(None);
            };
            if progress.lifecycle == Lifecycle::Running {
                let mut connection = nasa::tx::pgsql::mandatory_conn_for(DATASOURCE).await
                    .map_err(|_| Error::Unavailable)?;
                // 安全终态先共享提交，之后才可在事务外签发节点关闭；未知 COMMIT 不产生交付权。
                let changed = sqlx::query(concat!(
                    "UPDATE naway_delivery_executions SET state='releasing',",
                    "updated_at_ms=greatest(updated_at_ms,floor(extract(epoch FROM clock_timestamp())*1000)::bigint) ",
                    "WHERE cluster_id=$1 AND operation_id=$2 AND state='running'"
                )).bind(&self.plan.config.cluster_id).bind(&frozen.targets[0].operation_id)
                    .execute(connection.as_mut()).await.map_err(|_| Error::Unavailable)?;
                if changed.rows_affected() != 1 {
                    return Err(Error::Conflict);
                }
                progress.lifecycle = Lifecycle::Releasing;
            }
            authorize()?;
            Ok(Some(progress))
        })).await
    }

    /// 业务作用：节点精确关闭事实已经确认后，原子标记目标释放并删除原占位，全部目标完成才回收执行容量。
    ///
    /// 参数说明：
    /// - frozen：原审批冻结的完整执行。
    /// - release：本次实际签名并取得节点精确确认的释放声明。
    /// - owner：本进程租约 owner，不从节点确认中读取。
    /// - authorize：复验原快照与当前双方权限，调用者仍持原投递或本机真实许可。
    ///
    /// 返回：事务已明确提交；真表示全部原目标都释放，错终态、过期租约或撤权整体回滚。
    pub(in crate::admin::operations) async fn confirm_target_release(
        &self,
        frozen: &Frozen,
        release: &Release,
        owner: &[u8; 16],
        authorize: &(dyn Fn() -> Result<(), Error> + Send + Sync),
    ) -> Result<bool, Error> {
        self.confirm_delivery(frozen, release, owner, None, authorize)
            .await
    }

    /// 业务作用：普通终态和独立封闭共用原槽归还事务，各自的证明互不替代。
    ///
    /// 参数说明:
    /// - `frozen`：原审批及所有原目标。
    /// - `release`：本次实际签发的原代际声明。
    /// - `owner`：管理进程本次租约身份。
    /// - `closure`：仅封闭时提供当前独立复核与来自原节点的持久收据。
    /// - `authorize`：在事务开始及提交前核实本次操作的实际发送许可。
    ///
    /// 返回：当前目标的收据、释放与容量变化全部提交后返回是否已结束。提交未知需回查同一原槽。
    pub(in crate::admin::operations) async fn confirm_delivery(
        &self,
        frozen: &Frozen,
        release: &Release,
        owner: &[u8; 16],
        closure: Option<(&Decision, &Evidence)>,
        authorize: &(dyn Fn() -> Result<(), Error> + Send + Sync),
    ) -> Result<bool, Error> {
        release
            .validate(&frozen.definition)
            .map_err(|_| Error::Invalid)?;
        let index = release.intent.target_index as usize;
        if frozen.targets.get(index) != Some(&release.intent) {
            return Err(Error::Conflict);
        }
        let transition = async {
            authorize()?;
            let mut progress = if let Some((decision, proof)) = closure {
                let request = release.recovery().ok_or(Error::Conflict)?;
                if &decision.request(request, &release.intent)? != request {
                    return Err(Error::Conflict);
                }
                proof
                    .require_receipt(&release.intent, request, release.delivery.fence)
                    .map_err(|_| Error::Conflict)?;
                let mut db = nasa::tx::pgsql::mandatory_conn_for(DATASOURCE)
                    .await
                    .map_err(|_| Error::Unavailable)?;
                // 封闭只有在全部旧步骤仍被冻结、当前证据与批准一致时才可能归还占位。
                let released = recovery::reconcile(db.as_mut(), frozen, decision).await?;
                Progress {
                    terminal: release.terminal.clone(),
                    released,
                    lifecycle: Lifecycle::Releasing,
                }
            } else {
                state::load(self, frozen).await?.ok_or(Error::Conflict)?
            };
            if progress.terminal != release.terminal || progress.lifecycle == Lifecycle::Running {
                return Err(Error::Conflict);
            }
            let intent = &release.intent;
            let mut connection = nasa::tx::pgsql::mandatory_conn_for(DATASOURCE)
                .await
                .map_err(|_| Error::Unavailable)?;
            if !progress.released[index] {
                // 永久行已在完整终态检查中锁定；再锁同意图 slot，旧 owner 不得在新租约之后删除它。
                let slot = sqlx::query(concat!(
                    "SELECT owner,fence,expires_at_ms,",
                    "floor(extract(epoch FROM clock_timestamp())*1000)::bigint AS now_ms ",
                    "FROM naway_delivery_slots WHERE cluster_id=$1 AND operation_id=$2 AND node_id=$3 FOR UPDATE"
                )).bind(&self.plan.config.cluster_id).bind(&intent.operation_id).bind(&intent.node_id)
                    .fetch_optional(connection.as_mut()).await.map_err(|_| Error::Unavailable)?
                    .ok_or(Error::Conflict)?;
                if slot
                    .try_get::<Option<&[u8]>, _>("owner")
                    .map_err(|_| Error::Unavailable)?
                    != Some(owner.as_slice())
                    || slot
                        .try_get::<i64, _>("fence")
                        .map_err(|_| Error::Unavailable)? as u64
                        != release.delivery.fence
                    || slot
                        .try_get::<i64, _>("expires_at_ms")
                        .map_err(|_| Error::Unavailable)?
                        <= slot
                            .try_get::<i64, _>("now_ms")
                            .map_err(|_| Error::Unavailable)?
                {
                    return Err(Error::Conflict);
                }
                if let Some((_, proof)) = closure {
                    // 单个节点先留证，再在本事务内标记退还。任何失败都会保留原槽等待原收据重查。
                    let approval = release
                        .recovery()
                        .and_then(|request| request.close.as_ref())
                        .ok_or(Error::Conflict)?;
                    let encoded = serde_json::to_vec(proof).map_err(|_| Error::Invalid)?;
                    sqlx::query("INSERT INTO naway_plugin_closed_nodes
                        (cluster_id,operation_id,node_id,recovery_id,intent_digest,node_epoch,fence,receipt,confirmed_at_ms)
                        VALUES ($1,$2,$3,$4,$5,$6::text::numeric,$7,$8,floor(extract(epoch FROM clock_timestamp())*1000)::bigint)")
                        .bind(&self.plan.config.cluster_id).bind(&intent.operation_id).bind(&intent.node_id)
                        .bind(&approval.recovery_id).bind(intent.fingerprint().map_err(|_|Error::Invalid)?.as_slice())
                        .bind(&intent.baseline.node_admission_epoch).bind(release.delivery.fence as i64)
                        .bind(encoded).execute(connection.as_mut()).await.map_err(|_|Error::Unavailable)?;
                }
                let updated = sqlx::query("UPDATE naway_delivery_targets SET released=TRUE WHERE cluster_id=$1 AND operation_id=$2 AND node_id=$3 AND NOT released")
                    .bind(&self.plan.config.cluster_id).bind(&intent.operation_id).bind(&intent.node_id)
                    .execute(connection.as_mut()).await.map_err(|_| Error::Unavailable)?;
                // released 与精确占位删除在同一事务，异常会共同回滚，不能先把新操作放进半释放节点。
                let removed = sqlx::query("DELETE FROM naway_delivery_slots WHERE cluster_id=$1 AND operation_id=$2 AND node_id=$3")
                    .bind(&self.plan.config.cluster_id).bind(&intent.operation_id).bind(&intent.node_id)
                    .execute(connection.as_mut()).await.map_err(|_| Error::Unavailable)?;
                if updated.rows_affected() != 1 || removed.rows_affected() != 1 {
                    return Err(Error::Conflict);
                }
                progress.released[index] = true;
            }
            let complete = progress.released.iter().all(|closed| *closed);
            if complete && progress.lifecycle != Lifecycle::Complete {
                // 完整原分母都已关闭才释放活动执行预算；数据库触发器再独立检查没有任何残留原槽。
                let updated = sqlx::query(concat!(
                    "UPDATE naway_delivery_executions SET state='complete',",
                    "updated_at_ms=greatest(updated_at_ms,floor(extract(epoch FROM clock_timestamp())*1000)::bigint) ",
                    "WHERE cluster_id=$1 AND operation_id=$2 AND state='releasing'"
                )).bind(&self.plan.config.cluster_id).bind(&intent.operation_id)
                    .execute(connection.as_mut()).await.map_err(|_| Error::Unavailable)?;
                if updated.rows_affected() != 1 {
                    return Err(Error::Conflict);
                }
                if let Some((decision, _)) = closure {
                    // 全部原目标均有相应用途的收据才提交结论，不能改写 NASA 状态或任何一步。
                    let outcome = if decision.review.disposition.closure() {
                        "closed_blocked"
                    } else {
                        "restored"
                    };
                    let changed = sqlx::query(
                        "UPDATE naway_plugin_recoveries SET state=$4
                         WHERE cluster_id=$1 AND operation_id=$2 AND review_sha256=$3 AND state='approved'"
                    )
                    .bind(&self.plan.config.cluster_id)
                    .bind(&intent.operation_id)
                    .bind(&decision.digest)
                    .bind(outcome)
                    .execute(connection.as_mut())
                    .await
                    .map_err(|_| Error::Unavailable)?;
                    if changed.rows_affected() != 1 {
                        return Err(Error::Conflict);
                    }
                }
            }
            authorize()?;
            Ok(complete)
        };
        if closure.is_some() {
            self.recovery_transaction(Box::pin(transition)).await
        } else {
            self.workflow_transaction(Box::pin(transition)).await
        }
    }
}
