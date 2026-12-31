//! 插件灰度沿用已批准的完整父提案。每个非空批次有独立的命令、原子占位和工作流。

mod control;
mod observe;
mod quality;
pub(super) mod view;

use super::{
    execution::authority::Authority,
    model::{hex, Domain, Error},
    plugin_reviews::{self, Verified},
    store::DATASOURCE,
    workflow::start::Request,
    Store,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::PgConnection;

#[derive(Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Action {
    Advance,
    Pause,
    Resume,
    Freeze,
}

#[derive(Clone, Copy, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Directive {
    action: Action,
    revision: i64,
}

pub(super) struct Gate<'a> {
    pub principal: &'a str,
    pub authority: &'a Authority<'a>,
    pub directive: Option<Directive>,
    pub frozen_by: Option<Error>,
    report: Option<observe::Report>,
}

#[derive(Serialize)]
pub(super) struct Progress {
    pub revision: i64,
    pub batch: u16,
    pub batch_count: u16,
    pub operation_id: String,
    pub action: String,
    pub replayed: bool,
}

pub(super) struct Selection {
    pub operation: String,
    pub progress: Option<Progress>,
    check: Option<(Verified, u16)>,
}

impl Selection {
    /// 业务作用：在创建工作流时重新取得每个批次对应的节点事实，避免排队时间延续旧观察。
    ///
    /// 参数说明:
    /// - `request`：携带原批准摘要与当前管理快照的执行请求。
    ///
    /// 返回：已发布节点仍符合目标、待发布节点仍符合原基线才成功。重复查询不取得新的业务许可。
    pub(super) fn check(&self, request: &Request<'_>) -> Result<(), Error> {
        if let Some((review, batch)) = &self.check {
            let gate = request.gate.as_ref().ok_or(Error::Conflict)?;
            gate.check(review, *batch)?;
        }
        Ok(())
    }
}

/// 业务作用：用父提案、完整审阅身份和批次生成可跨进程复算的唯一子操作。
///
/// 参数说明:
/// - `parent`：不可变父提案标识。
/// - `seal`：已核对的整组审阅摘要。
/// - `batch`：从一开始且未重排的原批次。
///
/// 返回：符合节点动作身份格式的固定长度标识，数据库唯一约束拒绝碰撞。
fn child(parent: &str, seal: &[u8], batch: u16) -> String {
    let mut hash = Sha256::new();
    hash.update(b"naway.plugin.rollout");
    hash.update(parent.as_bytes());
    hash.update(seal);
    hash.update(batch.to_be_bytes());
    hex(&hash.finalize()[..16])
}

/// 业务作用：恢复子操作时先完整验证父审阅，再依据持久放行事件提取唯一批次，禁止从当前目录补选目标。
///
/// 参数说明:
/// - `db`：读取父子提案与命令的同一共享连接。
/// - `cluster`：原操作所属的固定集群。
/// - `scope`：批准时的完整操作范围。
/// - `id`：实际投递或恢复的操作标识。
/// - `key`：由共享提案行取得的服务端子操作标记，不能从浏览器指定。
///
/// 返回：单批提案的原证据或从父记录精确核实的整个子批次；无放行事件、身份不符或空批次均拒绝。
pub(super) async fn approved(
    db: &mut PgConnection,
    cluster: &str,
    scope: &str,
    id: &str,
    key: &str,
) -> Result<Verified, Error> {
    if !key.starts_with("@rollout/") {
        return plugin_reviews::load(db, cluster, scope, id).await;
    }
    let (parent, batch, seal): (String, i16, Vec<u8>) = sqlx::query_as(
        "SELECT r.proposal_id,r.batch,r.review_digest FROM naway_plugin_rollouts r
         JOIN naway_operation_proposals p ON p.cluster_id=r.cluster_id AND p.id=r.proposal_id
         JOIN naway_operation_proposals c ON c.cluster_id=r.cluster_id AND c.id=r.operation_id
         WHERE r.cluster_id=$1 AND r.operation_id=$2 AND p.scope=$3 AND p.execution_started
           AND ROW(p.scope,p.domain,p.creator,p.reviewer,p.authority,p.candidate_digest,p.candidate,p.admission_epoch,p.expires_at_ms)
               = ROW(c.scope,c.domain,c.creator,c.reviewer,c.authority,c.candidate_digest,c.candidate,c.admission_epoch,c.expires_at_ms)"
    ).bind(cluster).bind(id).bind(scope)
        .fetch_one(&mut *db).await.map_err(|_| Error::Unavailable)?;
    let mut verified = plugin_reviews::load(db, cluster, scope, &parent).await?;
    let batch = u16::try_from(batch).map_err(|_| Error::Unavailable)?;
    if verified.seal.review_sha256 != hex(&seal)
        || key != format!("@rollout/{parent}/{batch}")
        || child(&parent, &seal, batch) != id
    {
        return Err(Error::Conflict);
    }
    // 只有父审批的规范结果已全部复验后，才允许取该批的有序原行，后续还要对比子提案目标。
    verified
        .record
        .targets
        .retain(|row| row.target.plugin_batch == Some(batch));
    if verified.record.targets.is_empty() {
        return Err(Error::Conflict);
    }
    Ok(verified)
}

/// 业务作用：在推进事务内选择本次唯一操作，单批提案保持原身份，多批提案须先取得父提案的控制权。
///
/// 参数说明:
/// - `store`：当前管理端绑定的共享操作库。
/// - `request`：当前操作人、父身份、审阅摘要与可选灰度控制指令。
///
/// 返回：唯一可启动或回读的原子操作，提案、审阅与父修订不一致时整笔事务回滚。
pub(super) async fn select(store: &Store, request: &Request<'_>) -> Result<Selection, Error> {
    let Some(gate) = &request.gate else {
        return Ok(Selection {
            operation: request.id.to_owned(),
            progress: None,
            check: None,
        });
    };
    if !store.plugin_rollouts_installed || request.domain != Domain::Gateway {
        return Err(Error::Unavailable);
    }
    let mut connection = nasa::tx::pgsql::mandatory_conn_for(DATASOURCE)
        .await
        .map_err(|_| Error::Unavailable)?;
    let db = connection.as_mut();
    let cluster = &store.plan.config.cluster_id;
    // 先锁集群代际与容量，顺序与普通提案一致，避免子提案与保留清理并发争抢最后的额度。
    let admission = super::retention::Authority::lock(db, cluster).await?;
    if !admission.capacity.matches(&store.plan.config) {
        return Err(Error::Unavailable);
    }
    let (started, epoch): (bool, i64) = sqlx::query_as(
        "SELECT execution_started,admission_epoch FROM naway_operation_proposals
         WHERE cluster_id=$1 AND id=$2 AND scope=$3 AND domain='gateway' AND state='approved'
           AND candidate_digest=$4 FOR UPDATE",
    )
    .bind(cluster)
    .bind(request.id)
    .bind(request.scope)
    .bind(request.digest.as_slice())
    .fetch_optional(&mut *db)
    .await
    .map_err(|_| Error::Unavailable)?
    .ok_or(Error::Conflict)?;
    let review = plugin_reviews::load(db, cluster, request.scope, request.id).await?;
    let seal = request.plugin_review.as_ref().ok_or(Error::Conflict)?;
    if review.seal.approved_at_ms.is_none() || review.seal.review_sha256 != hex(seal) {
        return Err(Error::Conflict);
    }
    let choice = control::choose(db, &review, gate, seal, started).await?;
    if let Some(reason) = gate.frozen_by {
        // 原审批和修订已锁定，仍须在同一事务中确认是同一目标的同一漂移。暂时失联不触发永久冻结。
        if choice.creating
            || gate
                .authority
                .check_batches(&review, choice.batch + 1)
                .err()
                != Some(reason)
        {
            return Err(Error::Rollout("observation_changed", None));
        }
    }
    if choice.creating {
        admission.admit(epoch)?;
        gate.check(&review, choice.batch)?;
    }
    let progress = choice.record(db, &review, gate, seal).await?;
    Ok(Selection {
        operation: progress.operation_id.clone(),
        progress: Some(progress),
        check: choice.creating.then_some((review, choice.batch)),
    })
}
