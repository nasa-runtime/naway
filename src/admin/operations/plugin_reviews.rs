//! 逐节点审阅证据和原提案共享数据库事务。批准冻结整组目标，不能按当前在线集合重建。

use super::{
    connection::Reading,
    model::{hex, Error, Target},
    retention::Authority,
    store::DATASOURCE,
    Store,
};
use crate::admin::{diff::model::Summary, plugins::change::Change};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::{PgConnection, Row};

const LIMIT: usize = 4 * 1024 * 1024;
const LIFETIME_MS: i64 = 300_000;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Node {
    pub target: Target,
    pub diff: Summary,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Review {
    pub cluster_id: String,
    pub proposal_id: String,
    pub scope: String,
    pub creator: String,
    pub admission_epoch: u64,
    pub change_sha256: String,
    pub issued_at_ms: i64,
    pub expires_at_ms: i64,
    pub targets: Vec<Node>,
}

#[derive(Serialize)]
pub(super) struct Seal {
    pub review_sha256: String,
    pub issued_at_ms: i64,
    pub expires_at_ms: i64,
    pub approved_at_ms: Option<i64>,
}

pub(super) struct Verified {
    pub record: Review,
    pub seal: Seal,
    pub change: Change,
}

impl Review {
    /// 业务作用：按原提案顺序逐个核对物化结果，禁止把别的原文、先前批次或未覆盖的部分结果用于审批。
    ///
    /// 参数说明:
    /// - `candidate`：持久候选列中保存的规范化共享意图。
    /// - `targets`：与该意图同时保存的原始目标数组。
    ///
    /// 返回：所有目标和逐节点摘要均对应本次变更时给出解析后的意图，否则不产生审阅凭据。
    fn validate(&self, candidate: &[u8], targets: &[u8]) -> Result<Change, Error> {
        let change = Change::decode(candidate)
            .map_err(|_| Error::Unavailable)?
            .ok_or(Error::Invalid)?;
        let expected: Vec<Target> =
            serde_json::from_slice(targets).map_err(|_| Error::Unavailable)?;
        if self.change_sha256 != hex(&Sha256::digest(candidate))
            || self.admission_epoch == 0
            || self.targets.is_empty()
            || self.targets.len() != expected.len()
            || self.targets.len() != change.originals.len()
            || self.targets.len() > crate::config::operations::MAX_TARGETS
        {
            return Err(Error::Conflict);
        }
        for ((item, target), (id, origin)) in
            self.targets.iter().zip(&expected).zip(&change.originals)
        {
            let proof = item.diff.plugin_change.as_deref().ok_or(Error::Conflict)?;
            // 不以节点名的交集充当全量成功。基线、位置、批次和该行有效结果必须逐项匹配。
            if item.target != *target
                || target.node_id != *id
                || target.node_baseline.as_ref().is_none_or(|baseline| {
                    !baseline.valid() || baseline.cluster_id != self.cluster_id
                })
                || target.plugin_batch != Some(origin.batch)
                || proof.batch != origin.batch
                || proof.previous_revision != hex(&origin.revision)
                || proof.change_sha256 != self.change_sha256
                || item.diff.current_version != target.base_version
                || target.base_version.checked_add(1) != Some(item.diff.candidate_version)
                || !crate::admin::management::preview::within_budget(&item.diff)
            {
                return Err(Error::Conflict);
            }
        }
        Ok(change)
    }

    /// 业务作用：按同一序列化规则封存全部节点及其原批次，期限也进入审阅身份。
    /// 参数说明: 无。
    /// 返回：规范记录及其域分离摘要，超过单提案持久容量则拒绝整份记录。
    fn encode(&self) -> Result<(Vec<u8>, [u8; 32]), Error> {
        let bytes = serde_json::to_vec(self).map_err(|_| Error::Unavailable)?;
        if bytes.len() > LIMIT {
            return Err(Error::Capacity);
        }
        let mut hash = Sha256::new();
        hash.update(b"naway.plugin.review");
        hash.update(&bytes);
        Ok((bytes, hash.finalize().into()))
    }
}

impl Store {
    /// 业务作用：在原目标全部完成后保存唯一待审记录，失败预检撤下先前未批准的证据。
    ///
    /// 参数说明:
    /// - `review`：原目标顺序的完整结果，缺行时不得产生新的可确认摘要。
    /// - `complete`：本次原目标是否均已在各自的原始权限下完成校验。
    ///
    /// 返回：全量成功返回有期限的审阅身份，预览不完整时只撤下待审记录，不改变提案决定。
    pub(super) async fn save_plugin_review(
        &self,
        mut review: Review,
        complete: bool,
    ) -> Result<Option<Seal>, Error> {
        if !self.plugin_reviews_installed || review.cluster_id != self.plan.config.cluster_id {
            return Err(Error::Unavailable);
        }
        self.transaction(Box::pin(async {
            let mut connection = nasa::tx::pgsql::mandatory_conn_for(DATASOURCE).await.map_err(|_| Error::Unavailable)?;
            let db = connection.as_mut();
            // 与新建提案共用集群行的容量顺序，避免并发管理端同时使用最后一份证据预算。
            let admission = Authority::lock(db, &review.cluster_id).await?;
            if !admission.capacity.matches(&self.plan.config) {
                return Err(Error::Unavailable);
            }
            let row = sqlx::query(
                "SELECT candidate,targets,expires_at_ms,
                        floor(extract(epoch FROM clock_timestamp())*1000)::bigint AS now_ms
                 FROM naway_operation_proposals
                 WHERE cluster_id=$1 AND id=$2 AND scope=$3 AND creator=$4 AND admission_epoch=$5
                   AND domain='gateway' AND state='awaiting_approval' AND NOT execution_started
                   AND encode(candidate_digest,'hex')=$6 FOR UPDATE")
                .bind(&review.cluster_id).bind(&review.proposal_id).bind(&review.scope)
                .bind(&review.creator).bind(review.admission_epoch as i64).bind(&review.change_sha256)
                .fetch_optional(&mut *db).await.map_err(|_| Error::Unavailable)?.ok_or(Error::Conflict)?;
            if !complete {
                // 迟到的失败不能抹掉更晚发起的成功审阅，更不能更换已经批准的内容。
                sqlx::query("DELETE FROM naway_plugin_reviews WHERE cluster_id=$1 AND proposal_id=$2
                    AND approved_at_ms IS NULL AND issued_at_ms <= $3")
                    .bind(&review.cluster_id).bind(&review.proposal_id).bind(review.issued_at_ms)
                    .execute(&mut *db).await.map_err(|_| Error::Unavailable)?;
                return Ok(None);
            }
            let now: i64 = row.try_get("now_ms").map_err(|_| Error::Unavailable)?;
            let expires: i64 = row.try_get("expires_at_ms").map_err(|_| Error::Unavailable)?;
            if now < review.issued_at_ms.saturating_sub(1000) || now >= expires
                || now.saturating_sub(review.issued_at_ms) >= 20_000
            {
                return Err(Error::Expired);
            }
            review.expires_at_ms = expires.min(review.issued_at_ms.saturating_add(LIFETIME_MS));
            let candidate: &[u8] = row.try_get("candidate").map_err(|_| Error::Unavailable)?;
            review.validate(candidate, row.try_get("targets").map_err(|_| Error::Unavailable)?)?;
            let (bytes, digest) = review.encode()?;
            let reserved: i64 = sqlx::query_scalar(
                "SELECT coalesce(sum(octet_length(evidence)),0)::bigint FROM naway_plugin_reviews
                 WHERE cluster_id=$1 AND proposal_id<>$2")
                .bind(&review.cluster_id).bind(&review.proposal_id)
                .fetch_one(&mut *db).await.map_err(|_| Error::Unavailable)?;
            if reserved.saturating_add(bytes.len() as i64) > self.plan.config.max_total_candidate_bytes as i64 {
                return Err(Error::Capacity);
            }
            // 不能以早发晚到的预检替换较新的记录。批准与本次替换均持有原提案行锁。
            let changed = sqlx::query(
                "INSERT INTO naway_plugin_reviews AS r
                    (cluster_id,proposal_id,change_digest,review_digest,evidence,issued_at_ms,expires_at_ms)
                 VALUES ($1,$2,$3,$4,$5,$6,$7)
                 ON CONFLICT (cluster_id,proposal_id) DO UPDATE SET
                    review_digest=excluded.review_digest, evidence=excluded.evidence,
                    issued_at_ms=excluded.issued_at_ms, expires_at_ms=excluded.expires_at_ms
                 WHERE r.approved_at_ms IS NULL AND r.change_digest=excluded.change_digest
                   AND r.issued_at_ms <= excluded.issued_at_ms")
                .bind(&review.cluster_id).bind(&review.proposal_id).bind(Sha256::digest(candidate).as_slice())
                .bind(digest.as_slice()).bind(&bytes).bind(review.issued_at_ms).bind(review.expires_at_ms)
                .execute(&mut *db).await.map_err(|_| Error::Unavailable)?;
            if changed.rows_affected() != 1 {
                return Err(Error::Conflict);
            }
            Ok(Some(Seal {
                review_sha256: hex(&digest),
                issued_at_ms: review.issued_at_ms,
                expires_at_ms: review.expires_at_ms,
                approved_at_ms: None,
            }))
        })).await
    }

    /// 业务作用：按精确提案范围读取已保存的审阅，重启或更换管理入口不重新选择节点。
    ///
    /// 参数说明:
    /// - `scope`：已经验证读取权的提案范围。
    /// - `id`：持久提案标识。
    ///
    /// 返回：从候选和逐节点记录共同复算出的完整结果，记录缺失或损坏时不推断批准。
    pub(super) async fn read_plugin_review(
        &self,
        scope: &str,
        id: &str,
    ) -> Result<Verified, Error> {
        if !self.plugin_reviews_installed {
            return Err(Error::Unavailable);
        }
        self.read_query(async {
            let mut connection = Reading::acquire(&self.pool).await?;
            let result = load(connection.as_mut(), &self.plan.config.cluster_id, scope, id).await;
            connection.release().await;
            Ok(result)
        })
        .await?
    }
}

/// 业务作用：从同一数据库读点重建共享正文、原目标和审阅结果的完整约束，拒绝不一致的持久事实。
///
/// 参数说明:
/// - `db`：当前读取或审批事务的数据库连接。
/// - `cluster`：当前数据库权威绑定的集群。
/// - `scope`：本次请求已经授权的隔离范围。
/// - `id`：待查证的原提案身份。
///
/// 返回：可供读取和复核的记录，不赋予新的执行权限，过期凭据只能用来查证原决定。
pub(super) async fn load(
    db: &mut PgConnection,
    cluster: &str,
    scope: &str,
    id: &str,
) -> Result<Verified, Error> {
    let row = sqlx::query(
        "SELECT p.admission_epoch,p.creator,p.candidate,p.targets,p.candidate_digest,p.state,p.expires_at_ms AS proposal_end,
                r.evidence,r.review_digest,r.issued_at_ms,r.expires_at_ms,r.approved_at_ms
         FROM naway_operation_proposals p JOIN naway_plugin_reviews r
            ON p.cluster_id=r.cluster_id AND p.id=r.proposal_id AND p.candidate_digest=r.change_digest
         WHERE p.cluster_id=$1 AND p.scope=$2 AND p.id=$3 AND p.domain='gateway'")
        .bind(cluster).bind(scope).bind(id).fetch_optional(db).await.map_err(|_| Error::Unavailable)?.ok_or(Error::Conflict)?;
    let stored: &[u8] = row.try_get("evidence").map_err(|_| Error::Unavailable)?;
    let record: Review = serde_json::from_slice(stored).map_err(|_| Error::Unavailable)?;
    let (bytes, hash) = record.encode()?;
    let read = || -> Result<_, sqlx::Error> {
        Ok((
            row.try_get::<&[u8], _>("review_digest")?,
            row.try_get::<&[u8], _>("candidate_digest")?,
            row.try_get::<&str, _>("state")?,
            row.try_get::<&str, _>("creator")?,
            row.try_get::<i64, _>("admission_epoch")?,
            row.try_get::<i64, _>("issued_at_ms")?,
            row.try_get::<i64, _>("expires_at_ms")?,
            row.try_get::<i64, _>("proposal_end")?,
            row.try_get::<Option<i64>, _>("approved_at_ms")?,
        ))
    };
    let (stored_hash, change_digest, status, creator, epoch, issued, expires, end, approved) =
        read().map_err(|_| Error::Unavailable)?;
    if record.cluster_id != cluster
        || record.proposal_id != id
        || record.scope != scope
        || bytes != stored
        || hash != stored_hash
        || record.change_sha256 != hex(change_digest)
        || epoch <= 0
        || record.admission_epoch != epoch as u64
        || record.creator != creator
        || record.issued_at_ms != issued
        || record.expires_at_ms != expires
        || expires > end
        || (status == "approved") != approved.is_some()
    {
        return Err(Error::Unavailable);
    }
    let change = record.validate(
        row.try_get("candidate").map_err(|_| Error::Unavailable)?,
        row.try_get("targets").map_err(|_| Error::Unavailable)?,
    )?;
    Ok(Verified {
        record,
        change,
        seal: Seal {
            review_sha256: hex(&hash),
            issued_at_ms: issued,
            expires_at_ms: expires,
            approved_at_ms: approved,
        },
    })
}

/// 业务作用：在原提案行锁内重算全部证据，原子冻结已批准的节点物化结果。
///
/// 参数说明:
/// - `db`：已锁定原提案的审批事务连接。
/// - `cluster`：提案存储绑定的集群。
/// - `scope`：已经通过授权检查的原作用域。
/// - `id`：持久提案标识。
/// - `confirmed`：独立复核人提交的整组审阅摘要。
///
/// 返回：有效期内精确匹配才冻结，写入失败则由外层事务一同撤销提案状态迁移。
pub(super) async fn confirm(
    db: &mut PgConnection,
    cluster: &str,
    scope: &str,
    id: &str,
    confirmed: &str,
) -> Result<(), Error> {
    let reviewed = load(db, cluster, scope, id).await?;
    if reviewed.seal.review_sha256 != confirmed || reviewed.seal.approved_at_ms.is_some() {
        return Err(Error::Conflict);
    }
    // 使用同一数据库时钟决定是否仍可批准。预览覆盖或等待行锁跨过期限时不沿用旧摘要。
    let changed = sqlx::query(
        "WITH now AS (SELECT floor(extract(epoch FROM clock_timestamp()) * 1000)::bigint AS ms)
         UPDATE naway_plugin_reviews r SET approved_at_ms=now.ms FROM now
         WHERE cluster_id=$1 AND proposal_id=$2 AND encode(review_digest,'hex')=$3
           AND approved_at_ms IS NULL AND issued_at_ms<=now.ms AND now.ms<expires_at_ms",
    )
    .bind(cluster)
    .bind(id)
    .bind(confirmed)
    .execute(db)
    .await
    .map_err(|_| Error::Unavailable)?;
    if changed.rows_affected() != 1 {
        return Err(Error::Conflict);
    }
    Ok(())
}
