//! 逐批放行、暂停与恢复都要求原父修订，显式重发首次执行不会自动推进。

use super::{child, Action, Error, Gate, Progress, Verified};
use sqlx::PgConnection;

pub(super) struct Choice {
    pub batch: u16,
    pub creating: bool,
    count: u16,
    revision: i64,
    action: String,
    replay: bool,
    now: i64,
}

/// 业务作用：核实所有前序工作流均已按批准内容成功且释放原节点占位，补偿结束不等同发布成功。
///
/// 参数说明:
/// - `db`：持有父行和工作流推进锁的同一事务。
/// - `review`：已按完整原目标复验的父记录。
/// - `previous`：已经放行的最后一个批次。
///
/// 返回：原工作流完成且前序每个目标的两份成功收据和释放均可查时通过，封闭或补偿拒绝下一批。
async fn released(db: &mut PgConnection, review: &Verified, previous: u16) -> Result<(), Error> {
    let actual: Vec<(i16,String)> = sqlx::query_as(
        "SELECT r.batch,t.node_id FROM naway_plugin_rollouts r
         JOIN naway_delivery_executions e ON e.cluster_id=r.cluster_id AND e.operation_id=r.operation_id
         JOIN naway_delivery_targets t ON t.cluster_id=e.cluster_id AND t.operation_id=e.operation_id
         JOIN saga_instance i ON i.tenant_id=e.cluster_id AND i.saga_id=e.operation_id
         WHERE r.cluster_id=$1 AND r.proposal_id=$2 AND e.state='complete' AND t.released
           AND i.control_state='ACTIVE' AND i.status='COMPLETED'
           AND t.prepare_outcome='SUCCEEDED' AND t.apply_outcome='SUCCEEDED'
           AND t.prepare_compensation IS NULL AND t.apply_compensation IS NULL
           AND NOT EXISTS (SELECT 1 FROM naway_delivery_slots s WHERE s.cluster_id=t.cluster_id AND s.node_id=t.node_id)
         ORDER BY t.node_id LIMIT 129")
        .bind(&review.record.cluster_id).bind(&review.record.proposal_id)
        .fetch_all(db).await.map_err(|_| Error::Unavailable)?;
    let expected = review.record.targets.iter().filter_map(|row| {
        let batch = row.target.plugin_batch?;
        (batch <= previous).then_some((batch as i16, row.target.node_id.as_str()))
    });
    if actual
        .iter()
        .map(|(batch, id)| (*batch, id.as_str()))
        .ne(expected)
    {
        return Err(Error::Rollout("previous_batch_not_released", None));
    }
    Ok(())
}

/// 业务作用：在已锁父提案上按单调修订裁决一次控制指令，首发重试只查询，不能隐式选中下一批。
///
/// 参数说明:
/// - `db`：同一工作流提交事务。
/// - `review`：包含原批次和期限的完整审阅。
/// - `gate`：已认证的操作者及其明确确认的父修订。
/// - `seal`：该次请求确认的完整批准摘要。
/// - `started`：持久父记录是否已经绑定首批。
///
/// 返回：唯一允许追加的事件或原操作回放，跳批、旧修订、暂停中放行和重复恢复均拒绝。
pub(super) async fn choose(
    db: &mut PgConnection,
    review: &Verified,
    gate: &Gate<'_>,
    seal: &[u8],
    started: bool,
) -> Result<Choice, Error> {
    let record = &review.record;
    let count = record
        .targets
        .iter()
        .filter_map(|row| row.target.plugin_batch)
        .max()
        .ok_or(Error::Conflict)?;
    if count < 2
        || usize::from(count) > record.targets.len()
        || (1..=count).any(|number| {
            !record
                .targets
                .iter()
                .any(|row| row.target.plugin_batch == Some(number))
        })
    {
        return Err(Error::Conflict);
    }
    let prior: Option<(i64,i16,String)> = sqlx::query_as(
        "SELECT revision,batch,action FROM naway_plugin_rollouts WHERE cluster_id=$1 AND proposal_id=$2
         AND review_digest=$3 AND batch_count=$4 ORDER BY revision DESC LIMIT 1")
        .bind(&record.cluster_id).bind(&record.proposal_id).bind(seal).bind(count as i16)
        .fetch_optional(&mut *db).await.map_err(|_| Error::Unavailable)?;
    if started != prior.is_some() {
        return Err(Error::Unavailable);
    }
    let now: i64 =
        sqlx::query_scalar("SELECT floor(extract(epoch FROM clock_timestamp())*1000)::bigint")
            .fetch_one(&mut *db)
            .await
            .map_err(|_| Error::Unavailable)?;
    let mut choice = Choice {
        batch: 1,
        creating: !started,
        count,
        revision: 1,
        action: "start".to_owned(),
        replay: false,
        now,
    };
    match (prior, gate.directive) {
        (None, None) => {}
        (None, Some(_)) => return Err(Error::Conflict),
        (Some((revision, batch, action)), None) => {
            // 原始 execute 只返回最近的真实子操作，断线重试不能被当作放行授权。
            choice.revision = revision;
            choice.batch = batch as u16;
            choice.action = action;
            choice.replay = true;
            return Ok(choice);
        }
        (Some((revision, batch, action)), Some(command)) => {
            if command.revision != revision
                || action == "freeze"
                || batch as u16 >= count
                || revision >= 1024
            {
                return Err(Error::Rollout("revision_or_state_changed", None));
            }
            choice.revision = revision + 1;
            choice.batch = batch as u16;
            choice.action = match command.action {
                Action::Pause if action != "pause" => "pause",
                Action::Resume if action == "pause" => "resume",
                Action::Freeze => "freeze",
                Action::Advance if action != "pause" => {
                    // 已提交批次独立完成并释放后，后续批次才能取得自己的文件写权。
                    released(db, review, choice.batch).await?;
                    choice.batch += 1;
                    choice.creating = true;
                    "advance"
                }
                _ => return Err(Error::Rollout("action_not_allowed", None)),
            }
            .to_owned();
        }
    }
    if !matches!(choice.action.as_str(), "pause" | "freeze")
        && !(record.issued_at_ms..record.expires_at_ms).contains(&now)
    {
        return Err(Error::Expired);
    }
    Ok(choice)
}

impl Choice {
    /// 业务作用：把控制修订和本批唯一子提案写入同一工作流事务，父审批保持全量目标和原受理代际。
    ///
    /// 参数说明:
    /// - `db`：仍持有原代际与父提案锁的连接。
    /// - `review`：按原目标顺序完整复验的批准记录。
    /// - `gate`：命令的实际授权主体。
    /// - `seal`：全批共享批准摘要。
    ///
    /// 返回：实际子操作和新修订，创建失败或后续工作流未提交时不留下控制事件。
    pub(super) async fn record(
        &self,
        db: &mut PgConnection,
        review: &Verified,
        gate: &Gate<'_>,
        seal: &[u8],
    ) -> Result<Progress, Error> {
        let record = &review.record;
        let operation_id = child(&record.proposal_id, seal, self.batch);
        if self.creating {
            let targets = record
                .targets
                .iter()
                .filter(|row| row.target.plugin_batch == Some(self.batch))
                .map(|row| &row.target)
                .collect::<Vec<_>>();
            let targets = serde_json::to_vec(&targets).map_err(|_| Error::Unavailable)?;
            // 子操作与父提案共用候选和原审批，独立占用有限的提案容量。保留键含有客户端不可用的分隔符。
            let inserted = sqlx::query(
                "INSERT INTO naway_operation_proposals
                 (cluster_id,id,scope,domain,creator,reviewer,client_key,authority,candidate,candidate_digest,
                  targets,state,created_at_ms,expires_at_ms,updated_at_ms,admission_epoch)
                 SELECT cluster_id,$3,scope,domain,creator,reviewer,$4,authority,candidate,candidate_digest,
                  $5,state,$6,expires_at_ms,$6,admission_epoch FROM naway_operation_proposals
                 WHERE cluster_id=$1 AND id=$2 AND state='approved' AND expires_at_ms>$6")
                .bind(&record.cluster_id).bind(&record.proposal_id).bind(&operation_id)
                .bind(format!("@rollout/{}/{}",record.proposal_id,self.batch)).bind(targets).bind(self.now)
                .execute(&mut *db).await.map_err(|error| match error.as_database_error().and_then(|e| e.code()).as_deref() {
                    Some("PN001") => Error::Capacity,
                    Some("23505") => Error::Conflict,
                    _ => Error::Unavailable,
                })?;
            if inserted.rows_affected() != 1 {
                return Err(Error::Conflict);
            }
            if self.batch == 1 {
                // 父提案与首批同时取得保留资格，清理不能删除后续恢复使用的完整证据。
                let saved = sqlx::query(
                    "UPDATE naway_operation_proposals SET execution_started=true,updated_at_ms=$3
                    WHERE cluster_id=$1 AND id=$2 AND NOT execution_started",
                )
                .bind(&record.cluster_id)
                .bind(&record.proposal_id)
                .bind(self.now)
                .execute(&mut *db)
                .await
                .map_err(|_| Error::Unavailable)?;
                if saved.rows_affected() != 1 {
                    return Err(Error::Conflict);
                }
            }
        }
        if !self.replay {
            // 若后续 NASA 命令创建失败，同一事务回滚事件和全部占位，禁止先对外发布新批次。
            sqlx::query("INSERT INTO naway_plugin_rollouts
                (cluster_id,proposal_id,revision,review_digest,batch_count,batch,action,actor,operation_id,created_at_ms)
                VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)")
                .bind(&record.cluster_id).bind(&record.proposal_id).bind(self.revision).bind(seal)
                .bind(self.count as i16).bind(self.batch as i16).bind(&self.action).bind(gate.principal)
                .bind(self.creating.then_some(&operation_id)).bind(self.now)
                .execute(db).await.map_err(|_| Error::Unavailable)?;
        }
        Ok(Progress {
            operation_id,
            batch: self.batch,
            batch_count: self.count,
            revision: self.revision,
            action: self.action.clone(),
            replayed: self.replay,
        })
    }
}
