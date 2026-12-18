//! 当前事件只拥有一次持久发送决定，回包未知后的后继事件只能回读原责任。

use super::{
    model::Frozen,
    progress::{Next, Progress},
    queue::Pending,
    records::Stored,
    store::database_error,
};
use crate::{
    admin::operations::{
        execution::lease::clock::{Proof, Stamp},
        model::Error,
        store::{Store, DATASOURCE},
    },
    control::runtime_actions::{
        command::{Command, Delivery, Intent, Phase},
        input::decimal,
        report::Report,
    },
};
use nasa::outbox::OutboxEvent;
use sqlx::{PgConnection, Row};

pub(super) struct Sending {
    pub(super) intent: Intent,
    pub(super) phase: Phase,
    pub(super) ingress_authority: [u8; 32],
    sequence: u64,
    event_id: String,
    index: usize,
    owner: [u8; 16],
    fence: u64,
    clock: Option<Proof>,
}

impl Sending {
    /// 业务作用：消费已明确提交的发送权并绑定当前实际会话，签名窗口不能延长原业务期限。
    ///
    /// 参数说明：
    /// - `issuer`：当前发行计划的节点身份。
    /// - `boot`：当前接收方真实启动，查询可跨重启而原业务目标保持不变。
    /// - `session`：当前已认证会话，不来自冻结请求。
    ///
    /// 返回：最多一次可签名的完整命令；时钟、预算或原期限不足拒绝，已记发送事实仍保留。
    pub(super) fn command(
        &mut self,
        issuer: String,
        boot: String,
        session: [u8; 32],
    ) -> Result<Command, Error> {
        let clock = self.clock.take().ok_or(Error::Conflict)?;
        let (issued, mut expires) = clock.window(Stamp::now()?)?;
        if matches!(self.phase, Phase::Prepare | Phase::Execute) {
            expires =
                expires.min(decimal(&self.intent.deadline_at_ms).map_err(|_| Error::Invalid)?);
            if expires.saturating_sub(issued) < 1000 {
                return Err(Error::Expired);
            }
        }
        let command = Command {
            schema: 1,
            intent: self.intent.clone(),
            phase: self.phase,
            delivery: Delivery {
                issuer_node_id: issuer,
                receiving_boot_id: boot,
                session,
                fence: self.fence,
                issued_at_ms: issued.to_string(),
                expires_at_ms: expires.to_string(),
            },
        };
        command.message().map_err(|_| Error::Invalid)?;
        Ok(command)
    }
}

impl Store {
    /// 业务作用：在同一租约事务中选择一个原目标并先保存发送标记，重复事件不会再次触碰节点网络。
    ///
    /// 参数说明：
    /// - `event`：NASA 当前领取的独立聚合事件。
    /// - `owner`：本进程固定随机发送 owner。
    /// - `running`：事务前后复验同一管理运行权。
    /// - `authorize`：按实际阶段复验原主体与当前精确范围，查询不能取得新增效果权。
    ///
    /// 返回：明确提交后的一次性发送证明，或可确认退场的过时/等待事件；未知提交绝不返回签发权。
    pub(super) async fn prepare_runtime_send(
        &self,
        event: &OutboxEvent,
        owner: &[u8; 16],
        running: &(dyn Fn() -> Result<(), Error> + Send + Sync),
        authorize: &(dyn Fn(&Frozen, &Intent, Phase) -> Result<(), Error> + Send + Sync),
    ) -> Result<Option<Sending>, Error> {
        running()?;
        let pending = Pending::decode(event, &self.plan.config.cluster_id)?;
        let sequence = decimal(&pending.sequence).map_err(|_| Error::Invalid)?;
        let original = self.read_runtime(&pending.operation_id).await?;
        if !matches_event(&original, event, sequence) {
            return Ok(None);
        }
        let started = Stamp::now()?;
        let prepared = self
            .transaction(Box::pin(async {
                running()?;
                let mut connection = nasa::tx::pgsql::mandatory_conn_for(DATASOURCE)
                    .await
                    .map_err(|_| Error::Unavailable)?;
                // 独立永久水位先于父锁；新fence只属于同一完整原意图，不能借过期Outbox换目标。
                let grant = sqlx::query(
                    "SELECT fence, now_ms, expires_at_ms FROM naway_runtime_acquire($1,$2,$3,$4)",
                )
                .bind(&self.plan.config.cluster_id)
                .bind(&pending.operation_id)
                .bind(original.digest.as_slice())
                .bind(owner.as_slice())
                .fetch_one(connection.as_mut())
                .await
                .map_err(database_error)?;
                let fence: i64 = grant.try_get("fence").map_err(|_| Error::Unavailable)?;
                let now: i64 = grant.try_get("now_ms").map_err(|_| Error::Unavailable)?;
                let expires: i64 = grant
                    .try_get("expires_at_ms")
                    .map_err(|_| Error::Unavailable)?;
                let mut stored = Stored::load(
                    connection.as_mut(),
                    &self.plan.config.cluster_id,
                    &pending.operation_id,
                    true,
                )
                .await?;
                if !matches_event(&stored, event, sequence) {
                    return Ok(None);
                }
                if stored.targets.iter().any(|target| {
                    target
                        .progress
                        .as_ref()
                        .is_some_and(|progress| progress.wire_sequence == sequence)
                }) {
                    // 标记COMMIT后进程可能尚未签名就退出，也可能已执行而丢包；相同事件无法区分二者，只能退场再查。
                    retire(
                        connection.as_mut(),
                        &stored,
                        owner,
                        fence as u64,
                        sequence,
                        now as u64 + 500,
                    )
                    .await?;
                    running()?;
                    return Ok(None);
                }
                let mut selected = None;
                for offset in 0..stored.targets.len() {
                    let index = (stored.target_cursor + offset) % stored.targets.len();
                    let target = &stored.targets[index];
                    let (Some(intent), Some(progress)) = (&target.intent, &target.progress) else {
                        continue;
                    };
                    if progress.released
                        || (progress.terminal.is_some() && stored.state != "settling")
                        || target.next_at_ms > now as u64
                    {
                        continue;
                    }
                    let view = stored.view(intent, now as u64);
                    match progress
                        .next(intent, view)
                        .map_err(|_| Error::Unavailable)?
                    {
                        Next::Send(phase) => {
                            authorize(&stored.frozen, intent, phase)?;
                            let next = progress
                                .sent(intent, view, sequence, phase)
                                .map_err(|_| Error::Conflict)?;
                            save(
                                connection.as_mut(),
                                &stored,
                                index,
                                &next,
                                now as u64,
                                now as u64,
                                None,
                            )
                            .await?;
                            selected = Some((intent.clone(), phase, index));
                            break;
                        }
                        Next::Wait(next_at) => {
                            save(
                                connection.as_mut(),
                                &stored,
                                index,
                                progress,
                                now as u64,
                                next_at,
                                None,
                            )
                            .await?;
                            stored.targets[index].next_at_ms = next_at;
                        }
                        Next::Dormant | Next::Done => {
                            save(
                                connection.as_mut(),
                                &stored,
                                index,
                                progress,
                                now as u64,
                                i64::MAX as u64,
                                None,
                            )
                            .await?;
                            stored.targets[index].next_at_ms = i64::MAX as u64;
                        }
                    }
                }
                if let Some((intent, phase, index)) = selected {
                    running()?;
                    authorize(&stored.frozen, &intent, phase)?;
                    Ok(Some((intent, phase, index, fence, now, expires)))
                } else {
                    let next_at = next_due(&stored);
                    retire(
                        connection.as_mut(),
                        &stored,
                        owner,
                        fence as u64,
                        sequence,
                        next_at,
                    )
                    .await?;
                    running()?;
                    Ok(None)
                }
            }))
            .await?;
        running()?;
        let Some((intent, phase, index, fence, now, expires)) = prepared else {
            return Ok(None);
        };
        // 只有明确提交且往返处于双时钟包络内才产生签发证明；慢提交保留标记但没有网络发送权。
        let clock = Proof::confirmed(started, Stamp::now()?, now, expires)?;
        Ok(Some(Sending {
            intent,
            phase,
            ingress_authority: original.frozen.ingress_authority,
            sequence,
            event_id: event.event_id.clone(),
            index,
            owner: *owner,
            fence: fence as u64,
            clock: Some(clock),
        }))
    }

    /// 业务作用：在当前原租约下保存节点完整报告，再让原Outbox事件退场，不在旧事件ACK前占用后继配额。
    ///
    /// 参数说明：
    /// - `sending`：已明确提交的原发送身份。
    /// - `report`：实际节点返回且当前会话验证通过的完整原报告。
    /// - `authorize`：提交前后复验原快照、阶段权限及实际接收会话。
    ///
    /// 返回：报告和队列退场均明确提交后成功；未知COMMIT不确认RPC，后继只查询原发送责任。
    pub(super) async fn accept_runtime_report(
        &self,
        sending: &Sending,
        report: &Report,
        authorize: &(dyn Fn() -> Result<(), Error> + Send + Sync),
    ) -> Result<(), Error> {
        self.transaction(Box::pin(async {
            authorize()?;
            let mut connection = nasa::tx::pgsql::mandatory_conn_for(DATASOURCE)
                .await
                .map_err(|_| Error::Unavailable)?;
            let mut stored = Stored::load(
                connection.as_mut(),
                &self.plan.config.cluster_id,
                &sending.intent.operation_id,
                true,
            )
            .await?;
            let now = now(connection.as_mut()).await?;
            require_send(&stored, sending, now)?;
            let progress = stored.targets[sending.index]
                .progress
                .as_ref()
                .ok_or(Error::Unavailable)?;
            let next = progress
                .observed(
                    &sending.intent,
                    sending.sequence,
                    sending.phase,
                    report.clone(),
                )
                .map_err(|_| Error::Conflict)?;
            let next_at = if next.terminal.is_some() || next.released {
                i64::MAX as u64
            } else {
                now + 500
            };
            save(
                connection.as_mut(),
                &stored,
                sending.index,
                &next,
                now,
                next_at,
                None,
            )
            .await?;
            stored.targets[sending.index].progress = Some(next);
            stored.targets[sending.index].next_at_ms = next_at;
            stored.target_cursor = (sending.index + 1) % stored.targets.len();
            retire(
                connection.as_mut(),
                &stored,
                &sending.owner,
                sending.fence,
                sending.sequence,
                next_due(&stored),
            )
            .await?;
            authorize()?;
            Ok(())
        }))
        .await?;
        authorize()
    }

    /// 业务作用：发送后网络失败只记录未知并退场，原持久标记留给新的查询事件，绝不重发原效果。
    ///
    /// 参数说明：
    /// - `sending`：原事件已经明确保存的唯一发送身份。
    /// - `authorize`：同一运行权的当前复验，不凭网络错误猜测节点未执行。
    ///
    /// 返回：未知责任和队列退场明确提交后成功；失权或未知事务保留事件供接管读取。
    pub(super) async fn fail_runtime_send(
        &self,
        sending: &Sending,
        authorize: &(dyn Fn() -> Result<(), Error> + Send + Sync),
    ) -> Result<(), Error> {
        self.transaction(Box::pin(async {
            authorize()?;
            let mut connection = nasa::tx::pgsql::mandatory_conn_for(DATASOURCE)
                .await
                .map_err(|_| Error::Unavailable)?;
            let stored = Stored::load(
                connection.as_mut(),
                &self.plan.config.cluster_id,
                &sending.intent.operation_id,
                true,
            )
            .await?;
            let now = now(connection.as_mut()).await?;
            require_send(&stored, sending, now)?;
            let progress = stored.targets[sending.index]
                .progress
                .as_ref()
                .ok_or(Error::Unavailable)?;
            save(
                connection.as_mut(),
                &stored,
                sending.index,
                progress,
                now,
                now + 500,
                Some("outcome_unknown"),
            )
            .await?;
            retire(
                connection.as_mut(),
                &stored,
                &sending.owner,
                sending.fence,
                sending.sequence,
                now + 500,
            )
            .await?;
            authorize()?;
            Ok(())
        }))
        .await
    }
}

/// 业务作用：只确认当前父队列头，过时事件不能占用后来事件的节点发送权。
///
/// 参数说明：
/// - `stored`：原父操作的实际完整状态。
/// - `event`：NASA 已领取的原事件。
/// - `sequence`：原事件已规范解析的序号。
///
/// 返回：仍是同一已排队且未完成的队列头时为真。
fn matches_event(stored: &Stored, event: &OutboxEvent, sequence: u64) -> bool {
    stored.queued
        && stored.state != "complete"
        && stored.event_sequence == sequence
        && stored.event_id.as_deref() == Some(&event.event_id)
}

/// 业务作用：报告提交只能归属仍有效的原发送租约，后来的owner不能替旧会话确认结果。
///
/// 参数说明：
/// - `stored`：在父锁内重读的完整事实。
/// - `sending`：实际发送原身份。
/// - `now_ms`：锁后数据库时刻。
///
/// 返回：原owner、fence、事件和目标标记仍一致才成功，失权和迟到均拒绝。
fn require_send(stored: &Stored, sending: &Sending, now_ms: u64) -> Result<(), Error> {
    if !stored.queued
        || stored.event_sequence != sending.sequence
        || stored.event_id.as_deref() != Some(&sending.event_id)
        || stored.owner.as_deref() != Some(sending.owner.as_slice())
        || stored.fence != sending.fence
        || stored.lease_until_ms <= now_ms
        || stored
            .targets
            .get(sending.index)
            .and_then(|target| target.progress.as_ref())
            .is_none_or(|progress| {
                progress.wire_sequence != sending.sequence
                    || progress.wire_phase != Some(sending.phase)
            })
    {
        return Err(Error::Conflict);
    }
    Ok(())
}

/// 业务作用：保存原完整进度而不丢失首次标记和稳定结果，数据库触发器再次约束合法后继。
///
/// 参数说明：
/// - `connection`：同一父操作推进事务。
/// - `stored`：已锁住的原父操作。
/// - `index`：原全分母位置。
/// - `progress`：严格原模型产生的完整后继。
/// - `now_ms`：数据库当前时刻。
/// - `next_at`：下一次有限调度时刻，永久未知用整数最大值保持休眠。
/// - `error`：固定低敏失败原因，不保存底层错误正文。
///
/// 返回：同一目标一行更新成功；串域、旧权威或非法进度拒绝。
pub(super) async fn save(
    connection: &mut PgConnection,
    stored: &Stored,
    index: usize,
    progress: &Progress,
    now_ms: u64,
    next_at: u64,
    error: Option<&str>,
) -> Result<(), Error> {
    let owner = stored
        .owner
        .as_deref()
        .filter(|owner| owner.len() == 16)
        .ok_or(Error::Conflict)?;
    let fence = stored.fence;
    let intent = stored
        .targets
        .get(index)
        .and_then(|target| target.intent.as_ref())
        .ok_or(Error::Invalid)?;
    progress.validate(intent).map_err(|_| Error::Invalid)?;
    let phase = progress.wire_phase.map(phase_name);
    let report_phase = progress.report_phase.map(phase_name);
    let report = progress
        .last_report
        .as_ref()
        .map(serde_json::to_vec)
        .transpose()
        .map_err(|_| Error::Invalid)?;
    let prepare = progress
        .prepare_report
        .as_ref()
        .map(serde_json::to_vec)
        .transpose()
        .map_err(|_| Error::Invalid)?;
    let stage = progress
        .last_report
        .as_ref()
        .map(|report| serde_json::to_value(report.stage))
        .transpose()
        .map_err(|_| Error::Invalid)?;
    let terminal_kind = progress
        .terminal
        .as_ref()
        .map(|terminal| serde_json::to_value(terminal.kind))
        .transpose()
        .map_err(|_| Error::Invalid)?;
    let terminal_report = progress
        .terminal
        .as_ref()
        .map(|terminal| serde_json::to_vec(&terminal.report))
        .transpose()
        .map_err(|_| Error::Invalid)?;
    let updated = sqlx::query("UPDATE naway_runtime_targets SET prepare_sent_at_ms=$4, execute_sent_at_ms=$5, cancel_sent_at_ms=$6, release_sent_at_ms=$7, wire_sequence=$8, wire_phase=$9, report_sequence=$10, report_phase=$11, prepare_report=$12, last_stage=$13, last_report=$14, terminal_kind=$15, terminal_report=$16, settled=$17, released=$18, query_attempts=$19, recovery_only=$20, next_at_ms=$21, source_owner=$22, source_fence=$23, updated_at_ms=$24, last_error=$25 WHERE cluster_id=$1 AND operation_id=$2 AND target_index=$3")
        .bind(&stored.frozen.cluster).bind(&stored.frozen.operation_id).bind(index as i16)
        .bind(progress.prepare_sent_at_ms.map(|value| value as i64)).bind(progress.execute_sent_at_ms.map(|value| value as i64))
        .bind(progress.cancel_sent_at_ms.map(|value| value as i64)).bind(progress.release_sent_at_ms.map(|value| value as i64))
        .bind(progress.wire_sequence as i64).bind(phase).bind(progress.report_sequence as i64).bind(report_phase)
        .bind(prepare).bind(stage.as_ref().and_then(|value| value.as_str())).bind(report)
        .bind(terminal_kind.as_ref().and_then(|value| value.as_str())).bind(terminal_report).bind(progress.terminal.is_some()).bind(progress.released)
        .bind(i16::from(progress.queries)).bind(progress.recovery_only).bind(next_at as i64).bind(owner).bind(fence as i64).bind(now_ms as i64).bind(error)
        .execute(connection).await.map_err(database_error)?;
    if updated.rows_affected() != 1 {
        return Err(Error::Conflict);
    }
    Ok(())
}

/// 业务作用：仅退场当前事件，后继事件必须等待NASA对旧事件的真实确认之后再排队。
///
/// 参数说明：
/// - `connection`：原父记录已锁住的同源事务。
/// - `stored`：同次完整原记录。
/// - `owner`：本进程当前owner。
/// - `fence`：本轮已确认水位。
/// - `sequence`：被退场的唯一原序号。
/// - `next_at`：下一轮检查时间；无剩余可推进节点则休眠保留未知。
///
/// 返回：当前队列头已清除；不会预留另一条事件，也不会释放任何节点占位。
async fn retire(
    connection: &mut PgConnection,
    stored: &Stored,
    owner: &[u8; 16],
    fence: u64,
    sequence: u64,
    next_at: u64,
) -> Result<(), Error> {
    let has_unknown = stored.targets.iter().any(|target| {
        target.progress.as_ref().is_some_and(|progress| {
            !progress.released && (progress.terminal.is_none() || stored.state == "settling")
        })
    });
    let state = if next_at == i64::MAX as u64 && has_unknown {
        "unknown"
    } else {
        stored.state.as_str()
    };
    let updated = sqlx::query("UPDATE naway_runtime_parents SET queued=FALSE, next_at_ms=$6, target_cursor=$7, state=$8, updated_at_ms=greatest(updated_at_ms, floor(extract(epoch FROM clock_timestamp())*1000)::bigint) WHERE cluster_id=$1 AND operation_id=$2 AND owner=$3 AND fence=$4 AND queued AND event_sequence=$5")
        .bind(&stored.frozen.cluster).bind(&stored.frozen.operation_id).bind(owner.as_slice()).bind(fence as i64).bind(sequence as i64)
        .bind(next_at as i64).bind(stored.target_cursor as i16).bind(state).execute(connection).await.map_err(database_error)?;
    if updated.rows_affected() != 1 {
        return Err(Error::Conflict);
    }
    Ok(())
}

/// 业务作用：计算原全分母中仍可推进的最早时刻，已知终态等待整体关闭而未知不自动重新执行。
///
/// 参数说明：
/// - `stored`：当前已更新的原完整进度。
///
/// 返回：原未释放责任的最早调度时刻；全部等待整体关闭或休眠时为最大整数。
pub(super) fn next_due(stored: &Stored) -> u64 {
    stored
        .targets
        .iter()
        .filter_map(|target| {
            target
                .progress
                .as_ref()
                .filter(|progress| {
                    !progress.released
                        && (progress.terminal.is_none() || stored.state == "settling")
                })
                .map(|_| target.next_at_ms)
        })
        .min()
        .unwrap_or(i64::MAX as u64)
}

/// 业务作用：在已经取得父锁后读取实际数据库时刻，等待前采样不能延长过期租约。
///
/// 参数说明：
/// - `connection`：同一推进事务的物理连接。
///
/// 返回：精确正Unix毫秒时刻，读取异常拒绝后续写入。
pub(super) async fn now(connection: &mut PgConnection) -> Result<u64, Error> {
    let value: i64 =
        sqlx::query_scalar("SELECT floor(extract(epoch FROM clock_timestamp())*1000)::bigint")
            .fetch_one(connection)
            .await
            .map_err(database_error)?;
    u64::try_from(value)
        .ok()
        .filter(|value| *value > 0)
        .ok_or(Error::Unavailable)
}

/// 业务作用：保持持久阶段为封闭文本，不能由外部字符串选择另一类节点动作。
///
/// 参数说明：
/// - `phase`：严格运行态模型裁决的原阶段。
///
/// 返回：五种规范持久值之一。
fn phase_name(phase: Phase) -> &'static str {
    match phase {
        Phase::Prepare => "prepare",
        Phase::Execute => "execute",
        Phase::Query => "query",
        Phase::Cancel => "cancel",
        Phase::Release => "release",
    }
}
