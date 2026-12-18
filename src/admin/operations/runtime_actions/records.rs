//! 完整父操作与逐目标原进度共同读取；低敏页面投影不得取代持久原文的严格复验。

use super::{
    model::{Assessment, Frozen},
    progress::{ContextView, Progress, Terminal, TerminalKind, Writer},
};
use crate::{
    admin::operations::{connection::Reading, model::Error, store::Store},
    control::runtime_actions::{
        command::{EffectRole, Intent},
        inspection::Outcome,
    },
};
use serde::de::DeserializeOwned;
use sqlx::{postgres::PgRow, PgConnection, Row};
use std::time::Duration;

pub(super) struct Target {
    pub(super) intent: Option<Intent>,
    pub(super) progress: Option<Progress>,
    pub(super) next_at_ms: u64,
    pub(super) last_error: Option<String>,
}

pub(super) struct Stored {
    pub(super) frozen: Frozen,
    pub(super) digest: [u8; 32],
    pub(super) state: String,
    pub(super) cancel_requested: bool,
    pub(super) queued: bool,
    pub(super) event_sequence: u64,
    pub(super) event_id: Option<String>,
    pub(super) target_cursor: usize,
    pub(super) execute_after_ms: u64,
    pub(super) next_at_ms: u64,
    pub(super) targets: Vec<Target>,
    pub(super) owner: Option<Vec<u8>>,
    pub(super) fence: u64,
    pub(super) lease_until_ms: u64,
}

impl Stored {
    /// 业务作用：在同一已有事务中重建原父操作和完整分母，损坏的记录不能重新解释为可首次执行。
    ///
    /// 参数说明：
    /// - `connection`：调用者持有的同源事务连接，不跨节点网络等待。
    /// - `cluster`：永久绑定的集群身份。
    /// - `operation`：已经规范验证的原操作身份。
    /// - `lock`：推进事务必须锁住父记录；只读快照保持为假。
    ///
    /// 返回：完整且与原 SHA、各目标意图和逐步记录一致的事实；缺记录或任何矛盾拒绝。
    pub(super) async fn load(
        connection: &mut PgConnection,
        cluster: &str,
        operation: &str,
        lock: bool,
    ) -> Result<Self, Error> {
        let query = if lock {
            "SELECT * FROM naway_runtime_parents WHERE cluster_id = $1 AND operation_id = $2 FOR UPDATE"
        } else {
            "SELECT * FROM naway_runtime_parents WHERE cluster_id = $1 AND operation_id = $2"
        };
        let row = sqlx::query(query)
            .bind(cluster)
            .bind(operation)
            .fetch_optional(&mut *connection)
            .await
            .map_err(super::store::database_error)?
            .ok_or(Error::Missing)?;
        let frozen_bytes: Vec<u8> = row.try_get("frozen").map_err(|_| Error::Unavailable)?;
        let digest: Vec<u8> = row
            .try_get("frozen_digest")
            .map_err(|_| Error::Unavailable)?;
        let frozen = Frozen::decode(&frozen_bytes, &digest).map_err(|_| Error::Unavailable)?;
        if frozen.cluster != cluster || frozen.operation_id != operation {
            return Err(Error::Unavailable);
        }
        let rows = sqlx::query("SELECT * FROM naway_runtime_targets WHERE cluster_id = $1 AND operation_id = $2 ORDER BY target_index")
            .bind(cluster).bind(operation).fetch_all(&mut *connection).await.map_err(super::store::database_error)?;
        if rows.len() != frozen.targets.len() {
            return Err(Error::Unavailable);
        }
        let targets = rows
            .into_iter()
            .enumerate()
            .map(|(index, row)| Target::decode(&frozen, index, row))
            .collect::<Result<_, _>>()?;
        let target_cursor =
            usize::try_from(number(&row, "target_cursor")?).map_err(|_| Error::Unavailable)?;
        if target_cursor >= frozen.targets.len() {
            return Err(Error::Unavailable);
        }
        Ok(Self {
            frozen,
            digest: digest.try_into().map_err(|_| Error::Unavailable)?,
            state: row.try_get("state").map_err(|_| Error::Unavailable)?,
            cancel_requested: row
                .try_get("cancel_requested")
                .map_err(|_| Error::Unavailable)?,
            queued: row.try_get("queued").map_err(|_| Error::Unavailable)?,
            event_sequence: number(&row, "event_sequence")?,
            event_id: row.try_get("event_id").map_err(|_| Error::Unavailable)?,
            target_cursor,
            execute_after_ms: number(&row, "execute_after_ms")?,
            next_at_ms: number(&row, "next_at_ms")?,
            targets,
            owner: row.try_get("owner").map_err(|_| Error::Unavailable)?,
            fence: number(&row, "fence")?,
            lease_until_ms: number(&row, "lease_until_ms")?,
        })
    }

    /// 业务作用：从原共享写者的稳定结果生成当前节点决定条件，不因缺席或后来节点改变写者。
    ///
    /// 参数说明：
    /// - `intent`：原固定位置的完整节点意图。
    /// - `now_ms`：本事务取得控制权之后读取的实际数据库时刻。
    ///
    /// 返回：原期限、取消状态和释放阶段；观察者等待原写者已知完成，失败不会重选写者。
    pub(super) fn view(&self, intent: &Intent, now_ms: u64) -> ContextView {
        let writer = match &intent.target.effect {
            EffectRole::SharedObserver {
                writer,
                ..
            } => self
                .targets
                .iter()
                .find(|target| {
                    target
                        .intent
                        .as_ref()
                        .is_some_and(|intent| &intent.target.node_id == writer)
                })
                .and_then(|target| target.progress.as_ref())
                .and_then(|progress| progress.terminal.as_ref())
                .map_or(Writer::Pending, |terminal| {
                    if terminal.kind == TerminalKind::Completed {
                        Writer::Confirmed
                    } else {
                        Writer::Failed
                    }
                }),
            _ => Writer::Confirmed,
        };
        ContextView {
            now_ms,
            execute_after_ms: self.execute_after_ms,
            cancel: self.cancel_requested,
            writer,
            release: self.state == "settling",
        }
    }
}

impl Target {
    /// 业务作用：核对单目标的原位置、能力结果和进度，缺席条目只保留分母而不补造执行意图。
    ///
    /// 参数说明：
    /// - `frozen`：已经完整复验的原父操作。
    /// - `index`：全目标原位置，不能按在线集合重新编号。
    /// - `row`：同一原位置的受管行。
    ///
    /// 返回：严格进度；意图摘要、原启动、结果或分母不一致时拒绝。
    fn decode(frozen: &Frozen, index: usize, row: PgRow) -> Result<Self, Error> {
        let member = &frozen.targets[index].member;
        let node: String = row.try_get("node_id").map_err(|_| Error::Unavailable)?;
        let boot: Option<String> = row
            .try_get("original_boot_id")
            .map_err(|_| Error::Unavailable)?;
        let initial: String = row
            .try_get("initial_outcome")
            .map_err(|_| Error::Unavailable)?;
        let expected = match &member.assessment {
            Assessment::Unavailable => "unavailable",
            Assessment::Checked {
                evidence,
                ..
            } => match evidence.outcome {
                Outcome::Available {
                    ..
                } => "available",
                Outcome::Unsupported => "unsupported",
            },
        };
        if number(&row, "target_index")? != index as u64
            || node != member.node_id
            || boot != member.boot_id
            || initial != expected
        {
            return Err(Error::Unavailable);
        }
        let intent = frozen.intent(index).map_err(|_| Error::Unavailable)?;
        let stored_digest: Option<Vec<u8>> = row
            .try_get("intent_digest")
            .map_err(|_| Error::Unavailable)?;
        let actual_digest = intent
            .as_ref()
            .map(|intent| intent.fingerprint())
            .transpose()
            .map_err(|_| Error::Unavailable)?;
        if stored_digest.as_deref() != actual_digest.as_ref().map(|value| value.as_slice()) {
            return Err(Error::Unavailable);
        }
        let progress = if let Some(intent) = &intent {
            let terminal_kind = text_value(&row, "terminal_kind")?;
            let terminal_report = bytes_value(&row, "terminal_report")?;
            let terminal = match (terminal_kind, terminal_report) {
                (None, None) => None,
                (Some(kind), Some(report)) => Some(Terminal {
                    kind,
                    report,
                }),
                _ => return Err(Error::Unavailable),
            };
            let progress = Progress {
                prepare_sent_at_ms: optional_number(&row, "prepare_sent_at_ms")?,
                execute_sent_at_ms: optional_number(&row, "execute_sent_at_ms")?,
                cancel_sent_at_ms: optional_number(&row, "cancel_sent_at_ms")?,
                release_sent_at_ms: optional_number(&row, "release_sent_at_ms")?,
                wire_sequence: number(&row, "wire_sequence")?,
                wire_phase: text_value(&row, "wire_phase")?,
                report_sequence: number(&row, "report_sequence")?,
                report_phase: text_value(&row, "report_phase")?,
                prepare_report: bytes_value(&row, "prepare_report")?,
                last_report: bytes_value(&row, "last_report")?,
                terminal,
                released: row.try_get("released").map_err(|_| Error::Unavailable)?,
                recovery_only: row
                    .try_get("recovery_only")
                    .map_err(|_| Error::Unavailable)?,
                queries: u8::try_from(number(&row, "query_attempts")?)
                    .map_err(|_| Error::Unavailable)?,
            };
            progress.validate(intent).map_err(|_| Error::Unavailable)?;
            Some(progress)
        } else {
            if !row
                .try_get::<bool, _>("settled")
                .map_err(|_| Error::Unavailable)?
                || !row
                    .try_get::<bool, _>("released")
                    .map_err(|_| Error::Unavailable)?
            {
                return Err(Error::Unavailable);
            }
            None
        };
        Ok(Self {
            intent,
            progress,
            next_at_ms: number(&row, "next_at_ms")?,
            last_error: row.try_get("last_error").map_err(|_| Error::Unavailable)?,
        })
    }
}

impl Store {
    /// 业务作用：在同一个只读快照中取得完整原操作，避免跨两次采样拼接新旧目标进度。
    ///
    /// 参数说明：
    /// - `operation`：当前授权范围内的原操作身份。
    ///
    /// 返回：六秒内取得的完整事实；连接、提交或协议异常关闭当前读取，不返回半份原文。
    pub(super) async fn read_runtime(&self, operation: &str) -> Result<Stored, Error> {
        if !self.runtime_installed || !crate::control::runtime_actions::command::hex(operation, 32)
        {
            return Err(Error::Invalid);
        }
        let read = async {
            let mut connection = Reading::acquire(&self.pool)
                .await
                .map_err(|_| Error::Unavailable)?;
            sqlx::query("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY")
                .execute(connection.as_mut())
                .await
                .map_err(super::store::database_error)?;
            let stored = Stored::load(
                connection.as_mut(),
                &self.plan.config.cluster_id,
                operation,
                false,
            )
            .await?;
            sqlx::query("COMMIT")
                .execute(connection.as_mut())
                .await
                .map_err(super::store::database_error)?;
            connection.release().await;
            Ok(stored)
        };
        tokio::time::timeout(Duration::from_secs(6), Box::pin(read))
            .await
            .map_err(|_| Error::Unavailable)?
    }
}

/// 业务作用：读取非负数据库整数，保持大小整数列在同一协议边界内精确转换。
///
/// 参数说明：
/// - `row`：当前受管原记录。
/// - `name`：编译期选择的整数列名。
///
/// 返回：可精确表示的非负整数；负值、类型漂移和缺字段拒绝。
fn number(row: &PgRow, name: &str) -> Result<u64, Error> {
    let value = row
        .try_get::<i64, _>(name)
        .or_else(|_| row.try_get::<i16, _>(name).map(i64::from))
        .map_err(|_| Error::Unavailable)?;
    u64::try_from(value).map_err(|_| Error::Unavailable)
}

/// 业务作用：读取可选发送时刻，缺席表示从未发送，不能以零替代原历史。
///
/// 参数说明：
/// - `row`：原目标行。
/// - `name`：固定发送时刻字段。
///
/// 返回：原缺席或精确非负时刻；非法整数拒绝。
fn optional_number(row: &PgRow, name: &str) -> Result<Option<u64>, Error> {
    row.try_get::<Option<i64>, _>(name)
        .map_err(|_| Error::Unavailable)?
        .map(|value| u64::try_from(value).map_err(|_| Error::Unavailable))
        .transpose()
}

/// 业务作用：把封闭文本列恢复为类型化阶段，未知枚举不降级为默认初态。
///
/// 参数说明：
/// - `row`：原目标行。
/// - `name`：编译期阶段或终态列名。
///
/// 返回：原缺席或严格枚举，未知值拒绝。
fn text_value<T: DeserializeOwned>(row: &PgRow, name: &str) -> Result<Option<T>, Error> {
    row.try_get::<Option<String>, _>(name)
        .map_err(|_| Error::Unavailable)?
        .map(|value| {
            serde_json::from_value(serde_json::Value::String(value)).map_err(|_| Error::Unavailable)
        })
        .transpose()
}

/// 业务作用：恢复原完整报告，禁止截断或未知字段被当成有效节点证据。
///
/// 参数说明：
/// - `row`：原目标行。
/// - `name`：编译期报告列名。
///
/// 返回：严格原文或原缺席，解码异常拒绝。
fn bytes_value<T: DeserializeOwned>(row: &PgRow, name: &str) -> Result<Option<T>, Error> {
    row.try_get::<Option<Vec<u8>>, _>(name)
        .map_err(|_| Error::Unavailable)?
        .map(|value| serde_json::from_slice(&value).map_err(|_| Error::Unavailable))
        .transpose()
}
