//! 共享持久写权在任何注册副作用之前占有，未知结果始终保留排他事实。

use anyhow::{bail, ensure, Context, Result};
use nasa::discovery::runtime::{CloseReport, RegistrationState, RegistrationStatus};
use serde::Serialize;
use sqlx::postgres::PgPoolOptions;
use sqlx::PgPool;
use std::{collections::BTreeMap, time::Duration};

pub(crate) struct Writer {
    pool: PgPool,
    identity: String,
    targets: BTreeMap<String, String>,
}

/// 原写者的退役证据用于排查交接，持久排他仍由原 PostgreSQL 注册键决定。
#[derive(Clone, Serialize)]
pub(crate) struct Withdrawal {
    writer_id: String,
    deadline_elapsed: Option<bool>,
    provider_errors: BTreeMap<String, String>,
    targets: Vec<WithdrawalTarget>,
}

#[derive(Clone, Serialize)]
struct WithdrawalTarget {
    id: String,
    qualifier: Option<String>,
    registration_state: Option<String>,
    error_code: Option<String>,
    authority: ReleaseEvidence,
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum ReleaseEvidence {
    Retained,
    OutcomeUnknown,
    ConfirmedReleased,
}

impl Withdrawal {
    /// 业务作用：在原 PostgreSQL 事务确认后合并各已摘除目标的写权归还事实。
    /// 参数说明: 无。
    ///
    /// 返回：已确认删除的原键标为已归还，其他键仍保持保留。
    pub(in crate::upstream) fn confirm_release(&mut self) {
        for target in &mut self.targets {
            if target.authority == ReleaseEvidence::OutcomeUnknown {
                target.authority = ReleaseEvidence::ConfirmedReleased;
            }
        }
    }

    /// 业务作用：判断退役证据是否足以允许下一组申请同一实际注册身份。
    /// 参数说明: 无。
    ///
    /// 返回：所有已保留键均证实归还且连接关闭报告完整时为真。
    pub(in crate::upstream) fn fully_released(&self) -> bool {
        self.deadline_elapsed == Some(false)
            && self.provider_errors.is_empty()
            && self
                .targets
                .iter()
                .all(|target| target.authority == ReleaseEvidence::ConfirmedReleased)
    }
}

/// 业务作用: 生成每次注册发布的独立写者引用，用于匹配持久排他记录与远端事实。
///
/// 参数说明: 无。
///
/// 返回: 节点本次随机身份；随机源失效时终止发布。
pub(crate) fn writer_identity() -> Result<String> {
    use std::fmt::Write;

    let mut nonce = [0_u8; 16];
    getrandom::getrandom(&mut nonce)
        .map_err(|error| anyhow::anyhow!("allocate registration writer identity: {error}"))?;
    let mut identity = String::with_capacity(32);
    for byte in nonce {
        write!(identity, "{byte:02x}")?;
    }
    Ok(identity)
}

impl Writer {
    /// 业务作用：按实际占有的目标整理退役证据，保留缺失或未知结果的独立含义。
    /// 参数说明:
    /// - `report`：原 owner 交付的最终关闭结果，缺席时写权均未进入归还。
    ///
    /// 返回：只使用本写者和受信状态的低敏证据，预计归还的键在事务确认前保持未知。
    pub(in crate::upstream) fn withdrawal(&self, report: Option<&CloseReport>) -> Withdrawal {
        let statuses = report
            .map(|report| report.registrations.as_slice())
            .unwrap_or_default();
        let targets = self
            .targets
            .keys()
            .map(|id| {
                let status = statuses.iter().find(|status| status.id == *id);
                WithdrawalTarget {
                    id: id.clone(),
                    qualifier: status.map(|status| status.connection.clone()),
                    registration_state: status.map(|status| format!("{:?}", status.state)),
                    error_code: status
                        .and_then(|status| status.error.as_ref())
                        .map(|error| format!("{:?}", error.code)),
                    // 远端确认摘除仅允许尝试归还，不能在 PostgreSQL 确认前宣告占用消失。
                    authority: if status
                        .is_some_and(|status| status.state == RegistrationState::Removed)
                    {
                        ReleaseEvidence::OutcomeUnknown
                    } else {
                        ReleaseEvidence::Retained
                    },
                }
            })
            .collect();
        let provider_errors = report
            .map(|report| {
                report
                    .provider_errors
                    .iter()
                    .map(|(connection, error)| (connection.clone(), format!("{:?}", error.code)))
                    .collect()
            })
            .unwrap_or_default();
        Withdrawal {
            writer_id: self.identity.clone(),
            deadline_elapsed: report.map(|report| report.deadline_elapsed),
            provider_errors,
            targets,
        }
    }

    /// 业务作用: 在任何远端注册写入前持久占有整组实际注册键，编排进程退出也不能自动接管。
    ///
    /// 参数说明:
    /// - `database_url`：部署方批准的共享 PostgreSQL 写权存储。
    /// - `identity`：本轮持久写者身份，随实际实例写入用于查证。
    /// - `targets`：各注册目标到归一化远端键的冻结映射。
    ///
    /// 返回: 全组排他写权成功提交时返回凭据。冲突或提交结果未知时宿主禁止启动写入。
    pub(crate) async fn claim(
        database_url: &str,
        identity: String,
        targets: BTreeMap<String, String>,
    ) -> Result<Self> {
        let pool = PgPoolOptions::new()
            .max_connections(1)
            .acquire_timeout(Duration::from_secs(3))
            .connect(database_url)
            .await
            .map_err(|_| anyhow::anyhow!("managed registration authority unavailable"))?;
        let mut tx = pool.begin().await.context("begin registry writer claim")?;
        sqlx::query("SELECT set_config('statement_timeout', '3000', true)")
            .execute(&mut *tx)
            .await
            .context("set registry writer transaction deadline")?;
        // 注册写入不能早于写权的持久确认，即使数据库连接的会话默认关闭同步提交。
        sqlx::query("SELECT set_config('synchronous_commit', 'on', true)")
            .execute(&mut *tx)
            .await
            .context("require durable registry writer commit")?;
        let mut ordered: Vec<_> = targets.iter().collect();
        ordered.sort_by(|left, right| left.1.cmp(right.1));
        for (target, key) in ordered {
            // 按真实键统一加锁顺序。留存的旧占用可能仍对应未知写入，不能由启动者覆盖。
            let inserted = sqlx::query(
                "INSERT INTO naway_discovery_registration_writer (registration_key, writer_id, target_id) \
                 VALUES ($1, $2, $3) ON CONFLICT (registration_key) DO NOTHING",
            )
            .bind(key)
            .bind(&identity)
            .bind(target)
            .execute(&mut *tx)
            .await
            .context("reserve registry writer key")?
            .rows_affected();
            if inserted != 1 {
                // 重启后仍按原持久记录定位争用。读回缺失不能把已经发生的争用解释为获得写权。
                let writer: Option<String> = sqlx::query_scalar(
                    "SELECT writer_id FROM naway_discovery_registration_writer WHERE registration_key = $1",
                )
                .bind(key)
                .fetch_optional(&mut *tx)
                .await
                .context("read reserved registry writer identity")?;
                if let Some(writer) = writer.filter(|writer| {
                    writer.len() == 32 && writer.bytes().all(|byte| byte.is_ascii_hexdigit())
                }) {
                    bail!(
                        "managed registry target {target} is already reserved by writer {writer}"
                    );
                }
                bail!("managed registry target {target} is already reserved");
            }
        }
        tx.commit().await.context("commit registry writer claim")?;
        Ok(Self {
            pool,
            identity,
            targets,
        })
    }

    /// 业务作用: 只归还已确认摘除目标的持久写权，残留和未知结果继续阻止相同注册键接管。
    ///
    /// 参数说明:
    /// - `statuses`：当前 owner 关闭过程提供的逐目标真实报告。
    ///
    /// 返回: 归还已确认目标；关闭信息缺席或结果未知时保留原记录供查证。
    pub(crate) async fn release(self, statuses: &[RegistrationStatus]) -> Result<()> {
        let mut tx = self
            .pool
            .begin()
            .await
            .context("begin registry writer release")?;
        sqlx::query("SELECT set_config('statement_timeout', '3000', true)")
            .execute(&mut *tx)
            .await
            .context("set registry writer release deadline")?;
        // 后续写者以本次归还为依据申请权威，确认前必须持久提交原键的删除。
        sqlx::query("SELECT set_config('synchronous_commit', 'on', true)")
            .execute(&mut *tx)
            .await
            .context("require durable registry writer release")?;
        for status in statuses
            .iter()
            .filter(|item| item.state == RegistrationState::Removed)
        {
            let Some(key) = self.targets.get(&status.id) else {
                continue;
            };
            // 归还必须命中原写者和目标，不能因晚到的关闭通知删除另一次注册权威。
            let released = sqlx::query(
                "DELETE FROM naway_discovery_registration_writer \
                 WHERE registration_key = $1 AND writer_id = $2 AND target_id = $3",
            )
            .bind(key)
            .bind(&self.identity)
            .bind(&status.id)
            .execute(&mut *tx)
            .await
            .context("release confirmed registry writer key")?
            .rows_affected();
            ensure!(
                released == 1,
                "registration writer authority changed before release"
            );
        }
        tx.commit().await.context("commit registry writer release")
    }
}
