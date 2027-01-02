//! 共享持久写权在任何注册副作用之前占有，未知结果始终保留排他事实。

use anyhow::{ensure, Context, Result};
use nasa::discovery::runtime::{RegistrationState, RegistrationStatus};
use sqlx::postgres::PgPoolOptions;
use sqlx::PgPool;
use std::{collections::BTreeMap, time::Duration};

pub(crate) struct Writer {
    pool: PgPool,
    identity: String,
    targets: BTreeMap<String, String>,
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
    /// 业务作用：复核关闭报告覆盖该持久写者实际占有的全部注册目标。
    /// 参数说明:
    /// - `statuses`：由本写者原 owner 交付的逐目标关闭结果。
    ///
    /// 返回：每个实际占用目标均确认摘除时为真，报告缺席或结果未知均保持阻断。
    pub(crate) fn confirmed_removed(&self, statuses: &[RegistrationStatus]) -> bool {
        self.targets.keys().all(|target| {
            statuses
                .iter()
                .any(|item| item.id == *target && item.state == RegistrationState::Removed)
        })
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
            ensure!(
                inserted == 1,
                "managed registry target {target} is already reserved"
            );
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
