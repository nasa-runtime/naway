//! 域行先于操作行加锁，计算和响应等待均在事务之外。

use super::{Backend, Commit, Decision, Snapshot, Ticket};
use crate::extensions::platform::supervision::Fault;
use naway_plugin::rate::{Proposal, Verdict};
use sqlx::{Postgres, Transaction};
use std::time::Instant;

macro_rules! domain_query {
    ($lock:literal) => {
        concat!(r#"
            SELECT state_version, committed_clock_ms, state_expires_ms, state_bytes,
                   floor(extract(epoch FROM grant_until) * 1000)::bigint
            FROM public.naway_rate_authority_domain
            WHERE authority_id = $1 AND domain_key = $2 AND state_contract = $3 AND grant_ref = $4
              AND writer_epoch = $5 AND grant_epoch = $6 AND enabled
              AND primary_started_at = pg_postmaster_start_time() AND NOT pg_is_in_recovery()
        "#, $lock)
    };
}

pub(super) enum Lock {
    Share,
    Write,
}

pub(super) struct Domain {
    pub(super) tx: Transaction<'static, Postgres>,
    pub(super) now: i64,
    pub(super) observed: Instant,
    pub(super) grant_until: i64,
    pub(super) version: i64,
    pub(super) state: Option<Vec<u8>>,
    expires: Option<i64>,
    committed: i64,
}

pub(super) struct OperationRow {
    pub(super) status: String,
    pub(super) version: Option<i64>,
    pub(super) retry_at: Option<i64>,
}

pub(super) enum Failure {
    Rejected(Fault),
    Unknown,
}

impl From<Fault> for Failure {
    /// 业务作用：保留已知未应用或确定关闭的业务拒绝。
    /// 参数说明:
    /// - `fault`：已经确认的业务故障。
    ///
    /// 返回：明确拒绝，无需重试或追查写入。
    fn from(fault: Fault) -> Self {
        Self::Rejected(fault)
    }
}

impl From<sqlx::Error> for Failure {
    /// 业务作用：将数据库交互异常收敛为原操作需要查证的结果。
    /// 参数说明:
    /// - `_error`：本次数据库事务或传输失败。
    ///
    /// 返回：未知故障，不透出连接信息或查询内容。
    fn from(_error: sqlx::Error) -> Self {
        Self::Unknown
    }
}

type DomainRow = (i64, i64, Option<i64>, Option<Vec<u8>>, i64);

impl Backend {
    /// 业务作用：取得当前数据库、主库启动身份及批准代的域锁，采样时间以取得锁为前提。
    /// 参数说明:
    /// - `mode`：根据读取与提交的所有权选择共享锁或排他锁。
    ///
    /// 返回：事务持有有效域证据。主库切换、时钟回退和授权失效时关闭。
    pub(super) async fn lock(&self, mode: Lock) -> Result<Domain, Fault> {
        let pool = self.database.pool.get().ok_or(Fault::Unavailable)?;
        let mut tx = pool.begin().await.map_err(|_| Fault::Unavailable)?;
        let query = match mode {
            Lock::Share => domain_query!("FOR SHARE"),
            Lock::Write => domain_query!("FOR UPDATE"),
        };
        let (version, committed, expires, mut state, grant_until) =
            sqlx::query_as::<_, DomainRow>(query)
                .bind(&self.settings.authority)
                .bind(&self.domain)
                .bind(&self.contract)
                .bind(&self.grant)
                .bind(self.settings.writer_epoch)
                .bind(self.settings.grant_epoch)
                .fetch_optional(&mut *tx)
                .await
                .map_err(|_| Fault::Unavailable)?
                .ok_or(Fault::Unavailable)?;
        let observed = Instant::now();
        let now: i64 = sqlx::query_scalar(
            "SELECT floor(extract(epoch FROM clock_timestamp()) * 1000)::bigint",
        )
        .fetch_one(&mut *tx)
        .await
        .map_err(|_| Fault::Unavailable)?;
        // 账本状态提前消失或权威时钟倒退时，禁止把异常读成一个全新的空桶。
        if now < committed
            || now >= grant_until
            || (version > 0) != state.is_some()
            || state
                .as_ref()
                .is_some_and(|bytes| bytes.is_empty() || bytes.len() > self.limits.state_bytes)
        {
            return Err(Fault::Unavailable);
        }
        if expires.is_some_and(|end| now >= end) {
            state = None;
        }
        Ok(Domain {
            tx,
            now,
            observed,
            grant_until,
            version,
            state,
            expires,
            committed,
        })
    }

    /// 业务作用：在原权威已经封闭迟到提交之后归档未决结论，并只回收超过保留期的记录。
    /// 参数说明:
    /// - `domain`：已经独占计量域的事务。
    ///
    /// 返回：两项维护都纳入同一个事务；出错时整个事务保持未提交。
    pub(super) async fn reconcile(&self, domain: &mut Domain) -> Result<(), Fault> {
        sqlx::query(
            r#"
            UPDATE public.naway_rate_authority_operation SET status = 'not_applied'
            WHERE authority_id = $1 AND domain_key = $2
              AND status = 'pending' AND accepted_before_ms <= $3
        "#,
        )
        .bind(&self.settings.authority)
        .bind(&self.domain)
        .bind(domain.now)
        .execute(&mut *domain.tx)
        .await
        .map_err(|_| Fault::Unavailable)?;
        sqlx::query(
            r#"
            DELETE FROM public.naway_rate_authority_operation
            WHERE authority_id = $1 AND domain_key = $2
              AND status <> 'pending' AND retain_until_ms <= $3
        "#,
        )
        .bind(&self.settings.authority)
        .bind(&self.domain)
        .bind(domain.now)
        .execute(&mut *domain.tx)
        .await
        .map_err(|_| Fault::Unavailable)?;
        Ok(())
    }

    /// 业务作用：按共享域统计在途与全部保留回执，用于登记前的统一限额。
    /// 参数说明:
    /// - `domain`：封闭其它写者的当前域事务。
    ///
    /// 返回：实际未决槽数与已占用记录槽数，读取失败时不允许预留。
    pub(super) async fn usage(&self, domain: &mut Domain) -> Result<(i64, i64), Fault> {
        sqlx::query_as(
            r#"
            SELECT count(*) FILTER (WHERE status = 'pending'), count(*)
            FROM public.naway_rate_authority_operation WHERE authority_id = $1 AND domain_key = $2
        "#,
        )
        .bind(&self.settings.authority)
        .bind(&self.domain)
        .fetch_one(&mut *domain.tx)
        .await
        .map_err(|_| Fault::Unavailable)
    }
}

impl Ticket {
    /// 业务作用：在权威范围内锁定原号和不可延长的受理、查证期限。
    /// 参数说明:
    /// - `domain`：已经核对状态、权限和容量的域事务。
    ///
    /// 返回：原号完成登记或失败。重复号不会覆写已有记录。
    pub(super) async fn register(&self, domain: &mut Domain) -> Result<(), Fault> {
        let keep = self
            .accepted
            .checked_add(self.backend.limits.receipt_ms)
            .ok_or(Fault::Capacity)?;
        sqlx::query(
            r#"
            INSERT INTO public.naway_rate_authority_operation
                (authority_id, domain_key, operation_id, state_contract, grant_ref,
                 writer_epoch, grant_epoch, accepted_before_ms, retain_until_ms, status)
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, 'pending')
        "#,
        )
        .bind(&self.backend.settings.authority)
        .bind(&self.backend.domain)
        .bind(&self.id)
        .bind(&self.backend.contract)
        .bind(&self.backend.grant)
        .bind(self.backend.settings.writer_epoch)
        .bind(self.backend.settings.grant_epoch)
        .bind(self.accepted)
        .bind(keep)
        .execute(&mut *domain.tx)
        .await
        .map_err(|_| Fault::Unavailable)?;
        Ok(())
    }

    /// 业务作用：只读取原计量权威中的精确操作，换代、改写或缺失不构成回执。
    /// 参数说明:
    /// - `domain`：已经复验权威和当前授权的事务。
    ///
    /// 返回：与原输入完整对应的事实。缺行或批准不同均保持关闭。
    pub(super) async fn record(&self, domain: &mut Domain) -> Result<OperationRow, Fault> {
        let row: Option<(String, Option<i64>, Option<i64>)> = sqlx::query_as(
            r#"
            SELECT status, state_version, retry_at_ms FROM public.naway_rate_authority_operation
            WHERE authority_id = $1 AND domain_key = $2 AND operation_id = $3
              AND state_contract = $4 AND grant_ref = $5 AND writer_epoch = $6 AND grant_epoch = $7
              AND accepted_before_ms = $8
        "#,
        )
        .bind(&self.backend.settings.authority)
        .bind(&self.backend.domain)
        .bind(&self.id)
        .bind(&self.backend.contract)
        .bind(&self.backend.grant)
        .bind(self.backend.settings.writer_epoch)
        .bind(self.backend.settings.grant_epoch)
        .bind(self.accepted)
        .fetch_optional(&mut *domain.tx)
        .await
        .map_err(|_| Fault::Unavailable)?;
        let (status, version, retry_at) = row.ok_or(Fault::Unavailable)?;
        Ok(OperationRow {
            status,
            version,
            retry_at,
        })
    }

    /// 业务作用：写入资格暂不明确时只恢复原事实，未决、已失效和未知均不能交付裁决。
    /// 参数说明: 无。
    ///
    /// 返回：原操作仍有资格使用的持久回执，查不到时不再发起扣减。
    pub(super) async fn lookup(&self) -> Result<Decision, Fault> {
        let mut domain = self.backend.lock(Lock::Share).await?;
        self.current(domain.now)?;
        self.record(&mut domain)
            .await?
            .decision(domain.now, domain.observed, domain.version)
    }

    /// 业务作用：在单个事务内复核原资格并同时推进状态和原裁决。
    /// 参数说明:
    /// - `snapshot`：本次计算采样的状态与版本。
    /// - `proposal`：通过类型及容量校验的状态建议。
    /// - `validate`：在数据库获取排他域锁后复验本地授权。
    ///
    /// 返回：原裁决或明确未写入的快照冲突；数据库可能已提交时返回未知。
    pub(super) async fn write(
        &self,
        snapshot: &Snapshot,
        proposal: Proposal,
        validate: impl Fn() -> Result<(), Fault>,
    ) -> Result<Commit, Failure> {
        let mut domain = self.backend.lock(Lock::Write).await?;
        self.current(domain.now)?;
        let receipt = self.record(&mut domain).await?;
        if receipt.status != "pending" {
            return Ok(Commit::Recorded(receipt.decision(
                domain.now,
                domain.observed,
                domain.version,
            )?));
        }
        // 其它节点已经更新过状态时，旧提案只能重新计算，不能覆盖活动的版本或时间。
        if domain.version as u64 != snapshot.version
            || domain.state.is_some() != snapshot.value.is_some()
        {
            return Ok(Commit::Recompute);
        }
        let sampled = i64::try_from(snapshot.now_ms).map_err(|_| Fault::InvalidReply)?;
        if sampled < domain.committed || sampled > domain.now {
            return Err(Fault::Unavailable.into());
        }
        let expiry = snapshot
            .now_ms
            .saturating_add(self.backend.limits.snapshot_age_ms)
            .min(proposal.valid_before_ms.unwrap_or(u64::MAX));
        let mut latest = self.accepted.min(i64::try_from(expiry).unwrap_or(i64::MAX));
        if let Some(end) = domain.expires.filter(|_| snapshot.value.is_some()) {
            latest = latest.min(end);
        }
        if domain.now >= latest {
            return Ok(Commit::Recompute);
        }
        let (status, retry_at) = match proposal.verdict {
            Verdict::Allow => ("allowed", None),
            Verdict::Limited {
                retry_ms,
            } => ("limited", retry_ms.map(|ms| sampled + i64::from(ms))),
        };
        let version = domain.version.checked_add(1).ok_or(Fault::Capacity)?;
        // 数据库锁与写入资格已经确认，再短时复验本地撤权。禁止持有本地门禁等待 SQL。
        validate()?;
        let statement = r#"
            WITH wall AS MATERIALIZED (SELECT floor(extract(epoch FROM clock_timestamp()) * 1000)::bigint AS at),
            advanced AS (
                UPDATE public.naway_rate_authority_domain AS d
                SET state_version = $4, state_sample_ms = $5,
                    state_expires_ms = wall.at + $6, state_bytes = $7, committed_clock_ms = wall.at
                FROM wall WHERE d.authority_id = $1 AND d.domain_key = $2
                  AND wall.at >= $5 AND wall.at < $8
                RETURNING d.committed_clock_ms
            ), recorded AS (
                UPDATE public.naway_rate_authority_operation AS o
                SET status = $9, state_version = $4, retry_at_ms = $10
                FROM advanced WHERE o.authority_id = $1 AND o.domain_key = $2
                  AND o.operation_id = $3 AND o.status = 'pending'
                RETURNING o.operation_id
            )
            SELECT (SELECT committed_clock_ms FROM advanced), EXISTS(SELECT 1 FROM recorded),
                   (SELECT at FROM wall)
        "#;
        let observed = Instant::now();
        let (committed, recorded, wall): (Option<i64>, bool, i64) = sqlx::query_as(statement)
            .bind(&self.backend.settings.authority)
            .bind(&self.backend.domain)
            .bind(&self.id)
            .bind(version)
            .bind(sampled)
            .bind(self.backend.limits.idle_ms)
            .bind(proposal.state)
            .bind(latest)
            .bind(status)
            .bind(retry_at)
            .fetch_one(&mut *domain.tx)
            .await?;
        self.current(wall)?;
        if recorded != committed.is_some() || wall < sampled {
            // 一方缺席不能提交另一方的副作用。时钟倒退也必须放弃整笔事务。
            return Err(Fault::Unavailable.into());
        }
        let Some(committed) = committed else {
            return Ok(Commit::Recompute);
        };
        // 未确认本地授权仍有效时回滚尚未提交的两项写入。
        validate()?;
        // 回执和算法状态作为同一笔同步提交后才可向请求交付。
        domain.tx.commit().await?;
        let row = OperationRow {
            status: status.into(),
            version: Some(version),
            retry_at,
        };
        Ok(Commit::Recorded(
            row.decision(committed, observed, version)?,
        ))
    }
}
