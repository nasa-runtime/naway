//! PostgreSQL 在同一个域锁下确认写权、状态与回执。算法调用期间只保留持久操作号。

mod transaction;

use super::ledger::{Decision, Snapshot};
use crate::extensions::platform::{model::RatePostgres, supervision::Fault};
use anyhow::{ensure, Context, Result};
use naway_plugin::rate::{Proposal, Verdict};
use serde_json::{json, Value};
use sqlx::{
    postgres::{PgConnectOptions, PgPoolOptions, PgSslMode},
    PgPool, Postgres, Transaction,
};
use std::{
    fmt::Write,
    str::FromStr,
    sync::{Arc, OnceLock},
    time::{Duration, Instant},
};
use transaction::{Failure, Lock, OperationRow};

#[derive(Default)]
pub(super) struct Database {
    pool: OnceLock<PgPool>,
}

pub(super) struct Backend {
    database: Arc<Database>,
    settings: RatePostgres,
    domain: String,
    contract: String,
    grant: String,
    limits: Limits,
}

pub(super) struct Limits {
    pub(super) pending: i64,
    pub(super) receipts: i64,
    pub(super) state_bytes: usize,
    pub(super) snapshot_age_ms: u64,
    pub(super) idle_ms: i64,
    pub(super) receipt_ms: i64,
    pub(super) retry_ms: u32,
}

pub(super) struct Ticket {
    backend: Arc<Backend>,
    id: String,
    accepted: i64,
    initial_clock: i64,
    started: Instant,
    deadline: Instant,
}

pub(super) enum Commit {
    Recompute,
    Recorded(Decision),
}

#[derive(Clone)]
pub(crate) struct SendPermit(Arc<Ticket>);

pub(crate) struct SendFence {
    _lock: Transaction<'static, Postgres>,
    deadline: Instant,
}

impl Database {
    /// 业务作用：在实际预热时打开共享连接池，候选静态预检可只计算批准坐标。
    /// 参数说明:
    /// - `env`：持有 PostgreSQL 连接配置的节点环境引用。
    ///
    /// 返回：可复用的固定连接池，连接配置缺失或无效时拒绝准备。
    async fn open(&self, env: &str) -> Result<&PgPool> {
        if let Some(pool) = self.pool.get() {
            return Ok(pool);
        }
        let connection = std::env::var(env).context("rate database connection absent")?;
        let options = PgConnectOptions::from_str(&connection)
            .map_err(|_| anyhow::anyhow!("invalid rate database connection"))?;
        let local = options.get_socket().is_some()
            || options
                .get_host()
                .parse::<std::net::IpAddr>()
                .is_ok_and(|ip| ip.is_loopback());
        // 远端共享计量通过认证的数据库连接确认权威，连接串不能降级对端检查。
        ensure!(
            local || matches!(options.get_ssl_mode(), PgSslMode::VerifyFull),
            "remote PostgreSQL rate authority requires sslmode=verify-full"
        );
        let options = options.options([
            ("synchronous_commit", "on"),
            ("statement_timeout", "5000"),
            ("idle_in_transaction_session_timeout", "5000"),
        ]);
        let pool = PgPoolOptions::new()
            .max_connections(8)
            .acquire_timeout(Duration::from_secs(2))
            .connect_with(options)
            .await
            .map_err(|_| anyhow::anyhow!("rate database unavailable"))?;
        Ok(self.pool.get_or_init(|| pool))
    }
}

impl Backend {
    /// 业务作用：核对热更仍指向同一批准域，状态不能随普通配置切换到另一个账本。
    /// 参数说明:
    /// - `other`：当前在服世代持有的共享账本。
    ///
    /// 返回：域、权威和节点连接引用一致时允许继续准备。
    pub(super) fn same_authority(&self, other: &Self) -> bool {
        self.domain == other.domain
            && self.settings.authority == other.settings.authority
            && self.settings.database_env == other.settings.database_env
    }

    /// 业务作用：冻结同代共享账本的稳定域、算法合同、独立写入批准与容量。
    /// 参数说明:
    /// - `database`：同一环境引用复用的连接池。
    /// - `settings`：节点固定的权威身份与两代批准。
    /// - `domain`：含归属与逻辑规则的计量域标识。
    /// - `contract`：精确算法和状态合同摘要。
    /// - `grant`：当前绑定的独立授权摘要。
    /// - `limits`：额定状态、回执与时间容量。
    ///
    /// 返回：尚待 PostgreSQL 确认的绑定。
    pub(super) fn new(
        database: Arc<Database>,
        settings: RatePostgres,
        domain: String,
        contract: String,
        grant: String,
        limits: Limits,
    ) -> Self {
        Self {
            database,
            settings,
            domain,
            contract,
            grant,
            limits,
        }
    }

    /// 业务作用：回显供部署方明确批准数据库行的精确坐标。
    /// 参数说明: 无。
    ///
    /// 返回：独立状态与写权标识，连接配置和状态内容留在各自边界。
    pub(super) fn describe(&self) -> Value {
        json!({
            "authority": self.settings.authority,
            "domain_key": self.domain,
            "state_contract": self.contract,
            "grant_ref": self.grant,
            "writer_epoch": self.settings.writer_epoch,
            "grant_epoch": self.settings.grant_epoch,
        })
    }

    /// 业务作用：在发布前确认同一 PostgreSQL 主库持有明确批准的域。
    /// 参数说明: 无。
    ///
    /// 返回：存在可用权威时通过；缺失、失权或主库变化均拒绝发布。
    pub(super) async fn prepare(&self) -> Result<()> {
        self.database.open(&self.settings.database_env).await?;
        self.lock(Lock::Share).await.map_err(|_| {
            anyhow::anyhow!(
                "PostgreSQL rate authority rejected approval {}",
                self.describe()
            )
        })?;
        Ok(())
    }

    /// 业务作用：纯计算开始前持久登记原操作，限制审批域跨节点共同占用的未决与回执容量。
    /// 参数说明:
    /// - `deadline`：请求与本地授权共同冻结的单调截止。
    ///
    /// 返回：确认登记后交付单次操作凭据，未知登记结果不会进入计算。
    pub(super) async fn reserve(self: &Arc<Self>, deadline: Instant) -> Result<Ticket, Fault> {
        let mut nonce = [0u8; 16];
        getrandom::getrandom(&mut nonce).map_err(|_| Fault::Unavailable)?;
        let mut id = String::with_capacity(32);
        for byte in nonce {
            write!(id, "{byte:02x}").map_err(|_| Fault::Unavailable)?;
        }
        let mut domain = self.lock(Lock::Write).await?;
        let started = Instant::now();
        let remaining = deadline.saturating_duration_since(started).as_millis() as i64;
        let accepted = domain
            .now
            .checked_add(remaining)
            .ok_or(Fault::Timeout)?
            .min(domain.grant_until);
        if accepted <= domain.now {
            return Err(Fault::Timeout);
        }
        // 同一域锁排除了仍在提交的原操作，只有权威截止已过才可判定未应用和回收。
        self.reconcile(&mut domain).await?;
        let (pending, records) = self.usage(&mut domain).await?;
        if pending >= self.limits.pending || records >= self.limits.receipts {
            return Err(Fault::Capacity);
        }
        let ticket = Ticket {
            backend: self.clone(),
            id,
            accepted,
            initial_clock: domain.now,
            started,
            deadline,
        };
        ticket.register(&mut domain).await?;
        // 原号尚未持久确认时，执行器没有任何继续计算或写入的资格。
        domain.tx.commit().await.map_err(|_| Fault::Unavailable)?;
        Ok(ticket)
    }
}

impl Ticket {
    /// 业务作用：按原绝对截止与持续时间检查权威时钟，避免失权或跳变时延续旧申请。
    /// 参数说明:
    /// - `now`：持有域锁时取得的 PostgreSQL 毫秒采样。
    ///
    /// 返回：原操作仍可受理时成功；已过期或时钟不连续时拒绝。
    fn current(&self, now: i64) -> Result<(), Fault> {
        if Instant::now() >= self.deadline || now >= self.accepted {
            return Err(Fault::Timeout);
        }
        let elapsed = self.started.elapsed().as_millis() as i64;
        if now < self.initial_clock || now - self.initial_clock > elapsed + 1000 {
            return Err(Fault::Unavailable);
        }
        Ok(())
    }

    /// 业务作用：从当前权威取得一次算法输入，跨节点并发计算不会长期占有数据库锁。
    /// 参数说明: 无。
    ///
    /// 返回：原操作仍未决时返回有版本的状态快照，授权或输入无效时拒绝。
    pub(super) async fn snapshot(&self) -> Result<Snapshot, Fault> {
        let mut domain = self.backend.lock(Lock::Share).await?;
        self.current(domain.now)?;
        if self.record(&mut domain).await?.status != "pending" {
            return Err(Fault::Unavailable);
        }
        let snapshot = Snapshot {
            version: domain.version as u64,
            captured: Instant::now(),
            now_ms: domain.now as u64,
            value: domain.state.take().map(Into::into),
        };
        drop(domain);
        Ok(snapshot)
    }

    /// 业务作用：在同一权威原子提交不透明状态和裁决，可能已提交时只读原操作回执。
    /// 参数说明:
    /// - `snapshot`：原计算所用版本与权威时间。
    /// - `proposal`：本次纯计算结果。
    /// - `validate`：跨网络等待后重新检查本地同代授权的短时门禁。
    ///
    /// 返回：已有裁决、明确未写入的冲突或关闭错误；未知结果无需也不得重发写入。
    pub(super) async fn commit(
        &self,
        snapshot: &Snapshot,
        proposal: Proposal,
        validate: impl Fn() -> Result<(), Fault>,
    ) -> Result<Commit, Fault> {
        if proposal.state.is_empty()
            || proposal.state.len() > self.backend.limits.state_bytes
            || proposal
                .valid_before_ms
                .is_some_and(|end| end <= snapshot.now_ms)
            || matches!(proposal.verdict, Verdict::Limited { retry_ms: Some(ms) }
                if ms == 0 || ms > self.backend.limits.retry_ms)
        {
            return Err(Fault::InvalidReply);
        }
        match self.write(snapshot, proposal, validate).await {
            Ok(outcome) => Ok(outcome),
            Err(Failure::Rejected(fault)) => Err(fault),
            // 网络中断可能发生在数据库确认之后。原操作仍可交付时只允许查证一次。
            Err(Failure::Unknown) => self.lookup().await.map(Commit::Recorded),
        }
    }

    /// 业务作用：把本次已提交的允许裁决带到同一个 HTTP 请求的传输提交边界。
    /// 参数说明: 无。
    ///
    /// 返回：仅引用原始账本与原操作的发送凭据。
    pub(super) fn into_permit(self) -> SendPermit {
        SendPermit(Arc::new(self))
    }
}

impl OperationRow {
    /// 业务作用：按实际账本时间投影持久裁决和剩余建议等待。
    /// 参数说明:
    /// - `now`：权威本次复验的时间。
    /// - `observed`：读取权威时间前的单调时刻，数据库往返不应延长等待建议。
    /// - `version`：当前域中已持久的最新状态版本。
    ///
    /// 返回：可确认的原裁决。回执缺失、超前或未决时保持关闭。
    fn decision(&self, now: i64, observed: Instant, version: i64) -> Result<Decision, Fault> {
        if self
            .version
            .is_none_or(|value| value <= 0 || value > version)
        {
            return Err(Fault::Unavailable);
        }
        match self.status.as_str() {
            "allowed" => Ok(Decision::Allow),
            "limited" => Ok(Decision::Limited(
                self.retry_at
                    .filter(|at| *at > now)
                    .and_then(|at| observed.checked_add(Duration::from_millis((at - now) as u64))),
            )),
            _ => Err(Fault::Unavailable),
        }
    }
}

impl SendPermit {
    /// 业务作用：确认传输携带的回执属于本路由原始、已冻结的权威绑定。
    /// 参数说明:
    /// - `backend`：执行计划持有的原始权威对象。
    ///
    /// 返回：只有同一执行对象能够验证它签发的回执。
    pub(super) fn matches(&self, backend: &Arc<Backend>) -> bool {
        Arc::ptr_eq(&self.0.backend, backend)
    }

    /// 业务作用：获得覆盖实际同步入队的共享域锁，使数据库撤权与业务交付有确定先后。
    /// 参数说明: 无。
    ///
    /// 返回：原允许回执和权威仍有效时返回短时围栏，任何未知情况不发送。
    pub(crate) async fn fence(&self) -> Result<SendFence> {
        let ticket = &self.0;
        let check = async {
            let mut domain = ticket.backend.lock(Lock::Share).await?;
            ticket.current(domain.now)?;
            if !matches!(
                ticket.record(&mut domain).await?.decision(
                    domain.now,
                    domain.observed,
                    domain.version
                )?,
                Decision::Allow
            ) {
                return Err(Fault::Unavailable);
            }
            // 锁只覆盖同步送入传输的步骤。出站远端响应等待开始前必须释放锁。
            Ok(SendFence {
                _lock: domain.tx,
                deadline: ticket.deadline.min(
                    domain.observed + Duration::from_millis((ticket.accepted - domain.now) as u64),
                ),
            })
        };
        tokio::time::timeout_at(ticket.deadline.into(), check)
            .await
            .map_err(|_| anyhow::anyhow!("PostgreSQL rate send deadline"))?
            .map_err(|_| anyhow::anyhow!("PostgreSQL rate send fence unavailable"))
    }
}

impl SendFence {
    /// 业务作用：在同步发送门内检查申请期限，禁止过期允许裁决进入传输。
    /// 参数说明: 无。
    ///
    /// 返回：围栏截止尚未到达时为真。
    pub(crate) fn valid(&self) -> bool {
        Instant::now() < self.deadline
    }
}

/// 业务作用：校验节点批准的 PostgreSQL 配置引用与独立写权代。
/// 参数说明:
/// - `settings`：计量域声明的部署批准。
///
/// 返回：合法身份和受管环境引用通过，否则候选无法构建。
pub(super) fn validate(settings: &RatePostgres) -> Result<()> {
    naway_plugin::identifier(&settings.authority)?;
    naway_plugin::identifier(&settings.grant)?;
    let prefix = "NAWAY_RATE_POSTGRES_";
    ensure!(
        ((prefix.len() + 1)..=128).contains(&settings.database_env.len())
            && settings.database_env.starts_with(prefix)
            && settings
                .database_env
                .bytes()
                .all(|byte| { byte.is_ascii_uppercase() || byte.is_ascii_digit() || byte == b'_' })
            && settings.writer_epoch > 0
            && settings.grant_epoch > 0,
        "invalid PostgreSQL rate approval"
    );
    Ok(())
}
