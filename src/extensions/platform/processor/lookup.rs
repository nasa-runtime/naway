//! Authenticate 的可选单键预读。宿主只把通过合同校验的视图交给处理器。
//! 只支持受信本机单节点。驱动与套接字同生共死，超时、取消及不确定回复都不归池。
use super::super::{
    lifecycle::Granted,
    model::{Issuance, LookupGrant},
    supervision::Fault,
};
use super::{
    dependencies::{lookup_revoked, validate_lookup_permit, Permit},
    Decision, Step,
};
use anyhow::{ensure, Context, Result};
use nasa::redis::RedisCommand;
use naway_plugin::{identifier, schema};
use naway_processor::v1::{self, lookup_input::Result as LookupResult};
use parking_lot::Mutex;
use redis::{aio::MultiplexedConnection, AsyncConnectionConfig, RedisConnectionInfo};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    future::Future,
    net::SocketAddr,
    pin::Pin,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, LazyLock, Weak,
    },
    time::{Duration, Instant},
};
use tokio::{net::TcpStream, sync::Semaphore};

// 同一只读脚本锁定值与寿命。超限时不取回正文，禁止重定向、重试与脚本安装。
const READ: &str = r#"
local ttl=redis.call('PTTL',KEYS[1])
if ttl == -2 then return {-2,''} end
if ttl <= 0 or redis.call('STRLEN',KEYS[1]) > tonumber(ARGV[1]) then return {-1,''} end
return {ttl,redis.call('GET',KEYS[1])}
"#;

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Resource {
    id: String,
    revision: String,
    issuer: String,
    audience: String,
    kind: String,
    key_prefix: String,
    address: SocketAddr,
    username: String,
    password_env: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    allow_resume: bool,
    connections: usize,
    queue: usize,
    max_bytes: usize,
    timeout_ms: u64,
}

impl Resource {
    pub(super) fn validate(&self) -> Result<()> {
        for value in [
            &self.id,
            &self.revision,
            &self.issuer,
            &self.audience,
            &self.kind,
            &self.username,
            &self.key_prefix,
        ] {
            identifier(value)?;
        }
        ensure!(
            self.username != "default"
                && self.address.ip().is_loopback()
                && self.address.port() != 0
                && self.password_env.starts_with("NAWAY_LOOKUP_")
                && (14..=128).contains(&self.password_env.len())
                && self
                    .password_env
                    .bytes()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
                && (1..=16).contains(&self.connections)
                && self.queue <= 256
                && (1..=65536).contains(&self.max_bytes)
                && (1..=5000).contains(&self.timeout_ms),
            "invalid local managed lookup resource"
        );
        Ok(())
    }

    pub(super) fn accepts(
        &self,
        g: &LookupGrant,
        issuer: &Issuance,
        audience: Option<&str>,
    ) -> bool {
        self.id == g.resource
            && self.revision == g.revision
            && self.issuer == issuer.issuer
            && Some(self.audience.as_str()) == audience
            && issuer.kinds.first() == Some(&self.kind)
            && g.max_bytes <= self.max_bytes
            && g.timeout_ms <= self.timeout_ms
            && (g.resume.is_none() || self.allow_resume)
    }
}

struct Connection {
    client: MultiplexedConnection,
    driver: Pin<Box<dyn Future<Output = ()> + Send>>,
}

struct Pool {
    workspace: String,
    resource: Resource,
    options: RedisConnectionInfo,
    warm: tokio::sync::OnceCell<()>,
    idle: Mutex<Vec<Connection>>,
    seats: Semaphore,
    active: Semaphore,
    queries: AtomicU64,
    commands: AtomicU64,
    connects: AtomicU64,
    rejected: AtomicU64,
}

static POOLS: LazyLock<Mutex<Vec<Weak<Pool>>>> = LazyLock::new(Mutex::default);

pub(super) struct Prepared(Arc<Pool>);

impl Prepared {
    // 静态预检不取密码、不连接。准备已批准的实例时才锁定凭据版本。
    pub(super) async fn prepare(workspace: &str, resource: &Resource) -> Result<Self> {
        let prepared = Self::new(workspace, resource)?;
        let pool = &prepared.0;
        // 同一池的并发准备只执行一次 AUTH。准备不读取客户键，连接由最后一份引用释放。
        pool.warm
            .get_or_try_init(|| async {
                let conn = tokio::time::timeout(
                    Duration::from_millis(resource.timeout_ms),
                    pool.connect(|| Ok(())),
                )
                .await
                .context("managed lookup preparation timed out")?
                .map_err(|_| anyhow::anyhow!("managed lookup preparation failed"))?;
                pool.idle.lock().push(conn);
                Ok::<_, anyhow::Error>(())
            })
            .await?;
        Ok(prepared)
    }

    fn new(workspace: &str, resource: &Resource) -> Result<Self> {
        let password = std::env::var(&resource.password_env)
            .ok()
            .filter(|v| (1..=4096).contains(&v.len()))
            .context("managed lookup credential unavailable")?;
        let options = RedisConnectionInfo::default()
            .set_protocol(redis::ProtocolVersion::RESP2)
            .set_username(&resource.username)
            .set_password(password)
            .set_skip_set_lib_name();
        let mut pools = POOLS.lock();
        pools.retain(|p| p.strong_count() > 0);
        for pool in pools.iter().filter_map(Weak::upgrade) {
            if pool.workspace == workspace
                && pool.resource.id == resource.id
                && pool.resource.revision == resource.revision
            {
                ensure!(
                    pool.resource == *resource && pool.options.password() == options.password(),
                    "managed lookup revision changed in place"
                );
                return Ok(Self(pool));
            }
        }
        ensure!(pools.len() < 256, "too many managed lookup pools");
        let pool = Arc::new(Pool {
            workspace: workspace.to_owned(),
            resource: resource.clone(),
            options,
            warm: tokio::sync::OnceCell::new(),
            idle: Mutex::new(Vec::new()),
            seats: Semaphore::new(resource.connections + resource.queue),
            active: Semaphore::new(resource.connections),
            queries: AtomicU64::default(),
            commands: AtomicU64::default(),
            connects: AtomicU64::default(),
            rejected: AtomicU64::default(),
        });
        pools.push(Arc::downgrade(&pool));
        Ok(Self(pool))
    }

    pub(super) fn describe(&self) -> Value {
        let p = &self.0;
        json!({"feature":"redis.lookup.v1","resource":p.resource.id,"revision":p.resource.revision,
            "queries":p.queries.load(Ordering::Relaxed),"commands":p.commands.load(Ordering::Relaxed),
            "connections_opened":p.connects.load(Ordering::Relaxed),"queue_rejected":p.rejected.load(Ordering::Relaxed),
            "in_flight":p.resource.connections-p.active.available_permits(),"idle":p.idle.lock().len()})
    }

    /// 业务作用：用同一授权范围和时限查询会话记录，投影认证入口获准的字段。
    /// 参数说明:
    /// - `slot`：本次认证已经取得的入口授权。
    /// - `step`：保存查询许可及其预算的认证步骤。
    /// - `entry`：约束回包投影的认证合同。
    /// - `token`：仅用于形成单键查询引用的原始凭据。
    /// - `started`：本次查询预算的开始时间。
    /// - `dependency`：实际 Redis 尝试取得的可选独立许可。
    ///
    /// 返回：成功时仅交付合法投影或确切未命中，失权、超时或无效记录均停止认证。
    pub(super) async fn read(
        &self,
        slot: &Granted,
        step: &Step,
        entry: &Decision,
        token: Vec<u8>,
        started: Instant,
        dependency: Option<&Permit>,
    ) -> Result<v1::LookupInput, Fault> {
        let issuer = step
            .binding
            .grant
            .principal
            .as_ref()
            .ok_or(Fault::Unavailable)?;
        let grant = issuer.lookup.as_ref().ok_or(Fault::Unavailable)?;
        let deadline = started + Duration::from_millis(grant.timeout_ms);
        let deadline = dependency.map_or(deadline, |permit| {
            deadline.min(Instant::now() + permit.timeout)
        });
        let p = &self.0;
        validate_lookup_permit(dependency)?;
        let key = format!("{}:{:x}", p.resource.key_prefix, Sha256::digest(token));
        p.queries.fetch_add(1, Ordering::Relaxed);
        let (ttl, bytes) = tokio::select! {
            biased;
            _=slot.revoked()=>return Err(Fault::Unavailable),
            _=lookup_revoked(dependency)=>return Err(Fault::Unavailable),
            reply=tokio::time::timeout_at(deadline.into(),p.query(slot,deadline,key,grant.max_bytes,dependency)) =>
                reply.map_err(|_|Fault::Timeout)??,
        };
        let result = if ttl == -2 && bytes.is_empty() {
            LookupResult::Miss(v1::Empty {})
        } else {
            let ttl = u64::try_from(ttl)
                .map_err(|_| Fault::InvalidReply)?
                .min(issuer.max_age_ms);
            if ttl == 0 || bytes.len() > grant.max_bytes {
                return Err(Fault::InvalidReply);
            }
            let hit = p
                .project(entry, &bytes, ttl)
                .map_err(|_| Fault::InvalidReply)?;
            if started.elapsed() >= Duration::from_millis(ttl) {
                return Err(Fault::Timeout);
            }
            LookupResult::Hit(hit)
        };
        current(slot, deadline)?;
        validate_lookup_permit(dependency)?;
        Ok(v1::LookupInput {
            alias: grant.alias.clone(),
            result: Some(result),
        })
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    version: u8,
    issuer: String,
    audience: String,
    kind: String,
    subject: String,
    data: Value,
}

pub(super) fn current(slot: &Granted, deadline: Instant) -> Result<(), Fault> {
    if !slot.valid() {
        return Err(Fault::Unavailable);
    }
    if Instant::now() >= deadline {
        return Err(Fault::Timeout);
    }
    Ok(())
}

impl Pool {
    async fn connect(
        &self,
        validate: impl FnOnce() -> Result<(), Fault>,
    ) -> Result<Connection, Fault> {
        let socket = TcpStream::connect(self.resource.address)
            .await
            .map_err(|_| Fault::Transport)?;
        validate()?;
        self.connects.fetch_add(1, Ordering::Relaxed);
        let (client, driver) = MultiplexedConnection::new_with_config(
            &self.options,
            socket,
            AsyncConnectionConfig::default(),
        )
        .await
        .map_err(|_| Fault::Transport)?;
        Ok(Connection {
            client,
            driver: Box::pin(driver),
        })
    }

    /// 业务作用：在受管的独占连接上发送一次有界只读查询，等待过程中持续保持依赖授权。
    /// 参数说明:
    /// - `slot`：查询发起者的认证许可。
    /// - `deadline`：本次尝试的绝对期限。
    /// - `key`：从当前凭据限定的单个 Redis 键。
    /// - `max`：本次允许读取的字节上限。
    /// - `dependency`：限制本次尝试的独立依赖许可。
    ///
    /// 返回：通过最终校验后交付结果并归还连接。超时、撤权与未知结果时丢弃连接。
    async fn query(
        &self,
        slot: &Granted,
        deadline: Instant,
        key: String,
        max: usize,
        dependency: Option<&Permit>,
    ) -> Result<(i64, Vec<u8>), Fault> {
        let _seat = self.seats.try_acquire().map_err(|_| {
            self.rejected.fetch_add(1, Ordering::Relaxed);
            Fault::Capacity
        })?;
        let _permit = self
            .active
            .acquire()
            .await
            .map_err(|_| Fault::Unavailable)?;
        current(slot, deadline)?;
        validate_lookup_permit(dependency)?;
        let idle = self.idle.lock().pop();
        let mut conn = if let Some(conn) = idle {
            conn
        } else {
            self.connect(|| {
                current(slot, deadline)?;
                validate_lookup_permit(dependency)
            })
            .await?
        };
        let mut command = RedisCommand::new();
        command.arg("EVAL_RO").arg(READ).arg(1).arg(key).arg(max);
        // 等待容量与连接初始化可能跨越撤权，最后一次复验通过才提交 Redis 读命令。
        current(slot, deadline)?;
        validate_lookup_permit(dependency)?;
        self.commands.fetch_add(1, Ordering::Relaxed);
        // 只在独占连接期间驱动 IO。没有后台待发送队列，丢弃此 future 同步关闭未完成的连接。
        let result = tokio::select! {
            biased;
            result=command.query_async::<(i64,Vec<u8>)>(&mut conn.client)=>result.map_err(|_|Fault::Transport)?,
            _=conn.driver.as_mut()=>return Err(Fault::Transport),
        };
        current(slot, deadline)?;
        validate_lookup_permit(dependency)?;
        self.idle.lock().push(conn);
        Ok(result)
    }

    fn project(&self, entry: &Decision, bytes: &[u8], ttl_ms: u64) -> Result<v1::LookupHit> {
        let record: Record = serde_json::from_value(crate::extensions::json::decode(bytes)?)?;
        ensure!(
            record.version == 1
                && record.issuer == self.resource.issuer
                && record.audience == self.resource.audience
                && record.kind == self.resource.kind
                && super::invoke::valid_subject(&record.subject)
                && record.data.is_object(),
            "invalid lookup envelope"
        );
        let proposal = entry.hook.proposes.as_ref().context("missing projection")?;
        let data = proposal.data.project(&record.data)?;
        schema::validate(&proposal.schema, &data, false)?;
        Ok(v1::LookupHit {
            subject: record.subject,
            ttl_ms,
            data_json: serde_json::to_vec(&data)?,
        })
    }
}

// 预读只给予提交当前主体的权利，不能从未命中、替换过的主体或额外字段发行身份。
pub(super) fn constrain(
    input: &v1::LookupInput,
    proposal: &mut v1::PrincipalProposal,
) -> Result<()> {
    let Some(LookupResult::Hit(hit)) = &input.result else {
        anyhow::bail!("principal without record");
    };
    ensure!(
        proposal.subject == hit.subject
            && crate::extensions::json::decode(&proposal.principal_json)?
                == serde_json::from_slice::<Value>(&hit.data_json)?,
        "lookup result mismatch"
    );
    ensure!(
        (1..=86400000).contains(&proposal.valid_for_ms),
        "invalid identity lifetime"
    );
    proposal.valid_for_ms = proposal.valid_for_ms.min(hit.ttl_ms);
    Ok(())
}
