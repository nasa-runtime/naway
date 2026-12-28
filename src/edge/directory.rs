//! 可选 SessionDirectory：为定向 push 提供优先探测的节点。
//!
//! 需要同时编译 `grpc-edge` 与 `redis-runtime`;`session_registry: none`(默认)时本模块
//! 完全不构造，push 走 broadcast-probe。
//!
//! 目录一致性约束：
//! - **会话代际**：每个用户的有序集合以 `node_id#boot_id#stream_id` 为成员。
//!   关闭会话只删除精确身份匹配的成员，故障恢复后的新会话有独立记录。
//! - **多端**：每个成员的分数是 Redis 计算的到期时间。续租只延长本会话，
//!   查询和续租清除过期成员，最后一条租约到期后用户键自行回收。
//! - **覆盖范围**：Redis 回执与订阅准入异步，目录可能只登记部分节点。每次 push 仍覆盖
//!   relay 的全部 peer，目录命中只改变入队顺序。

use std::collections::HashSet;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use nasa::redis::{RedisClient, RedisConfig};
use tokio::sync::{oneshot, watch};

// 在 Redis 按同一个时钟清理旧租约并确认新租约。整键期限取最晚到期时间，
// 保住使用不同 TTL 的在线设备，也让无后续请求的用户键自动回收。
const REFRESH_LEASE: &str = r#"
local clock = redis.call('TIME')
local now = clock[1] * 1000 + math.floor(clock[2] / 1000)
local key = KEYS[1]
redis.call('ZREMRANGEBYSCORE', key, '-inf', now)
redis.call('ZADD', key, now + tonumber(ARGV[2]), ARGV[1])
local latest = redis.call('ZREVRANGE', key, 0, 0, 'WITHSCORES')
return redis.call('PEXPIREAT', key, latest[2])
"#;

// 读取与清理在同一 Redis 操作中完成，避免使用已经过期的节点提示或移除刚续租的成员。
const LOCATE_LEASES: &str = r#"
local clock = redis.call('TIME')
local now = clock[1] * 1000 + math.floor(clock[2] / 1000)
redis.call('ZREMRANGEBYSCORE', KEYS[1], '-inf', now)
return redis.call('ZRANGE', KEYS[1], 0, -1)
"#;

// 关闭时缩短用户键的保留期限。若其它成员已经到期，新的整键期限会让 Redis 回收该键。
const REMOVE_LEASE: &str = r#"
local key = KEYS[1]
redis.call('ZREM', key, ARGV[1])
local latest = redis.call('ZREVRANGE', key, 0, 0, 'WITHSCORES')
if latest[2] then
    redis.call('PEXPIREAT', key, latest[2])
end
return 1
"#;

/// 目录操作观测(低基数;/metrics 渲染用)。
#[derive(Clone, Copy, Debug, Default)]
pub struct DirectoryMetricsSnapshot {
    /// locate 命中(返回非空节点集)次数。
    pub hit_total: u64,
    /// locate 未命中(空集)次数。
    pub miss_total: u64,
    /// 目录不可用(连接/命令失败或超时)次数。
    pub error_total: u64,
    /// 因未命中、错误、位置缺失或零投递而使用 broadcast-probe 的次数。
    pub fallback_total: u64,
    /// 当前已登记的本地 session 租约数。
    pub leases: u64,
}

/// Redis 会话目录。目录操作超时后，业务推送继续使用 relay。
pub struct SessionDirectory {
    client: Arc<RedisClient>,
    prefix: String,
    cluster_id: Box<str>,
    node_id: Arc<str>,
    boot_id: u64,
    ttl: Duration,
    command_timeout: Duration,
    hit_total: AtomicU64,
    miss_total: AtomicU64,
    error_total: AtomicU64,
    fallback_total: AtomicU64,
    leases: AtomicU64,
}

impl SessionDirectory {
    /// 业务作用：连接用于登记本进程订阅的 Redis 目录。
    ///
    /// 参数说明：
    /// - `cfg`: `grpc_edge_cluster.session_directory` 配置(URL/namespace/profile/前缀/TTL)。
    /// - `cluster_id`：隔离目录 key 的集群身份，禁止跨集群寻址。
    /// - `node_id`：写入目录成员的节点身份。
    /// - `boot_id`：启动代际，保证重启后的新旧会话身份不同。
    ///
    /// 返回：连接成功后可挂接目录；失败由启动任务退避重试，业务入口继续使用 relay。
    pub async fn connect(
        cfg: &crate::config::model::GrpcEdgeSessionDirectoryCfg,
        cluster_id: &str,
        node_id: &str,
        boot_id: u64,
    ) -> anyhow::Result<Arc<Self>> {
        let profile = match cfg.profile.trim() {
            "RustV2" | "rustv2" | "rust-v2" => nasa::redis::CompatibilityProfile::RustV2,
            "LegacyV1" | "legacyv1" | "legacy-v1" => nasa::redis::CompatibilityProfile::LegacyV1,
            other => {
                anyhow::bail!("unsupported grpc_edge_cluster.session_directory.profile `{other}`")
            }
        };
        let redis_cfg = RedisConfig::new(cfg.url.clone(), cfg.namespace.clone(), profile);
        let client = RedisClient::connect(redis_cfg)
            .await
            .map_err(|error| anyhow::anyhow!("connect edge session directory Redis: {error}"))?;
        Ok(Arc::new(Self {
            client,
            prefix: cfg.prefix.clone(),
            cluster_id: Box::from(cluster_id),
            node_id: Arc::from(node_id),
            boot_id,
            ttl: Duration::from_millis(cfg.ttl_ms),
            command_timeout: Duration::from_millis(cfg.command_timeout_ms),
            hit_total: AtomicU64::new(0),
            miss_total: AtomicU64::new(0),
            error_total: AtomicU64::new(0),
            fallback_total: AtomicU64::new(0),
            leases: AtomicU64::new(0),
        }))
    }

    /// 业务作用：/metrics 快照。
    pub fn metrics(&self) -> DirectoryMetricsSnapshot {
        DirectoryMetricsSnapshot {
            hit_total: self.hit_total.load(Ordering::Relaxed),
            miss_total: self.miss_total.load(Ordering::Relaxed),
            error_total: self.error_total.load(Ordering::Relaxed),
            fallback_total: self.fallback_total.load(Ordering::Relaxed),
            leases: self.leases.load(Ordering::Relaxed),
        }
    }

    /// 业务作用：记录一次因目录证据不足而使用 broadcast-probe 的 push。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：只增加计数，不触发第二次发送。
    pub fn note_fallback(&self) {
        self.fallback_total.fetch_add(1, Ordering::Relaxed);
    }

    /// 业务作用：续租周期:TTL 的三分之一,至少 1 秒——单次 watch 抖动不会让在线 session 过期。
    pub fn renew_interval(&self) -> Duration {
        (self.ttl / 3).max(Duration::from_secs(1))
    }

    /// 业务作用：构造集群内的用户租约键，并隔离历史哈希和不同租户。
    ///
    /// 参数说明：
    /// - `tenant`：已验证的租户身份，按字节长度划分租户与用户的边界。
    /// - `user`：已验证的用户身份。
    ///
    /// 返回：每个租户用户的有序集合键；相同前缀与集群下不会混用历史哈希。
    fn user_key(&self, tenant: &str, user: &str) -> String {
        // 标记包含集群标识不允许的字符，滚动部署时不会把历史哈希读成有序集合。
        format!(
            "{}:~leases:{}:{}:{tenant}{user}",
            self.prefix,
            self.cluster_id,
            tenant.len()
        )
    }

    /// 业务作用：构造一次会话的节点和启动代际身份，避免旧连接关闭时删除新会话。
    ///
    /// 参数说明：
    /// - `stream_id`：本进程内唯一的订阅身份。
    ///
    /// 返回：有序集合成员；同一会话续租使用相同成员。
    fn session_member(&self, stream_id: u64) -> String {
        format!("{}#{}#{stream_id}", self.node_id, self.boot_id)
    }

    /// 业务作用：登记或重建本地会话的目录记录，按 Redis 时间推进本会话的到期时间。
    ///
    /// 参数说明：
    /// - `tenant`：订阅所属租户。
    /// - `user`：已验证的用户身份。
    /// - `stream_id`：本进程内唯一的订阅身份。
    ///
    /// 返回：续租成功后确认登记，已过期会话随操作移除；失败由任务在后续周期重试。
    async fn bind(&self, tenant: &str, user: &str, stream_id: u64) -> anyhow::Result<()> {
        let key = self.user_key(tenant, user);
        let member = self.session_member(stream_id);
        let ttl_ms = self.ttl.as_millis().to_string();
        self.with_timeout(async {
            // 在同一脚本提交会话和整键期限，避免进程退出时留下无期限的目录写入。
            let updated: i64 = self
                .client
                .eval(REFRESH_LEASE, &[&key], &[&member, &ttl_ms])
                .await?;
            anyhow::ensure!(
                updated == 1,
                "edge session directory did not confirm the lease expiration"
            );
            Ok(())
        })
        .await
    }

    /// 业务作用：撤销指定代际的本地会话租约，并按剩余会话重设整键期限。
    ///
    /// 参数说明：
    /// - `tenant`：订阅所属租户。
    /// - `user`：已验证的用户身份。
    /// - `stream_id`：本进程内唯一的订阅身份。
    ///
    /// 返回：成员已删除或不存在时成功；Redis 失联时由原到期时间兜底。
    async fn unbind(&self, tenant: &str, user: &str, stream_id: u64) -> anyhow::Result<()> {
        let key = self.user_key(tenant, user);
        let member = self.session_member(stream_id);
        self.with_timeout(async {
            // 只移除当前代际的成员。其它设备及重连会话保留各自的到期时间。
            self.client
                .eval::<i64>(REMOVE_LEASE, &[&key], &[&member])
                .await?;
            Ok(())
        })
        .await
    }

    /// 业务作用：查询用户尚未到期的会话并合并为节点提示。
    ///
    /// 参数说明：
    /// - `tenant`：推送所属租户。
    /// - `user`：已验证的推送目标身份。
    ///
    /// 返回：不可用或未命中时返回 `None`；非空节点集只提供 relay 入队优先级。
    pub async fn locate(&self, tenant: &str, user: &str) -> Option<HashSet<Box<str>>> {
        let key = self.user_key(tenant, user);
        let members: Vec<String> = match self
            .with_timeout(async { Ok(self.client.eval(LOCATE_LEASES, &[&key], &[]).await?) })
            .await
        {
            Ok(members) => members,
            Err(_) => {
                self.error_total.fetch_add(1, Ordering::Relaxed);
                return None;
            }
        };
        let nodes: HashSet<Box<str>> = members
            .iter()
            .filter_map(|member| member.split_once('#').map(|(node, _)| Box::from(node)))
            .collect();
        if nodes.is_empty() {
            self.miss_total.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        self.hit_total.fetch_add(1, Ordering::Relaxed);
        Some(nodes)
    }

    /// 业务作用：提供目录所对应的本节点身份，供调用方区分本地散出和 relay。
    pub fn node_id(&self) -> &Arc<str> {
        &self.node_id
    }

    /// 业务作用：限制目录读写时间，避免外部存储延迟长时间占用续租或推送任务。
    ///
    /// 参数说明：
    /// - `op`：本次目录操作，可能包含 Redis 内的原子更新。
    ///
    /// 返回：期限内保留 Redis 结果；超时时结果未知，推送按 relay 默认路径处理。
    async fn with_timeout<T, F>(&self, op: F) -> anyhow::Result<T>
    where
        F: std::future::Future<Output = anyhow::Result<T>>,
    {
        match tokio::time::timeout(self.command_timeout, op).await {
            Ok(result) => result,
            Err(_) => anyhow::bail!("edge session directory command timed out"),
        }
    }

    /// 业务作用：为一条订阅启动目录登记和续租。
    ///
    /// 参数说明：
    /// - `tenant`：订阅所属租户。
    /// - `user`：已验证的用户身份。
    /// - `stream_id`：本进程内唯一的订阅身份。
    ///
    /// 返回：返回租约生命周期句柄；I/O 失败不影响订阅，丢弃句柄后只摘除本条记录。
    pub fn lease(
        self: &Arc<Self>,
        tenant: Arc<str>,
        user: Arc<str>,
        stream_id: u64,
    ) -> SessionLease {
        SessionLease::spawn(
            std::future::ready(Some(self.clone())),
            tenant,
            user,
            stream_id,
        )
    }
}

/// 本地订阅持有的目录租约；丢弃时通知后台任务停止续租并清理当前代际的记录。
pub struct SessionLease {
    _lifetime: oneshot::Sender<()>,
}

impl SessionLease {
    /// 业务作用：让 Redis 接入前已准入的订阅在目录可用后自动登记。
    ///
    /// 参数说明：
    /// - `directory`：进程级目录发布状态，接入前为空。
    /// - `tenant`：订阅所属租户。
    /// - `user`：已验证的用户身份。
    /// - `stream_id`：本进程内唯一的订阅身份。
    ///
    /// 返回：立即返回租约句柄；等待目录期间关闭订阅时不再发起登记。
    pub(crate) fn deferred(
        mut directory: watch::Receiver<Option<Arc<SessionDirectory>>>,
        tenant: Arc<str>,
        user: Arc<str>,
        stream_id: u64,
    ) -> Self {
        let ready = async move {
            let published = directory.wait_for(Option::is_some).await.ok()?;
            published.clone()
        };
        Self::spawn(ready, tenant, user, stream_id)
    }

    /// 业务作用：为同一订阅串行推进登记、续租和撤销，避免关闭先于在途登记完成。
    ///
    /// 参数说明：
    /// - `ready`：等待可用目录，返回空时结束租约任务。
    /// - `tenant`：订阅所属租户。
    /// - `user`：已验证的用户身份。
    /// - `stream_id`：本进程内唯一的订阅身份。
    ///
    /// 返回：立即返回租约句柄；句柄丢弃后，在途命令按自身时限收尾，再尝试条件摘除。
    fn spawn(
        ready: impl std::future::Future<Output = Option<Arc<SessionDirectory>>> + Send + 'static,
        tenant: Arc<str>,
        user: Arc<str>,
        stream_id: u64,
    ) -> Self {
        let (lifetime, mut closed) = oneshot::channel();
        tokio::spawn(async move {
            // 关闭与目录发布并发时优先处理关闭，已离线的订阅不能再登记。
            let directory = tokio::select! {
                biased;
                _ = &mut closed => return,
                directory = ready => directory,
            };
            let Some(directory) = directory else {
                return;
            };
            let interval = directory.renew_interval();
            let mut registered = false;
            loop {
                // 每次写回本条记录，Redis 重启或键过期后在线订阅也能重新出现。
                let confirmed = directory.bind(&tenant, &user, stream_id).await.is_ok();
                match (registered, confirmed) {
                    (false, true) => {
                        directory.leases.fetch_add(1, Ordering::Relaxed);
                    }
                    (true, false) => {
                        directory.leases.fetch_sub(1, Ordering::Relaxed);
                    }
                    _ => {}
                }
                registered = confirmed;
                if !confirmed {
                    // 目录失联时按续租周期重新登记，业务推送继续覆盖 relay peers。
                    directory.error_total.fetch_add(1, Ordering::Relaxed);
                }
                tokio::select! {
                    biased;
                    _ = &mut closed => break,
                    _ = tokio::time::sleep(interval) => {}
                }
            }
            if registered {
                directory.leases.fetch_sub(1, Ordering::Relaxed);
            }
            // 在同一任务撤销本代际成员；命令结果未知时也需要尝试清理已写入的记录。
            if directory.unbind(&tenant, &user, stream_id).await.is_err() {
                directory.error_total.fetch_add(1, Ordering::Relaxed);
            }
        });
        Self {
            _lifetime: lifetime,
        }
    }
}
