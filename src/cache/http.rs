//! HTTP 响应缓存的安全策略、L1 读写与有界流式回填。
//!
//! 缓存是 route 显式 opt-in 的慢路径：命中 body 用 `Bytes` 共享；miss 仍把原 frame
//! 原样交给下游，只额外复制不超过 `max_body_bytes` 的未压缩实体用于回填。超过上限、
//! 出错、trailers 或下游取消都不写缓存，默认代理快路径完全不进入本模块。

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock, Weak};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use crate::cache::expiry::ExpiringCache;
use crate::extensions::platform::{CacheApproval, Call};

#[cfg(all(feature = "node-actions", feature = "redis-runtime"))]
pub(crate) mod actions;
#[cfg(feature = "redis-runtime")]
mod fenced;
mod generation;
mod semantic;
#[cfg(feature = "redis-runtime")]
use anyhow::Context as _;
use anyhow::Result;
use arc_swap::ArcSwap;
use bytes::{Bytes, BytesMut};
use generation::{Current as CurrentGeneration, Generation};
use http::header::{
    AGE, AUTHORIZATION, CACHE_CONTROL, CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_LOCATION,
    CONTENT_RANGE, COOKIE, DATE, ETAG, EXPIRES, HOST, IF_MATCH, IF_MODIFIED_SINCE, IF_NONE_MATCH,
    IF_RANGE, IF_UNMODIFIED_SINCE, LAST_MODIFIED, PRAGMA, RANGE, SET_COOKIE, VARY,
};
use http::request::Parts;
use http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, Version};
use http_body_util::BodyExt;
use hyper::body::{Body, Frame, SizeHint};
use hyper::Response;
use parking_lot::Mutex;
#[cfg(feature = "redis-runtime")]
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::sync::{watch, Notify};

use crate::config::model::HttpCacheBackendCfg;
use crate::config::GatewaySnapshot;
use crate::observability::metrics::Metrics;
use crate::{full_body, BoxBody, BoxError};

/// Redis 二进制 entry 格式魔数与版本。版本不认识时 fail-safe 当 miss，绝不尝试猜格式。
#[cfg(feature = "redis-runtime")]
const CACHE_ENTRY_MAGIC: &[u8; 4] = b"GWHC";
#[cfg(feature = "redis-runtime")]
const CACHE_ENTRY_VERSION: u8 = 2;
/// route fresh 与 stale window 各最多七天，因此合法 L2 记录的总驻留期最多十四天。
/// Redis 是不可信共享状态，decoder 不能依赖 encoder 曾经写过合法 TTL。
#[cfg(feature = "redis-runtime")]
const MAX_CACHE_RETENTION: Duration = Duration::from_secs(14 * 24 * 60 * 60);
/// 缓存响应头的独立防御上限。它不替代 HTTP parser 的 header 限制，而是保护 Redis 脏值解码。
const MAX_CACHE_HEADER_COUNT: usize = 256;
const MAX_CACHE_HEADER_BYTES: usize = 64 * 1024;
/// 不活跃失效域八天后回收；重新读取建立新随机域，旧表示和晚回填不能因计数归零而重新可达。
#[cfg(feature = "redis-runtime")]
const CACHE_GENERATION_TTL: Duration = Duration::from_secs(8 * 24 * 60 * 60);
#[cfg(feature = "redis-runtime")]
const CACHE_ENTRY_GET_LUA: &str = include_str!("redis/entry_get.lua");
const FENCED_STORAGE_SUFFIX: &str = ":fenced";
/// LLM 语义索引写入：exact response 已先用 PSETEX 写好；这里原子推进最近候选列表、裁上限、续 TTL。
#[cfg(feature = "redis-runtime")]
const LLM_CACHE_INDEX_STORE_LUA: &str = include_str!("redis/llm_index_store.lua");
/// 只返回总字节预算内的最近语义候选，Redis 脏大成员不会跨网络放大 gateway 内存。
#[cfg(feature = "redis-runtime")]
const LLM_CACHE_INDEX_READ_LUA: &str = include_str!("redis/llm_index_read.lua");
/// 先在 Redis 内检查 exact value 大小；超限脏值删除且不下载到数据面。
#[cfg(feature = "redis-runtime")]
const LLM_CACHE_EXACT_READ_LUA: &str = include_str!("redis/llm_exact_read.lua");

/// HTTP cache 的进程级 L2 运行时。
///
/// route 的 L1 随不可变配置快照存在；本对象只持 bootstrap Redis 连接、二进制协议与失效总线。
/// 默认 backend=local 时所有方法都是零网络的空操作，因此核心代理不硬依赖 Redis。
pub struct HttpCacheRuntime {
    backend: HttpCacheBackend,
    #[cfg(feature = "redis-runtime")]
    reconcile_interval: Duration,
    shutdown: watch::Sender<bool>,
}

/// 进程级 HTTP cache L2 代际句柄；请求每次只借用当前代，reload 可先建连再切换。
pub struct SwappableHttpCacheRuntime {
    active: ArcSwap<HttpCacheRuntime>,
    snapshot: OnceLock<Arc<arc_swap::ArcSwap<GatewaySnapshot>>>,
}

enum HttpCacheBackend {
    Disabled,
    #[cfg(feature = "redis-runtime")]
    Redis {
        client: Arc<nasa::redis::RedisClient>,
        /// 跨节点同 key 回填锁；只在 L2 route cache miss 上访问。
        fill_lock: Arc<nasa::redis::DistributedLock>,
        prefix: Arc<str>,
        http_prefix: Arc<str>,
        fenced_fills: bool,
        invalidation_channel: Arc<str>,
    },
}

/// route generation 广播。只传 route 身份与新代号，不传 URI/Vary，避免敏感 key 进入消息系统。
#[cfg(feature = "redis-runtime")]
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CacheInvalidation {
    schema: u32,
    target: CacheInvalidationTarget,
    generation: Generation,
}

#[cfg(feature = "redis-runtime")]
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CacheInvalidationTarget {
    proxy: String,
    route: String,
    namespace: Option<String>,
}

impl HttpCacheRuntime {
    /// 业务作用：从 bootstrap 配置建立 L2。Redis 显式启用时建连失败会拒绝启动；运行中命令失败则 cache
    /// fail-open，当作 miss 回源，绝不把缓存可用性升级成业务可用性的硬依赖。
    ///
    /// 参数说明：
    /// - `cfg`: `runtime_state.http_cache` 配置。
    pub async fn build(cfg: &HttpCacheBackendCfg) -> Result<Arc<Self>> {
        validate_runtime_config(cfg)?;
        let backend = match cfg.backend.trim().to_ascii_lowercase().as_str() {
            "" | "local" | "off" | "disabled" => HttpCacheBackend::Disabled,
            "redis" => build_redis_backend(cfg).await?,
            other => anyhow::bail!("unsupported runtime_state.http_cache.backend `{other}`"),
        };
        let (shutdown, _) = watch::channel(false);
        Ok(Arc::new(Self {
            backend,
            #[cfg(feature = "redis-runtime")]
            reconcile_interval: Duration::from_millis(cfg.reconcile_interval_ms),
            shutdown,
        }))
    }

    /// 业务作用：是否装配了真实共享 L2。route 的 `l2=true` 会在快照构建期与本开关交叉校验。
    pub fn is_shared(&self) -> bool {
        match &self.backend {
            HttpCacheBackend::Disabled => false,
            #[cfg(feature = "redis-runtime")]
            HttpCacheBackend::Redis {
                ..
            } => true,
        }
    }

    /// 业务作用：判断共享 HTTP 表示是否属于受 Redis 持有权约束的独立缓存空间。
    /// 参数说明: 无。
    ///
    /// 返回：已启用受保护回填的 Redis 实例为真。
    #[cfg(feature = "redis-runtime")]
    fn fenced_fills(&self) -> bool {
        matches!(
            self.backend,
            HttpCacheBackend::Redis {
                fenced_fills: true,
                ..
            }
        )
    }

    /// 业务作用：读取归属隔离的 LLM Redis 精确缓存，不把 prompt 或 consumer 原值写入键。
    ///
    /// 参数说明：
    /// - `scope`：是固定域与请求摘要
    /// - `digest`：是固定域与请求摘要
    /// - `max_encoded_bytes`：限制输入
    /// - `budget`：固定工作区命名域。
    ///
    /// 返回：命中时返回有界编码，关闭或缺席时 miss；依赖错误由调用方按缓存可选性处理。
    pub(crate) async fn llm_cache_get_exact(
        &self,
        scope: &str,
        digest: &str,
        max_encoded_bytes: usize,
        budget: Option<&crate::control::ownership::state::Budget>,
    ) -> Result<Option<Bytes>> {
        #[cfg(not(feature = "redis-runtime"))]
        let _ = (scope, digest, max_encoded_bytes, budget);
        match &self.backend {
            HttpCacheBackend::Disabled => Ok(None),
            #[cfg(feature = "redis-runtime")]
            HttpCacheBackend::Redis {
                client,
                prefix,
                ..
            } => {
                let original = llm_exact_redis_key(prefix, scope, digest);
                let key = budget.map_or_else(
                    || original.clone(),
                    |budget| {
                        budget
                            .redis_keys(&client.config().namespace, "llm-exact", &original)
                            .0
                    },
                );
                let limit = max_encoded_bytes.to_string();
                let raw: Option<Vec<u8>> = client
                    .eval(LLM_CACHE_EXACT_READ_LUA, &[key.as_str()], &[limit.as_str()])
                    .await
                    .context("read LLM exact cache entry")?;
                Ok(raw.map(Bytes::from))
            }
        }
    }

    /// 业务作用：读取同归属的有界语义候选，Lua 同时限制单成员和总返回字节。
    ///
    /// 参数说明：
    /// - `scope`：固定索引域
    /// - `max_candidates`：限制数量与向量
    /// - `max_dimensions`：限制数量与向量
    /// - `budget`：固定工作区命名域。
    ///
    /// 返回：预算内的编码候选；关闭时为空，依赖故障时失败，不接收超限脏值。
    pub(crate) async fn llm_cache_candidates(
        &self,
        scope: &str,
        max_candidates: usize,
        max_dimensions: usize,
        budget: Option<&crate::control::ownership::state::Budget>,
    ) -> Result<Vec<Vec<u8>>> {
        #[cfg(not(feature = "redis-runtime"))]
        let _ = (scope, max_candidates, max_dimensions, budget);
        match &self.backend {
            HttpCacheBackend::Disabled => Ok(Vec::new()),
            #[cfg(feature = "redis-runtime")]
            HttpCacheBackend::Redis {
                client,
                prefix,
                ..
            } => {
                let original = llm_index_redis_key(prefix, scope);
                let key = budget.map_or_else(
                    || original.clone(),
                    |budget| {
                        budget
                            .redis_keys(&client.config().namespace, "llm-index", &original)
                            .0
                    },
                );
                // JSON f32 最坏文本显著小于 32 bytes/component；再给摘要/字段 1KiB 余量。
                // build 已约束 candidates*dimensions <= 1,048,576，总预算最多约 32MiB。
                let each = max_dimensions.saturating_mul(32).saturating_add(1024);
                let total = max_candidates.saturating_mul(each).min(32 * 1024 * 1024);
                let count = max_candidates.to_string();
                let each = each.to_string();
                let total = total.to_string();
                client
                    .eval(
                        LLM_CACHE_INDEX_READ_LUA,
                        &[key.as_str()],
                        &[count.as_str(), each.as_str(), total.as_str()],
                    )
                    .await
                    .context("read LLM semantic cache candidates")
            }
        }
    }

    /// 业务作用：回填 LLM Redis L2；工作区精确响应与有界候选目录共用同 slot 原子容量门。
    ///
    /// 参数说明：
    /// - `scope`：受信缓存隔离域。
    /// - `digest`：规范化推理请求摘要。
    /// - `encoded_response`：有界编码的模型响应。
    /// - `encoded_candidate`：有界编码的语义候选表示。
    /// - `ttl`：缓存驻留期限。
    /// - `max_entries`：隔离域内最大条目数。
    /// - `budget`：当前工作区的归属预算。
    ///
    /// 返回：写入成功或容量/依赖错误；缓存失败不影响已完成的推理响应。
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn llm_cache_store(
        &self,
        scope: &str,
        digest: &str,
        encoded_response: &[u8],
        encoded_candidate: Option<&str>,
        ttl: Duration,
        max_entries: usize,
        budget: Option<&crate::control::ownership::state::Budget>,
    ) -> Result<()> {
        #[cfg(not(feature = "redis-runtime"))]
        let _ = (
            scope,
            digest,
            encoded_response,
            encoded_candidate,
            ttl,
            max_entries,
            budget,
        );
        match &self.backend {
            HttpCacheBackend::Disabled => Ok(()),
            #[cfg(feature = "redis-runtime")]
            HttpCacheBackend::Redis {
                client,
                prefix,
                ..
            } => {
                let exact_key = llm_exact_redis_key(prefix, scope, digest);
                if let Some(budget) = budget {
                    let (exact, owner) =
                        budget.redis_keys(&client.config().namespace, "llm-exact", &exact_key);
                    let (index, _) = budget.redis_keys(
                        &client.config().namespace,
                        "llm-index",
                        &llm_index_redis_key(prefix, scope),
                    );
                    // 精确响应与目录都需预留；容量不足不能只提交其中一半，也不能挤占其它类型状态。
                    const SCRIPT: &str = include_str!("redis/llm_scoped_store.lua");
                    let mut command = nasa::redis::RedisCommand::new();
                    command
                        .arg("EVAL")
                        .arg(SCRIPT)
                        .arg(3)
                        .arg(exact)
                        .arg(index)
                        .arg(owner)
                        .arg(ttl.as_millis().clamp(1, i64::MAX as u128) as u64)
                        .arg(budget.remote_scope().1)
                        .arg(encoded_response)
                        .arg(encoded_candidate.unwrap_or_default())
                        .arg(max_entries.min(budget.remote_scope().1));
                    anyhow::ensure!(
                        client.execute_raw::<i64>(&command).await? == 1,
                        "LLM cache workspace state capacity reached"
                    );
                    return Ok(());
                }
                client
                    .set_ttl(&exact_key, encoded_response, ttl)
                    .await
                    .context("write LLM exact cache response")?;
                let Some(encoded_candidate) = encoded_candidate else {
                    return Ok(());
                };
                let index_key = llm_index_redis_key(prefix, scope);
                let max_entries = max_entries.to_string();
                let ttl_ms = ttl.as_millis().max(1).to_string();
                let _: u64 = client
                    .eval(
                        LLM_CACHE_INDEX_STORE_LUA,
                        &[index_key.as_str()],
                        &[encoded_candidate, max_entries.as_str(), ttl_ms.as_str()],
                    )
                    .await
                    .context("write LLM semantic cache index")?;
                Ok(())
            }
        }
    }

    /// 业务作用：启动失效订阅与周期 generation 对账。只有 Redis backend 会产生后台任务。
    ///
    /// Pub/Sub 是瞬时通知，不足以单独承担正确性；周期读取 generation 会补回断线窗口漏掉的
    /// 消息。发现代号变化时整 route L1 失效，旧 Redis data 因 key 含旧 generation 而不可达。
    ///
    /// 参数说明：
    /// - `snap`: 与数据面共享的原子快照，用于定位当前 route L1。
    pub fn spawn_invalidation_worker(
        self: &Arc<Self>,
        snap: Arc<arc_swap::ArcSwap<GatewaySnapshot>>,
    ) {
        #[cfg(feature = "redis-runtime")]
        if matches!(self.backend, HttpCacheBackend::Redis { .. }) {
            let runtime = self.clone();
            let shutdown = runtime.shutdown.subscribe();
            tokio::spawn(async move {
                runtime.run_invalidation_worker(snap, shutdown).await;
            });
        }
        #[cfg(not(feature = "redis-runtime"))]
        let _ = snap;
    }

    /// 业务作用：先推进精确归属域的共享代号，再撤下本机表示并发送失效提示。
    ///
    /// 参数说明：
    /// - `proxy_id`: proxy 稳定 id。
    /// - `route_id`: route 稳定 id。
    /// - `policy`: 当前快照中的 route cache。
    /// - `namespace`：同一快照可信归属的固定命名域，平台未分域时为空。
    ///
    /// 返回：共享提交后的精确计数，本地动作返回0；失败可能发生在共享推进之后，不证明可以安全重放。
    pub(crate) async fn purge_route(
        &self,
        proxy_id: &str,
        route_id: &str,
        policy: &HttpCachePolicy,
        namespace: Option<&str>,
    ) -> Result<u64> {
        if !policy.l2_enabled {
            policy.invalidate_all();
            return Ok(0);
        }
        let scope = cache_scope(proxy_id, route_id, namespace);
        let observed = policy.generation.load_full();
        let next = self.bump_generation(&scope).await?;
        // 共享决定先于本机可见；晚到的旧响应不得覆盖并发已经观察到的新域或更大计数。
        policy.reconcile_generation(&observed, next.clone());
        self.publish_invalidation(proxy_id, route_id, namespace, &next)
            .await?;
        Ok(next.sequence)
    }

    /// 业务作用：取得同一原子决定中的随机域与精确计数，不以缺失值恢复旧数据键。
    ///
    /// 参数说明：
    /// - `scope`：可信归属与固定路由身份的摘要。
    ///
    /// 返回：有效共享权威；后端关闭、熵源、坏值或网络失败均拒绝本次共享缓存读取。
    async fn generation(&self, scope: &str) -> Result<Generation> {
        #[cfg(not(feature = "redis-runtime"))]
        let _ = scope;
        match &self.backend {
            HttpCacheBackend::Disabled => anyhow::bail!("HTTP cache shared generation unavailable"),
            #[cfg(feature = "redis-runtime")]
            HttpCacheBackend::Redis {
                client,
                http_prefix,
                ..
            } => {
                let key = generation_redis_key(http_prefix, scope);
                generation::load(client, &key, false).await
            }
        }
    }

    /// 业务作用：在当前归属域的同一Redis决定中推进一次计数，原生溢出不得回绕至旧命名空间。
    ///
    /// 参数说明：
    /// - `scope`：当前动作冻结的归属与路由摘要。
    ///
    /// 返回：共享推进后的完整代号；依赖错误保留提交可能未知，不执行重试或计数回退。
    async fn bump_generation(&self, scope: &str) -> Result<Generation> {
        #[cfg(not(feature = "redis-runtime"))]
        let _ = scope;
        match &self.backend {
            HttpCacheBackend::Disabled => anyhow::bail!("HTTP cache shared generation unavailable"),
            #[cfg(feature = "redis-runtime")]
            HttpCacheBackend::Redis {
                client,
                http_prefix,
                ..
            } => {
                let key = generation_redis_key(http_prefix, scope);
                generation::load(client, &key, true).await
            }
        }
    }

    /// 业务作用：只从请求归属对应的 Redis 域读取共享 HTTP 表示，并拒绝过期或畸形值。
    ///
    /// 参数说明：
    /// - `storage_key`：为表示摘要
    /// - `max_body_bytes`：限制解码
    /// - `budget`：固定工作区命名域。
    ///
    /// 返回：有效表示或 miss；依赖或编码错误返回失败。
    async fn lookup_l2(
        &self,
        storage_key: &str,
        max_body_bytes: usize,
        budget: Option<&crate::control::ownership::state::Budget>,
    ) -> Result<Option<CachedResponse>> {
        #[cfg(not(feature = "redis-runtime"))]
        let _ = (storage_key, max_body_bytes, budget);
        match &self.backend {
            HttpCacheBackend::Disabled => Ok(None),
            #[cfg(feature = "redis-runtime")]
            HttpCacheBackend::Redis {
                client,
                http_prefix,
                fenced_fills,
                ..
            } => {
                if *fenced_fills != storage_key.ends_with(FENCED_STORAGE_SUFFIX) {
                    return Ok(None);
                }
                let original = data_redis_key(http_prefix, storage_key);
                let key = budget.map_or_else(
                    || original.clone(),
                    |budget| {
                        budget
                            .redis_keys(&client.config().namespace, "http-cache", &original)
                            .0
                    },
                );
                let max_wire = max_cache_wire_bytes(max_body_bytes)?.to_string();
                let (raw, pttl): (Option<Vec<u8>>, i64) = client
                    .eval(CACHE_ENTRY_GET_LUA, &[key.as_str()], &[max_wire.as_str()])
                    .await
                    .context("read HTTP cache L2 entry")?;
                let Some(raw) = raw else {
                    return Ok(None);
                };
                if pttl <= 0 {
                    return Ok(None);
                }
                match decode_cached_response(
                    Bytes::from(raw),
                    Duration::from_millis(pttl as u64),
                    max_body_bytes,
                ) {
                    Ok(entry) => Ok(Some(entry)),
                    Err(error) => {
                        // 受保护空间只让持有者替换实体，旧解码故障不能随后删除已接续的表示。
                        if !*fenced_fills {
                            if let Err(delete_error) = client.del(&[key.as_str()]).await {
                                tracing::warn!(%delete_error, "delete malformed HTTP cache L2 entry failed");
                            }
                        }
                        Err(error)
                    }
                }
            }
        }
    }

    /// 业务作用：在配置归属容量内写入有期限的共享 HTTP 表示，受保护的空间在 Redis 核对原填充持有者。
    ///
    /// 参数说明：
    /// - `storage_key`：是请求摘要
    /// - `entry`：是完整表示
    /// - `budget`：为冻结工作区预算。
    /// - `owner`：同一后端发放的实际填充租约，受保护的共享空间必须持有。
    ///
    /// 返回：已确认写入为真，失权或受保护空间容量用尽为假，依赖结果不明返回错误。
    async fn store_l2(
        &self,
        storage_key: &str,
        entry: &CachedResponse,
        budget: Option<&crate::control::ownership::state::Budget>,
        #[cfg(feature = "redis-runtime")] owner: Option<&nasa::redis::LockGuard>,
    ) -> Result<bool> {
        #[cfg(not(feature = "redis-runtime"))]
        let _ = (storage_key, entry, budget);
        match &self.backend {
            HttpCacheBackend::Disabled => Ok(false),
            #[cfg(feature = "redis-runtime")]
            HttpCacheBackend::Redis {
                client,
                http_prefix,
                fenced_fills,
                ..
            } => {
                // 热换后旧请求的键不能越过模式边界。普通回填也不能写入受保护的键空间。
                if *fenced_fills != storage_key.ends_with(FENCED_STORAGE_SUFFIX)
                    || (*fenced_fills && owner.is_none())
                {
                    return Ok(false);
                }
                let key = data_redis_key(http_prefix, storage_key);
                let remaining = entry.stale_until.saturating_duration_since(Instant::now());
                anyhow::ensure!(
                    !remaining.is_zero(),
                    "HTTP cache entry expired before L2 store"
                );
                let encoded = encode_cached_response(entry)?;
                if let Some(owner) = owner.filter(|_| *fenced_fills) {
                    // 锁仍在宿主持有并不能证明 Redis 上的写权，最终决定须和实体写入同一步完成。
                    return fenced::store(
                        client,
                        http_prefix,
                        storage_key,
                        owner,
                        encoded.as_ref(),
                        remaining,
                        budget,
                    )
                    .await;
                }
                if let Some(budget) = budget {
                    anyhow::ensure!(
                        budget
                            .redis_store(client, "http-cache", &key, encoded.as_ref(), remaining)
                            .await?,
                        "HTTP cache workspace state capacity reached"
                    );
                    return Ok(true);
                }
                // Redis string 必须是一段连续字节；这是 L2 opt-in 慢路径唯一额外完整 payload copy。
                // L1 与下游仍共享原 `Bytes`，默认/命中热路径不为此付费。
                client
                    .set_ttl(&key, encoded.as_ref(), remaining)
                    .await
                    .context("write HTTP cache L2 entry")?;
                Ok(true)
            }
        }
    }

    /// 业务作用：广播精确归属及完整失效域，通知不携带缓存正文或Redis连接身份。
    ///
    /// 参数说明：
    /// - `proxy_id`：当前入口的固定身份。
    /// - `route_id`：当前缓存路由的固定身份。
    /// - `namespace`：服务端归属目录冻结的命名域，平台未分域时为空。
    /// - `generation`：本次共享原子推进已经返回的完整代号。
    ///
    /// 返回：提示发布确认后成功；失败不撤销已提交的共享推进。
    async fn publish_invalidation(
        &self,
        proxy_id: &str,
        route_id: &str,
        namespace: Option<&str>,
        generation: &Generation,
    ) -> Result<()> {
        #[cfg(not(feature = "redis-runtime"))]
        let _ = (proxy_id, route_id, namespace, generation);
        match &self.backend {
            HttpCacheBackend::Disabled => Ok(()),
            #[cfg(feature = "redis-runtime")]
            HttpCacheBackend::Redis {
                client,
                invalidation_channel,
                ..
            } => {
                let payload = serde_json::to_vec(&CacheInvalidation {
                    schema: 1,
                    target: CacheInvalidationTarget {
                        proxy: proxy_id.to_string(),
                        route: route_id.to_string(),
                        namespace: namespace.map(str::to_owned),
                    },
                    generation: generation.clone(),
                })?;
                let _ = client
                    .r#pub(invalidation_channel, payload.as_slice())
                    .await
                    .context("publish HTTP cache invalidation")?;
                Ok(())
            }
        }
    }

    /// 业务作用：跨节点等待/获取一个 cache fill 锁。锁 key 只含固定摘要，不包含 URI/Vary 明文。
    ///
    /// NASA 锁的等待覆盖 Redis subscribe/PTTL 且受绝对 timeout 约束；拿到锁后调用方必须
    /// double-check L2，因为前任 leader 很可能已经完成回填。
    ///
    /// 参数说明:
    /// - `storage_key`：绑定当前共享失效域和表示的宿主数据键。
    /// - `timeout`：允许等待当前持有者退出的上限。
    ///
    /// 返回：成功领取原后端租约或当前无需 Redis 时为空；等待及传输失败传播错误。
    #[cfg(feature = "redis-runtime")]
    async fn acquire_fill_lock(
        &self,
        storage_key: &str,
        timeout: Duration,
    ) -> Result<Option<nasa::redis::LockGuard>> {
        match &self.backend {
            HttpCacheBackend::Disabled => Ok(None),
            HttpCacheBackend::Redis {
                fill_lock,
                http_prefix,
                fenced_fills,
                ..
            } => {
                // 回填准备期间改了共享模式时，旧键不能在当前后端领取资格。
                if *fenced_fills != storage_key.ends_with(FENCED_STORAGE_SUFFIX) {
                    return Ok(None);
                }
                let key = format!("{http_prefix}:fill:{storage_key}");
                let guard = fill_lock
                    .lock(&key, Some(timeout))
                    .await
                    .context("wait for HTTP cache distributed single-flight lock")?;
                Ok(Some(guard))
            }
        }
    }

    /// 业务作用：在后台消费共享失效消息并对账代号，不把 Redis 读取引入请求热路径。
    #[cfg(feature = "redis-runtime")]
    async fn run_invalidation_worker(
        self: Arc<Self>,
        snap: Arc<arc_swap::ArcSwap<GatewaySnapshot>>,
        mut shutdown: watch::Receiver<bool>,
    ) {
        let HttpCacheBackend::Redis {
            client,
            invalidation_channel,
            ..
        } = &self.backend
        else {
            return;
        };
        loop {
            if *shutdown.borrow() {
                return;
            }
            // 每次重订前先对账；即使上次断线期间漏了广播，也不会永久保留旧 L1。
            self.reconcile_all_generations(&snap).await;
            match client.sub(&[invalidation_channel]).await {
                Ok(mut subscription) => {
                    let mut tick = tokio::time::interval(self.reconcile_interval);
                    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                    loop {
                        tokio::select! {
                            changed = shutdown.changed() => {
                                if changed.is_err() || *shutdown.borrow() {
                                    return;
                                }
                            }
                            message = subscription.next_message() => {
                                let Some(message) = message else {
                                    break;
                                };
                                self.apply_invalidation_message(&snap, &message.payload).await;
                            }
                            _ = tick.tick() => self.reconcile_all_generations(&snap).await,
                        }
                    }
                    tracing::warn!("HTTP cache invalidation subscription disconnected");
                }
                Err(error) => {
                    tracing::warn!(%error, "HTTP cache invalidation subscribe failed");
                }
            }
            tokio::select! {
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        return;
                    }
                }
                _ = tokio::time::sleep(Duration::from_secs(1)) => {}
            }
        }
    }

    /// 业务作用：只对当前归属相同的路由处理提示，并重读共享权威，迟到广播不能恢复旧失效域。
    ///
    /// 参数说明：
    /// - `snap`：当前已发布的路由及可信归属。
    /// - `payload`：共享通知通道的有界原文，不把自报代号直接当作当前权威。
    ///
    /// 返回：合法目标按权威重读校准；错域或旧协议拒绝，依赖失败撤下本次共享读取资格。
    #[cfg(feature = "redis-runtime")]
    async fn apply_invalidation_message(
        &self,
        snap: &arc_swap::ArcSwap<GatewaySnapshot>,
        payload: &[u8],
    ) {
        if payload.len() > 4096 {
            return;
        }
        let Ok(event) = serde_json::from_slice::<CacheInvalidation>(payload) else {
            tracing::warn!("discard malformed HTTP cache invalidation message");
            return;
        };
        if event.schema != 1
            || event.target.proxy.len() > 256
            || event.target.route.len() > 256
            || event
                .target
                .namespace
                .as_ref()
                .is_some_and(|value| value.len() > 512)
            || event.generation.validate().is_err()
        {
            tracing::warn!("discard oversized HTTP cache invalidation identity");
            return;
        }
        let snapshot = snap.load_full();
        let namespace = snapshot
            .ownership
            .route_owner(&event.target.proxy, &event.target.route)
            .map(|owner| owner.namespace());
        if namespace != event.target.namespace {
            // 同名proxy/route不代表同一租户，旧归属的通知不能清理后来或另一归属的缓存。
            return;
        }
        if let Some(policy) = find_cache_policy(&snapshot, &event.target.proxy, &event.target.route)
        {
            let observed = policy.generation.load_full();
            policy.invalidate_all();
            let scope = cache_scope(
                &event.target.proxy,
                &event.target.route,
                namespace.as_deref(),
            );
            match self.generation(&scope).await {
                Ok(generation) => policy.reconcile_generation(&observed, generation),
                Err(_) => policy.clear_generation(&observed),
            }
        }
    }

    /// 业务作用：按可信归属逐路由对账完整失效域，通知丢失不使旧表示永久保留。
    ///
    /// 参数说明：
    /// - `snap`：当前快照与同代归属目录。
    ///
    /// 返回：每条活动共享缓存独立校准；读取失败撤下共享资格且不阻塞其它路由的后续对账。
    #[cfg(feature = "redis-runtime")]
    async fn reconcile_all_generations(&self, snap: &arc_swap::ArcSwap<GatewaySnapshot>) {
        let snapshot = snap.load_full();
        for proxy in snapshot.proxies.iter() {
            for route in proxy.router.routes() {
                let Some(policy) = route.http_cache.as_ref().filter(|policy| policy.l2_enabled)
                else {
                    continue;
                };
                let namespace = snapshot
                    .ownership
                    .route_owner(&proxy.id, &route.id)
                    .map(|owner| owner.namespace());
                let scope = cache_scope(&proxy.id, &route.id, namespace.as_deref());
                let observed = policy.generation.load_full();
                match self.generation(&scope).await {
                    Ok(generation) => policy.reconcile_generation(&observed, generation),
                    Err(error) => {
                        // 对账失败时清 L1 是 fail-safe：可能损失命中率，但不会在失效总线异常时长期返旧。
                        policy.clear_generation(&observed);
                        tracing::warn!(proxy = %proxy.id, route = %route.id, %error, "HTTP cache generation reconcile failed; cleared L1");
                    }
                }
            }
        }
    }
}

impl SwappableHttpCacheRuntime {
    /// 业务作用：为低频受管动作冻结当前实际缓存后端与可信归属，不能通过输入指定任意Redis键。
    ///
    /// 参数说明：
    /// - `proxy`：当前原配置中的入口身份。
    /// - `route`：当前原配置中的路由身份。
    /// - `namespace`：当前服务端归属目录确定的隔离域。
    ///
    /// 返回：真实Redis后端的动作目标；本机缓存后端不提供共享权威。
    #[cfg(all(feature = "node-actions", feature = "redis-runtime"))]
    pub(crate) fn runtime_action_target(
        &self,
        proxy: &str,
        route: &str,
        namespace: Option<String>,
    ) -> Option<actions::Target> {
        actions::Target::new(self.active.load_full(), proxy, route, namespace)
    }

    /// 业务作用：以已建立的 cache 代创建稳定句柄，使 Proxy/Admin 无需换指针。
    ///
    /// 参数说明：
    /// - `initial`：是启动期已完成 Redis 连接复验的初始代。
    ///
    /// 返回：返回尚未启动失效订阅的可换代句柄。
    pub fn new(initial: Arc<HttpCacheRuntime>) -> Arc<Self> {
        Arc::new(Self {
            active: ArcSwap::from(initial),
            snapshot: OnceLock::new(),
        })
    }

    /// 业务作用：启动当前 cache 代的失效订阅，并保存后续换代共用的快照句柄。
    ///
    /// 参数说明：
    /// - `snap`：用于将 Redis generation 对账到当前 route L1。
    ///
    /// 返回：无返回值；重复调用不会改变已绑定的快照 owner。
    pub fn spawn_invalidation_worker(
        self: &Arc<Self>,
        snap: Arc<arc_swap::ArcSwap<GatewaySnapshot>>,
    ) {
        if self.snapshot.set(snap.clone()).is_ok() {
            self.active.load_full().spawn_invalidation_worker(snap);
        }
    }

    /// 业务作用：原子切换已建连的 cache 代，先让新代可见再撤销旧失效订阅。
    ///
    /// 参数说明：
    /// - `candidate`：是通过 [`HttpCacheRuntime::build`] 准备好的候选代。
    ///
    /// 返回：无返回值；新请求立即使用候选拓扑，旧代在通知后退出。
    pub fn replace(&self, candidate: Arc<HttpCacheRuntime>) {
        let old = self.active.swap(candidate.clone());
        if let Some(snapshot) = self.snapshot.get() {
            candidate.spawn_invalidation_worker(snapshot.clone());
        }
        let _ = old.shutdown.send(true);
    }

    /// 业务作用：读取当前 L2 共享状态，供候选 route 构建与运行门禁使用。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：当前代使用 Redis L2 时返回 true。
    pub fn is_shared(&self) -> bool {
        self.active.load().is_shared()
    }

    /// 业务作用：通过一次冻结后端代读取完整失效权威，不在域和计数之间更换客户端。
    ///
    /// 参数说明：
    /// - `scope`：同一可信归属与路由摘要。
    ///
    /// 返回：当前后端确认的完整代号；失败不构造初始0或继承其它域。
    async fn generation(&self, scope: &str) -> Result<Generation> {
        self.active.load_full().generation(scope).await
    }

    /// 业务作用：将共享表示查询交给一次冻结的后端代，保留请求归属和正文预算。
    ///
    /// 参数说明：
    /// - `storage_key`：为表示摘要
    /// - `max_body_bytes`：限制解码
    /// - `budget`：固定工作区命名域。
    ///
    /// 返回：当前后端的命中、缺席或依赖失败，不跨代混合结果。
    async fn lookup_l2(
        &self,
        storage_key: &str,
        max_body_bytes: usize,
        budget: Option<&crate::control::ownership::state::Budget>,
    ) -> Result<Option<CachedResponse>> {
        self.active
            .load_full()
            .lookup_l2(storage_key, max_body_bytes, budget)
            .await
    }

    /// 业务作用：把共享缓存回填交给当前后端，受保护的请求必须继续使用发放租约的后端。
    ///
    /// 参数说明：
    /// - `storage_key`：为回填对象
    /// - `entry`：为回填对象
    /// - `budget`：为冻结归属预算。
    /// - `owner`：同一表示在查找后取得的共享锁，未取得时只能使用获准的本地动作。
    ///
    /// 返回：确已写入时为真，失权或后端更替拒绝写入时为假，依赖失败时返回错误。
    async fn store_l2(
        &self,
        storage_key: &str,
        entry: &CachedResponse,
        budget: Option<&crate::control::ownership::state::Budget>,
        #[cfg(feature = "redis-runtime")] owner: Option<&SharedFill>,
    ) -> Result<bool> {
        let active = self.active.load_full();
        #[cfg(feature = "redis-runtime")]
        if owner.is_some_and(|owner| {
            (active.fenced_fills() || owner.runtime.fenced_fills())
                && !Arc::ptr_eq(&active, &owner.runtime)
        }) {
            // 即使同一字符串前缀后来用于另一连接，旧租约也不能跟随当前运行时切换。
            return Ok(false);
        }
        active
            .store_l2(
                storage_key,
                entry,
                budget,
                #[cfg(feature = "redis-runtime")]
                owner.map(|owner| &owner.guard),
            )
            .await
    }

    /// 业务作用：取得缓存回填的分布式互斥权，后续公开动作只能使用原后端。
    /// 参数说明:
    /// - `storage_key`：当前共享失效域的实体定位。
    /// - `timeout`：回源前允许等待其它持有者的上限。
    ///
    /// 返回：已取得的实际租约和其后端，超过预算或依赖失败时不能签发新的共享写入证据。
    #[cfg(feature = "redis-runtime")]
    async fn acquire_fill_lock(
        &self,
        storage_key: &str,
        timeout: Duration,
    ) -> Result<Option<SharedFill>> {
        let runtime = self.active.load_full();
        let guard = runtime.acquire_fill_lock(storage_key, timeout).await?;
        Ok(guard.map(|guard| SharedFill {
            runtime,
            guard,
        }))
    }

    /// 业务作用：为共享缓存查询标记本次表示属于受保护的后端模式。
    /// 参数说明: 无。
    ///
    /// 返回：受保护后端为真，本地缓存或未开启该模式时为假。
    fn fenced_fills(&self) -> bool {
        #[cfg(feature = "redis-runtime")]
        {
            self.active.load().fenced_fills()
        }
        #[cfg(not(feature = "redis-runtime"))]
        {
            false
        }
    }

    /// 业务作用：向当前共享后端读取同域精确推理响应，换代不丢失请求容量边界。
    ///
    /// 参数说明：
    /// - `scope`：定位表示
    /// - `digest`：定位表示
    /// - `max_encoded_bytes`：限制返回
    /// - `budget`：固定工作区。
    ///
    /// 返回：完整编码、miss 或后端失败，不复制响应正文。
    pub(crate) async fn llm_cache_get_exact(
        &self,
        scope: &str,
        digest: &str,
        max_encoded_bytes: usize,
        budget: Option<&crate::control::ownership::state::Budget>,
    ) -> Result<Option<Bytes>> {
        self.active
            .load_full()
            .llm_cache_get_exact(scope, digest, max_encoded_bytes, budget)
            .await
    }

    /// 业务作用：从当前后端读取工作区内的有界语义索引候选。
    ///
    /// 参数说明：
    /// - `scope`：定位索引
    /// - `max_candidates`：限制输入
    /// - `max_dimensions`：限制输入
    /// - `budget`：固定工作区。
    ///
    /// 返回：同一后端代内的候选集合；缺席为空，依赖故障失败。
    pub(crate) async fn llm_cache_candidates(
        &self,
        scope: &str,
        max_candidates: usize,
        max_dimensions: usize,
        budget: Option<&crate::control::ownership::state::Budget>,
    ) -> Result<Vec<Vec<u8>>> {
        self.active
            .load_full()
            .llm_cache_candidates(scope, max_candidates, max_dimensions, budget)
            .await
    }

    /// 业务作用：把推理表示及索引交给当前共享后端，沿用请求的工作区容量账本。
    ///
    /// 参数说明：
    /// - `scope`：受信缓存隔离域。
    /// - `digest`：规范化推理请求摘要。
    /// - `encoded_response`：有界编码的模型响应。
    /// - `encoded_candidate`：有界编码的语义候选表示。
    /// - `ttl`：缓存驻留期限。
    /// - `max_entries`：隔离域内最大条目数。
    /// - `budget`：当前工作区的归属预算。
    ///
    /// 返回：原子写入结果；容量不足或依赖故障不扩大索引。
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn llm_cache_store(
        &self,
        scope: &str,
        digest: &str,
        encoded_response: &[u8],
        encoded_candidate: Option<&str>,
        ttl: Duration,
        max_entries: usize,
        budget: Option<&crate::control::ownership::state::Budget>,
    ) -> Result<()> {
        self.active
            .load_full()
            .llm_cache_store(
                scope,
                digest,
                encoded_response,
                encoded_candidate,
                ttl,
                max_entries,
                budget,
            )
            .await
    }

    /// 业务作用：沿同一后端代撤销精确归属的路由缓存，不依赖首次请求才绑定的状态预算。
    ///
    /// 参数说明：
    /// - `proxy_id`：原生入口固定身份。
    /// - `route_id`：原生路由固定身份。
    /// - `policy`：与归属同一快照的缓存策略。
    /// - `namespace`：当前服务端归属目录给出的命名域，平台未分域时为空。
    ///
    /// 返回：已推进计数或本地0；错误不否认共享端可能已经完成推进。
    pub(crate) async fn purge_route(
        &self,
        proxy_id: &str,
        route_id: &str,
        policy: &HttpCachePolicy,
        namespace: Option<&str>,
    ) -> Result<u64> {
        self.active
            .load_full()
            .purge_route(proxy_id, route_id, policy, namespace)
            .await
    }
}

/// 业务作用：校验 L2 bootstrap 配置。单独导出给快照 build/dry-run 复用，不发生网络访问。
///
/// 参数说明：
/// - `cfg`: `runtime_state.http_cache` 配置。
///
/// 返回：后端、共享填充模式和对账范围均有效时成功，否则拒绝候选。
pub fn validate_runtime_config(cfg: &HttpCacheBackendCfg) -> Result<()> {
    anyhow::ensure!(
        !cfg.fenced_fills || cfg.backend.trim().eq_ignore_ascii_case("redis"),
        "runtime_state.http_cache.fenced_fills requires backend=redis"
    );
    match cfg.backend.trim().to_ascii_lowercase().as_str() {
        "" | "local" | "off" | "disabled" => {}
        "redis" => {
            #[cfg(not(feature = "redis-runtime"))]
            {
                anyhow::bail!(
                    "runtime_state.http_cache.backend=redis requires building gateway with feature `redis-runtime`"
                );
            }
            #[cfg(feature = "redis-runtime")]
            {
                anyhow::ensure!(
                    !cfg.redis.url.trim().is_empty(),
                    "runtime_state.http_cache.redis.url is required when backend=redis"
                );
                anyhow::ensure!(
                    !cfg.prefix.trim().is_empty() && cfg.prefix.len() <= 256,
                    "runtime_state.http_cache.prefix must contain 1..=256 bytes"
                );
                anyhow::ensure!(
                    !cfg.invalidation_channel.trim().is_empty()
                        && cfg.invalidation_channel.len() <= 256,
                    "runtime_state.http_cache.invalidation_channel must contain 1..=256 bytes"
                );
            }
        }
        other => anyhow::bail!("unsupported runtime_state.http_cache.backend `{other}`"),
    }
    anyhow::ensure!(
        (100..=3_600_000).contains(&cfg.reconcile_interval_ms),
        "runtime_state.http_cache.reconcile_interval_ms must be within 100..=3600000"
    );
    Ok(())
}

/// 业务作用：HTTP cache bootstrap 连接签名。只用于候选快照等值比较，不记录/输出，避免 Redis URL 密码泄露。
///
/// 参数说明：
/// - `cfg`: `runtime_state.http_cache` 配置。
///
/// 返回：用于同进程判断连接与写入模式是否需要换代的完整配置身份。
pub fn runtime_config_signature(cfg: &HttpCacheBackendCfg) -> String {
    format!(
        "{}\u{1f}{}\u{1f}{}\u{1f}{}\u{1f}{}\u{1f}{}\u{1f}{}\u{1f}{}",
        cfg.backend.trim(),
        cfg.redis.url.trim(),
        cfg.redis.namespace.trim(),
        cfg.redis.profile.trim(),
        cfg.prefix.trim(),
        cfg.invalidation_channel.trim(),
        cfg.reconcile_interval_ms,
        cfg.fenced_fills,
    )
}

/// 业务作用：准备固定 Redis 后端，为受保护的 HTTP 填充单独划定数据和失效域。
/// 参数说明:
/// - `cfg`：候选代的共享缓存配置。
///
/// 返回：真实连接通过并绑定配置后返回可用后端，依赖错误保留旧快照。
#[cfg(feature = "redis-runtime")]
async fn build_redis_backend(cfg: &HttpCacheBackendCfg) -> Result<HttpCacheBackend> {
    use nasa::redis::{CompatibilityProfile, RedisClient, RedisConfig};

    let profile = match cfg.redis.profile.trim() {
        "RustV2" | "rustv2" | "rust-v2" => CompatibilityProfile::RustV2,
        "LegacyV1" | "legacyv1" | "legacy-v1" => CompatibilityProfile::LegacyV1,
        other => anyhow::bail!("unsupported runtime_state.http_cache.redis.profile `{other}`"),
    };
    let client = RedisClient::connect(RedisConfig::new(
        cfg.redis.url.clone(),
        cfg.redis.namespace.clone(),
        profile,
    ))
    .await
    .context("connect Redis HTTP cache L2 through nasa::redis")?;
    let prefix = cfg.prefix.trim();
    let invalidation_channel = cfg.invalidation_channel.trim();
    // 受保护的实体只从独立权威读取，普通缓存实例的旧值和通知不能进入这个空间。
    let (http_prefix, invalidation_channel) = if cfg.fenced_fills {
        (
            Arc::from(format!("{prefix}:fenced-http")),
            Arc::from(format!("{invalidation_channel}:fenced-http")),
        )
    } else {
        (Arc::from(prefix), Arc::from(invalidation_channel))
    };
    Ok(HttpCacheBackend::Redis {
        fill_lock: Arc::new(nasa::redis::DistributedLock::new(client.clone())),
        client,
        prefix: Arc::from(prefix),
        http_prefix,
        fenced_fills: cfg.fenced_fills,
        invalidation_channel,
    })
}

/// 业务作用：按制品能力和固定配置构建缓存后端，未启用 Redis 能力时拒绝相关配置。
#[cfg(not(feature = "redis-runtime"))]
async fn build_redis_backend(_cfg: &HttpCacheBackendCfg) -> Result<HttpCacheBackend> {
    anyhow::bail!(
        "runtime_state.http_cache.backend=redis requires building gateway with feature `redis-runtime`"
    )
}

/// 缓存命中标记；代理响应阶段据此避免再次执行 header/sub_filter。
#[derive(Clone, Copy)]
pub(crate) struct HttpCacheHit;

/// 响应已被 cache fill body 包装；后台 SWR 用它区分成功启动回填与策略跳过。
#[derive(Clone, Copy)]
pub(crate) struct HttpCacheFill;

/// 一次 route cache 查询结果。miss 携带已经加入 route generation 的最终 storage key，
/// 响应 EOF 回填直接复用，不在 response path 再拼 key。
pub(crate) enum CacheLookup {
    /// 本次缺少共享权威，透传业务且不读取或回填缓存。
    Bypass,
    /// L1 或 L2 命中。
    Hit(Response<BoxBody>),
    /// stale 命中立即返回；可选 miss 由代理后台刷新，不阻塞当前响应。
    Stale(Response<BoxBody>, Option<CacheMiss>),
    /// 两级均未命中；携带最终 key 与可选 single-flight leader 生命周期。
    Miss(CacheMiss),
}

/// 一次可回填 cache miss。
pub(crate) struct CacheMiss {
    /// L1/Redis data 共用的摘要 key。
    key: String,
    /// 本请求若是同 key leader，守卫持续到完整 EOF/L1 可见；follower 超时降级时为 None。
    flight: Option<CacheFlightLeader>,
}

/// 同 key single-flight 共享状态。finished 原子位防止 Notify 的无记忆广播产生 lost wakeup。
struct CacheFlight {
    _workspace_lease: Option<crate::control::ownership::state::Lease>,
    finished: AtomicBool,
    notify: Notify,
}

#[cfg(feature = "redis-runtime")]
struct SharedFill {
    runtime: Arc<HttpCacheRuntime>,
    guard: nasa::redis::LockGuard,
}

#[cfg(feature = "redis-runtime")]
impl SharedFill {
    /// 业务作用：共享回填结束后归还原 Redis 租约并唤醒等待中的节点。
    /// 参数说明: 无。
    ///
    /// 返回：原守卫确认归还时成功，结果未知时保留租约回收语义。
    async fn unlock(self) -> Result<()> {
        self.guard
            .unlock()
            .await
            .context("release shared HTTP cache fill")
    }
}

/// single-flight leader 的取消安全守卫。
///
/// 正常 EOF、上游/body error、下游取消、ineligible response 和 task panic 都会 Drop；先从有界
/// flight 表删除，再发布 finished/notify，等待者醒来后可以 double-check 或成为下一任 leader。
struct CacheFlightLeader {
    policy: Weak<HttpCachePolicy>,
    key: String,
    state: Arc<CacheFlight>,
    /// Redis fill lock 随 leader 持有；正常完整回填时移交 L2 store task 后再显式解锁。
    #[cfg(feature = "redis-runtime")]
    distributed: Option<SharedFill>,
}

impl CacheFlightLeader {
    /// 业务作用：把已确切取得的共享租约绑定到当前唯一回填请求。
    /// 参数说明:
    /// - `guard`：原失效域发放的 Redis 锁及连接归属。
    ///
    /// 返回：随后回填、取消或失权路径共同消费本次租约。
    #[cfg(feature = "redis-runtime")]
    fn attach_distributed(&mut self, guard: SharedFill) {
        debug_assert!(self.distributed.is_none());
        self.distributed = Some(guard);
    }

    /// 业务作用：把共享锁移交给 L2 发布任务，本地等待者可独立处理已公开的本地表示。
    /// 参数说明: 无。
    ///
    /// 返回：原共享租约仅能由一个路径取出，其余调用得到空值。
    #[cfg(feature = "redis-runtime")]
    fn take_distributed(&mut self) -> Option<SharedFill> {
        self.distributed.take()
    }
}

impl Drop for CacheFlightLeader {
    /// 业务作用：结束当前缓存回填所有权、唤醒等待者并归还分布式填充锁，取消路径不遗留永久占位。
    fn drop(&mut self) {
        if let Some(policy) = self.policy.upgrade() {
            let mut flights = policy.flights.lock();
            if flights
                .get(self.key.as_str())
                .is_some_and(|current| Arc::ptr_eq(current, &self.state))
            {
                flights.remove(self.key.as_str());
            }
        }
        self.state.finished.store(true, Ordering::Release);
        self.state.notify.notify_waiters();
        #[cfg(feature = "redis-runtime")]
        if let Some(guard) = self.distributed.take() {
            // error/ineligible/cancel 路径不能 await；派生显式 unlock，避免把 30s lease 当正常释放。
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                handle.spawn(async move {
                    if let Err(error) = guard.unlock().await {
                        tracing::warn!(%error, "release HTTP cache distributed fill lock failed");
                    }
                });
            }
        }
    }
}

enum CacheFlightClaim {
    Leader(CacheFlightLeader),
    Follower(Arc<CacheFlight>),
    /// 表已达到 `max_inflight`；fail-open 回源，不能创建无界 per-key 状态。
    Bypass,
}

enum PreparedFlight {
    #[cfg(feature = "redis-runtime")]
    Fresh(Arc<CachedResponse>),
    Leader(CacheFlightLeader),
}

enum CacheReady {
    Fresh(Arc<CachedResponse>),
    Stale(Arc<CachedResponse>),
}

/// route 级公共响应缓存策略与随快照生命周期存在的 L1。
pub(crate) struct HttpCachePolicy {
    /// 每条路由策略只绑定一个配置归属；首次可信请求完成绑定，后续缓存与后台刷新共用。
    workspace_budget: std::sync::OnceLock<Option<crate::control::ownership::state::Budget>>,
    /// entry 新鲜期。
    ttl: Duration,
    /// 单响应允许复制回填的最大未压缩 body。
    max_body_bytes: usize,
    /// 可缓存状态码白名单。
    statuses: Vec<StatusCode>,
    /// 运维显式声明进入 key 的 Vary header。
    vary_headers: Vec<HeaderName>,
    /// 是否为此 route 启用共享 Redis L2；false 时 runtime 完全不被访问。
    l2_enabled: bool,
    /// 每 route 独立 TinyLFU L1；热更后旧快照连同旧 cache 自然退场。
    store: Arc<ExpiringCache<String, CachedResponse>>,
    /// 完整失效域的快照身份；无权威时不读取旧共享表示，迟到GET不能跨状态往返重新生效。
    generation: ArcSwap<CurrentGeneration>,
    /// 同节点 follower 最长等待 leader 完整回填的时间；超时自行回源，避免慢流拖死请求。
    singleflight_wait: Duration,
    /// 是否启用请求合并；false 时 cache miss 保持直接回源。
    singleflight_enabled: bool,
    /// 活跃不同 key 的 single-flight 硬上限。
    max_inflight: usize,
    /// key -> 当前 leader 状态。临界区只做 O(1) 查/插/删，绝不跨 await 持锁。
    flights: Mutex<HashMap<String, Arc<CacheFlight>>>,
    /// fresh 到期后允许立即返旧并后台刷新的最长窗口；0 禁用。
    stale_while_revalidate: Duration,
    /// fresh TTL 的确定性缩短上限百分比；分散不同 key 同时过期，0 禁用。
    ttl_jitter_percent: u8,
}

impl HttpCachePolicy {
    /// 业务作用：构建一条已通过 routing 校验的公共缓存策略，并延迟绑定受信工作区预算。
    ///
    /// 参数说明：
    /// - `ttl`: entry 新鲜期，必须非零。
    /// - `max_body_bytes`: miss 回填最多复制的未压缩实体字节数。
    /// - `max_entries`: 本 route L1 entry 硬上限。
    /// - `statuses`: 可缓存响应状态白名单。
    /// - `vary_headers`: 必须进入 key 的请求头集合；Accept-Encoding 不应传入，因为缓存未压缩实体。
    /// - `l2_enabled`: 是否使用进程级 Redis L2。
    /// - `singleflight_enabled`: 是否合并同节点并发 miss。
    /// - `singleflight_wait`: follower 最大等待时间，超时 fail-open 回源。
    /// - `max_inflight`: 不同 miss key 的活跃 leader 上限。
    /// - `stale_while_revalidate`: fresh 到期后的有界返旧窗口；0 禁用。
    /// - `ttl_jitter_percent`: fresh TTL 最多缩短的百分比，范围 0..=50。
    ///
    /// 返回：尚未持有缓存状态名额的有界路由策略。
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        ttl: Duration,
        max_body_bytes: usize,
        max_entries: u64,
        statuses: Vec<StatusCode>,
        vary_headers: Vec<HeaderName>,
        l2_enabled: bool,
        singleflight_enabled: bool,
        singleflight_wait: Duration,
        max_inflight: usize,
        stale_while_revalidate: Duration,
        ttl_jitter_percent: u8,
    ) -> Self {
        Self {
            workspace_budget: std::sync::OnceLock::new(),
            ttl,
            max_body_bytes,
            statuses,
            vary_headers,
            l2_enabled,
            store: Arc::new(ExpiringCache::new(max_entries)),
            generation: ArcSwap::from_pointee(CurrentGeneration {
                value: None,
            }),
            singleflight_wait,
            singleflight_enabled,
            max_inflight,
            flights: Mutex::new(HashMap::new()),
            stale_while_revalidate,
            ttl_jitter_percent,
        }
    }

    /// 业务作用：当前 route 是否显式启用共享 L2。
    pub(crate) fn l2_enabled(&self) -> bool {
        self.l2_enabled
    }

    /// 业务作用：是否显式配置了 stale-while-revalidate；路由构建期据此拒绝后台无法等价重放的控制流。
    pub(crate) fn stale_enabled(&self) -> bool {
        !self.stale_while_revalidate.is_zero()
    }

    /// 业务作用: 限制独立缓存刷新可复制的表示协商字段，避免后台使用原客户端的私有请求信息。
    ///
    /// 参数说明: 无。
    ///
    /// 返回: 只按公开媒体类型和语言区分表示时为真。
    #[cfg(feature = "plugin-processor")]
    pub(crate) fn public_refresh_vary(&self) -> bool {
        self.vary_headers
            .iter()
            .all(|name| matches!(name.as_str(), "accept" | "accept-language"))
    }

    /// 业务作用：配置的 Vary key 是否包含给定请求头；路由构建期用来拒绝动态 CORS 等泄漏组合。
    pub(crate) fn covers_vary(&self, name: &HeaderName) -> bool {
        self.vary_headers.iter().any(|item| item == name)
    }

    /// 业务作用: 确定当前请求能否映射到公共缓存表示。
    ///
    /// 参数说明:
    /// - `parts`：已经完成入口规范化的请求头部。
    ///
    /// 返回: 安全的 GET 或 HEAD 提供确定的请求主机，凭据、非完整表示和写入条件使请求排除在外。
    fn public_request_host(parts: &Parts) -> Option<&str> {
        if !matches!(parts.method, Method::GET | Method::HEAD)
            || parts.headers.contains_key(AUTHORIZATION)
            || parts.headers.contains_key(COOKIE)
            || parts.headers.contains_key(RANGE)
            || parts.headers.contains_key(IF_MATCH)
            || parts.headers.contains_key(IF_UNMODIFIED_SINCE)
            || parts.headers.contains_key(IF_RANGE)
        {
            return None;
        }
        parts
            .uri
            .authority()
            .map(|authority| authority.as_str())
            .or_else(|| {
                parts
                    .headers
                    .get(HOST)
                    .and_then(|value| value.to_str().ok())
            })
    }

    /// 业务作用: 区分公开表示的主动重新验证与认证、分段及其它不具备缓存资格的请求。
    ///
    /// 参数说明:
    /// - `parts`：请求缓存读权之前的规范化头部。
    ///
    /// 返回: 可以证明只因客户端重新验证指令而不使用公共缓存时为真。
    #[cfg(feature = "plugin-processor")]
    pub(crate) fn public_revalidation(parts: &Parts) -> bool {
        Self::public_request_host(parts).is_some()
            && revalidation_directive(&parts.headers) == Some(true)
    }

    /// 业务作用：为一个安全可缓存请求构造稳定 key。
    ///
    /// GET/HEAD 共享同一个未压缩表示 key；HEAD miss 不回填空 body，但可复用已有 GET entry。
    /// Authorization/Cookie、Range、前置条件写语义和显式 no-cache 请求一律 bypass；
    /// If-None-Match/If-Modified-Since 则在 fresh hit 上由本层生成 304。query 按参数名稳定排序，避免把
    /// `a=1&a=2` 与 `a=2&a=1` 误判为同一上游语义。
    ///
    /// 所有字段增量写入 SHA-256，最终 key 固定 64 hex 字符；这既限制 L1 key 内存，也避免
    /// Redis key/日志暴露 Vary header 原值。摘要前写 64-bit 长度，消除字段边界碰撞。
    ///
    /// 参数说明：
    /// - `parts`: 已完成安全 path 规范化、但尚未移入上游请求的 head。
    /// - `proxy_id`: proxy listener 稳定 id，隔离不同入口的同名 route。
    /// - `route_id`: route 稳定 id，用于隔离不同 route 的相同 URI。
    /// - `downstream_proto`: `http` 或 `https`；动态 header/HSTS 等 scheme 语义不能串缓存。
    pub(crate) fn request_key(
        &self,
        parts: &Parts,
        proxy_id: &str,
        route_id: &str,
        downstream_proto: &str,
    ) -> Option<String> {
        let host = Self::public_request_host(parts)?;
        if request_forces_revalidation(&parts.headers) {
            return None;
        }
        let mut hasher = Sha256::new();
        // owner 转移后不得读取前一租户的响应；该上下文只由命中路由的配置权威注入。
        if let Some(owner) = parts.extensions.get::<crate::control::ownership::Owner>() {
            hash_key_part(&mut hasher, owner.namespace().as_bytes());
        }
        hash_key_part(&mut hasher, proxy_id.as_bytes());
        hash_key_part(&mut hasher, route_id.as_bytes());
        hash_key_part(&mut hasher, downstream_proto.as_bytes());
        hash_key_part(&mut hasher, host.as_bytes());
        hash_key_part(&mut hasher, parts.uri.path().as_bytes());

        hash_key_part(&mut hasher, b"query-v2");
        if let Some(raw_query) = parts.uri.query() {
            hash_key_part(&mut hasher, b"present");
            // URI 总长度已受入口 head 预算约束；这里只收集 `&str` 引用，不复制 query 字节。
            // 空段也必须保留，避免 `/p`、`/p?`、`/p?&` 被错误合并成同一个缓存对象。
            let mut query = raw_query.split('&').collect::<Vec<_>>();
            // `sort_by` 是稳定排序：跨参数名顺序规范化，同名参数仍保持客户端原顺序。
            query.sort_by(|left, right| query_name(left).cmp(query_name(right)));
            hash_key_part(&mut hasher, &(query.len() as u64).to_be_bytes());
            for part in query {
                hash_key_part(&mut hasher, part.as_bytes());
            }
        } else {
            hash_key_part(&mut hasher, b"absent");
        }
        hash_key_part(&mut hasher, &(self.vary_headers.len() as u64).to_be_bytes());
        for name in &self.vary_headers {
            hash_key_part(&mut hasher, name.as_str().as_bytes());
            let values = parts.headers.get_all(name);
            hash_key_part(&mut hasher, &(values.iter().count() as u64).to_be_bytes());
            for value in values {
                hash_key_part(&mut hasher, value.as_bytes());
            }
        }
        Some(hex_digest(hasher.finalize().as_slice()))
    }

    /// 业务作用：按冻结归属查询 L1 → L2。L1 命中只浅 clone body `Bytes`；L2 解码时 Redis 返回的 `Vec<u8>`
    /// 转成 `Bytes` 后，header value/body 都切片共享同一 backing allocation，不再复制 payload。
    ///
    /// 参数说明：
    /// - `digest`: [`Self::request_key`] 生成的固定长度请求摘要。
    /// - `request`: 原请求 head，用于 HEAD body 抑制和条件命中 304。
    /// - `proxy_id`: 当前 proxy id。
    /// - `route_id`: 当前 route id。
    /// - `runtime`: 进程级 L2 runtime。
    /// - `metrics`: 固定 label 的 L2 hit/miss/error 指标。
    ///
    /// 返回：命中表示或携带有界 leader 的 miss；工作区无状态名额时仅回源，不扩展缓存表。
    pub(crate) async fn lookup(
        self: &Arc<Self>,
        digest: String,
        request: &Parts,
        proxy_id: &str,
        route_id: &str,
        runtime: &SwappableHttpCacheRuntime,
        metrics: &Metrics,
    ) -> CacheLookup {
        self.workspace_budget.get_or_init(|| {
            request
                .extensions
                .get::<crate::control::ownership::state::Budget>()
                .cloned()
        });
        self.store
            .bind_budget(self.workspace_budget.get().and_then(Option::as_ref));
        // 归属由已匹配路由注入，不能用客户端同名头或首次请求的预算绑定替代失效域。
        let namespace = request
            .extensions
            .get::<crate::control::ownership::Owner>()
            .map(|owner| owner.namespace());
        let scope = cache_scope(proxy_id, route_id, namespace.as_deref());
        let generation = if self.l2_enabled {
            let observed = self.generation.load_full();
            if observed.value.is_none() {
                match runtime.generation(&scope).await {
                    Ok(value) => self.reconcile_generation(&observed, value),
                    Err(error) => {
                        // 缺少当前失效权威不能借旧代读取或回填；业务继续透传，不把缓存依赖变成业务依赖。
                        metrics.inc_http_cache_l2_error();
                        tracing::warn!(proxy = proxy_id, route = route_id, %error, "HTTP cache generation unavailable; bypass cache");
                        return CacheLookup::Bypass;
                    }
                }
                let current = self.generation.load_full();
                if current.value.is_none() {
                    return CacheLookup::Bypass;
                }
                Some(current)
            } else {
                Some(observed)
            }
        } else {
            None
        };
        let key = storage_key(
            &scope,
            generation.as_ref().and_then(|value| value.value.as_ref()),
            &digest,
            self.l2_enabled && runtime.fenced_fills(),
        );

        if let Some(ready) = self
            .lookup_ready(&key, proxy_id, route_id, runtime, metrics, true)
            .await
        {
            return self.lookup_from_ready(key, ready, request, metrics);
        }

        // HEAD miss 没有实体可回填；条件 GET miss 必须让真实上游判断验证器。两者都不能成为
        // 会令 follower 徒等的 leader，但已有 fresh entry 仍已在上方正常复用。
        if request.method == Method::HEAD
            || request.headers.contains_key(IF_NONE_MATCH)
            || request.headers.contains_key(IF_MODIFIED_SINCE)
        {
            return CacheLookup::Miss(CacheMiss {
                key,
                flight: None,
            });
        }

        let flight = if self.singleflight_enabled {
            match self.claim_flight(&key) {
                CacheFlightClaim::Leader(leader) => {
                    metrics.inc_http_cache_singleflight_leader();
                    match self
                        .prepare_flight_leader(&key, leader, proxy_id, route_id, runtime, metrics)
                        .await
                    {
                        #[cfg(feature = "redis-runtime")]
                        PreparedFlight::Fresh(entry) => {
                            metrics.inc_http_cache_singleflight_wait_hit();
                            return CacheLookup::Hit(response_from_entry(&entry, request));
                        }
                        PreparedFlight::Leader(leader) => Some(leader),
                    }
                }
                CacheFlightClaim::Follower(state) => {
                    metrics.inc_http_cache_singleflight_follower();
                    let completed = self.wait_for_flight(&state).await;
                    if completed {
                        if let Some(ready) = self
                            .lookup_ready(&key, proxy_id, route_id, runtime, metrics, true)
                            .await
                        {
                            metrics.inc_http_cache_singleflight_wait_hit();
                            return self.lookup_from_ready(key, ready, request, metrics);
                        }
                        // Leader 得到了不可缓存响应或被取消；只尝试接任一次，不形成无限等待环。
                        match self.claim_flight(&key) {
                            CacheFlightClaim::Leader(leader) => {
                                metrics.inc_http_cache_singleflight_leader();
                                match self
                                    .prepare_flight_leader(
                                        &key, leader, proxy_id, route_id, runtime, metrics,
                                    )
                                    .await
                                {
                                    #[cfg(feature = "redis-runtime")]
                                    PreparedFlight::Fresh(entry) => {
                                        metrics.inc_http_cache_singleflight_wait_hit();
                                        return CacheLookup::Hit(response_from_entry(
                                            &entry, request,
                                        ));
                                    }
                                    PreparedFlight::Leader(leader) => Some(leader),
                                }
                            }
                            CacheFlightClaim::Follower(_) | CacheFlightClaim::Bypass => None,
                        }
                    } else {
                        metrics.inc_http_cache_singleflight_timeout();
                        None
                    }
                }
                CacheFlightClaim::Bypass => {
                    metrics.inc_http_cache_singleflight_bypass();
                    None
                }
            }
        } else {
            None
        };
        CacheLookup::Miss(CacheMiss {
            key,
            flight,
        })
    }

    /// 业务作用：把 fresh/stale entry 转成请求响应；stale leader 只登记后台刷新，不等待上游。
    fn lookup_from_ready(
        self: &Arc<Self>,
        key: String,
        ready: CacheReady,
        request: &Parts,
        metrics: &Metrics,
    ) -> CacheLookup {
        match ready {
            CacheReady::Fresh(entry) => CacheLookup::Hit(response_from_entry(&entry, request)),
            CacheReady::Stale(entry) => {
                // 条件请求必须到真实上游做 revalidation，不能用 stale entry 本地生成 304。
                if request.headers.contains_key(IF_NONE_MATCH)
                    || request.headers.contains_key(IF_MODIFIED_SINCE)
                {
                    return CacheLookup::Miss(CacheMiss {
                        key,
                        flight: None,
                    });
                }
                let refresh = if request.method == Method::GET {
                    match self.claim_flight(&key) {
                        CacheFlightClaim::Leader(leader) => {
                            metrics.inc_http_cache_singleflight_leader();
                            Some(CacheMiss {
                                key,
                                flight: Some(leader),
                            })
                        }
                        CacheFlightClaim::Follower(_) => {
                            metrics.inc_http_cache_singleflight_follower();
                            None
                        }
                        CacheFlightClaim::Bypass => {
                            metrics.inc_http_cache_singleflight_bypass();
                            None
                        }
                    }
                } else {
                    None
                };
                CacheLookup::Stale(response_from_entry(&entry, request), refresh)
            }
        }
    }

    /// 业务作用：查询已有 L1/L2，远端命中只有取得本域名额才加入 L1。
    ///
    /// 参数说明：
    /// - `key`：为完整缓存键
    /// - `proxy_id`：为观测域
    /// - `route_id`：为观测域
    /// - `runtime`：提供 L2 与统计
    /// - `metrics`：提供 L2 与统计
    /// - `accept_stale`：控制是否接受旧值。
    ///
    /// 返回：可用表示或 miss；无名额时远端值只用于当前响应，不进入常驻表。
    #[allow(clippy::too_many_arguments)]
    async fn lookup_ready(
        &self,
        key: &String,
        proxy_id: &str,
        route_id: &str,
        runtime: &SwappableHttpCacheRuntime,
        metrics: &Metrics,
        accept_stale: bool,
    ) -> Option<CacheReady> {
        if let Some(entry) = self.store.get(key).await {
            #[cfg(feature = "plugin-processor")]
            if entry
                .visible
                .as_ref()
                .is_some_and(|flag| !flag.load(Ordering::Acquire))
            {
                return None;
            }
            let now = Instant::now();
            if entry.fresh_until > now {
                return Some(CacheReady::Fresh(entry));
            }
            if accept_stale && entry.stale_until > now {
                return Some(CacheReady::Stale(entry));
            }
            if entry.stale_until <= now {
                self.store.invalidate(key).await;
            }
        }
        if self.l2_enabled {
            match runtime
                .lookup_l2(
                    key,
                    self.max_body_bytes,
                    self.workspace_budget.get().and_then(Option::as_ref),
                )
                .await
            {
                Ok(Some(mut entry)) => {
                    metrics.inc_http_cache_l2_hit();
                    // L2 命中不能绕过本域 L1 容量；无名额时仅服务当前有界响应，不增加常驻缓存。
                    let admission = if !self
                        .store
                        .bind_budget(self.workspace_budget.get().and_then(Option::as_ref))
                    {
                        Err(crate::control::ownership::ReservationDenied)
                    } else {
                        self.workspace_budget
                            .get()
                            .and_then(Option::as_ref)
                            .map(|budget| budget.acquire())
                            .transpose()
                    };
                    let entry = match admission {
                        Ok(lease) => {
                            entry._workspace_lease = lease;
                            let expires = entry.stale_until;
                            self.store.insert(key.clone(), entry, expires).await
                        }
                        Err(_) => Arc::new(entry),
                    };
                    let now = Instant::now();
                    let ready = if entry.fresh_until > now {
                        CacheReady::Fresh(entry)
                    } else if accept_stale && entry.stale_until > now {
                        CacheReady::Stale(entry)
                    } else {
                        if entry.stale_until <= now {
                            self.store.invalidate(key).await;
                        }
                        return None;
                    };
                    return Some(ready);
                }
                Ok(None) => metrics.inc_http_cache_l2_miss(),
                Err(error) => {
                    metrics.inc_http_cache_l2_error();
                    tracing::warn!(proxy = proxy_id, route = route_id, %error, "HTTP cache L2 lookup failed; fallback to upstream");
                }
            }
        }
        None
    }

    /// 业务作用：为 miss key 原子登记合并请求的 leader，状态同时受路由和工作区预算约束。
    ///
    /// 参数说明：
    /// - `key`：是完整缓存键。
    ///
    /// 返回：已有 follower、新 leader 或不创建任何状态的 Bypass。
    fn claim_flight(self: &Arc<Self>, key: &str) -> CacheFlightClaim {
        let mut flights = self.flights.lock();
        if let Some(state) = flights.get(key) {
            return CacheFlightClaim::Follower(state.clone());
        }
        if flights.len() >= self.max_inflight {
            return CacheFlightClaim::Bypass;
        }
        let lease = match self
            .workspace_budget
            .get()
            .and_then(Option::as_ref)
            .map(|budget| budget.acquire())
            .transpose()
        {
            Ok(lease) => lease,
            Err(_) => return CacheFlightClaim::Bypass,
        };
        let state = Arc::new(CacheFlight {
            _workspace_lease: lease,
            finished: AtomicBool::new(false),
            notify: Notify::new(),
        });
        // key 是固定长度摘要组合，复制只发生在显式 miss 控制结构中；表有 max_inflight 硬上限。
        flights.insert(key.to_string(), state.clone());
        CacheFlightClaim::Leader(CacheFlightLeader {
            policy: Arc::downgrade(self),
            key: key.to_string(),
            state,
            #[cfg(feature = "redis-runtime")]
            distributed: None,
        })
    }

    /// 业务作用：有界等待 leader。二次 finished 检查封住“检查 false → leader notify → 注册 future”的丢唤醒窗。
    async fn wait_for_flight(&self, state: &CacheFlight) -> bool {
        if state.finished.load(Ordering::Acquire) {
            return true;
        }
        let notified = state.notify.notified();
        tokio::pin!(notified);
        if state.finished.load(Ordering::Acquire) {
            return true;
        }
        tokio::time::timeout(self.singleflight_wait, &mut notified)
            .await
            .is_ok()
            || state.finished.load(Ordering::Acquire)
    }

    /// 业务作用：L2 路由的本地 leader 获取跨节点锁，等待结束后先确认其它节点有无完成回填。
    ///
    /// 参数说明：
    /// - `key`：已绑定路由、归属和失效代的完整缓存键。
    /// - `leader`：持有本节点合并名额的请求。
    /// - `proxy_id`：当前代理标识。
    /// - `route_id`：当前路由标识。
    /// - `runtime`：当前共享缓存运行态。
    /// - `metrics`：记录 L2 错误及等待后是否回源。
    ///
    /// 返回：已发布的 fresh 实体，或负责后续回源的本地 leader。
    #[allow(clippy::too_many_arguments)]
    async fn prepare_flight_leader(
        &self,
        key: &String,
        leader: CacheFlightLeader,
        proxy_id: &str,
        route_id: &str,
        runtime: &SwappableHttpCacheRuntime,
        metrics: &Metrics,
    ) -> PreparedFlight {
        #[cfg(feature = "redis-runtime")]
        let mut leader = leader;
        #[cfg(feature = "redis-runtime")]
        if self.l2_enabled {
            match runtime.acquire_fill_lock(key, self.singleflight_wait).await {
                Ok(Some(guard)) => {
                    leader.attach_distributed(guard);
                    if let Some(CacheReady::Fresh(entry)) = self
                        .lookup_ready(key, proxy_id, route_id, runtime, metrics, false)
                        .await
                    {
                        let guard = leader.take_distributed();
                        // L1/L2 已可见，先唤醒同节点 follower；远端在显式 unlock 后接管并 double-check。
                        drop(leader);
                        if let Some(guard) = guard {
                            if let Err(error) = guard.unlock().await {
                                tracing::warn!(%error, "release HTTP cache distributed fill lock after hit failed");
                            }
                        }
                        return PreparedFlight::Fresh(entry);
                    }
                }
                Ok(None) => {}
                Err(error) => {
                    metrics.inc_http_cache_l2_error();
                    // Redis 争锁和读取是不同链路。等待失败时，远端仍可能已回填，
                    // 用同一代键做一次有限复查，避免通知或争锁异常引起重复回源。
                    let recheck =
                        self.lookup_ready(key, proxy_id, route_id, runtime, metrics, false);
                    let budget = self.singleflight_wait.min(Duration::from_millis(50));
                    if let Ok(Some(CacheReady::Fresh(entry))) =
                        tokio::time::timeout(budget, recheck).await
                    {
                        drop(leader);
                        return PreparedFlight::Fresh(entry);
                    }
                    // 复查未确认有效实体时才透传，保留本地合并，缓存故障不阻塞业务。
                    metrics.inc_http_cache_singleflight_bypass();
                    tracing::warn!(proxy = proxy_id, route = route_id, %error, "HTTP cache distributed single-flight unavailable; fallback to local leader");
                }
            }
        }
        #[cfg(not(feature = "redis-runtime"))]
        let _ = (key, proxy_id, route_id, runtime, metrics);
        PreparedFlight::Leader(leader)
    }

    /// 业务作用：判断最终 post-filter、未压缩响应是否允许回填。
    ///
    /// 参数说明：
    /// - `resp`: response header filters/sub_filter 已就位、压缩尚未执行的响应。
    fn response_ttl(&self, resp: &Response<BoxBody>) -> Option<CacheLifetime> {
        if !self.statuses.contains(&resp.status())
            || resp.headers().contains_key(SET_COOKIE)
            || resp.headers().contains_key(CONTENT_RANGE)
            || has_non_identity_content_encoding(resp.headers())
            || !response_vary_is_covered(resp.headers(), &self.vary_headers)
            || !cache_headers_within_budget(resp.headers())
        {
            return None;
        }
        cache_control_lifetime(resp.headers(), self.ttl, self.stale_while_revalidate)
    }

    /// 业务作用：把已允许公开的完整表示交给本节点等待者，同时复验插件对该表示的写入资格。
    /// 参数说明:
    /// - `key`：与查询冻结的失效域、路由及变体一致的数据键。
    /// - `entry`：完整的缓存表示及原保留期限。
    /// - `approval`：当前回填取到的原插件许可。
    ///
    /// 返回：证明仍有效时返回可共享实体，异步准备期间失权则撤下刚写入的表示。
    async fn publish_local_fill(
        &self,
        key: String,
        entry: CachedResponse,
        approval: Option<&CacheApproval>,
    ) -> Option<Arc<CachedResponse>> {
        if approval.is_some_and(|grant| !grant.valid()) {
            return None;
        }
        let expires = entry.stale_until;
        #[cfg(feature = "plugin-processor")]
        let guarded_key = entry.visible.as_ref().map(|_| key.clone());
        let entry = self.store.insert(key, entry, expires).await;
        #[cfg(feature = "plugin-processor")]
        if let (Some(key), Some(visible), Some(approval)) =
            (guarded_key, entry.visible.as_ref(), approval)
        {
            // 异步准备后在原授权门内公开，避免等待中的请求取得已撤回的表示。
            if !approval.publish_fill(|| visible.store(true, Ordering::Release)) {
                self.store.discard(&key, &entry).await;
                return None;
            }
        }
        Some(entry)
    }

    /// 业务作用：为 stale 后台刷新准备本地/跨节点 leader，并在 Redis 锁内再次确认是否已有新 fresh entry。
    ///
    /// 当前 stale 响应在调用本函数前已经交还主链路；这里的 Redis 等锁只发生在派生任务，绝不
    /// 增加用户请求延迟。若其它节点已回填 fresh，返回 None 并释放本地 follower。
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn prepare_revalidation(
        self: &Arc<Self>,
        miss: CacheMiss,
        proxy_id: &str,
        route_id: &str,
        runtime: &SwappableHttpCacheRuntime,
        metrics: &Metrics,
    ) -> Option<CacheMiss> {
        let CacheMiss {
            key,
            flight,
        } = miss;
        let leader = flight?;
        match self
            .prepare_flight_leader(&key, leader, proxy_id, route_id, runtime, metrics)
            .await
        {
            #[cfg(feature = "redis-runtime")]
            PreparedFlight::Fresh(_) => {
                metrics.inc_http_cache_singleflight_wait_hit();
                None
            }
            PreparedFlight::Leader(leader) => Some(CacheMiss {
                key,
                flight: Some(leader),
            }),
        }
    }

    /// 业务作用: 前台未命中与后台刷新共用同一响应资格和回填策略，跳过时立即归还合并请求的领导权。
    ///
    /// 参数说明:
    /// - `resp`：最终业务响应，尚未提交首部。
    /// - `miss`：查询时已经隔离的存储键和本次填充资格。
    /// - `runtime`：共享缓存后端。
    /// - `metrics`：宿主缓存指标。
    /// - `call`：原请求取得的同代插件上下文。
    ///
    /// 返回: 仅当原生与插件都允许时安装回填包装，插件失败继续交付原响应。
    pub(crate) async fn planned_fill(
        self: &Arc<Self>,
        mut resp: Response<BoxBody>,
        miss: CacheMiss,
        runtime: Arc<SwappableHttpCacheRuntime>,
        metrics: Arc<Metrics>,
        call: Option<&mut Call>,
    ) -> Response<BoxBody> {
        if let Some(call) = call {
            // 私有响应与未获准的状态不投递给缓存入口，插件也不能放宽原生约束。
            if self.response_ttl(&resp).is_none() {
                return resp;
            }
            let Some(approval) = call.cache_store(resp.status()).await else {
                return resp;
            };
            resp.extensions_mut().insert(approval);
        }
        self.wrap_fill(resp, miss, runtime, metrics)
    }

    /// 业务作用：包装 miss 响应，在不改变下游 frame/背压的情况下有界复制并于 EOF 回填。
    ///
    /// 参数说明：
    /// - `resp`: post-filter 后、压缩前的响应。
    /// - `miss`: 当前 miss 的稳定缓存 key 与可选 single-flight leader guard。
    /// - `runtime`：共享缓存事实源与后台回填依赖。
    /// - `metrics`：缓存命中、回填与拒绝的固定指标。
    ///
    /// 返回: 已按原生新鲜期和可选插件上限约束的回填流，无资格时原样交付。
    pub(crate) fn wrap_fill(
        self: &Arc<Self>,
        mut resp: Response<BoxBody>,
        miss: CacheMiss,
        runtime: Arc<SwappableHttpCacheRuntime>,
        metrics: Arc<Metrics>,
    ) -> Response<BoxBody> {
        let Some(mut lifetime) = self.response_ttl(&resp) else {
            tracing::debug!(status = %resp.status(), "HTTP cache response is not eligible for fill");
            return resp;
        };
        let CacheMiss {
            key,
            flight,
        } = miss;
        let approval = resp.extensions_mut().remove::<CacheApproval>();
        if let Some(limit) = approval.as_ref().and_then(|grant| grant.ttl) {
            // 新鲜期只能缩短，仍由宿主扣除已有 Age 并实施单向抖动。
            lifetime.fresh = lifetime.fresh.min(limit);
        }
        lifetime.fresh = jitter_fresh_ttl(lifetime.fresh, &key, self.ttl_jitter_percent);
        let mut headers = resp.headers().clone();
        sanitize_cached_headers(&mut headers);
        let Some(initial_age_secs) = take_initial_age(&mut headers) else {
            tracing::debug!("HTTP cache response has invalid/multiple Age header; skip fill");
            return resp;
        };
        let already_aged = Duration::from_secs(initial_age_secs);
        if already_aged >= lifetime.fresh {
            // 已超过 freshness lifetime 的上游响应不作为新 fill；否则本节点会把 stale 对象
            // 错当成完整 TTL 的 fresh。等待下一请求按上游条件语义重新获取更安全。
            return resp;
        }
        lifetime.fresh -= already_aged;
        let status = resp.status();
        let version = resp.version();
        // Hyper 可以在恰好写满 Content-Length 后停止轮询 body，而不再向内层请求 EOF。
        // 回填必须等到真实 EOF 才能排除迟到的 body error/trailer；因此 cache miss 的下游响应
        // 改用流式 framing，强制消费者继续 poll 到 EOF。缓存快照仍保留原响应头，并在完整 EOF
        // 后用实际收集长度重写 Content-Length；命中响应不会付出 chunked framing 成本。
        // 这里只改 header metadata，不聚合、不重建 data frame，原始 Bytes 仍零拷贝透传。
        resp.headers_mut().remove(CONTENT_LENGTH);
        resp.extensions_mut().insert(HttpCacheFill);
        let policy = self.clone();
        resp.map(|body| {
            CacheFillBody {
                approval,
                inner: Box::pin(body),
                policy,
                runtime,
                metrics,
                key: Some(key),
                headers: Some(headers),
                status,
                version,
                lifetime,
                initial_age_secs,
                buffer: BytesMut::new(),
                cacheable: true,
                done: false,
                commit_task: None,
                flight,
            }
            .boxed()
        })
    }

    /// 业务作用：撤下当前 route L1 与其未借出的状态名额，不等待底层延迟维护。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：已有响应继续持有共享正文，后续请求不能命中被撤销条目。
    pub(crate) fn invalidate_all(&self) {
        self.store.invalidate_all();
    }

    /// 业务作用：只用同次读取的原观察资格更换失效域，同域仅允许计数前进，晚到读取不得回滚已见权威。
    ///
    /// 参数说明：
    /// - `observed`：开始Redis读取或推进之前保留的完整快照身份。
    /// - `authoritative`：同一原子Redis返回的随机域与精确计数。
    ///
    /// 返回：合法单向校准后撤下旧L1；并发已换域或同域计数回退时不覆盖新权威。
    fn reconcile_generation(&self, observed: &Arc<CurrentGeneration>, authoritative: Generation) {
        if authoritative.validate().is_err() {
            self.clear_generation(observed);
            return;
        }
        let next = Arc::new(CurrentGeneration {
            value: Some(authoritative),
        });
        let desired = next.value.as_ref().expect("validated generation");
        let mut current = self.generation.load_full();
        loop {
            if let Some(value) = &current.value {
                if value == desired {
                    return;
                }
                if value.epoch == desired.epoch && value.sequence > desired.sequence {
                    self.invalidate_all();
                    return;
                }
            }
            let same_domain_advance = current.value.as_ref().is_some_and(|value| {
                value.epoch == desired.epoch && value.sequence < desired.sequence
            });
            if !Arc::ptr_eq(&current, observed) && !same_domain_advance {
                // None→Some→None也具有不同快照身份，较早在途读取不能借空值恢复旧域。
                return;
            }
            let previous = self.generation.compare_and_swap(&current, next.clone());
            if Arc::ptr_eq(&previous, &current) {
                self.invalidate_all();
                return;
            }
            current = Arc::clone(&previous);
        }
    }

    /// 业务作用：共享权威读取失败时只撤下同次观察的资格，不能清除并发已经确认的新域。
    ///
    /// 参数说明：
    /// - `observed`：本次失败读取开始前保留的状态身份。
    ///
    /// 返回：旧L1撤下且匹配状态不再授予共享读取；后续业务可以透传，不能复用旧数据键。
    fn clear_generation(&self, observed: &Arc<CurrentGeneration>) {
        let _previous = self.generation.compare_and_swap(
            observed,
            Arc::new(CurrentGeneration {
                value: None,
            }),
        );
        self.invalidate_all();
    }
}

/// L1 中保存的 post-filter、未压缩 HTTP 表示。
struct CachedResponse {
    /// 受管表示只在原发送许可复验后对同键读取方开放。
    #[cfg(feature = "plugin-processor")]
    visible: Option<AtomicBool>,
    _workspace_lease: Option<crate::control::ownership::state::Lease>,
    /// 下游状态。
    status: StatusCode,
    /// 下游协议版本；发送时主连接协议仍由 Hyper 决定。
    version: Version,
    /// post-filter 响应头，不含动态压缩产生的 Content-Encoding。
    headers: HeaderMap,
    /// 有界收集后冻结的共享实体。
    body: Bytes,
    /// 上游已有 Age；本地驻留时间在命中时累加，不能覆盖掉共享缓存已经经历的年龄。
    initial_age_secs: u64,
    /// 用于生成 Age。
    stored_at: Instant,
    /// fresh 截止时刻；之后只有配置了 SWR 才可返旧。
    fresh_until: Instant,
    /// entry 最终回收时刻；Redis TTL 与 L1 手动淘汰都按它执行。
    stale_until: Instant,
}

/// 一条响应最终采用的新鲜期与 stale-while-revalidate 保留期。
#[derive(Clone, Copy)]
struct CacheLifetime {
    fresh: Duration,
    stale: Duration,
}

/// miss 回填 body wrapper。
///
/// 原始 frame 不 clone、不重建；只把 data bytes 复制进一个受 route `max_body_bytes` 限制的
/// BytesMut。缓存资格失效后立即释放 buffer，后续完全退化为透明 body。
struct CacheFillBody {
    /// 从原始查询持有到完整实体写入的插件许可，未绑定路由不分配。
    approval: Option<CacheApproval>,
    /// 上一层 body（通常是 sub_filter 或原上游流）。
    inner: Pin<Box<BoxBody>>,
    /// route cache 与配置。
    policy: Arc<HttpCachePolicy>,
    /// 进程级 L2；只有 policy.l2_enabled 时提交任务会访问。
    runtime: Arc<SwappableHttpCacheRuntime>,
    /// L2 回填成功/失败计数器；Arc clone 不复制指标状态。
    metrics: Arc<Metrics>,
    /// EOF 提交时消费的 key。
    key: Option<String>,
    /// EOF 提交时消费的响应头快照。
    headers: Option<HeaderMap>,
    /// 缓存状态码。
    status: StatusCode,
    /// 缓存协议版本。
    version: Version,
    /// fresh 与 stale retention 窗口；均由 route 上限和上游 Cache-Control 共同约束。
    lifetime: CacheLifetime,
    /// 上游响应已经携带的共享缓存年龄。
    initial_age_secs: u64,
    /// 唯一的有界 payload 副本。
    buffer: BytesMut,
    /// 是否仍满足缓存资格。
    cacheable: bool,
    /// 内层 EOF 已处理。
    done: bool,
    /// EOF 时启动的回填任务。本机模式等实体可见，共享保护模式只等后台任务接管。
    commit_task: Option<tokio::task::JoinHandle<()>>,
    /// leader 保持到本模式的发布决定结束，取消或失败由守卫释放并唤醒同键等待者。
    flight: Option<CacheFlightLeader>,
}

impl CacheFillBody {
    /// 业务作用：真实 EOF 后取得本域条目名额并启动异步缓存写入，不在 poll 内阻塞。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：名额与原写入资格有效时启动提交；受 Redis 保护的模式先交付业务 EOF，后台核对共享权威。
    fn start_commit(&mut self) -> Option<tokio::task::JoinHandle<()>> {
        if !self.cacheable {
            return None;
        }
        // 慢响应可能跨越撤权，只有完整 EOF 仍然持有原授权时才能开始发布。
        let approval = self.approval.take();
        if approval.as_ref().is_some_and(|grant| !grant.valid()) {
            return None;
        }
        if !self
            .policy
            .store
            .bind_budget(self.policy.workspace_budget.get().and_then(Option::as_ref))
        {
            return None;
        }
        // 回填与 single-flight 是不同状态，必须分别取得名额；失败只取消缓存，不影响业务正文。
        let workspace_lease = self
            .policy
            .workspace_budget
            .get()
            .and_then(Option::as_ref)
            .map(|budget| budget.acquire())
            .transpose()
            .ok()?;
        let key = self.key.take()?;
        let mut headers = self.headers.take()?;
        let body = self.buffer.split().freeze();
        headers.insert(
            CONTENT_LENGTH,
            HeaderValue::from_str(&body.len().to_string())
                .expect("usize content length is a valid header"),
        );
        let policy = self.policy.clone();
        let runtime = self.runtime.clone();
        let metrics = self.metrics.clone();
        #[cfg(feature = "redis-runtime")]
        let mut flight = self.flight.take();
        #[cfg(not(feature = "redis-runtime"))]
        let flight = self.flight.take();
        #[cfg(feature = "redis-runtime")]
        let distributed = flight
            .as_mut()
            .and_then(CacheFlightLeader::take_distributed);
        let l2_enabled = policy.l2_enabled;
        let lifetime = self.lifetime;
        let stored_at = Instant::now();
        let entry = CachedResponse {
            #[cfg(feature = "plugin-processor")]
            visible: approval
                .as_ref()
                .filter(|grant| grant.gates_visibility())
                .map(|_| AtomicBool::new(false)),
            _workspace_lease: workspace_lease,
            status: self.status,
            version: self.version,
            headers,
            body,
            initial_age_secs: self.initial_age_secs,
            stored_at,
            fresh_until: stored_at + lifetime.fresh,
            stale_until: stored_at + lifetime.fresh + lifetime.stale,
        };
        tracing::debug!(
            l2_enabled,
            body_bytes = entry.body.len(),
            "HTTP cache EOF commit started"
        );
        Some(tokio::spawn(async move {
            // 调度等待后先重验，再让同键等待方看到结果。
            if approval.as_ref().is_some_and(|grant| !grant.valid()) {
                return;
            }
            if l2_enabled && key.ends_with(FENCED_STORAGE_SUFFIX) {
                // 等待原 Redis 租约的原子决定不应延长业务 EOF。持有者已失权时，本机等待者也不能读取迟到实体。
                tokio::spawn(async move {
                    let written = if approval.as_ref().is_some_and(|grant| !grant.valid()) {
                        false
                    } else {
                        let result = runtime
                            .store_l2(
                                &key,
                                &entry,
                                policy.workspace_budget.get().and_then(Option::as_ref),
                                #[cfg(feature = "redis-runtime")]
                                distributed.as_ref(),
                            )
                            .await;
                        record_l2_store(&metrics, result)
                    };
                    if written {
                        policy
                            .publish_local_fill(key, entry, approval.as_ref())
                            .await;
                    }
                    drop(flight);
                    #[cfg(feature = "redis-runtime")]
                    release_published_fill(distributed).await;
                });
                return;
            }
            let l2_key = key.clone();
            let Some(entry) = policy
                .publish_local_fill(key, entry, approval.as_ref())
                .await
            else {
                return;
            };
            // L1 已可见后立即释放 leader；follower 醒来只 clone Arc/Bytes，不等待 Redis 网络。
            drop(flight);
            if l2_enabled {
                // 下游 EOF 只等待 L1 可见；L2 网络 I/O 单独派生，Redis 抖动不能延长业务响应。
                // Arc 只增加引用计数，body 仍与 L1 共用同一块 Bytes backing memory。跨节点 fill
                // lock 留在本任务直到 Redis SET 完成，防止远端醒来时 L2 尚不可见而重复回源。
                tokio::spawn(async move {
                    // L1 完成不代表仍有资格向共享后端发布。
                    if approval.as_ref().is_some_and(|grant| !grant.valid()) {
                        return;
                    }
                    let result = runtime
                        .store_l2(
                            &l2_key,
                            &entry,
                            policy.workspace_budget.get().and_then(Option::as_ref),
                            #[cfg(feature = "redis-runtime")]
                            distributed.as_ref(),
                        )
                        .await;
                    record_l2_store(&metrics, result);
                    #[cfg(feature = "redis-runtime")]
                    release_published_fill(distributed).await;
                });
            }
        }))
    }
}

/// 业务作用：分开记录共享存储确认、失权或额度拒绝以及后端故障，避免将拒绝误报为成功缓存。
/// 参数说明:
/// - `metrics`：宿主的固定共享缓存指标。
/// - `result`：原请求的单次共享提交决定。
///
/// 返回：只有共享写入收到肯定确认时为真。
fn record_l2_store(metrics: &Metrics, result: Result<bool>) -> bool {
    match result {
        Ok(true) => {
            metrics.inc_http_cache_l2_store_ok();
            true
        }
        Ok(false) => {
            tracing::debug!("HTTP cache L2 publication declined");
            false
        }
        Err(error) => {
            metrics.inc_http_cache_l2_store_error();
            tracing::warn!(%error, "HTTP cache L2 publication failed");
            false
        }
    }
}

/// 业务作用：在共享公开决定完成后结束原租约并通知跨节点等待者。
/// 参数说明:
/// - `owner`：本次回填关联的唯一 Redis 持有者。
///
/// 返回：显式归还原租约，已失权或归还结果未知时记录状态，剩余锁依期限回收。
#[cfg(feature = "redis-runtime")]
async fn release_published_fill(owner: Option<SharedFill>) {
    if let Some(owner) = owner {
        if let Err(error) = owner.unlock().await {
            tracing::warn!(%error, "HTTP cache final fill lock release unconfirmed");
        }
    }
}

impl Body for CacheFillBody {
    type Data = Bytes;
    type Error = BoxError;

    /// 业务作用：按下游轮询推进正文流，把数据、trailers、失败和结束状态交给统一 HTTP 管线。
    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        if self.done {
            return Poll::Ready(None);
        }
        if let Some(task) = self.commit_task.as_mut() {
            match Pin::new(task).poll(cx) {
                Poll::Ready(_) => {
                    self.commit_task = None;
                    self.done = true;
                    return Poll::Ready(None);
                }
                Poll::Pending => return Poll::Pending,
            }
        }
        match self.inner.as_mut().poll_frame(cx) {
            Poll::Ready(Some(Ok(frame))) => {
                if frame.trailers_ref().is_some() {
                    // 基础 L1 不缓存 trailers，避免命中时丢失语义；原 trailer frame 仍原样透传。
                    self.cacheable = false;
                    self.buffer.clear();
                } else if let Some(data) = frame.data_ref() {
                    if self.cacheable
                        && self.buffer.len().saturating_add(data.len())
                            <= self.policy.max_body_bytes
                    {
                        // 这是 cache opt-in 慢路径唯一 payload copy；原 frame 仍原样返回给下游。
                        self.buffer.extend_from_slice(data);
                    } else if self.cacheable {
                        self.cacheable = false;
                        self.buffer.clear();
                    }
                }
                Poll::Ready(Some(Ok(frame)))
            }
            Poll::Ready(Some(Err(error))) => {
                self.cacheable = false;
                self.buffer.clear();
                Poll::Ready(Some(Err(error)))
            }
            Poll::Ready(None) => {
                self.commit_task = self.start_commit();
                if self.commit_task.is_some() {
                    cx.waker().wake_by_ref();
                    Poll::Pending
                } else {
                    self.done = true;
                    Poll::Ready(None)
                }
            }
            Poll::Pending => Poll::Pending,
        }
    }

    /// 业务作用：向 HTTP 编码层报告流是否已经结束，避免省略尚未发送的正文或 trailers。
    fn is_end_stream(&self) -> bool {
        self.done
    }

    /// 业务作用：向 HTTP 编码层提供剩余实体长度约束，供帧传输选择定长或流式编码。
    fn size_hint(&self) -> SizeHint {
        // 不向 Hyper 暴露内层 exact size。即使上面移除了 Content-Length，Hyper 仍会依据
        // exact SizeHint 自动补回该头，并可能在写满后直接 drop body、永远不给包装层一次 EOF poll。
        // unknown hint 只改变 miss 的 wire framing，不触碰 data frame；这是保证“仅完整响应可回填”
        // 所必需的协议约束。命中路径使用 Full<Bytes>，仍会自然提供 exact size / Content-Length。
        SizeHint::default()
    }
}

/// 业务作用：增量 hash 一个 key 字段。长度使用固定端序 u64，因此 `a|bc` 与 `ab|c` 不会碰撞。
fn hash_key_part(hasher: &mut Sha256, bytes: &[u8]) {
    hasher.update((bytes.len() as u64).to_be_bytes());
    hasher.update(bytes);
}

/// 业务作用：把 32-byte SHA-256 摘要转成固定 64-byte 小写 hex；只分配最终 key 一次。
fn hex_digest(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

/// 业务作用：按 storage key 确定性缩短 fresh TTL，分散不同 key 的集中失效时间。
///
/// 只缩短、不延长上游/route TTL；至少保留 1ms。相同 key 在所有节点得到相同结果，避免 L1/L2
/// freshness 撕裂；同 key 的热点过期仍由本地 + Redis single-flight 合并。
fn jitter_fresh_ttl(fresh: Duration, storage_key: &str, percent: u8) -> Duration {
    if percent == 0 {
        return fresh;
    }
    let fresh_ms = fresh.as_millis().min(u64::MAX as u128) as u64;
    if fresh_ms <= 1 {
        return fresh;
    }
    let max_reduction = fresh_ms
        .saturating_mul(percent as u64)
        .checked_div(100)
        .unwrap_or(0)
        .min(fresh_ms - 1);
    if max_reduction == 0 {
        return fresh;
    }
    let digest = Sha256::digest(storage_key.as_bytes());
    let seed = u64::from_be_bytes([
        digest[0], digest[1], digest[2], digest[3], digest[4], digest[5], digest[6], digest[7],
    ]);
    fresh.saturating_sub(Duration::from_millis(seed % (max_reduction + 1)))
}

/// 业务作用：query pair 的原始参数名（不做 percent decode，保持 wire 语义）。
fn query_name(pair: &str) -> &str {
    pair.split_once('=').map(|(name, _)| name).unwrap_or(pair)
}

/// 业务作用：将可信归属与路由身份共同摘要，同名路由不能共享另一归属的失效权威。
///
/// 参数说明：
/// - `proxy_id`：入口固定身份。
/// - `route_id`：路由固定身份。
/// - `namespace`：服务端归属命名域，未启用分域时为空。
///
/// 返回：固定SHA-256键域，不包含明文路由名或工作区标识。
fn cache_scope(proxy_id: &str, route_id: &str, namespace: Option<&str>) -> String {
    let mut hasher = Sha256::new();
    hash_key_part(&mut hasher, b"naway-http-cache-scope");
    if let Some(namespace) = namespace {
        hash_key_part(&mut hasher, b"owned");
        hash_key_part(&mut hasher, namespace.as_bytes());
    } else {
        hash_key_part(&mut hasher, b"platform");
    }
    hash_key_part(&mut hasher, proxy_id.as_bytes());
    hash_key_part(&mut hasher, route_id.as_bytes());
    hex_digest(hasher.finalize().as_slice())
}

/// 业务作用：将完整随机域与计数写入实体定位，初始计数重建不使旧实体或晚回填重新可达。
///
/// 参数说明：
/// - `scope`：可信归属与固定路由摘要。
/// - `generation`：共享缓存的完整权威，本地缓存为空。
/// - `digest`：请求表示的固定摘要。
/// - `fenced`：查询取得的是需要同一持有者发布的共享缓存空间。
///
/// 返回：有界数据键；本地与共享表示使用独立编码，不需扫描或批量删除。
fn storage_key(scope: &str, generation: Option<&Generation>, digest: &str, fenced: bool) -> String {
    match generation {
        Some(generation) => format!(
            "{scope}:{}:{}:{digest}{}",
            generation.epoch,
            generation.sequence,
            if fenced {
                FENCED_STORAGE_SUFFIX
            } else {
                ""
            }
        ),
        None => format!("{scope}:local:{digest}"),
    }
}

/// 业务作用：为同一路由的随机域与计数提供相同Cluster hash tag，不与实体数据键混用。
///
/// 参数说明：
/// - `prefix`：当前已验证后端的固定缓存前缀。
/// - `scope`：可信归属与路由身份的固定摘要。
///
/// 返回：有界代号键，其epoch伴随键仍位于同一hash slot，支持一个原子决定。
#[cfg(feature = "redis-runtime")]
fn generation_redis_key(prefix: &str, scope: &str) -> String {
    format!("{prefix}:gen:{{{scope}}}")
}

/// 业务作用：构造带路由和代际边界的缓存实体键，避免旧代内容被新代请求复用。
#[cfg(feature = "redis-runtime")]
fn data_redis_key(prefix: &str, storage_key: &str) -> String {
    format!("{prefix}:data:{storage_key}")
}

/// 业务作用：为 LLM 精确缓存构造与语义索引共享 Redis Cluster hash tag 的键，保持同域键可原子操作。
/// `scope` 是网关生成的 SHA-256 十六进制摘要，不包含用户明文。
#[cfg(feature = "redis-runtime")]
fn llm_exact_redis_key(prefix: &str, scope: &str, digest: &str) -> String {
    format!("{prefix}:llm:{{{scope}}}:exact:{digest}")
}

/// 业务作用：构造语义缓存索引键，使索引与对应授权域及表示目录保持一致。
#[cfg(feature = "redis-runtime")]
fn llm_index_redis_key(prefix: &str, scope: &str) -> String {
    format!("{prefix}:llm:{{{scope}}}:semantic")
}

/// 业务作用: 请求端要求重新验证或指令无法解释时停止使用已有共享缓存。
///
/// 参数说明:
/// - `headers`：候选请求的缓存指令。
///
/// 返回: 必须重新验证或无法确定指令时为真。
fn request_forces_revalidation(headers: &HeaderMap) -> bool {
    revalidation_directive(headers).unwrap_or(true)
}

/// 业务作用: 区分有效重新验证指令和无法作为独立旁路依据的缓存指令。
///
/// 参数说明:
/// - `headers`：候选请求的缓存指令。
///
/// 返回: 可解释的指令返回是否要求重新验证，包含不可解释的缓存指令时返回空。
fn revalidation_directive(headers: &HeaderMap) -> Option<bool> {
    let mut forced = false;
    for value in headers.get_all(CACHE_CONTROL) {
        let raw = value.to_str().ok()?;
        for directive in raw.split(',').map(str::trim) {
            if directive.eq_ignore_ascii_case("no-cache")
                || directive.eq_ignore_ascii_case("no-store")
            {
                forced = true;
            }
            if let Some((name, value)) = directive.split_once('=') {
                let value = value.trim();
                if name.trim().eq_ignore_ascii_case("max-age") && value.trim_matches('"') == "0" {
                    if !matches!(value, "0" | "\"0\"") {
                        return None;
                    }
                    forced = true;
                }
            }
        }
    }
    for value in headers.get_all(PRAGMA) {
        forced |= value
            .to_str()
            .ok()?
            .split(',')
            .any(|directive| directive.trim().eq_ignore_ascii_case("no-cache"));
    }
    Some(forced)
}

/// 业务作用：计算收到响应时的初始共享缓存年龄。
///
/// `Age` 只接受一个合法无符号秒数；同时用 `Date` 推导 apparent age 并取较大者，防止旧响应
/// 通过缺失/过小 Age 获得一整段新鲜期。缓存副本移除原 Age，命中时写累计值。
fn take_initial_age(headers: &mut HeaderMap) -> Option<u64> {
    let mut age = None;
    for value in headers.get_all(AGE) {
        if age.is_some() {
            return None;
        }
        age = Some(value.to_str().ok()?.trim().parse::<u64>().ok()?);
    }
    headers.remove(AGE);
    let apparent = headers
        .get(DATE)
        .and_then(|value| value.to_str().ok())
        .and_then(|raw| httpdate::parse_http_date(raw).ok())
        .and_then(|date| std::time::SystemTime::now().duration_since(date).ok())
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or(0);
    Some(age.unwrap_or(0).max(apparent))
}

/// 业务作用：从缓存表示构造符合当前传输 framing 的命中响应，GET 共享正文，HEAD/304 使用空正文。
///
/// 条件判断发生在 cache hit 内，If-None-Match 优先于 If-Modified-Since；未命中缓存时原请求
/// 仍完整转给上游。这样既保留验证器语义，也不把条件 header 错误纳入表示 key。
///
/// 参数说明：
/// - `entry`：是已验证的缓存表示
/// - `request`：提供方法与条件验证器。
///
/// 返回：保留实体语义且不携带上游 hop-by-hop 头的响应，不复制缓存实体字节。
fn response_from_entry(entry: &CachedResponse, request: &Parts) -> Response<BoxBody> {
    if cached_not_modified(entry, request) {
        return not_modified_from_entry(entry);
    }
    let body = if request.method == Method::HEAD {
        Bytes::new()
    } else {
        entry.body.clone()
    };
    let mut response = Response::new(full_body(body));
    *response.status_mut() = entry.status;
    *response.version_mut() = entry.version;
    *response.headers_mut() = entry.headers.clone();
    // 旧的共享缓存记录也可能含上游 framing；命中响应的传输只由当前协议和实体长度决定。
    sanitize_cached_headers(response.headers_mut());
    insert_current_age(response.headers_mut(), entry);
    response.extensions_mut().insert(HttpCacheHit);
    response
}

/// 业务作用：只保存端到端表示元数据，避免缓存实体重放时携带上游连接和分块传输权威。
///
/// 参数说明：
/// - `headers`：为响应头副本，不改动正在消费的上游正文。
///
/// 返回：移除 Connection 指定字段及固定逐跳头，保留实际实体 Content-Length 等表示头。
fn sanitize_cached_headers(headers: &mut HeaderMap) {
    let nominated: Vec<HeaderName> = headers
        .get_all(http::header::CONNECTION)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .filter_map(|name| HeaderName::from_bytes(name.trim().as_bytes()).ok())
        .collect();
    for name in nominated {
        headers.remove(name);
    }
    for name in [
        "connection",
        "keep-alive",
        "proxy-connection",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
    ] {
        headers.remove(name);
    }
}

/// 业务作用：判断缓存验证器是否满足 GET/HEAD 的条件请求。
fn cached_not_modified(entry: &CachedResponse, request: &Parts) -> bool {
    if request.headers.contains_key(IF_NONE_MATCH) {
        let Some(current) = entry
            .headers
            .get(ETAG)
            .and_then(|value| value.to_str().ok())
        else {
            return false;
        };
        return request.headers.get_all(IF_NONE_MATCH).iter().any(|value| {
            value
                .to_str()
                .map(|raw| etag_list_matches(raw, current))
                .unwrap_or(false)
        });
    }

    let Some(since) = request
        .headers
        .get(IF_MODIFIED_SINCE)
        .and_then(|value| value.to_str().ok())
        .and_then(|raw| httpdate::parse_http_date(raw).ok())
    else {
        return false;
    };
    entry
        .headers
        .get(LAST_MODIFIED)
        .and_then(|value| value.to_str().ok())
        .and_then(|raw| httpdate::parse_http_date(raw).ok())
        .is_some_and(|modified| modified <= since)
}

/// 业务作用：解析 If-None-Match 列表并执行 RFC 弱比较。
///
/// opaque-tag 合法字符包含逗号，因此不能直接 `split(',')`；这里只在双引号外识别列表分隔符，
/// 全程借用原 header 字节，不构造 token Vec/String。
fn etag_list_matches(raw: &str, current: &str) -> bool {
    let bytes = raw.as_bytes();
    let mut start = 0usize;
    let mut quoted = false;
    for (index, byte) in bytes.iter().copied().enumerate() {
        match byte {
            b'"' => quoted = !quoted,
            b',' if !quoted => {
                if weak_etag_matches(raw[start..index].trim(), current) {
                    return true;
                }
                start = index + 1;
            }
            _ => {}
        }
    }
    weak_etag_matches(raw[start..].trim(), current)
}

/// 业务作用：GET/HEAD 的 If-None-Match 使用弱比较：忽略双方可选 `W/`，opaque-tag 必须逐字节一致。
fn weak_etag_matches(candidate: &str, current: &str) -> bool {
    if candidate == "*" {
        return true;
    }
    /// 业务作用：标识缓存校验器的非透明形式，供条件请求按 ETag 规则比较。
    fn opaque(tag: &str) -> Option<&str> {
        let tag = tag.strip_prefix("W/").unwrap_or(tag);
        (tag.len() >= 2 && tag.starts_with('"') && tag.ends_with('"')).then_some(tag)
    }
    matches!((opaque(candidate), opaque(current)), (Some(left), Some(right)) if left == right)
}

/// 业务作用：从缓存 entry 构造无 body 的 304，只保留 RFC 要求重新生成/转发的表示元数据。
fn not_modified_from_entry(entry: &CachedResponse) -> Response<BoxBody> {
    let mut response = Response::new(full_body(Bytes::new()));
    *response.status_mut() = StatusCode::NOT_MODIFIED;
    *response.version_mut() = entry.version;
    for name in [
        CACHE_CONTROL,
        CONTENT_LOCATION,
        DATE,
        ETAG,
        EXPIRES,
        LAST_MODIFIED,
        VARY,
    ] {
        for value in entry.headers.get_all(&name) {
            response.headers_mut().append(name.clone(), value.clone());
        }
    }
    insert_current_age(response.headers_mut(), entry);
    response.extensions_mut().insert(HttpCacheHit);
    response
}

/// 业务作用：写入累计 Age。u64 的十进制始终是合法 header；保底分支只防依赖 API 行为变化。
fn insert_current_age(headers: &mut HeaderMap, entry: &CachedResponse) {
    let age = entry
        .initial_age_secs
        .saturating_add(entry.stored_at.elapsed().as_secs());
    headers.insert(
        AGE,
        HeaderValue::from_str(&age.to_string()).unwrap_or_else(|_| HeaderValue::from_static("0")),
    );
}

/// 业务作用：response header 数量/字节预算。上游异常 header 不得借 cache 把内存放大到每个 entry。
fn cache_headers_within_budget(headers: &HeaderMap) -> bool {
    if headers.len() > MAX_CACHE_HEADER_COUNT {
        return false;
    }
    headers
        .iter()
        .try_fold(0usize, |total, (name, value)| {
            total
                .checked_add(name.as_str().len())?
                .checked_add(value.as_bytes().len())
        })
        .is_some_and(|bytes| bytes <= MAX_CACHE_HEADER_BYTES)
}

/// 业务作用：编码 L2 entry。格式是自描述的有界二进制，不用 JSON/base64 把 body 膨胀 33% 以上。
#[cfg(feature = "redis-runtime")]
fn encode_cached_response(entry: &CachedResponse) -> Result<Bytes> {
    anyhow::ensure!(
        cache_headers_within_budget(&entry.headers),
        "cache headers exceed budget"
    );
    anyhow::ensure!(
        entry.body.len() <= u32::MAX as usize,
        "cache body exceeds wire format"
    );
    let header_bytes = entry
        .headers
        .iter()
        .try_fold(0usize, |total, (name, value)| {
            total
                .checked_add(2 + 4)?
                .checked_add(name.as_str().len())?
                .checked_add(value.as_bytes().len())
        })
        .context("cache header size overflow")?;
    let fixed: usize = 4 + 1 + 2 + 1 + 8 + 8 + 8 + 2 + 4 + 4;
    let capacity = fixed
        .checked_add(header_bytes)
        .and_then(|size| size.checked_add(entry.body.len()))
        .context("cache entry size overflow")?;
    let fresh_ttl_ms = entry
        .fresh_until
        .saturating_duration_since(entry.stored_at)
        .as_millis()
        .min(u64::MAX as u128) as u64;
    let retention_ttl_ms = entry
        .stale_until
        .saturating_duration_since(entry.stored_at)
        .as_millis()
        .min(u64::MAX as u128) as u64;
    anyhow::ensure!(fresh_ttl_ms > 0, "cache fresh TTL must be positive");
    anyhow::ensure!(
        retention_ttl_ms >= fresh_ttl_ms,
        "cache retention precedes fresh TTL"
    );
    let mut out = BytesMut::with_capacity(capacity);
    out.extend_from_slice(CACHE_ENTRY_MAGIC);
    out.extend_from_slice(&[CACHE_ENTRY_VERSION]);
    out.extend_from_slice(&entry.status.as_u16().to_be_bytes());
    out.extend_from_slice(&[encode_http_version(entry.version)?]);
    out.extend_from_slice(&fresh_ttl_ms.to_be_bytes());
    out.extend_from_slice(&retention_ttl_ms.to_be_bytes());
    // original retention 与 Redis PTTL 的差会在解码端还原完整驻留时间（含异步 SET 前延迟）；
    // 此处只能写原始 Age。若再加 stored_at.elapsed，会在解码后把 SET 前延迟重复计算两次。
    out.extend_from_slice(&entry.initial_age_secs.to_be_bytes());
    out.extend_from_slice(&(entry.headers.len() as u16).to_be_bytes());
    out.extend_from_slice(&(header_bytes as u32).to_be_bytes());
    out.extend_from_slice(&(entry.body.len() as u32).to_be_bytes());
    for (name, value) in &entry.headers {
        anyhow::ensure!(
            name.as_str().len() <= u16::MAX as usize,
            "cache header name too long"
        );
        anyhow::ensure!(
            value.as_bytes().len() <= u32::MAX as usize,
            "cache header value too long"
        );
        out.extend_from_slice(&(name.as_str().len() as u16).to_be_bytes());
        out.extend_from_slice(&(value.as_bytes().len() as u32).to_be_bytes());
        out.extend_from_slice(name.as_str().as_bytes());
        out.extend_from_slice(value.as_bytes());
    }
    // Redis string 需要连续内存，所以 L2 回填在这里复制一次 body；L1/下游不复制。
    out.extend_from_slice(&entry.body);
    Ok(out.freeze())
}

/// 业务作用：计算一条 L2 二进制记录允许占用的最大 wire bytes。
///
/// 固定头、每个 header 的长度前缀和 route body 上限都使用 checked arithmetic；配置即使被
/// 构造到 `usize` 边界也只会拒绝，不能在控制面触发整数回绕。该值同时交给 Redis Lua 和本地
/// decoder，保证脏大值先在 Redis 内删除、不会先跨网络分配再发现超限。
#[cfg(feature = "redis-runtime")]
fn max_cache_wire_bytes(max_body_bytes: usize) -> Result<usize> {
    (4usize + 1 + 2 + 1 + 8 + 8 + 8 + 2 + 4 + 4)
        .checked_add(MAX_CACHE_HEADER_BYTES + MAX_CACHE_HEADER_COUNT * 6)
        .and_then(|size| size.checked_add(max_body_bytes))
        .context("cache decode limit overflow")
}

/// 业务作用：解码 L2 entry。Redis `Vec<u8> -> Bytes` 接管分配，header value 与 body 均用 slice 共享它。
#[cfg(feature = "redis-runtime")]
fn decode_cached_response(
    raw: Bytes,
    redis_remaining: Duration,
    max_body_bytes: usize,
) -> Result<CachedResponse> {
    let max_wire = max_cache_wire_bytes(max_body_bytes)?;
    anyhow::ensure!(
        raw.len() <= max_wire,
        "cache L2 value exceeds route byte budget"
    );
    let mut cursor = CacheCursor::new(raw);
    anyhow::ensure!(
        cursor.take(4)?.as_ref() == CACHE_ENTRY_MAGIC,
        "unknown cache entry magic"
    );
    anyhow::ensure!(
        cursor.u8()? == CACHE_ENTRY_VERSION,
        "unsupported cache entry version"
    );
    let status = StatusCode::from_u16(cursor.u16()?).context("invalid cached status")?;
    let version = decode_http_version(cursor.u8()?)?;
    let fresh_ttl = Duration::from_millis(cursor.u64()?);
    let retention_ttl = Duration::from_millis(cursor.u64()?);
    anyhow::ensure!(!fresh_ttl.is_zero(), "cached fresh TTL is zero");
    anyhow::ensure!(
        fresh_ttl <= MAX_CACHE_RETENTION && retention_ttl <= MAX_CACHE_RETENTION,
        "cached TTL exceeds protocol limit"
    );
    anyhow::ensure!(
        retention_ttl >= fresh_ttl,
        "cached retention precedes fresh TTL"
    );
    let initial_age_secs = cursor.u64()?;
    let header_count = cursor.u16()? as usize;
    let declared_header_bytes = cursor.u32()? as usize;
    let body_len = cursor.u32()? as usize;
    anyhow::ensure!(
        header_count <= MAX_CACHE_HEADER_COUNT,
        "cached header count exceeds limit"
    );
    anyhow::ensure!(
        declared_header_bytes <= MAX_CACHE_HEADER_BYTES + header_count * 6,
        "cached header bytes exceed limit"
    );
    anyhow::ensure!(
        body_len <= max_body_bytes,
        "cached body exceeds route limit"
    );
    let header_start = cursor.position();
    let mut headers = HeaderMap::with_capacity(header_count);
    for _ in 0..header_count {
        let name_len = cursor.u16()? as usize;
        let value_len = cursor.u32()? as usize;
        let name_bytes = cursor.take(name_len)?;
        let value_bytes = cursor.take(value_len)?;
        let name = HeaderName::from_bytes(&name_bytes).context("invalid cached header name")?;
        // HeaderValue 接管 Bytes slice，不把大 header value 再复制一份。
        let value =
            HeaderValue::from_maybe_shared(value_bytes).context("invalid cached header value")?;
        headers.append(name, value);
    }
    anyhow::ensure!(
        cursor.position().saturating_sub(header_start) == declared_header_bytes,
        "cached header length mismatch"
    );
    let body = cursor.take(body_len)?;
    anyhow::ensure!(cursor.remaining() == 0, "trailing bytes in cache entry");
    if let Some(length) = headers.get(CONTENT_LENGTH) {
        let declared = length
            .to_str()
            .ok()
            .and_then(|value| value.parse::<usize>().ok());
        anyhow::ensure!(declared == Some(body_len), "cached Content-Length mismatch");
    }
    let remaining = redis_remaining.min(retention_ttl);
    anyhow::ensure!(!remaining.is_zero(), "cached entry already expired");
    let elapsed = retention_ttl.saturating_sub(remaining);
    let fresh_remaining = fresh_ttl.saturating_sub(elapsed);
    let now = Instant::now();
    let fresh_until = now
        .checked_add(fresh_remaining)
        .context("cached fresh deadline overflows Instant")?;
    let stale_until = now
        .checked_add(remaining)
        .context("cached stale deadline overflows Instant")?;
    Ok(CachedResponse {
        #[cfg(feature = "plugin-processor")]
        visible: None,
        _workspace_lease: None,
        status,
        version,
        headers,
        body,
        initial_age_secs,
        stored_at: now.checked_sub(elapsed).unwrap_or(now),
        fresh_until,
        stale_until,
    })
}

/// 业务作用：为缓存序列化提供稳定 HTTP 版本编码，不依赖 Rust 枚举内存布局。
#[cfg(feature = "redis-runtime")]
fn encode_http_version(version: Version) -> Result<u8> {
    match version {
        Version::HTTP_09 => Ok(0),
        Version::HTTP_10 => Ok(1),
        Version::HTTP_11 => Ok(2),
        Version::HTTP_2 => Ok(3),
        Version::HTTP_3 => Ok(4),
        other => anyhow::bail!("unsupported cached HTTP version {other:?}"),
    }
}

/// 业务作用：恢复缓存记录中的 HTTP 版本，未知编码不会被当作有效响应协议。
#[cfg(feature = "redis-runtime")]
fn decode_http_version(encoded: u8) -> Result<Version> {
    match encoded {
        0 => Ok(Version::HTTP_09),
        1 => Ok(Version::HTTP_10),
        2 => Ok(Version::HTTP_11),
        3 => Ok(Version::HTTP_2),
        4 => Ok(Version::HTTP_3),
        other => anyhow::bail!("unsupported cached HTTP version byte {other}"),
    }
}

/// 只前移索引的 Bytes reader；所有 `take` 返回 slice，共享 Redis GET 的唯一 allocation。
#[cfg(feature = "redis-runtime")]
struct CacheCursor {
    raw: Bytes,
    position: usize,
}

#[cfg(feature = "redis-runtime")]
impl CacheCursor {
    /// 业务作用：建立受当前记录边界约束的解码游标，所有字段从同一只读缓存实体读取。
    fn new(raw: Bytes) -> Self {
        Self {
            raw,
            position: 0,
        }
    }

    /// 业务作用：提供缓存解码的已消费位置，用于验证记录是否完整且没有未解释尾部。
    fn position(&self) -> usize {
        self.position
    }

    /// 业务作用：报告缓存记录的剩余可读范围，供长度检查在分配与切片之前执行。
    fn remaining(&self) -> usize {
        self.raw.len().saturating_sub(self.position)
    }

    /// 业务作用：按记录边界提取字段字节，截断时返回错误而不产生越界读取。
    fn take(&mut self, len: usize) -> Result<Bytes> {
        let end = self
            .position
            .checked_add(len)
            .context("cache cursor overflow")?;
        anyhow::ensure!(end <= self.raw.len(), "truncated cache entry");
        let bytes = self.raw.slice(self.position..end);
        self.position = end;
        Ok(bytes)
    }

    /// 业务作用：解码缓存格式中的单字节标识，边界检查由同一游标完成。
    fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }

    /// 业务作用：解码缓存格式中的网络序短整数，保持跨机器的格式一致性。
    fn u16(&mut self) -> Result<u16> {
        let bytes = self.take(2)?;
        Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
    }

    /// 业务作用：解码缓存字段长度与标识，拒绝不足四字节的截断输入。
    fn u32(&mut self) -> Result<u32> {
        let bytes = self.take(4)?;
        Ok(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    /// 业务作用：解码缓存时间和长度字段，保持持久化记录的固定字节序。
    fn u64(&mut self) -> Result<u64> {
        let bytes = self.take(8)?;
        Ok(u64::from_be_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]))
    }
}

/// 业务作用：按路由身份定位当前缓存策略，避免失效操作作用于不存在或已撤销的配置。
#[cfg(feature = "redis-runtime")]
fn find_cache_policy(
    snapshot: &GatewaySnapshot,
    proxy_id: &str,
    route_id: &str,
) -> Option<Arc<HttpCachePolicy>> {
    snapshot
        .proxy(proxy_id)?
        .router
        .route_by_id(route_id)?
        .http_cache
        .clone()
}

/// 业务作用：解析共享缓存新鲜期；禁止存储指令或坏 max-age 都 fail-safe 跳过缓存。
///
/// 参数说明：
/// - `headers`: post-filter 响应头。
/// - `configured`: route 配置 TTL；上游声明只能缩短、不能放大它。
/// - `configured_stale`：路由允许的过期表示驻留窗口。
fn cache_control_lifetime(
    headers: &HeaderMap,
    configured: Duration,
    configured_stale: Duration,
) -> Option<CacheLifetime> {
    let mut max_age = None;
    let mut shared_max_age = None;
    let mut upstream_stale = None;
    let mut forbid_stale = false;
    for value in headers.get_all(CACHE_CONTROL) {
        let raw = value.to_str().ok()?;
        for directive in raw.split(',').map(str::trim) {
            let (name, value) = directive
                .split_once('=')
                .map(|(name, value)| (name.trim(), Some(value.trim().trim_matches('"'))))
                .unwrap_or((directive, None));
            if name.eq_ignore_ascii_case("no-store")
                || name.eq_ignore_ascii_case("private")
                || name.eq_ignore_ascii_case("no-cache")
            {
                return None;
            }
            if name.eq_ignore_ascii_case("s-maxage") {
                let parsed = value?.parse::<u64>().ok()?;
                shared_max_age = Some(shared_max_age.map_or(parsed, |old: u64| old.min(parsed)));
            } else if name.eq_ignore_ascii_case("max-age") {
                let parsed = value?.parse::<u64>().ok()?;
                max_age = Some(max_age.map_or(parsed, |old: u64| old.min(parsed)));
            } else if name.eq_ignore_ascii_case("stale-while-revalidate") {
                let parsed = value?.parse::<u64>().ok()?;
                upstream_stale = Some(upstream_stale.map_or(parsed, |old: u64| old.min(parsed)));
            } else if name.eq_ignore_ascii_case("must-revalidate")
                || name.eq_ignore_ascii_case("proxy-revalidate")
            {
                forbid_stale = true;
            }
        }
    }
    let upstream = shared_max_age.or(max_age).map(Duration::from_secs);
    let ttl = upstream
        .map(|ttl| ttl.min(configured))
        .unwrap_or(configured);
    if ttl.is_zero() {
        return None;
    }
    let stale = if forbid_stale {
        Duration::ZERO
    } else {
        upstream_stale
            .map(Duration::from_secs)
            .map(|upstream| upstream.min(configured_stale))
            .unwrap_or(configured_stale)
    };
    Some(CacheLifetime {
        fresh: ttl,
        stale,
    })
}

/// 业务作用：判断响应 Vary 是否完全被 key 覆盖；Accept-Encoding 因缓存未压缩实体而特殊允许。
fn response_vary_is_covered(headers: &HeaderMap, configured: &[HeaderName]) -> bool {
    headers.get_all(VARY).iter().all(|value| {
        value
            .to_str()
            .map(|raw| {
                raw.split(',').all(|name| {
                    let name = name.trim();
                    !name.is_empty()
                        && name != "*"
                        && (name.eq_ignore_ascii_case("accept-encoding")
                            || configured
                                .iter()
                                .any(|item| item.as_str().eq_ignore_ascii_case(name)))
                })
            })
            .unwrap_or(false)
    })
}

/// 业务作用：判断上游是否已经带非 identity 内容编码；L1 基础版只存未压缩实体。
fn has_non_identity_content_encoding(headers: &HeaderMap) -> bool {
    headers.get_all(CONTENT_ENCODING).iter().any(|value| {
        value
            .to_str()
            .map(|raw| {
                raw.split(',').any(|coding| {
                    let coding = coding.trim();
                    !coding.is_empty() && !coding.eq_ignore_ascii_case("identity")
                })
            })
            .unwrap_or(true)
    })
}
