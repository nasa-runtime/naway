//! 可信主体的固定窗口准入。一次逻辑请求只计量一次，同一策略的额度与制品版本无关。

use super::super::{
    lifecycle::Lease,
    model::{Quota, QuotaScope},
};
use super::{Catalog, Protection};
use crate::config::model::RateLimiterBackendCfg;
use crate::control::ownership::{
    state::{self, Budget, ReclaimExpired},
    PLATFORM,
};
use crate::runtime::{state::RateLimiter, traffic_limit::MAX_ACTIVE_KEYS};
use anyhow::{ensure, Context, Result};
use http::{HeaderValue, StatusCode};
use naway_plugin::{digest, identifier};
use parking_lot::Mutex;
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, OnceLock,
    },
    time::{Duration, Instant},
};

#[derive(Default, Debug)]
pub(in crate::extensions::platform) struct Book {
    pub(super) rates: super::rate::Ledger,
    pub(super) circuits: super::circuit::Book,
    pub(super) queues: OnceLock<Arc<crate::runtime::sentinel::queue::local::Local>>,
    pub(super) concurrency: OnceLock<Arc<crate::runtime::state::LocalConnLimiter>>,
    epoch: OnceLock<Instant>,
    windows: Mutex<Windows>,
}

#[derive(Default, Debug)]
struct Windows {
    active: BTreeMap<String, Window>,
    expires: BTreeSet<(Instant, String)>,
}

#[derive(Debug)]
struct Window {
    width: u64,
    used: u64,
    _capacity: Option<state::Lease>,
}

#[derive(Default)]
pub(super) struct Usage {
    #[cfg(feature = "admin-grpc")]
    recent: super::super::observation::Meter,
    backend: OnceLock<(String, String)>,
    accepted: AtomicU64,
    units: AtomicU64,
    rejected: AtomicU64,
    unavailable: AtomicU64,
}

pub(super) struct Charge<'a> {
    pub(super) policy: &'a Protection,
    pub(super) quota: &'a Quota,
    pub(super) principal: &'a str,
    pub(super) pricing: Option<naway_processor::v1::Admission>,
    pub(super) request_id: &'a str,
    pub(super) expires: Instant,
    pub(super) budget: Option<&'a Budget>,
    pub(super) limiter: &'a dyn RateLimiter,
}

/// 业务作用：把已验证的身份合同和主体绑定为跨制品稳定的维度，账本再叠加完整归属与策略边界。
///
/// 参数说明:
/// - `policy`：路由强制要求的认证范围。
/// - `subject`：认证通过并经宿主校验的主体标识。
///
/// 返回：无歧义编码的摘要，缺少签发方或编码失败时不能产生计量依据。
pub(super) fn principal_key(policy: &Protection, subject: &HeaderValue) -> Result<String> {
    let rule = &policy.requirement;
    let auth = rule
        .authentication
        .as_ref()
        .context("principal issuer missing")?;
    Ok(digest(&serde_json::to_vec(&(
        &rule.workspace,
        &auth.issuer,
        &auth.kind,
        &auth.audience,
        subject.as_bytes(),
    ))?))
}

/// 业务作用：对所有引用相同策略的路由核对计数口径，集群策略必须预先具备失败关闭的共享后端。
///
/// 参数说明:
/// - `catalog`：本次已物化的保护计划。
/// - `backend`：该代选定的计数后端与部署范围。
///
/// 返回：策略和口径一致才允许准备插件，缺少共享能力或不确定的窗口定义均终止候选。
pub(in crate::extensions::platform) fn validate_quotas(
    catalog: &Catalog,
    backend: &RateLimiterBackendCfg,
) -> Result<()> {
    let mut identities = BTreeMap::new();
    for route in &catalog.routes {
        let Some(policy) = &route.plan.protection else {
            continue;
        };
        let Some(quota) = &policy.requirement.quota else {
            continue;
        };
        identifier(&quota.policy)?;
        let auth = policy
            .requirement
            .authentication
            .as_ref()
            .context("principal quota needs authentication")?;
        ensure!(
            quota.key == "principal"
                && (1..=1_000_000_000).contains(&quota.limit)
                && (100..=86_400_000).contains(&quota.window_ms)
                && (1..=5000).contains(&quota.timeout_ms.unwrap_or(500)),
            "unsupported processor quota"
        );
        let contract = (
            quota.scope,
            quota.window_ms,
            quota.limit,
            &auth.issuer,
            &auth.kind,
            &auth.audience,
        );
        if let Some(known) = identities.insert((&route.workspace, &quota.policy), contract) {
            ensure!(
                known == contract,
                "inconsistent policy identity or quota window"
            );
        }
        if quota.scope == QuotaScope::Cluster {
            // 不把主限流器的故障放行、批领或按节点本地余额用作强制的共享准入。
            ensure!(
                cfg!(feature = "redis-runtime")
                    && backend.backend.trim().eq_ignore_ascii_case("redis")
                    && backend.fail_mode.trim().eq_ignore_ascii_case("closed")
                    && backend.local_preallocation.is_none()
                    && !backend.redis.namespace.is_empty()
                    && !backend.redis.url.is_empty(),
                "cluster admission requires redis-runtime and a closed Redis backend"
            );
            // Redis 重启或重新晋升后无法仅从空键判断上一次是否扣减。受理前必须有明确批准的权威。
            let authority = backend
                .admission_authority
                .as_ref()
                .context("Redis admission authority missing")?;
            ensure!(
                authority.len() == 81
                    && authority
                        .split_once(':')
                        .is_some_and(|(server, replication)| {
                            [server, replication].iter().all(|id| {
                                id.len() == 40
                                    && id.bytes().all(|byte| {
                                        byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)
                                    })
                            })
                        }),
                "invalid Redis admission authority"
            );
            ensure!(
                policy
                    .usage
                    .backend
                    .set((backend.redis.namespace.clone(), authority.clone()))
                    .is_ok(),
                "duplicate quota initialization"
            );
        }
    }
    Ok(())
}

impl Windows {
    /// 业务作用：只回收已经关闭的窗口，保留所有未到期的已用量和归属名额。
    ///
    /// 参数说明:
    /// - `now`：当前单调时间。
    ///
    /// 返回：同步释放到期条目，不因容量不足清除仍有效的状态。
    fn reclaim(&mut self, now: Instant) {
        while self.expires.first().is_some_and(|(until, _)| *until <= now) {
            if let Some((_, key)) = self.expires.pop_first() {
                self.active.remove(&key);
            }
        }
    }
}

impl ReclaimExpired for Book {
    /// 业务作用：让失活路由的已过期窗口在工作区容量紧张时也能释放。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：本次可取得状态锁时只移除过期项，不阻塞其他资源回收。
    fn reclaim_expired(&self) {
        if let Some(mut windows) = self.windows.try_lock() {
            windows.reclaim(Instant::now());
        }
    }
}

impl Book {
    /// 业务作用: 在现有账本上复核候选内各准入操作能否承接计量和熔断状态。
    ///
    /// 参数说明:
    /// - `next`：包含待发布操作的候选目录。
    ///
    /// 返回: 全部活动计量与保护状态兼容时通过，否则停止候选。
    pub(in crate::extensions::platform) fn validate_rates(&self, next: &Catalog) -> Result<()> {
        ensure!(
            next.routes.iter().all(|route| route
                .plan
                .circuit
                .as_ref()
                .is_none_or(|op| self.circuits.compatible(op))
                && route.plan.rates.iter().all(|op| op.compatible(
                    &route.plan.steps[op.position].binding,
                    &self.rates,
                    self.queues.get().map(Arc::as_ref),
                    self.concurrency.get().map(Arc::as_ref),
                ))),
            "incompatible active rate state"
        );
        Ok(())
    }

    /// 业务作用: 向本机管理目录投影熔断状态。
    /// 参数说明:
    /// - `op`：请求查询的实际路由策略。
    ///
    /// 返回: 本机保护态及持有和证据摘要。
    pub(in crate::extensions::platform) fn describe_circuit(
        &self,
        op: &super::circuit::Operation,
    ) -> serde_json::Value {
        self.circuits.describe(op)
    }

    /// 业务作用：在跨代共享的本地窗口中原子判限和扣减，不随单次建议上限创建新桶。
    ///
    /// 参数说明:
    /// - `key`：受信归属、策略和主体的不可逆标识。
    /// - `charge`：已完成全部裁决的本次请求。
    /// - `limit`：仅本次请求有效的更严格上限。
    /// - `cost`：已核验的正数消耗。
    ///
    /// 返回：额度不足返回拒绝且不扣减，缺少状态空间或期限失效返回故障。
    fn admit(
        self: &Arc<Self>,
        key: String,
        charge: &Charge<'_>,
        limit: u64,
        cost: u64,
    ) -> Result<bool> {
        let mut windows = self.windows.lock();
        let now = Instant::now();
        ensure!(now < charge.expires, "quota authority expired");
        windows.reclaim(now);
        let width = charge.quota.window_ms;
        if let Some(bucket) = windows.active.get_mut(&key) {
            // 仍在使用的旧窗口不能悄然变换时长。限额本身是每次判断的参数。
            ensure!(bucket.width == width, "incompatible active quota window");
            if bucket.used.saturating_add(cost) > limit {
                return Ok(false);
            }
            bucket.used += cost;
            return Ok(true);
        }
        if cost > limit {
            return Ok(false);
        }
        ensure!(
            windows.active.len() < MAX_ACTIVE_KEYS,
            "local quota capacity exhausted"
        );
        let capacity = if let Some(budget) = charge.budget {
            ensure!(
                budget.register_reclaimer(self.clone()),
                "quota reclaimer unavailable"
            );
            Some(
                budget
                    .acquire()
                    .map_err(|_| anyhow::anyhow!("workspace quota capacity exhausted"))?,
            )
        } else {
            None
        };
        let epoch = *self.epoch.get_or_init(|| now);
        let elapsed = now.duration_since(epoch).as_millis() as u64;
        let until = epoch + Duration::from_millis((elapsed / width + 1) * width);
        // 在同一个锁内登记过期依据和已用量，不能让未入目录的扣减在下次判定中丢失。
        windows.expires.insert((until, key.clone()));
        windows.active.insert(
            key,
            Window {
                width,
                used: cost,
                _capacity: capacity,
            },
        );
        Ok(true)
    }
}

impl Protection {
    /// 业务作用：为分批发布绑定额度策略、共享后端身份与同窗判定结果，禁止将本机计数当成共享余额。
    ///
    /// 参数说明:
    /// - `seconds`：原工作区配置冻结的观测窗。
    ///
    /// 返回：有额度策略时提供一致性摘要和近期结果。没有额度要求时为空，不输出主体或分桶键。
    #[cfg(feature = "admin-grpc")]
    pub(in crate::extensions::platform) fn quota_samples(
        &self,
        seconds: u32,
    ) -> Option<(String, super::super::observation::Samples)> {
        let quota = self.requirement.quota.as_ref()?;
        let contract =
            serde_json::to_vec(&(quota, self.usage.backend.get())).expect("quota contract");
        Some((digest(&contract), self.usage.recent.samples(seconds)))
    }

    /// 业务作用：只对已经生效的强制策略提供路由计量观测，区分没有策略与尚未使用。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：当前策略和本代计数，未配置额度时返回空值。
    pub(in crate::extensions::platform) fn quota_report(&self) -> Option<serde_json::Value> {
        self.requirement
            .quota
            .as_ref()
            .map(|quota| self.usage.describe(quota))
    }
}

impl Usage {
    /// 业务作用：按路由提供本代的逻辑请求与计量结果，不展示主体或真实分桶键。
    ///
    /// 参数说明:
    /// - `quota`：该路由已冻结的强制额度。
    ///
    /// 返回：当前节点的策略、通过与拒绝请求数、准入单位及未确认次数，不把本地观测当成共享余额。
    pub(in crate::extensions::platform) fn describe(&self, quota: &Quota) -> serde_json::Value {
        serde_json::json!({"policy":quota.policy,"scope":quota.scope,"limit":quota.limit,"window_ms":quota.window_ms,
            "accepted":self.accepted.load(Ordering::Relaxed),"units":self.units.load(Ordering::Relaxed),
            "rejected":self.rejected.load(Ordering::Relaxed),"unavailable":self.unavailable.load(Ordering::Relaxed)})
    }

    /// 业务作用：把明确超额与无法判断分开记账，仅完整准入允许进入普通请求阶段。
    ///
    /// 参数说明:
    /// - `lease`：本次请求及其计数权威。
    /// - `used`：已使用的认证、授权与定价步骤。
    /// - `charge`：本次业务请求的最小计量数据。
    ///
    /// 返回：成功只扣减一次，明确超额返回 429，账本故障或结果未知返回 503。
    pub(super) async fn charge(
        &self,
        lease: &Lease,
        used: &[bool],
        charge: Charge<'_>,
    ) -> Result<(), StatusCode> {
        let cost = charge
            .pricing
            .as_ref()
            .map_or(1, |value| u64::from(value.cost));
        let limit = charge
            .pricing
            .as_ref()
            .and_then(|value| value.tighter_limit)
            .unwrap_or(charge.quota.limit);
        #[cfg(feature = "admin-grpc")]
        let trial = self.recent.start();
        match self.decide(lease, used, &charge, limit, cost).await {
            Ok(true) => {
                #[cfg(feature = "admin-grpc")]
                trial.pass();
                self.accepted.fetch_add(1, Ordering::Relaxed);
                self.units.fetch_add(cost, Ordering::Relaxed);
                Ok(())
            }
            Ok(false) => {
                #[cfg(feature = "admin-grpc")]
                trial.deny();
                self.rejected.fetch_add(1, Ordering::Relaxed);
                Err(StatusCode::TOO_MANY_REQUESTS)
            }
            Err(_) => {
                self.unavailable.fetch_add(1, Ordering::Relaxed);
                Err(StatusCode::SERVICE_UNAVAILABLE)
            }
        }
    }

    /// 业务作用：用不可变归属和主体建立计数身份，按声明的唯一权威执行判限。
    ///
    /// 参数说明:
    /// - `lease`：跨代保留的授权及本地计数表。
    /// - `used`：本次必须持续有效的入口。
    /// - `charge`：主体、策略和业务请求关联。
    /// - `limit`：本次判断的上限。
    /// - `cost`：本次消耗单位。
    ///
    /// 返回：后端确认的允许或拒绝，任何不确定状态均无法授予业务发送资格。
    async fn decide(
        &self,
        lease: &Lease,
        used: &[bool],
        charge: &Charge<'_>,
        limit: u64,
        cost: u64,
    ) -> Result<bool> {
        let rule = &charge.policy.requirement;
        ensure!(
            (rule.workspace == PLATFORM) == charge.budget.is_none(),
            "missing quota owner"
        );
        let owner = charge
            .budget
            .map_or(PLATFORM, |budget| budget.remote_scope().0);
        let identity = digest(&serde_json::to_vec(&(
            owner,
            &charge.quota.policy,
            charge.principal,
        ))?);
        {
            // 在写入前核对所有依赖。同步本机扣减与撤权共用提交门，网络等待期间不持有发布锁。
            let _gate = lease.validate(used)?;
            ensure!(
                Instant::now() < charge.expires,
                "principal expired before admission"
            );
            if charge.quota.scope == QuotaScope::Local {
                return lease.book.admit(identity, charge, limit, cost);
            }
        }
        #[cfg(feature = "redis-runtime")]
        {
            let client = charge
                .limiter
                .redis_client()
                .context("missing Redis client")?;
            let (namespace, authority) = self.backend.get().context("missing quota backend")?;
            ensure!(
                namespace == &client.config().namespace,
                "quota namespace drift"
            );
            let ledger = crate::runtime::traffic_limit::redis::Ledger::new(
                client,
                "naway.processor.admission",
                &identity,
                charge.budget,
            );
            let deadline = charge.expires.min(
                Instant::now() + Duration::from_millis(charge.quota.timeout_ms.unwrap_or(500)),
            );
            ledger
                .admit_principal(
                    charge.request_id,
                    charge.quota.window_ms,
                    limit,
                    cost,
                    deadline,
                    authority,
                )
                .await
        }
        #[cfg(not(feature = "redis-runtime"))]
        {
            let _ = (charge.request_id, charge.limiter);
            anyhow::bail!("cluster quota unavailable");
        }
    }
}
