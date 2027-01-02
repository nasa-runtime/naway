//! 配置持有执行计划，当前代持有接流资格。只有已进入计划的请求能在普通换代后继续使用资源。

#[cfg(feature = "admin-grpc")]
use super::revocation::clock::{Clock, Epoch};
use super::revocation::Access;
#[cfg(any(
    feature = "lua-scripts",
    all(unix, feature = "wasm-plugins"),
    feature = "plugin-processor"
))]
use super::revocation::Channels;
use super::supervision::Fault;
use super::{Bound, Catalog, Plan};
use anyhow::{ensure, Context, Result};
use parking_lot::RwLock;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Weak};

#[cfg(feature = "lua-scripts")]
mod retirement;

type Key = (String, String);

#[cfg(any(
    feature = "lua-scripts",
    all(unix, feature = "wasm-plugins"),
    feature = "plugin-processor"
))]
pub(super) enum Executor {
    #[cfg(feature = "admin-grpc")]
    Waiting,
    #[cfg(any(feature = "lua-scripts", all(unix, feature = "wasm-plugins")))]
    Worker(super::worker::Pool),
    #[cfg(feature = "plugin-processor")]
    Processor(super::processor::Client),
    #[cfg(feature = "plugin-processor")]
    Builtin,
}

#[derive(Default)]
pub(super) struct Generation {
    #[cfg(feature = "plugin-processor")]
    retired: std::sync::atomic::AtomicBool,
    registry: RwLock<Registry>,
}

#[derive(Default)]
struct Registry {
    #[cfg(feature = "admin-grpc")]
    clock: Option<Arc<Clock>>,
    #[cfg(feature = "admin-grpc")]
    waiting: bool,
    #[cfg(feature = "plugin-processor")]
    book: Arc<super::processor::Book>,
    closed: bool,
    revoked: BTreeSet<Key>,
    active: Vec<Arc<Slot>>,
    draining: Vec<Weak<Slot>>,
    #[cfg(feature = "lua-scripts")]
    retirement: Option<Arc<retirement::Counter>>,
    commit: Arc<RwLock<()>>,
}

/// 每个获准实例有独立通道，多个绑定按授予的工作区和授权 ID 共享容量及撤权信号。
pub(super) struct Slot {
    grant: Key,
    routes: Vec<Origin>,
    binding: String,
    installation: String,
    plugin: String,
    artifact: String,
    limit: usize,
    authority: Arc<Authority>,
    access: Arc<Access>,
    #[cfg(any(
        feature = "lua-scripts",
        all(unix, feature = "wasm-plugins"),
        feature = "plugin-processor"
    ))]
    pub(super) channels: Arc<Channels>,
    #[cfg(all(feature = "plugin-processor", feature = "admin-grpc"))]
    builtin: std::sync::atomic::AtomicBool,
}

struct Origin {
    proxy: String,
    route: String,
    plan_digest: String,
    reservations: Arc<AtomicUsize>,
}

struct Authority {
    suspended: AtomicUsize,
    suspension_limit: AtomicUsize,
    used: AtomicUsize,
    limit: AtomicUsize,
}

pub(super) struct Permit<'a>(&'a AtomicUsize);

#[cfg(any(
    feature = "lua-scripts",
    all(unix, feature = "wasm-plugins"),
    feature = "plugin-processor"
))]
impl Slot {
    /// 业务作用：让首次装载和取得集群许可后的延迟装载共用同一组通道与容量。
    ///
    /// 参数说明:
    /// - `executor`：已完成准备的执行器，或尚无运行权限的空槽。
    ///
    /// 返回：同一槽仅可交付一次实际执行器，空槽不启动进程或外呼。
    fn install(&self, executor: Executor) -> Result<()> {
        match executor {
            #[cfg(feature = "admin-grpc")]
            Executor::Waiting => {}
            #[cfg(any(feature = "lua-scripts", all(unix, feature = "wasm-plugins")))]
            Executor::Worker(pool) => {
                ensure!(
                    self.channels.worker.load().is_none(),
                    "duplicate plugin worker"
                );
                self.channels.worker.store(Some(Arc::new(pool)));
            }
            #[cfg(feature = "plugin-processor")]
            Executor::Builtin => {
                #[cfg(feature = "admin-grpc")]
                self.builtin.store(true, Ordering::Release);
            }
            #[cfg(feature = "plugin-processor")]
            Executor::Processor(client) => {
                ensure!(
                    self.channels.processor.load().is_none(),
                    "duplicate plugin channel"
                );
                self.channels.processor.store(Some(Arc::new(client)));
            }
        }
        Ok(())
    }
}

#[cfg(feature = "admin-grpc")]
#[derive(Eq, PartialEq, serde::Serialize)]
pub(super) struct PoolMark {
    created: u64,
    retired: u64,
    pub(super) ready: bool,
}

#[cfg(feature = "admin-grpc")]
impl Slot {
    /// 业务作用：在持有执行槽位时查询实际运行句柄，区分正常并发和不可用依赖。
    /// 参数说明: 无。
    /// 返回：进程池的生命周期序号与可用标记，缺失或已撤权的句柄一律不可用。
    fn mark(&self) -> PoolMark {
        let unavailable = PoolMark {
            created: 0,
            retired: 0,
            ready: false,
        };
        // 撤权先关闭接流，异步销毁前仍能看到句柄，不能凭句柄把接流状态改回可用。
        if self.access.blocked() {
            return unavailable;
        }
        #[cfg(feature = "plugin-processor")]
        if self.builtin.load(Ordering::Acquire) {
            return PoolMark {
                created: 1,
                retired: 0,
                ready: true,
            };
        }
        #[cfg(any(feature = "lua-scripts", all(unix, feature = "wasm-plugins")))]
        if let Some(worker) = self.channels.worker.load_full() {
            let (created, ready) = worker.evidence();
            return PoolMark {
                created,
                retired: 0,
                ready,
            };
        }
        #[cfg(feature = "plugin-processor")]
        if let Some(client) = self.channels.processor.load_full() {
            return match client.as_ref() {
                // 这里只证明已完成协商并持有客户端，远端即时健康由调用结果单独表达。
                super::processor::Client::Remote(_) => PoolMark {
                    created: 1,
                    retired: 0,
                    ready: true,
                },
                #[cfg(feature = "native-plugins")]
                super::processor::Client::Native(pool) => {
                    let (created, retired, ready) = pool.evidence();
                    PoolMark {
                        created,
                        retired,
                        ready,
                    }
                }
            };
        }
        unavailable
    }
}

/// 仅持有当前请求可能用到的工作进程，空闲连接即便仍保存旧监听快照也不占用这些进程。
pub(super) struct Lease {
    pub(super) plan: Arc<Plan>,
    #[cfg(feature = "plugin-processor")]
    pub(super) book: Arc<super::processor::Book>,
    pub(super) slots: Vec<Option<Granted>>,
    commit: Arc<RwLock<()>>,
    #[cfg(feature = "lua-scripts")]
    retirement: Option<Arc<retirement::Counter>>,
}

#[cfg(feature = "lua-scripts")]
pub(super) struct NoticeLease {
    pub(super) granted: Granted,
    commit: Arc<RwLock<()>>,
}

#[cfg(feature = "lua-scripts")]
impl NoticeLease {
    /// 业务作用: 读写通知视图时复验原版本的观察权限，退役期间也不跨越撤权。
    /// 参数说明: 无。
    /// 返回: 观察权仍有效时持有同步读门。失权后停止投递或丢弃回包。
    pub(super) fn validate(&self) -> Result<parking_lot::RwLockReadGuard<'_, ()>> {
        let guard = self.commit.read();
        ensure!(self.granted.valid(), "plugin notice grant revoked");
        Ok(guard)
    }
}

#[cfg(feature = "lua-scripts")]
impl Registry {
    /// 业务作用: 从持有的代登记表锁内冻结观察入口，不计入它观测的业务排空占用。
    ///
    /// 参数说明:
    /// - `bound`：对应绑定已签名且批准的入口。
    ///
    /// 返回: 本代连续权限与准备资源可用时提供观察许可。
    fn notice(&self, bound: &Bound) -> Option<NoticeLease> {
        if bound.blocked() {
            return None;
        }
        let slot = self.active.get(*bound.slot.get()?)?.clone();
        #[cfg(feature = "admin-grpc")]
        let epoch = self
            .clock
            .as_ref()
            .map(|clock| clock.business())
            .transpose()
            .ok()?;
        let granted = Granted {
            slot,
            #[cfg(feature = "admin-grpc")]
            epoch,
        };
        Some(NoticeLease {
            granted,
            commit: self.commit.clone(),
        })
    }
}

#[derive(Clone)]
pub(super) struct Granted {
    slot: Arc<Slot>,
    #[cfg(feature = "admin-grpc")]
    epoch: Option<Arc<Epoch>>,
}

impl std::ops::Deref for Granted {
    type Target = Slot;

    /// 业务作用：持有原执行槽直至请求结束，普通换代不能替换请求已绑定的通道。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：仅供本次调用访问的同代执行槽。
    fn deref(&self) -> &Self::Target {
        &self.slot
    }
}

impl Generation {
    /// 业务作用: 允许后台建议限制新增流量的时间最多延续到当前代退役。
    ///
    /// 参数说明: 无。
    ///
    /// 返回: 同一代仍在接流时为真。
    #[cfg(feature = "plugin-processor")]
    pub(super) fn accepts_advice(&self) -> bool {
        !self.retired.load(Ordering::Acquire)
    }

    #[cfg(feature = "plugin-processor")]
    /// 业务作用: 用活动代账本检查候选可否承接当前速率状态。
    ///
    /// 参数说明:
    /// - `next`：待发布的插件目录及其状态合同。
    ///
    /// 返回: 兼容时通过。候选与仍存活状态不兼容时拒绝。
    pub(super) fn validate_rates(&self, next: &Catalog) -> Result<()> {
        let book = self.registry.read().book.clone();
        book.validate_rates(next)
    }

    #[cfg(feature = "plugin-processor")]
    /// 业务作用: 从同代关联的本机权威读取熔断保护概况。
    /// 参数说明:
    /// - `op`：路由中已启用的熔断策略。
    ///
    /// 返回: 当前状态和待核对的证据摘要。
    pub(super) fn describe_circuit(
        &self,
        op: &super::processor::circuit::Operation,
    ) -> serde_json::Value {
        self.registry.read().book.describe_circuit(op)
    }

    /// 业务作用：确认当前代仍需初次准备，旧代与失权节点不再派发预热任务。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：等待中的当前代只有取得新鲜租约后才能开始准备。
    #[cfg(all(
        feature = "admin-grpc",
        any(
            feature = "lua-scripts",
            all(unix, feature = "wasm-plugins"),
            feature = "plugin-processor"
        )
    ))]
    pub(super) fn pending(&self) -> Option<Arc<Epoch>> {
        let state = self.registry.read();
        if !state.waiting || state.closed {
            return None;
        }
        state.clock.as_ref()?.ticket().ok()
    }

    /// 业务作用：在同一连续租期内确认整代准备，禁止迟到的预热结果替代新代。
    ///
    /// 参数说明:
    /// - `epoch`：启动本轮准备时取得的许可。
    ///
    /// 返回：所有未撤权槽均有就绪执行器时允许后续发布确认，业务入口仍受首次发布门限制。
    #[cfg(all(
        feature = "admin-grpc",
        any(
            feature = "lua-scripts",
            all(unix, feature = "wasm-plugins"),
            feature = "plugin-processor"
        )
    ))]
    pub(super) fn activate(&self, epoch: &Epoch) -> Result<()> {
        let mut state = self.registry.write();
        let commit = state.commit.clone();
        let _gate = commit.read();
        // 准备时可能经历了换代、撤权或断线，最后一次检查和整代就绪必须不可分割。
        ensure!(
            state.waiting
                && !state.closed
                && epoch.valid()
                && state
                    .active
                    .iter()
                    .all(|slot| slot.access.blocked() || slot.mark().ready),
            "plugin deferred preparation incomplete"
        );
        state.waiting = false;
        Ok(())
    }

    /// 业务作用：释放未能在同一许可内交付的整组执行器，后续重试不叠加占用。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：保持待准备状态；进程清理在准入锁之外完成。
    #[cfg(all(
        feature = "admin-grpc",
        any(
            feature = "lua-scripts",
            all(unix, feature = "wasm-plugins"),
            feature = "plugin-processor"
        )
    ))]
    pub(super) fn discard_pending(&self) {
        let slots = {
            let state = self.registry.read();
            if !state.waiting {
                return;
            }
            state.active.clone()
        };
        for slot in slots {
            #[cfg(any(feature = "lua-scripts", all(unix, feature = "wasm-plugins")))]
            slot.channels.worker.store(None);
            #[cfg(feature = "plugin-processor")]
            slot.channels.processor.store(None);
            #[cfg(feature = "plugin-processor")]
            slot.builtin.store(false, Ordering::Release);
        }
    }

    /// 业务作用：为单个工作区收集仍有请求持有的旧代租约，保留旧计划而不套用新路由归属。
    ///
    /// 参数说明:
    /// - `workspace`：本次签发的工作区。
    /// - `owner`：项目委托时必须匹配的完整原所有者，平台读取为空。
    /// - `remaining`：当前代引用已占用部分之外的明细行预算。
    ///
    /// 返回：精确的排空引用。过量时拒绝整个目录，避免将未列出的旧代视作已释放。
    #[cfg(feature = "admin-grpc")]
    pub(super) fn plugin_draining(
        &self,
        workspace: &str,
        owner: Option<&crate::control::ownership::Owner>,
        mut remaining: usize,
    ) -> Result<Vec<super::fleet::details::Draining>> {
        use super::fleet::details::{Draining, Held};
        let mut items = Vec::new();
        let state = self.registry.read();
        ensure!(!state.closed, "plugin generation retired");
        for slot in state.draining.iter().filter_map(Weak::upgrade) {
            // 工作区同名但已换租户或环境时，不能把原所有者的排空记录交付给新成员。
            if slot.grant.0 != workspace
                || owner.is_some_and(|id| Some(id) != slot.access.owner.as_ref())
            {
                continue;
            }
            let mut routes = Vec::new();
            for link in &slot.routes {
                let reservations = link.reservations.load(Ordering::Acquire) as u64;
                if reservations == 0 {
                    continue;
                }
                remaining = remaining
                    .checked_sub(1)
                    .context("plugin draining capacity")?;
                routes.push(Held {
                    proxy: link.proxy.clone(),
                    route: link.route.clone(),
                    plan_digest: link.plan_digest.clone(),
                    reservations,
                });
            }
            if !routes.is_empty() {
                items.push(Draining {
                    workspace: workspace.into(),
                    installation: slot.installation.clone(),
                    binding: slot.binding.clone(),
                    plugin: slot.plugin.clone(),
                    artifact: slot.artifact.clone(),
                    revoked: slot.access.blocked(),
                    routes,
                });
            }
        }
        Ok(items)
    }

    /// 业务作用：把执行槽位与仍有请求持有的旧代路由固定在同一次代际观察中。
    /// 参数说明: 无。
    /// 返回：当前池标记、排空槽位数与旧代引用摘要，已让出接流权的代际没有观察资格。
    #[cfg(feature = "admin-grpc")]
    pub(super) fn evidence(&self) -> Option<(Vec<PoolMark>, u32, [u8; 32])> {
        use sha2::{Digest, Sha256};
        let state = self.registry.read();
        // 旧代仍可能有请求在运行，只有当前接流代可以代表节点上报。
        if state.closed
            || state.waiting
            || state
                .clock
                .as_ref()
                .is_some_and(|clock| clock.business().is_err())
        {
            return None;
        }
        let pools = state.active.iter().map(|slot| slot.mark()).collect();
        let mut draining = 0_u32;
        let mut digest = Sha256::new();
        for slot in state.draining.iter().filter_map(Weak::upgrade) {
            let mut held = false;
            for origin in &slot.routes {
                if origin.reservations.load(Ordering::Acquire) > 0 {
                    held = true;
                    // 只在旧路由最后一个租约离开时改变清单，实时的持有数量随明细另行采样。
                    let key = (
                        &slot.grant,
                        &slot.binding,
                        &slot.artifact,
                        &origin.proxy,
                        &origin.route,
                        &origin.plan_digest,
                        slot.access.blocked(),
                    );
                    digest.update(serde_json::to_vec(&key).ok()?);
                }
            }
            draining = draining.checked_add(u32::from(held))?;
        }
        Some((pools, draining, digest.finalize().into()))
    }

    /// 业务作用：按真实授权组读取本代共享调用容量，多条路由不得将共享余量各自计为独享资源。
    ///
    /// 参数说明:
    /// - `bound`：本代计划已经链接的入口。
    ///
    /// 返回：当前占用和实际并发上限，槽位缺席或本代已经封闭时返回空。
    #[cfg(feature = "admin-grpc")]
    pub(super) fn capacity(&self, bound: &Bound) -> Option<(usize, usize)> {
        let state = self.registry.read();
        if state.closed {
            return None;
        }
        let authority = &state.active.get(*bound.slot.get()?)?.authority;
        Some((
            authority.used.load(Ordering::Acquire),
            authority.limit.load(Ordering::Acquire),
        ))
    }

    #[cfg(feature = "plugin-processor")]
    pub(super) fn header_budgets(&self, bound: &Bound) -> Option<(usize, usize)> {
        let state = self.registry.read();
        let slot = state.active.get(*bound.slot.get()?)?;
        match slot.channels.processor.load_full().as_deref()? {
            super::processor::Client::Remote(remote) => Some(remote.budgets()),
            #[cfg(feature = "native-plugins")]
            super::processor::Client::Native(_) => None,
        }
    }

    /// 业务作用：展示当前执行槽的授权占用与执行器健康，不读取工作进程环境或业务数据。
    ///
    /// 参数说明:
    /// - `bound`：同代的已验证绑定声明。
    ///
    /// 返回：存在可分配资源时给出本地观察值，已撤权、未准备或已排空时返回空值。
    pub(super) fn describe(&self, bound: &Bound) -> Option<serde_json::Value> {
        let state = self.registry.read();
        let slot = state.active.get(*bound.slot.get()?)?;
        #[cfg(any(feature = "lua-scripts", all(unix, feature = "wasm-plugins")))]
        let pool = slot.channels.worker.load_full().map(|pool| pool.describe());
        #[cfg(not(any(feature = "lua-scripts", all(unix, feature = "wasm-plugins"))))]
        let pool = Option::<serde_json::Value>::None;
        #[cfg(feature = "plugin-processor")]
        let (remote, native) = match slot.channels.processor.load_full().as_deref() {
            Some(super::processor::Client::Remote(remote)) => {
                (Some(remote.describe()), None::<serde_json::Value>)
            }
            #[cfg(feature = "native-plugins")]
            Some(super::processor::Client::Native(pool)) => (None, Some(pool.describe())),
            None => (None, None),
        };
        #[cfg(not(feature = "plugin-processor"))]
        let (remote, native) = (None::<serde_json::Value>, None::<serde_json::Value>);
        Some(serde_json::json!({
            "suspended":slot.authority.suspended.load(Ordering::Acquire),
            "suspension_limit":slot.authority.suspension_limit.load(Ordering::Acquire),
            "in_flight":slot.authority.used.load(Ordering::Acquire),
            "limit":slot.authority.limit.load(Ordering::Acquire),
            "pool":pool,
            "remote":remote,
            "native":native,
        }))
    }
    /// 业务作用：独立保存撤权集合，未挂载的旧授权也必须传递到仍在排空的代。
    ///
    /// 参数说明:
    /// - `revoked`：本次候选已经验证存在的工作区和授权 ID。
    /// - `control`：当前权威与所有执行代共用的提交门和可选集群租约。
    ///
    /// 返回：只改变未发布候选，不会在预检时影响活动请求。
    pub(super) fn revocations(
        &self,
        revoked: &BTreeSet<Key>,
        control: &super::revocation::Control,
    ) {
        let mut state = self.registry.write();
        state.revoked.clone_from(revoked);
        state.commit = control.commit.clone();
        #[cfg(feature = "admin-grpc")]
        {
            state.clock = control
                .replica
                .as_ref()
                .map(|replica| replica.clock.clone());
        }
    }

    /// 业务作用：隔离只供审阅的候选代，所有路由都不能从未准备的目录获取业务租约。
    /// 参数说明: 无。
    /// 返回：关闭本代请求入口，活动计划及其在途请求不受影响。
    pub(super) fn restrict_to_review(&self) {
        // 静态计划没有授权本机运行任何执行器，不能因当前请求未匹配到步骤就放行。
        self.registry.write().closed = true;
    }

    /// 业务作用：将已预热的执行器登记为当前候选中的唯一资源槽。
    ///
    /// 参数说明:
    /// - `bound`：已校验且未撤权的绑定。
    /// - `executor`：该绑定已通过准备检查的本地池或远端通道。
    ///
    /// 返回：计划取得稳定下标，重复登记或已停止接流时拒绝。
    #[cfg(any(
        feature = "lua-scripts",
        all(unix, feature = "wasm-plugins"),
        feature = "plugin-processor"
    ))]
    pub(super) fn register(&self, bound: &Bound, executor: Executor) -> Result<()> {
        let mut state = self.registry.write();
        ensure!(
            !state.closed && !bound.blocked(),
            "plugin generation closed"
        );
        #[cfg(feature = "admin-grpc")]
        if let Some(index) = bound.slot.get() {
            let _gate = state.commit.read();
            // 预留槽只在首次授权后的准备期接受通道，失权或撤权后到达的结果必须丢弃。
            ensure!(
                state.waiting
                    && !bound.blocked()
                    && state
                        .clock
                        .as_ref()
                        .is_some_and(|clock| clock.ticket().is_ok()),
                "plugin deferred preparation closed"
            );
            let slot = state
                .active
                .get(*index)
                .context("missing plugin reservation")?;
            ensure!(
                Arc::ptr_eq(&slot.access, &bound.access),
                "plugin preparation identity differs"
            );
            return slot.install(executor);
        }
        #[cfg(feature = "admin-grpc")]
        if matches!(executor, Executor::Waiting) {
            state.waiting = true;
        }
        let key = (bound.grant.workspace.clone(), bound.grant.id.clone());
        let limit = bound.grant.limits.max_in_flight;
        let authority = state
            .active
            .iter()
            .find(|slot| slot.grant == key)
            .map(|slot| slot.authority.clone())
            .unwrap_or_else(|| {
                Arc::new(Authority {
                    suspended: AtomicUsize::new(0),
                    suspension_limit: AtomicUsize::new(
                        bound
                            .grant
                            .principal
                            .as_ref()
                            .and_then(|g| g.lookup.as_ref()?.resume.as_ref())
                            .map_or(0, |g| g.max_suspended),
                    ),
                    used: AtomicUsize::new(0),
                    limit: AtomicUsize::new(limit),
                })
            });
        ensure!(
            bound.slot.set(state.active.len()).is_ok(),
            "duplicate plugin slot"
        );
        let slot = Slot {
            grant: key,
            routes: Vec::new(),
            installation: bound.binding.installation.clone(),
            plugin: bound.plugin.clone(),
            binding: bound.binding.id.clone(),
            artifact: bound.artifact.clone(),
            limit,
            authority,
            access: bound.access.clone(),
            channels: Arc::default(),
            #[cfg(all(feature = "plugin-processor", feature = "admin-grpc"))]
            builtin: false.into(),
        };
        slot.install(executor)?;
        // 预热完成后复验独立阻断信号，失权时不能把迟到的执行器装入候选。
        slot.access.attach(&slot.channels)?;
        state.active.push(Arc::new(slot));
        Ok(())
    }

    /// 业务作用：把同一资源上的不同路由关联到各自的占用计数，旧代无需长期持有整份快照。
    ///
    /// 参数说明:
    /// - `catalog`：已完成执行器准备且尚未开放接流的候选目录。
    ///
    /// 返回：每个有效步骤绑定到唯一资源槽；已经对外签发租约或缺少资源时拒绝候选。
    pub(super) fn link(&self, catalog: &Catalog) -> Result<()> {
        let mut state = self.registry.write();
        for record in &catalog.routes {
            for step in &record.plan.steps {
                if step.binding.blocked() {
                    continue;
                }
                let slot = step
                    .binding
                    .slot
                    .get()
                    .and_then(|index| state.active.get_mut(*index))
                    .and_then(Arc::get_mut)
                    .context("plugin slot not exclusively prepared")?;
                slot.routes.push(Origin {
                    proxy: record.proxy.clone(),
                    route: record.route.clone(),
                    plan_digest: record.plan.digest.clone(),
                    reservations: step.reservations.clone(),
                });
            }
        }
        Ok(())
    }

    /// 业务作用：只为活动代内已开始的请求冻结运行时，拒绝从被移除的旧监听重新取得调用资格。
    ///
    /// 参数说明:
    /// - `plan`：本请求命中路由的同代程序。
    /// - `method`：本请求的方法，未命中的入口不应占住其他资源。
    ///
    /// 返回：按计划位置排列的独占请求视图，换代已经封闭或槽位不完整时整组拒绝。
    pub(super) fn acquire(&self, plan: &Arc<Plan>, method: &http::Method) -> Result<Lease> {
        self.acquire_for(plan, method, None)
    }

    /// 业务作用: 为终态观察单独冻结入口，观察权失效不阻断业务链。
    ///
    /// 参数说明:
    /// - `plan`：已命中的路由计划。
    /// - `method`：本次请求的可信方法。
    ///
    /// 返回: 只含本次终态观察可用槽位的租约。
    pub(super) fn acquire_complete(
        &self,
        plan: &Arc<Plan>,
        method: &http::Method,
    ) -> Result<Lease> {
        self.acquire_for(plan, method, Some("complete"))
    }

    /// 业务作用: 为逐次结果分配独立的观察资格，避免结果入口撤权时停止业务路由。
    ///
    /// 参数说明:
    /// - `plan`：已命中的路由执行计划。
    /// - `method`：本次请求的可信方法。
    ///
    /// 返回: 只持有本路由逐次结果的可用槽位。
    #[cfg(feature = "plugin-processor")]
    pub(super) fn acquire_results(&self, plan: &Arc<Plan>, method: &http::Method) -> Result<Lease> {
        self.acquire_for(plan, method, Some("attempt_result"))
    }

    /// 业务作用: 将宿主错误的映射许可与业务处理许可隔开，映射故障无需撤销原错误响应。
    ///
    /// 参数说明:
    /// - `plan`：已命中的路由执行计划。
    /// - `method`：本请求的可信方法。
    ///
    /// 返回: 仅含错误映射入口的请求快照。
    pub(super) fn acquire_error(&self, plan: &Arc<Plan>, method: &http::Method) -> Result<Lease> {
        self.acquire_for(plan, method, Some("on_error"))
    }

    /// 业务作用: 为已公布的版本冻结只读通知权限，不使用任何客户端请求身份。
    ///
    /// 参数说明:
    /// - `bound`：发布时已装配且通过授权的绑定。
    ///
    /// 返回: 已开放的版本才可以取得通知许可。
    #[cfg(feature = "lua-scripts")]
    pub(super) fn activation_notice(&self, bound: &Bound) -> Option<NoticeLease> {
        let state = self.registry.read();
        if state.closed {
            return None;
        }
        state.notice(bound)
    }

    /// 业务作用: 只在配置了退役入口的代维护实际业务占用数量。
    /// 参数说明: 无。
    /// 返回: 发布前登记独立的排空计数，不为常规路由增加计数路径。
    #[cfg(feature = "lua-scripts")]
    pub(super) fn observe_retirement(&self) {
        self.registry.write().retirement = Some(Arc::default());
    }

    /// 业务作用: 按调用所处的生命周期冻结槽位，并让发布及撤权与租约签发互斥。
    ///
    /// 参数说明:
    /// - `plan`：已命中的路由计划。
    /// - `method`：本次请求的可信方法。
    /// - `observer`：指定独立的只读观察阶段，为空时冻结参与请求处理的槽位。
    ///
    /// 返回: 位置固定的可用槽位；必需请求入口失权时整组拒绝。
    pub(super) fn acquire_for(
        &self,
        plan: &Arc<Plan>,
        method: &http::Method,
        observer: Option<&str>,
    ) -> Result<Lease> {
        self.acquire_selected(plan, method, None, observer)
    }

    /// 路径只在签发时读取，跳过的原始位置留下空槽，后继属性和跟踪仍引用同一序号。
    pub(super) fn acquire_selected(
        &self,
        plan: &Arc<Plan>,
        method: &http::Method,
        path: Option<&str>,
        observer: Option<&str>,
    ) -> Result<Lease> {
        use super::Selection;
        let state = self.registry.read();
        ensure!(!state.closed, "plugin generation retired");
        // 获取和登记请求占用必须与撤权互斥，避免回收已确认后又出现新租约。
        let _barrier = state.commit.read();
        let mut slots = Vec::with_capacity(plan.steps.len());
        for step in &plan.steps {
            let bound = &step.binding;
            let phase = bound.binding.phase.as_str();
            let selected = observer.map_or_else(
                || {
                    !matches!(
                        phase,
                        "prepare"
                            | "activate"
                            | "drain"
                            | "dispose"
                            | "complete"
                            | "attempt_result"
                            | "pressure_policy"
                            | "grpc_end"
                            | "stream_end"
                            | "stream_close"
                            | "connection_close"
                            | "udp_session_close"
                            | "ws_close"
                            | "on_error"
                    )
                },
                |wanted| {
                    phase == wanted
                        || wanted == "complete" && matches!(phase, "grpc_end" | "stream_end")
                },
            );
            // 观察权单独撤销。受保护业务的必要权限不受只读槽位状态影响。
            // 重试、降级和回填各自持有操作权。已获准的原请求与已发布的新鲜表示仍按原许可交付。
            if !selected
                || (observer.is_some()
                    || matches!(
                        phase,
                        "retry_decide" | "fallback_select" | "cache_miss_admit"
                    ))
                    && bound.blocked()
            {
                slots.push(None);
                continue;
            }
            match bound.select(method.as_str(), path, None) {
                Selection::Matched | Selection::NeedsStatus => {}
                Selection::NeedsPath => anyhow::bail!("validated request path missing"),
                _ => {
                    slots.push(None);
                    continue;
                }
            }
            // 即使授权只用于响应头，也不能先联系上游再发现该请求路径已被紧急封闭。
            if bound.blocked() {
                step.metrics.denied.fetch_add(1, Ordering::Relaxed);
                anyhow::bail!("plugin grant revoked");
            }
            // 离线只关闭实际命中插件的方法，静态路由和不涉及该插件的请求仍能处理。
            #[cfg(feature = "admin-grpc")]
            ensure!(!state.waiting, "plugin preparation pending");
            let index = *bound.slot.get().context("missing plugin slot")?;
            slots.push(Some(Granted {
                #[cfg(feature = "admin-grpc")]
                epoch: state
                    .clock
                    .as_ref()
                    .map(|clock| clock.business())
                    .transpose()?,
                slot: state
                    .active
                    .get(index)
                    .context("inactive plugin slot")?
                    .clone(),
            }));
        }
        // 全部资源都能取得后才计入排空凭据，避免部分失败留下无人释放的占用。
        for (slot, step) in slots.iter().zip(&plan.steps) {
            if slot.is_some() {
                step.binding.access.held.fetch_add(1, Ordering::AcqRel);
                step.reservations.fetch_add(1, Ordering::AcqRel);
            }
        }
        #[cfg(feature = "lua-scripts")]
        let retirement = state
            .retirement
            .as_ref()
            .filter(|_| slots.iter().any(Option::is_some))
            .cloned();
        #[cfg(feature = "lua-scripts")]
        if let Some(counter) = &retirement {
            // 在签发读门内登记现有请求，旧代封闭后不会出现销毁看不到的新占用。
            counter.enter();
        }
        Ok(Lease {
            plan: plan.clone(),
            #[cfg(feature = "plugin-processor")]
            book: state.book.clone(),
            slots,
            commit: state.commit.clone(),
            #[cfg(feature = "lua-scripts")]
            retirement,
        })
    }

    /// 业务作用：按还被真实请求占用的旧代槽位回显排空状态，不用配置快照引用数推断流量。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：仍持有资源的旧绑定及撤权事实；弱引用不会阻止回收。
    pub(super) fn draining(&self) -> Vec<serde_json::Value> {
        self.registry
            .read()
            .draining
            .iter()
            .filter_map(Weak::upgrade)
            .filter_map(|slot| {
                let routes = slot
                    .routes
                    .iter()
                    .filter_map(|origin| {
                        let held = origin.reservations.load(Ordering::Acquire);
                        (held > 0).then(|| {
                            serde_json::json!({
                                "proxy":origin.proxy,"route":origin.route,
                                "plan_digest":origin.plan_digest,"reservations":held,
                            })
                        })
                    })
                    .collect::<Vec<_>>();
                // 后台回收任务也可能短暂持有旧池，只有实际租约才能作为在途证据。
                (!routes.is_empty()).then(|| serde_json::json!({
                    "owner":slot.access.owner,"workspace":slot.grant.0,"grant":slot.grant.1,"binding":slot.binding,
                    "installation":slot.installation,"artifact":slot.artifact,"plugin":slot.plugin,
                    "revoked":slot.access.blocked(),
                    "routes":routes,
                }))
            })
            .collect()
    }
}

impl Drop for Lease {
    /// 业务作用：在请求及其最后一个发送守卫释放后撤下排空占用，取消和提前失败走同一路径。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：只归还实际取得的步骤计数，不影响其它路由的共享执行器。
    fn drop(&mut self) {
        for (slot, step) in self.slots.iter().zip(&self.plan.steps) {
            if slot.is_some() {
                step.reservations.fetch_sub(1, Ordering::AcqRel);
                step.binding.access.held.fetch_sub(1, Ordering::AcqRel);
            }
        }
        #[cfg(feature = "lua-scripts")]
        if let Some(counter) = self.retirement.take() {
            // 先归还实际执行器，再通知最后一项业务租约已经退出。
            self.slots.clear();
            counter.leave();
        }
    }
}

impl Lease {
    #[cfg(feature = "plugin-processor")]
    /// 业务作用: 确认当前发送源于同一不可变计划且所有计量步骤均已执行。
    ///
    /// 参数说明:
    /// - `plan`：真实业务路由当前要求的计划。
    /// - `used`：本次请求经过的步骤集合。
    ///
    /// 返回: 计划一致且没有缺失速率步骤时返回真。
    pub(super) fn covers_rates(&self, plan: &Arc<Plan>, used: &[bool]) -> bool {
        Arc::ptr_eq(&self.plan, plan)
            && plan
                .rates
                .iter()
                .all(|op| used.get(op.position) == Some(&true))
            && plan.circuit.as_ref().is_none_or(|op| {
                used.get(op.acquire) == Some(&true) && used.get(op.record) == Some(&true)
            })
    }

    #[cfg(feature = "plugin-processor")]
    /// 业务作用: 复核当前发送携带本路由的原写入资格。
    ///
    /// 参数说明:
    /// - `plan`：实际代理目标所属计划。
    /// - `used`：原身份及本次防重步骤经过的授权集合。
    ///
    /// 返回: 计划指针与操作授权一致时为真。
    pub(super) fn covers_claim(&self, plan: &Arc<Plan>, used: &[bool]) -> bool {
        Arc::ptr_eq(&self.plan, plan)
            && plan
                .claim
                .as_ref()
                .is_some_and(|operation| used.get(operation.position) == Some(&true))
    }

    #[cfg(feature = "plugin-processor")]
    /// 业务作用: 允许仍获授权的原持有者在代际排空时结算既有上游请求。
    /// 参数说明:
    /// - `position`：原许可所指定的结算入口位置。
    ///
    /// 返回: 原结算许可未撤销时持有同步门；失权仅能保留事实并释放宿主资源。
    pub(super) fn validate_circuit_record(
        &self,
        position: usize,
    ) -> Result<parking_lot::RwLockReadGuard<'_, ()>> {
        let guard = self.commit.read();
        ensure!(
            self.plan
                .circuit
                .as_ref()
                .is_some_and(|op| op.record == position)
                && self
                    .slots
                    .get(position)
                    .and_then(Option::as_ref)
                    .is_some_and(|slot| slot.valid()),
            "circuit settlement grant unavailable"
        );
        Ok(guard)
    }

    /// 业务作用：逐次移交时复验全部可能使用的响应授权，状态只按最终响应确定。
    ///
    /// 参数说明:
    /// - `used`：本逻辑请求已使用的步骤掩码。
    ///
    /// 返回：合并已用步骤与潜在响应步骤的完整提交许可掩码。
    #[cfg(any(
        feature = "lua-scripts",
        all(unix, feature = "wasm-plugins"),
        feature = "plugin-processor"
    ))]
    pub(super) fn send_permissions(&self, used: &[bool]) -> Arc<[bool]> {
        self.plan
            .steps
            .iter()
            .enumerate()
            .map(|(index, step)| {
                used[index]
                    || (self.slots[index].is_some()
                        && step.binding.binding.phase == "response_headers")
            })
            .collect()
    }

    /// 业务作用: 在取得受管资源或提交协议请求时确认原计划仍能写入数据面。
    /// 参数说明:
    /// - `used`：从请求入口到当前发送点经过的授权。
    ///
    /// 返回: 许可有效且涉及准入的计划仍可提交时返回同步读门。已发送请求可单独结算及交付。
    #[cfg(any(
        feature = "lua-scripts",
        all(unix, feature = "wasm-plugins"),
        feature = "plugin-processor"
    ))]
    pub(super) fn validate_submission(
        &self,
        used: &[bool],
    ) -> Result<parking_lot::RwLockReadGuard<'_, ()>> {
        let guard = self.validate(used)?;
        #[cfg(feature = "plugin-processor")]
        ensure!(
            (self.plan.circuit.is_none()
                && self.plan.claim.is_none()
                && self.plan.subrequests.is_none()
                && self.plan.dependencies.is_none()
                && !self.plan.cache_fill_used(used))
                || !self.plan.generation.retired.load(Ordering::Acquire),
            "retired operation writer"
        );
        Ok(guard)
    }

    /// 业务作用: 在当前策略仍可签发新动作时复验连续授权。
    ///
    /// 参数说明:
    /// - `used`：本次动作所依赖的许可位置。
    ///
    /// 返回: 策略仍活跃时返回同步读门，换代或撤权后不再放行新的动作。
    #[cfg(feature = "plugin-processor")]
    pub(super) fn validate_active(
        &self,
        used: &[bool],
    ) -> Result<parking_lot::RwLockReadGuard<'_, ()>> {
        let gate = self.validate(used)?;
        ensure!(
            !self.plan.generation.retired.load(Ordering::Acquire),
            "plugin policy retired"
        );
        Ok(gate)
    }

    /// 业务作用：在提交点复核已使用的每份许可，使迟到响应和多阶段属性不能跨越撤权提交。
    ///
    /// 参数说明:
    /// - `used`：已实际进入过的计划位置，跳过步骤不参与判断。
    ///
    /// 返回：成功时调用方持有同步读门直至本次投影或提交完成，不能跨异步等待持有。
    pub(super) fn validate(&self, used: &[bool]) -> Result<parking_lot::RwLockReadGuard<'_, ()>> {
        ensure!(
            used.len() == self.slots.len(),
            "invalid plugin permission mask"
        );
        let guard = self.commit.read();
        #[cfg(feature = "plugin-processor")]
        ensure!(
            self.plan.rates.is_empty() || !self.plan.generation.retired.load(Ordering::Acquire),
            "retired rate writer"
        );
        for (slot, accessed) in self.slots.iter().zip(used) {
            if *accessed {
                let slot = slot.as_ref().context("plugin grant revoked")?;
                ensure!(slot.valid(), "plugin grant revoked");
            }
        }
        Ok(guard)
    }
}

impl Granted {
    /// 业务作用：同时复核不可恢复的目标撤权和本请求绑定的连续租约。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：本地授权未失效且原租期未中断时为真。
    pub(super) fn valid(&self) -> bool {
        #[cfg(feature = "admin-grpc")]
        if self.epoch.as_ref().is_some_and(|epoch| !epoch.valid()) {
            return false;
        }
        !self.access.blocked()
    }

    /// 业务作用：在旧代排空和新代接流期间共用同一授权的并发上限。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：仍有效且有余量时占用一份额度，过载或撤权时不调用执行器。
    pub(super) fn permit(&self) -> Result<Permit<'_>, Fault> {
        let auth = &self.authority;
        // 失权不能当作可选入口的容量不足处理，即使配置允许依赖过载时继续。
        if !self.valid() {
            return Err(Fault::Unavailable);
        }
        auth.used
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |value| {
                (value < auth.limit.load(Ordering::Acquire)).then_some(value + 1)
            })
            .map_err(|_| Fault::Capacity)?;
        Ok(Permit(&auth.used))
    }

    /// 业务作用：在等待受管查询时占用独立的挂起额度，让出处理器执行席位。
    /// 参数说明: 无。
    ///
    /// 返回：取得相同工作区及授权跨绑定和代际共用的额度；撤权或饱和时拒绝继续。
    #[cfg(feature = "plugin-processor")]
    pub(super) fn suspend(&self) -> Result<Permit<'_>, Fault> {
        // 撤权后的请求不能通过切换到挂起状态延续原流或获得依赖权限。
        if !self.valid() {
            return Err(Fault::Unavailable);
        }
        let auth = &self.authority;
        auth.suspended
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |used| {
                (used < auth.suspension_limit.load(Ordering::Acquire)).then_some(used + 1)
            })
            .map_err(|_| Fault::Capacity)?;
        Ok(Permit(&auth.suspended))
    }

    /// 业务作用：向正在等待执行器的调用提供立即撤权的取消通知。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：仅在所属授权被撤销后完成，普通停用不会中断已经取得许可的请求。
    pub(super) async fn revoked(&self) {
        #[cfg(feature = "admin-grpc")]
        if let Some(epoch) = &self.epoch {
            tokio::select! {
                _=self.access.cancelled()=>{},
                _=epoch.cancelled()=>{},
            }
            return;
        }
        self.access.cancelled().await;
    }
}

impl Drop for Permit<'_> {
    /// 业务作用：调用结束或取消时向原授权归还并发额度。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：准确释放一个名额，其他代共享相同的在途计数。
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

impl Catalog {
    /// 业务作用：判断当前启动是否已越过首次持久发布门，后续失联单独按请求需要复核租约。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：本机权威或本进程已核实初始发布时为真，进程重启后必须重新核实。
    pub(crate) fn startup_open(&self) -> bool {
        #[cfg(feature = "node-actions")]
        if self.recovery_only {
            // 仅取证的静态目录不允许执行业务。
            return false;
        }
        #[cfg(feature = "admin-grpc")]
        if let Some(replica) = &self.control.replica {
            if !replica.clock.published.load(Ordering::Acquire) {
                return false;
            }
            // 先看到共享时钟上的接流确认，再检查该确认之前是否已放弃本代启动，防止旧监听借用新代资格。
            #[cfg(feature = "node-actions")]
            if self.abandoned_startup.load(Ordering::Acquire) {
                return false;
            }
        }
        true
    }

    /// 业务作用：在首次确认前复验原操作修订，追赶期间收到的撤权不能被启动时的旧计划覆盖。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：未完成首次发布且原决定不再符合当前权限与计划时为真，历史收据不因此失效。
    pub(super) fn publication_blocked(&self) -> bool {
        #[cfg(feature = "node-actions")]
        if let Some(expected) = self.decision {
            return !self.startup_open() && self.revision().digest() != expected;
        }
        false
    }

    /// 业务作用：核对首次预热、持久文件决定和原操作收据后，允许本进程分派业务。
    ///
    /// 参数说明:
    /// - `current`：复验当前管理身份、监听和已装配快照仍然有效。
    /// - `complete`：在文件事务内核对原效果并持久确认，不持有请求或撤权锁。
    ///
    /// 返回：已确认或尚待预热时不改变状态，确认失败、换代或失权时保留关闭并返回错误。
    #[cfg(feature = "admin-grpc")]
    pub(crate) fn confirm_startup(
        &self,
        current: impl Fn() -> bool,
        complete: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        let Some(replica) = &self.control.replica else {
            return Ok(());
        };
        if self.startup_open() || !self.prepared() {
            return Ok(());
        }
        let epoch = replica.clock.ticket()?;
        // 慢盘核对不能阻止应急撤权，旧快照也不得为新配置签发成功收据。
        ensure!(current(), "plugin startup snapshot changed");
        complete()?;
        let _gate = self.control.commit.write();
        // 只有原租期连续有效才能接流，确认途中失权时必须由下一次同步重验当前方向。
        ensure!(current() && epoch.valid(), "plugin startup lease expired");
        replica.clock.published.store(true, Ordering::Release);
        Ok(())
    }

    /// 业务作用：由当前执行代引出节点插件接流条件，监听和证书的独立恢复不得覆盖插件保护态。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：当前代具备连续租约、完成预热且所有仍获准的原生执行池健康时为真。
    pub(crate) fn traffic_ready(&self) -> bool {
        self.startup_open() && self.prepared()
    }

    /// 业务作用：确定当前执行代能否进行初次发布确认，预热完成不能替代持久收据。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：执行代未退役、同步和预热完成且所需原生执行池可用时为真。
    pub(crate) fn prepared(&self) -> bool {
        if self.publication_blocked() {
            return false;
        }
        let state = self.generation.registry.read();
        if state.closed {
            return false;
        }
        #[cfg(feature = "admin-grpc")]
        if state.waiting
            || state
                .clock
                .as_ref()
                .is_some_and(|clock| clock.ticket().is_err())
        {
            // 目录未追平或租期已断，停止广告本节点；管理通道仍可取证并恢复。
            return false;
        }
        #[cfg(feature = "native-plugins")]
        for slot in &state.active {
            // 主动撤销只覆盖对应路由，由授权门拒绝请求。其余项目不为已退役的池等待重建。
            if !slot.access.blocked() {
                if let Some(super::processor::Client::Native(pool)) =
                    slot.channels.processor.load_full().as_deref()
                {
                    if !pool.evidence().2 {
                        return false;
                    }
                }
            }
        }
        true
    }

    /// 业务作用：在归档提交点封闭旧代、传递在途约束、执行撤权，再开放新配置。
    ///
    /// 参数说明:
    /// - `next`：所有构建和监听检查都已通过的待发布目录。
    /// - `old_version`：即将停止接流的实际快照编号。
    /// - `publish`：唯一的活动快照交换，不做阻塞 I/O。
    ///
    /// 返回：外部仅能看到已有在途租约或新代入口；空闲旧池在阻塞线程回收。
    pub(crate) fn handover(&self, next: &Self, old_version: u64, publish: impl FnOnce()) {
        #[cfg(not(feature = "lua-scripts"))]
        let _ = old_version;
        if Arc::ptr_eq(&self.generation, &next.generation) {
            publish();
            return;
        }
        let mut old = self.generation.registry.write();
        let mut new = next.generation.registry.write();
        if self.unified && next.unified {
            // 只沿用当前进程的有限观察记录。记录不持有原计划，读取时仍须重查归属。
            let _ = next
                .traces
                .set(self.traces.get_or_init(Default::default).clone());
        }
        let commit = old.commit.clone();
        let barrier = commit.write();
        #[cfg(feature = "lua-scripts")]
        let retirement = if self.startup_open() {
            // 在封闭旧代及搬走槽位前固定通知对象，只有真正发布后才允许对外通知。
            retirement::Batch::capture(self, &old, old_version)
        } else {
            None
        };
        #[cfg(feature = "node-actions")]
        if !self.startup_open() {
            // 补偿前后共用撤权时钟。新代完成首次确认时，旧监听仍可能持有未发布的正向配置。
            self.abandoned_startup.store(true, Ordering::Release);
        }
        // 旧监听可能仍被连接持有。先停止签发新租约，既有请求用自己的资源句柄完成排空。
        old.closed = true;
        #[cfg(feature = "plugin-processor")]
        self.generation.retired.store(true, Ordering::Release);
        if !next.unified {
            new.commit = commit.clone();
        }
        #[cfg(feature = "plugin-processor")]
        {
            // 发布新制品或停用后重新挂载都不能清空仍有效的本机额度窗口。
            new.book = old.book.clone();
        }
        let mut retired = std::mem::take(&mut old.active);
        retired.extend(
            std::mem::take(&mut old.draining)
                .iter()
                .filter_map(Weak::upgrade),
        );
        let mut authorities = BTreeMap::new();
        let mut quarantined = Vec::new();
        for slot in &retired {
            if new.revoked.contains(&slot.grant) {
                // 明确撤权同时作用于更早的排空代，迟到的结果不能再取得提交资格。
                slot.access.block();
                quarantined.push(slot.access.clone());
            } else if !slot.access.blocked() {
                authorities.insert(&slot.grant, slot.authority.clone());
            }
            new.draining.push(Arc::downgrade(slot));
        }
        for incoming in &mut new.active {
            if let Some(existing) = authorities.get(&incoming.grant) {
                // 候选尚未对外签发租约，缩小上限时保留全部旧计数，待自然释放后才允许再取得额度。
                let entry = Arc::get_mut(incoming).expect("unpublished plugin slot is exclusive");
                existing.limit.store(entry.limit, Ordering::Release);
                existing.suspension_limit.store(
                    entry.authority.suspension_limit.load(Ordering::Acquire),
                    Ordering::Release,
                );
                entry.authority = existing.clone();
            }
        }
        publish();
        drop(barrier);
        drop(new);
        drop(old);
        drop(authorities);
        #[cfg(feature = "lua-scripts")]
        if let Some(retirement) = retirement {
            retirement.schedule();
        }
        // 进程退出和 wait 不能占住发布锁。仍有请求持有的槽位在最后一次请求释放时自然退休。
        if !retired.is_empty() {
            tokio::task::spawn_blocking(move || {
                for access in quarantined {
                    access.release();
                }
                drop(retired);
            });
        }
    }
}
