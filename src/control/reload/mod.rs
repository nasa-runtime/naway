//! 无感热重载。
//!
//! naml 精确观察主配置、profile 与附加依赖，`SIGHUP` 提供显式重载入口；两类事件汇入唯一
//! reload worker。候选先完成配置构建、外部资源准备和精确路径对账，再通过 `ArcSwap` 原子发布。
//! 原生文件通知用于加速观察，注册和撤销由独立线程处理。

use std::collections::HashMap;
use std::fs;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{mpsc as thread_channel, Arc};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use arc_swap::{ArcSwap, ArcSwapOption};
use naml::watch::{YmlWatchEvent, YmlWatchKind, YmlWatcher};
use serde::{Deserialize, Serialize};
use tokio::sync::{mpsc, oneshot, watch, Mutex, MutexGuard};

use crate::config::model::{NacosConfigSourceCfg, ReloadCfg};
use crate::config::{config_fingerprint, resolve_relative, ConfigWatchPlan, GatewaySnapshot};
use crate::control::history::ConfigHistory;
use crate::io::file_observation::{FileObservations, RECHECK_INTERVAL};
use crate::runtime::connections::ConnectionRegistry;
use crate::runtime::state::{
    build_circuit_stats, build_conn_limiter, build_dynamic_store, build_rate_limiter,
    build_replay_guard, circuit_stats_config_signature, dynamic_store_config_signature,
    rate_limiter_config_signature, replay_guard_config_signature, SwappableCircuitStats,
    SwappableConnLimiter, SwappableDynamicStore, SwappableRateLimiter, SwappableReplayGuard,
};
use crate::security::blacklist::BlacklistCache;
use crate::upstream::discovery::NacosDiscoveryManager;
use crate::upstream::DynamicUpstreamStore;

/// 业务作用：区分 reload 的内部触发来源；所有变体最终都必须经过同一候选构建和发布门禁。
#[derive(Debug)]
enum ReloadEvent {
    /// 主配置或活动 profile 发生变化。
    File,
    /// guard、规则、Secret、schema 或扩展等附加依赖发生变化。
    Dependency,
    /// 运维通过进程信号请求重新读取本地配置。
    Sighup,
    /// 活动快照要求从同一主配置来源重新拉取远程 Secret provider，不能被文件指纹去重。
    RemoteSecret {
        cfg_path: PathBuf,
    },
    /// Nacos 已把完整配置 bundle 物化到私有候选路径。
    Nacos {
        cfg_path: PathBuf,
        applied: Option<oneshot::Sender<bool>>,
    },
}

/// 业务作用：承载 watcher 管理任务的一次串行对账；回执决定候选是否允许进入快照发布点。
struct ConfigWatchCommand {
    /// 已完成业务构建、等待发布的候选观察计划。
    plan: ConfigWatchPlan,
    /// 精确路径对账回执；确认前 reload worker 不得发布候选快照。
    completed: oneshot::Sender<()>,
}

/// 业务作用：将候选声明的精确路径交给统一的本地配置观察线程。
struct ConfigWatchReconciler {
    /// 唯一发布任务向精确路径观察线程发送的有界命令。
    tx: thread_channel::SyncSender<ConfigWatchCommand>,
}

impl ConfigWatchReconciler {
    /// 业务作用：在候选快照发布前使精确路径观察覆盖同一来源和依赖计划。
    ///
    /// 参数说明：
    /// - `plan`：来自已完成全部配置构建和资源 prepare 的候选快照。
    ///
    /// 返回：精确路径登记后成功，观察线程失联或忙时返回错误。
    async fn reconcile(&self, plan: ConfigWatchPlan) -> Result<()> {
        let (completed, result) = oneshot::channel();
        self.tx
            .try_send(ConfigWatchCommand {
                plan,
                completed,
            })
            .map_err(|error| {
                anyhow::anyhow!("local config watcher is unavailable or busy: {error}")
            })?;
        result
            .await
            .context("local config watcher stopped during reconcile")
    }
}

/// 其它控制面 worker 向唯一 reload worker 提交候选变更的窄接口。
///
/// 句柄不暴露事件枚举，也不能直接替换快照；Kubernetes controller 等生产者只能声明
/// “本地物化文件已更新”，随后仍经过 fingerprint、完整构建、审计和 ArcSwap 事务。
#[derive(Clone)]
pub struct ReloadHandle {
    tx: mpsc::Sender<ReloadEvent>,
}

/// listener 异步 prepare 的 Future；返回事务在 commit 或失败 Drop 前独占全部候选 socket。
pub type PreparedListenerFuture<'a> =
    Pin<Box<dyn Future<Output = Result<Box<dyn PreparedListenerTopology>>> + Send + 'a>>;

/// 数据面 listener 两阶段切换器。`prepare` 必须只绑定/构建新资源，不停旧 accept；返回成功后
/// reload worker 才发布快照，随后调用 `commit` 启动新 accept 并停止旧 listener。
pub trait ListenerTopologyReconciler: Send + Sync {
    /// 业务作用：绑定并验证候选快照需要的全部 listener/worker 资源，同时保持在线 acceptor 不变。
    ///
    /// 参数说明：
    /// - `candidate`：是已通过完整配置构建、尚未发布的候选快照。
    ///
    /// 返回：成功返回持有候选资源的事务；错误会中止 reload，Drop 事务只释放候选资源。
    fn prepare<'a>(&'a self, candidate: &'a GatewaySnapshot) -> PreparedListenerFuture<'a>;
}

/// 已成功绑定、尚未发布的 listener 拓扑事务。未 commit 即 Drop 会关闭新 socket，旧 listener
/// 完全不受影响；commit 本身只做不可失败的 task/stop-channel 交接。
pub trait PreparedListenerTopology: Send {
    /// 业务作用：在快照发布后执行不可失败的 generation 交接，先启动候选再停止旧代新增工作。
    ///
    /// 参数说明: 无。
    ///
    /// 事务自身持有 prepare 完成的全部资源。
    ///
    /// 返回：无返回值；消费事务后，候选成为 active，旧连接按既有 drain 规则存续。
    fn commit(self: Box<Self>);
}

impl ReloadHandle {
    /// 业务作用：由具名 Nacos 观察器提交已封装的候选，同时保留远端触发归属。
    ///
    /// 参数说明：
    /// - `cfg_path`：本进程独占的原子选择器文件。
    ///
    /// 返回：候选通过发布门禁时为真，拒绝时为假；发布任务退出时返回错误。
    pub(crate) async fn trigger_named_nacos(&self, cfg_path: &Path) -> Result<bool> {
        let (applied, result) = oneshot::channel();
        self.tx
            .send(ReloadEvent::Nacos {
                cfg_path: cfg_path.to_path_buf(),
                applied: Some(applied),
            })
            .await
            .context("reload worker stopped")?;
        result
            .await
            .context("reload worker stopped during publication")
    }
    /// 业务作用：通知唯一 worker 重新校验本地候选文件，禁止调用方绕过构建和发布门禁。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：事件成功进入有界队列时返回 true；worker 已停止时返回 false。
    pub async fn trigger_file(&self) -> bool {
        self.tx.send(ReloadEvent::File).await.is_ok()
    }
}

impl ReloadEvent {
    /// 业务作用：把 naml 的来源分类映射为 Naway 的去抖与审计触发类型。
    ///
    /// 参数说明：
    /// - `event`：是已经过 naml 精确路径过滤的文件变化。
    ///
    /// 返回：主配置和 profile 归为完整配置变化，附加文件归为依赖变化。
    fn from_yml_watch(event: YmlWatchEvent) -> Self {
        match event.kind {
            YmlWatchKind::Base | YmlWatchKind::Profile => Self::File,
            YmlWatchKind::Dependency => Self::Dependency,
        }
    }

    /// 业务作用：判断候选是否来自本地配置权威，以决定是否必须在发布前对账本地 watcher。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：文件、依赖和 SIGHUP 返回 `true`；远程刷新与 Nacos 候选不重配本地 watcher。
    fn uses_local_watch(&self) -> bool {
        matches!(self, Self::File | Self::Dependency | Self::Sighup)
    }

    /// 业务作用：提供稳定低基数触发名，供日志和配置历史记录使用。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：与触发来源对应的静态名称，不包含文件路径或远端标识。
    fn as_str(&self) -> &'static str {
        match self {
            Self::File => "file",
            Self::Dependency => "dependency-file",
            Self::Sighup => "SIGHUP",
            Self::RemoteSecret {
                ..
            } => "remote-secret-refresh",
            Self::Nacos {
                ..
            } => "nacos-config",
        }
    }

    /// 业务作用：选择本轮候选的主配置来源，同时防止 Nacos 物化文件覆盖本地 bootstrap 路径。
    ///
    /// 参数说明：
    /// - `local_cfg_path`：是进程启动时固定的本地主配置路径。
    ///
    /// 返回：本地事件使用 bootstrap，Nacos 事件使用其私有物化候选。
    fn cfg_path(&self, local_cfg_path: &Path) -> PathBuf {
        match self {
            Self::File | Self::Dependency | Self::Sighup => local_cfg_path.to_path_buf(),
            Self::RemoteSecret {
                cfg_path,
            }
            | Self::Nacos {
                cfg_path,
                ..
            } => cfg_path.clone(),
        }
    }
}

/// file/Nacos 与 xDS 共用的进程级 Snapshot 发布串行器。
#[derive(Default)]
pub struct SnapshotApplyCoordinator {
    gate: Arc<Mutex<()>>,
}

impl SnapshotApplyCoordinator {
    /// 业务作用：取得唯一快照写权，保证版本分配、候选构建和 ArcSwap 发布不能被另一控制面穿插。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：持有期间调用方是唯一 Snapshot writer；guard 释放后下一候选才能开始提交。
    pub async fn lock(&self) -> MutexGuard<'_, ()> {
        self.gate.lock().await
    }

    /// 业务作用：把唯一配置发布权交给实际阻塞任务，HTTP 取消不能提前释放仍在写材料的保护门。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：可移动至阻塞线程的发布许可；实际任务释放后其它配置写者才能继续。
    pub(crate) async fn lock_owned(&self) -> tokio::sync::OwnedMutexGuard<()> {
        self.gate.clone().lock_owned().await
    }
}

#[derive(Clone)]
/// reload 成功后需要 reconcile/换代的常驻运行态句柄集。
pub struct ReloadRuntime {
    /// file/Nacos/xDS 共享的唯一快照发布权威。
    pub apply_coordinator: Arc<SnapshotApplyCoordinator>,
    /// 进程全局兜底日志的同代输出 owner。
    pub process_log: Option<Arc<crate::observability::logging::ProcessLog>>,
    /// Nacos watch 写入的动态上游事实源。
    pub dynamic_upstreams: Arc<DynamicUpstreamStore>,
    /// 服务订阅与网关自注册协调器。
    pub discovery: Arc<NacosDiscoveryManager>,
    /// 可在成功换版后原子替换后端的限流器。
    pub rate_limiter: Arc<SwappableRateLimiter>,
    /// 可换代的全局并发计数器。
    pub conn_limiter: Arc<SwappableConnLimiter>,
    /// 可换代的熔断滑动窗口统计后端。
    pub circuit_stats: Arc<SwappableCircuitStats>,
    /// 可换代的 nonce/防重放后端。
    pub replay_guard: Arc<SwappableReplayGuard>,
    /// 黑名单/接口禁用等动态事实源。
    pub dynamic_store: Arc<SwappableDynamicStore>,
    /// 数据面本地黑名单快照。
    pub blacklist: Arc<BlacklistCache>,
    /// 数据面本地接口禁用快照。
    pub interface_disable: Arc<crate::security::guard::DynamicInterfaceGuardCache>,
    /// 常驻 WS/gRPC 长连接表；成功换版后按配置安排 stale drain。
    pub conn_registry: Arc<ConnectionRegistry>,
    /// 常驻 HTTP 代理运行态；成功换版后回收已失效且无活跃 handle 的 identity entry。
    pub proxy: Option<Arc<crate::proxy::GatewayProxy>>,
    /// 是否执行 sidecar loopback listener 门禁；该属性由启动 CLI 固定，不能被动态配置关闭。
    pub sidecar_mode: bool,
    /// data/stream listener 两阶段热切换；不承载业务监听器时可为 None。
    pub listener_topology: Option<Arc<dyn ListenerTopologyReconciler>>,
    /// access-log dispatcher/sink 的可换代稳定句柄。
    pub access_log: Option<crate::observability::access_log::AccessLogger>,
    /// 管理写操作审计 owner，换代期间失败闭合。
    pub admin_audit: Option<crate::admin::audit::AdminAuditLog>,
    /// HTTP cache Redis L2 与失效订阅的可换代句柄。
    pub http_cache: Option<Arc<crate::cache::http::SwappableHttpCacheRuntime>>,
    /// OpenTelemetry exporter/provider 的可换代句柄。
    pub telemetry: Option<Arc<crate::observability::telemetry::SwappableTelemetryRuntime>>,
    /// xDS ADS 任务与 authority/ownership 的唯一换代 owner。
    #[cfg(feature = "xds-client")]
    pub xds: Option<Arc<crate::control::xds::XdsGenerationManager>>,
    /// 独立管理端的稳定传输 owner；投影内容只存在于 GatewaySnapshot 中。
    #[cfg(feature = "xds-server")]
    pub xds_server: Option<Arc<crate::control::xds_server::Manager>>,
    /// 独立节点管理监听与报告生命周期，不承载业务流量。
    #[cfg(feature = "admin-grpc")]
    pub management: Option<Arc<crate::admin::management::Manager>>,
}

/// 业务作用：聚合唯一 reload worker 持有的发布权威，避免同一事务状态被拆成可错配的松散参数。
struct ReloadWorkerState {
    /// 进程启动时固定的本地主配置路径。
    cfg_path: PathBuf,
    /// 当前活动不可变快照的原子指针。
    snap: Arc<ArcSwap<GatewaySnapshot>>,
    /// 成功发布版本的单调序列。
    version: Arc<AtomicU64>,
    /// 需要与快照共同 prepare、发布和换代的运行态资源。
    runtime: ReloadRuntime,
    /// 配置候选成功与拒绝的持久历史。
    history: ConfigHistory,
    /// 可用时在本地候选发布前对账 naml watcher；初始化失败时为空。
    config_watcher: Option<ConfigWatchReconciler>,
    /// 已发布首快照的配置内容指纹，用作去重基线。
    initial_fingerprint: Option<u64>,
}

/// 业务作用：为嵌入调用注册重载信号并启动唯一配置发布任务。
///
/// 参数说明：
/// - `cfg_path`：是本地 bootstrap
/// - `snap`：是活动快照权威
/// - `version`：是活动快照权威
/// - `runtime`：是换代资源
/// - `history`：记录结果
/// - `cfg`：固定有界事件队列和去抖窗口。
///
/// 返回：受限触发句柄；调用方只能提交本地候选变化，不能绕过构建和发布门禁。
pub fn spawn(
    cfg_path: PathBuf,
    snap: Arc<ArcSwap<GatewaySnapshot>>,
    version: Arc<AtomicU64>,
    runtime: ReloadRuntime,
    history: ConfigHistory,
    cfg: ReloadCfg,
) -> ReloadHandle {
    let sighup = match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup()) {
        Ok(signal) => Some(signal),
        Err(error) => {
            tracing::error!(%error, "install SIGHUP handler failed");
            None
        }
    };
    spawn_with_sighup(cfg_path, snap, version, runtime, history, cfg, sighup)
}

/// 业务作用：启动唯一 reload worker，并汇聚 naml 文件观察、SIGHUP 与 Nacos 配置事件。
///
/// 参数说明：
/// - `cfg_path`：是本地 bootstrap
/// - `snap`：是活动快照权威
/// - `version`：是活动快照权威
/// - `runtime`：是换代资源
/// - `history`：记录结果
/// - `cfg`：固定有界事件队列和去抖窗口。
/// - `sighup`：监听开放前已注册的进程信号接收器。
///
/// 返回：受限触发句柄；调用方只能提交本地候选变化，不能绕过构建和发布门禁。
pub fn spawn_with_sighup(
    cfg_path: PathBuf,
    snap: Arc<ArcSwap<GatewaySnapshot>>,
    version: Arc<AtomicU64>,
    runtime: ReloadRuntime,
    history: ConfigHistory,
    cfg: ReloadCfg,
    sighup: Option<tokio::signal::unix::Signal>,
) -> ReloadHandle {
    let (tx, rx) = mpsc::channel::<ReloadEvent>(cfg.channel_capacity.max(1));
    let initial_snapshot = snap.load();
    let initial_watch = initial_snapshot.config_watch.clone();
    let initial_fingerprint = initial_snapshot.config_fingerprint;
    let remote_named =
        initial_snapshot.named_configuration && initial_snapshot.config_bundle_digest.is_some();
    let nacos_config = initial_snapshot.config_source.nacos.clone();
    drop(initial_snapshot);
    #[cfg(feature = "config-providers")]
    crate::control::providers::spawn(
        snap.clone(),
        version.clone(),
        runtime.clone(),
        history.clone(),
    );
    let config_watcher =
        spawn_file_watch(initial_watch, initial_fingerprint, remote_named, tx.clone());
    if let Some(signal) = sighup {
        spawn_sighup(signal, tx.clone());
    }
    // 使用已验证的启动快照决定是否授予订阅权，不能重新读文件把已关闭的中心悄然打开。
    if nacos_config.enabled {
        spawn_nacos_config_watch(
            cfg_path.clone(),
            nacos_config,
            tx.clone(),
            history.clone(),
            runtime.dynamic_upstreams.clone(),
        );
    }
    tokio::spawn(reload_worker(
        ReloadWorkerState {
            cfg_path,
            snap,
            version,
            runtime,
            history,
            config_watcher,
            initial_fingerprint,
        },
        rx,
        Duration::from_millis(cfg.debounce_ms),
    ));
    ReloadHandle {
        tx,
    }
}

/// 业务作用：统一执行事务化 reload，并在发布前复验 bootstrap authority、外部副作用和 listener 准备。
///
/// 参数说明：
/// - `cfg_path`：是候选配置
/// - `snap`：是唯一发布链状态
/// - `version`：是唯一发布链状态
/// - `runtime`：是唯一发布链状态
/// - `history`：是唯一发布链状态
/// - `trigger`：标识来源。
///
/// 返回：候选完整提交返回 true；任一校验/prepare/apply 失败返回 false 并保留旧快照。
pub async fn apply_reload(
    cfg_path: &std::path::Path,
    snap: &ArcSwap<GatewaySnapshot>,
    version: &AtomicU64,
    runtime: &ReloadRuntime,
    trigger: &str,
    history: &ConfigHistory,
) -> bool {
    apply_reload_with_watch(cfg_path, snap, version, runtime, trigger, history, None).await
}

/// 业务作用：执行完整 reload 事务，并在最终发布点前把本地 watcher 切换到候选同源计划。
///
/// 参数说明：
/// - `cfg_path`：本地权威主配置路径。
/// - `snap`：已发布不可变快照的原子槽。
/// - `version`：本次候选使用的配置版本。
/// - `runtime`：发布事务的常驻运行态。
/// - `trigger`：本次重载触发来源。
/// - `history`：记录接受或拒绝结果的有界历史。
/// - `config_watcher`：在候选提交前覆盖本地依赖的配置 watcher。
///
/// 返回：候选资源与 watcher 均准备完成并发布时返回 true；任一步失败返回 false 并保留旧快照。
async fn apply_reload_with_watch(
    cfg_path: &std::path::Path,
    snap: &ArcSwap<GatewaySnapshot>,
    version: &AtomicU64,
    runtime: &ReloadRuntime,
    trigger: &str,
    history: &ConfigHistory,
    config_watcher: Option<&ConfigWatchReconciler>,
) -> bool {
    apply_reload_input(
        cfg_path,
        snap,
        version,
        runtime,
        trigger,
        history,
        ApplyInput {
            config_watcher,
            #[cfg(feature = "config-providers")]
            observation: None,
        },
    )
    .await
}

struct ApplyInput<'a> {
    config_watcher: Option<&'a ConfigWatchReconciler>,
    #[cfg(feature = "config-providers")]
    observation: Option<crate::control::providers::Observation>,
}

/// 业务作用：把来源观测或陈旧撤回送入唯一快照事务，不能自行开放 listener 或提前刷新来源水位。
///
/// 参数说明：
/// - `cfg_path`：为活动发布权威
/// - `snap`：为活动发布权威
/// - `version`：为活动发布权威
/// - `runtime`：为活动发布权威
/// - `history`：为活动发布权威
/// - `observation`：为空时只计算到期撤回。
///
/// 返回：完整候选与其来源目录同时发布时为 true，失败时二者都保留旧值。
#[cfg(feature = "config-providers")]
pub(crate) async fn apply_provider(
    cfg_path: &Path,
    snap: &ArcSwap<GatewaySnapshot>,
    version: &AtomicU64,
    runtime: &ReloadRuntime,
    history: &ConfigHistory,
    observation: Option<crate::control::providers::Observation>,
) -> bool {
    apply_reload_input(
        cfg_path,
        snap,
        version,
        runtime,
        "configuration-provider",
        history,
        ApplyInput {
            config_watcher: None,
            observation,
        },
    )
    .await
}

/// 业务作用：持有唯一发布权完成本地与动态来源的构建、资源准备、期限复验和原子切换。
///
/// 参数说明：
/// - `cfg_path`：本轮候选的实际入口，包括已物化的远端配置。
/// - `snap`：对业务请求与管理读取开放的活动快照。
/// - `version`：仅在发布成功后推进的本机配置代。
/// - `runtime`：提供唯一发布权以及需要换代的常驻资源。
/// - `trigger`：本轮重载来源，决定远端引导限制和历史归因。
/// - `history`：共享文件事务、原文归档和发布收据。
/// - `input`：提供 watcher 与可选来源证据。
///
/// 返回：所有安全门通过并发布时为 true；任何失败保留当前快照与来源租期。
async fn apply_reload_input(
    cfg_path: &Path,
    snap: &ArcSwap<GatewaySnapshot>,
    version: &AtomicU64,
    runtime: &ReloadRuntime,
    trigger: &str,
    history: &ConfigHistory,
    input: ApplyInput<'_>,
) -> bool {
    let config_watcher = input.config_watcher;
    // 从版本分配前就取得写权；否则 xDS 与 reload 可能拿到同一 next version，并以最后 store 者
    // 覆盖对方已经 ACK/审计的快照，破坏“先完整构建、后单点发布”的控制面 fencing。
    let apply_guard = Arc::new(runtime.apply_coordinator.lock_owned().await);
    let old_version = version.load(Ordering::Relaxed);
    let awaiting_startup = !snap.load().startup_open();
    let restoration = awaiting_startup
        .then(|| history.plugin_restoration())
        .flatten();
    if awaiting_startup && restoration.is_none() {
        // 只有已经持久决定的反向文件可以替换尚未接流的启动配置，普通写者必须等待首次确认。
        history.record_rejected(
            trigger,
            cfg_path,
            old_version,
            old_version,
            "plugin startup publication pending",
        );
        return false;
    }
    let Some(next) = old_version.checked_add(1) else {
        tracing::error!(old_version, trigger, "config version space exhausted");
        history.record_rejected(
            trigger,
            cfg_path,
            old_version,
            old_version,
            "config version space exhausted",
        );
        return false;
    };
    let (candidate_fingerprint, candidate, approved_parameters) =
        history.with_stable_local_files(|| {
            let fingerprint = config_fingerprint(cfg_path).ok();
            if awaiting_startup && history.plugin_restoration() != restoration {
                // 等待文件事务时原决定可能已经退出，不能改为按普通文件自举候选。
                return (
                    fingerprint,
                    Err(anyhow::anyhow!("plugin restoration decision changed")),
                    false,
                );
            }
            #[cfg(feature = "config-providers")]
            let loaded = {
                let mut previous = snap.load().providers.clone();
                let mut observation = input.observation;
                history.build_action_candidate(|authority| {
                    let candidate = crate::config::load_snapshot_input(
                        cfg_path,
                        next,
                        runtime.dynamic_upstreams.clone(),
                        authority,
                        crate::control::providers::Input {
                            previous: previous.clone(),
                            observation: observation.take(),
                        },
                    )?;
                    // 再构建沿用第一次候选的共享来源目录，原观测只消费一次，不克隆或重放整个远端声明。
                    previous = candidate.providers.clone();
                    Ok(candidate)
                })
            };
            #[cfg(not(feature = "config-providers"))]
            let loaded = history.build_action_candidate(|authority| {
                crate::config::load_snapshot_input(
                    cfg_path,
                    next,
                    runtime.dynamic_upstreams.clone(),
                    authority,
                )
            });
            let candidate = loaded.and_then(|snapshot| {
                // 永久节点目录的绑定先于任何资源准备；普通文件热更也不能跨越该启动权威。
                history.validate_candidate(&snapshot)?;
                // 文件、远端和受管变更都不能倒退活动目录或用同一修订覆盖不同声明。
                snapshot
                    .plugins
                    .check_catalog_revision(&snap.load().plugins, |id| {
                        snapshot.proxy(id).is_some()
                    })?;
                // 首次启用同步必须经过进程启动恢复，不把仍处于等待状态的候选发布到活动监听。
                anyhow::ensure!(
                    if awaiting_startup {
                        !snapshot.startup_open() && snapshot.plugins.prepared()
                    } else {
                        snapshot.startup_open()
                    },
                    "plugin synchronization requires restart"
                );
                anyhow::ensure!(
                    fingerprint.is_some() && snapshot.config_fingerprint == fingerprint,
                    "configuration changed during candidate build"
                );
                Ok(snapshot)
            });
            let approved_parameters = candidate.as_ref().is_ok_and(|next| {
                let current = snap.load();
                !current.plugins.same_inventory(&next.plugins)
                    && crate::config::only_approved_nacos_parameters(cfg_path, &current, next)
                        .is_ok_and(|approved| approved)
            });
            (fingerprint, candidate, approved_parameters)
        });
    let history = history.for_candidate(candidate_fingerprint);
    match candidate {
        Ok(new_snap) => {
            let mut new_snap = new_snap;
            if runtime.sidecar_mode {
                // 必须先复验部署边界，再进入候选 socket prepare；否则恶意热更可能短暂绑定公网地址。
                if let Err(error) = new_snap.validate_sidecar_listeners() {
                    tracing::error!(trigger, error = %error, "sidecar listener isolation check failed; keeping old snapshot");
                    history.record_rejected(
                        trigger,
                        cfg_path,
                        old_version,
                        next,
                        format!("sidecar listener isolation check failed: {error:#}"),
                    );
                    return false;
                }
            }
            // 数据面、admin 与 ACME worker 共用同一两阶段 supervisor：先绑定/建锁，发布后才
            // 启动候选并撤销旧权威，任何 prepare 失败都保持旧快照和旧 listener 完整可用。
            let old = snap.load();
            #[cfg(feature = "admin-grpc")]
            if crate::admin::management::same_authority(
                old.admin_management.as_deref(),
                new_snap.admin_management.as_deref(),
            ) {
                // 业务配置换代不撤销仍有效的管理身份；只继承当前 owner，不能从历史计划恢复旧会话。
                new_snap.admin_management = old.admin_management.clone();
            }
            // 中心开关属于启动权威；在准备外部资源前拒绝切换，不能让旧订阅继续服务于新声明。
            if let Some(field) = crate::config::centers::restart_field(&old, &new_snap) {
                history.record_rejected(
                    trigger,
                    cfg_path,
                    old_version,
                    next,
                    format!("{field} change requires restart"),
                );
                return false;
            }
            #[cfg(feature = "managed-registration")]
            let registration_changed =
                !crate::upstream::managed_registration::same_topology(&old, &new_snap);
            // 持久事实必须保持同一数据库和容量合同；热更只允许关闭或恢复提案受理。
            if !crate::config::operations::same_bootstrap(
                old.admin_operations.as_deref(),
                new_snap.admin_operations.as_deref(),
            ) {
                history.record_rejected(
                    trigger,
                    cfg_path,
                    old_version,
                    next,
                    "admin.operations authority changes require restart",
                );
                return false;
            }
            if old.named_configuration != new_snap.named_configuration {
                history.record_rejected(
                    trigger,
                    cfg_path,
                    old_version,
                    next,
                    "named and legacy configuration entry changes require restart",
                );
                return false;
            }
            let change_log = !old.process_log.same_bootstrap(&new_snap.process_log);
            let reuse_scoped_log = new_snap.inherit_scoped_log(&old);
            if !reuse_scoped_log {
                // 所有私有输出先准备再参与发布，对不可写候选继续使用旧配置和旧日志。
                let resources = match runtime.process_log.as_ref() {
                    Some(owner) => new_snap.prepare_scoped_log(owner),
                    None if new_snap.requires_scoped_log() => {
                        Err(anyhow::anyhow!("scoped log owner unavailable"))
                    }
                    None => Ok(()),
                };
                if let Err(error) = resources {
                    history.record_rejected(
                        trigger,
                        cfg_path,
                        old_version,
                        next,
                        format!("scoped log output rejected: {error:#}"),
                    );
                    return false;
                }
            }
            // 旧三文档发布包含持久文件决定，无法协调其中途日志变更，继续走原启动配置约束。
            if change_log && (!new_snap.named_configuration || runtime.process_log.is_none()) {
                history.record_rejected(
                    trigger,
                    cfg_path,
                    old_version,
                    next,
                    "log configuration changes require restart",
                );
                return false;
            }
            // 计量队列跨配置代际持有未交付事实；只有重启才能更换端点、信任或容量。
            if old.usage_meter.signature != new_snap.usage_meter.signature
                || old.traffic_meter.signature != new_snap.traffic_meter.signature
            {
                history.record_rejected(
                    trigger,
                    cfg_path,
                    old_version,
                    next,
                    "meter transport changes require restart",
                );
                return false;
            }
            let old_topology = old.listen_topology();
            let old_config_watch = old.config_watch.clone();
            let old_admin_listen = old.admin_listen.clone();
            #[cfg(feature = "grpc-edge")]
            let old_edge_cluster = old.grpc_edge_cluster.clone();
            #[cfg(feature = "grpc-edge")]
            let old_edge_nacos = old.discovery.nacos.clone();
            let old_runtime_state = rate_limiter_config_signature(&old.runtime_state);
            let old_dynamic_store = dynamic_store_config_signature(&old.runtime_state);
            let old_circuit_stats = circuit_stats_config_signature(&old.runtime_state);
            let old_replay_guard = replay_guard_config_signature(&old.runtime_state);
            let old_http_cache =
                crate::cache::http::runtime_config_signature(&old.runtime_state.http_cache);
            let old_telemetry = crate::observability::telemetry::config_signature(&old.telemetry);
            let old_access_log = old.access_log.clone();
            let old_admin_audit = old.admin_audit.clone();
            let old_control_plane = old.control_plane.clone();
            let mut old_xds_specs = old.upstreams.xds_watch_specs();
            old_xds_specs.sort_by(|left, right| {
                left.logical_service
                    .cmp(&right.logical_service)
                    .then_with(|| left.cluster_name.cmp(&right.cluster_name))
            });
            // 具名 Nacos 的物化文件也能触发本地 watcher；远端来源的权限限制与触发顺序无关。
            let nacos_bootstrap_violation = (trigger == "nacos-config"
                || (old.named_configuration && old.config_bundle_digest.is_some()))
            .then(|| {
                if approved_parameters {
                    // 证明只覆盖获准参数正文，其余启动权威仍须逐项通过共同门禁。
                    shared_bootstrap_change(old.as_ref(), &new_snap)
                } else {
                    remote_bootstrap_change(old.as_ref(), &new_snap)
                }
            })
            .flatten();
            drop(old);
            if let Some(field) = nacos_bootstrap_violation {
                tracing::error!(
                    trigger,
                    field,
                    "Nacos dynamic config attempted to override a bootstrap-layer field"
                );
                history.record_rejected(
                    trigger,
                    cfg_path,
                    old_version,
                    next,
                    format!("Nacos dynamic config cannot override bootstrap-layer `{field}`"),
                );
                return false;
            }
            let mut new_xds_specs = new_snap.upstreams.xds_watch_specs();
            new_xds_specs.sort_by(|left, right| {
                left.logical_service
                    .cmp(&right.logical_service)
                    .then_with(|| left.cluster_name.cmp(&right.cluster_name))
            });
            let xds_changed =
                new_snap.control_plane != old_control_plane || new_xds_specs != old_xds_specs;
            #[cfg(feature = "xds-client")]
            let prepared_xds = if xds_changed {
                let Some(manager) = &runtime.xds else {
                    tracing::error!(trigger, "xDS topology change has no runtime owner");
                    history.record_rejected(
                        trigger,
                        cfg_path,
                        old_version,
                        next,
                        "control_plane.xds change requires a running generation owner",
                    );
                    return false;
                };
                let cfg = new_snap
                    .control_plane
                    .xds
                    .enabled
                    .then(|| new_snap.control_plane.xds.clone());
                match manager.prepare(cfg, new_xds_specs.clone()).await {
                    Ok(candidate) => Some(candidate),
                    Err(error) => {
                        tracing::error!(trigger, error = %error, "xDS candidate prepare failed");
                        history.record_rejected(
                            trigger,
                            cfg_path,
                            old_version,
                            next,
                            format!("xDS candidate prepare failed: {error:#}"),
                        );
                        return false;
                    }
                }
            } else {
                None
            };
            #[cfg(not(feature = "xds-client"))]
            if xds_changed {
                tracing::error!(trigger, "xDS topology change requires xds-client support");
                history.record_rejected(
                    trigger,
                    cfg_path,
                    old_version,
                    next,
                    "control_plane.xds change requires xds-client support",
                );
                return false;
            }
            #[cfg(feature = "xds-server")]
            let prepared_xds_server = if let Some(manager) = &runtime.xds_server {
                match manager.prepare(&new_snap).await {
                    Ok(prepared) => Some(prepared),
                    Err(error) => {
                        history.record_rejected(
                            trigger,
                            cfg_path,
                            old_version,
                            next,
                            format!("xDS server candidate prepare failed: {error:#}"),
                        );
                        return false;
                    }
                }
            } else if new_snap.xds_server.is_some() {
                history.record_rejected(
                    trigger,
                    cfg_path,
                    old_version,
                    next,
                    "xDS server generation owner is unavailable",
                );
                return false;
            } else {
                None
            };
            #[cfg(feature = "admin-grpc")]
            let prepared_management = if let Some(manager) = &runtime.management {
                match manager.prepare(&new_snap).await {
                    Ok(prepared) => Some(prepared),
                    Err(error) => {
                        // 候选接收端尚未取得接流权；绑定失败必须保留旧配置和旧管理监听。
                        history.record_rejected(
                            trigger,
                            cfg_path,
                            old_version,
                            next,
                            format!("management candidate prepare failed: {error:#}"),
                        );
                        return false;
                    }
                }
            } else if new_snap.admin_management.is_some() {
                history.record_rejected(
                    trigger,
                    cfg_path,
                    old_version,
                    next,
                    "management generation owner is unavailable",
                );
                return false;
            } else {
                None
            };
            let new_topology = new_snap.listen_topology();
            #[cfg(feature = "grpc-edge")]
            let edge_relay_changed = !same_edge_relay_topology(
                old_edge_cluster.as_deref(),
                new_snap.grpc_edge_cluster.as_deref(),
            );
            #[cfg(feature = "grpc-edge")]
            if edge_relay_changed
                && old_edge_cluster
                    .iter()
                    .chain(new_snap.grpc_edge_cluster.iter())
                    .any(|plan| !plan.registry_sources.is_empty())
            {
                // 旧注册记录绑定实际启动代和证书，热更不能用尚未取得写权的 relay 替换现役。
                history.record_rejected(
                    trigger,
                    cfg_path,
                    old_version,
                    next,
                    "Edge registry relay topology change requires restart",
                );
                return false;
            }
            let acme_lock_runtime_changed = rate_limiter_config_signature(&new_snap.runtime_state)
                != old_runtime_state
                && old_topology
                    .iter()
                    .chain(new_topology.iter())
                    .any(|topology| topology.tls.as_ref().is_some_and(|tls| tls.acme.is_some()));
            let prepared_listener_topology = if new_topology != old_topology
                || new_snap.admin_listen != old_admin_listen
                || acme_lock_runtime_changed
            {
                let Some(reconciler) = &runtime.listener_topology else {
                    tracing::error!(
                        trigger,
                        "listener topology change rejected; no runtime supervisor"
                    );
                    history.record_rejected(
                        trigger,
                        cfg_path,
                        old_version,
                        next,
                        "listener topology change requires a running listener supervisor",
                    );
                    return false;
                };
                match reconciler.prepare(&new_snap).await {
                    Ok(prepared) => Some(prepared),
                    Err(error) => {
                        tracing::error!(trigger, error = %error, "listener topology prepare failed; keeping old listeners");
                        history.record_rejected(
                            trigger,
                            cfg_path,
                            old_version,
                            next,
                            format!("listener topology prepare failed: {error:#}"),
                        );
                        return false;
                    }
                }
            } else {
                None
            };
            let new_runtime_state = rate_limiter_config_signature(&new_snap.runtime_state);
            let new_dynamic_store = dynamic_store_config_signature(&new_snap.runtime_state);
            let new_circuit_stats = circuit_stats_config_signature(&new_snap.runtime_state);
            let new_replay_guard = replay_guard_config_signature(&new_snap.runtime_state);
            let new_http_cache =
                crate::cache::http::runtime_config_signature(&new_snap.runtime_state.http_cache);
            let new_telemetry =
                crate::observability::telemetry::config_signature(&new_snap.telemetry);
            let next_access_log = if !old_access_log.same_sink_topology(&new_snap.access_log) {
                let Some(active) = &runtime.access_log else {
                    tracing::error!(trigger, "access log topology change has no runtime owner");
                    history.record_rejected(
                        trigger,
                        cfg_path,
                        old_version,
                        next,
                        "access_log topology change requires a running generation owner",
                    );
                    return false;
                };
                match active.prepare_replacement(&new_snap.access_log) {
                    Ok(candidate) => Some(candidate),
                    Err(error) => {
                        tracing::error!(trigger, error = %error, "access log candidate prepare failed");
                        history.record_rejected(
                            trigger,
                            cfg_path,
                            old_version,
                            next,
                            format!("access_log candidate prepare failed: {error:#}"),
                        );
                        return false;
                    }
                }
            } else {
                None
            };
            let next_admin_audit = if !old_admin_audit.same_bootstrap(&new_snap.admin_audit) {
                let Some(active) = &runtime.admin_audit else {
                    tracing::error!(trigger, "admin audit topology change has no runtime owner");
                    history.record_rejected(
                        trigger,
                        cfg_path,
                        old_version,
                        next,
                        "admin.audit change requires a running generation owner",
                    );
                    return false;
                };
                match active.prepare_replacement(&new_snap.admin_audit) {
                    Ok(candidate) => Some(candidate),
                    Err(error) => {
                        tracing::error!(trigger, error = %error, "admin audit candidate prepare failed");
                        history.record_rejected(
                            trigger,
                            cfg_path,
                            old_version,
                            next,
                            format!("admin.audit candidate prepare failed: {error:#}"),
                        );
                        return false;
                    }
                }
            } else {
                None
            };
            let next_http_cache = if new_http_cache != old_http_cache {
                if runtime.http_cache.is_none() {
                    tracing::error!(trigger, "HTTP cache topology change has no runtime owner");
                    history.record_rejected(
                        trigger,
                        cfg_path,
                        old_version,
                        next,
                        "runtime_state.http_cache change requires a running generation owner",
                    );
                    return false;
                }
                match crate::cache::http::HttpCacheRuntime::build(
                    &new_snap.runtime_state.http_cache,
                )
                .await
                {
                    Ok(candidate) => Some(candidate),
                    Err(error) => {
                        tracing::error!(trigger, error = %error, "HTTP cache candidate prepare failed");
                        history.record_rejected(
                            trigger,
                            cfg_path,
                            old_version,
                            next,
                            format!("HTTP cache candidate prepare failed: {error:#}"),
                        );
                        return false;
                    }
                }
            } else {
                None
            };
            let next_telemetry = if new_telemetry != old_telemetry {
                if runtime.telemetry.is_none() {
                    tracing::error!(trigger, "telemetry topology change has no runtime owner");
                    history.record_rejected(
                        trigger,
                        cfg_path,
                        old_version,
                        next,
                        "telemetry change requires a running generation owner",
                    );
                    return false;
                }
                match crate::observability::telemetry::TelemetryRuntime::build(&new_snap.telemetry)
                {
                    Ok(candidate) => Some(candidate),
                    Err(error) => {
                        tracing::error!(trigger, error = %error, "telemetry candidate prepare failed");
                        history.record_rejected(
                            trigger,
                            cfg_path,
                            old_version,
                            next,
                            format!("telemetry candidate prepare failed: {error:#}"),
                        );
                        return false;
                    }
                }
            } else {
                None
            };
            let next_rate_limiter = if new_runtime_state != old_runtime_state {
                match build_rate_limiter(&new_snap.runtime_state).await {
                    Ok(next) => Some(next),
                    Err(e) => {
                        tracing::error!(
                            trigger,
                            error = %e,
                            "reload rejected, runtime rate limiter rebuild failed"
                        );
                        history.record_rejected(
                            trigger,
                            cfg_path,
                            old_version,
                            next,
                            format!("runtime rate limiter rebuild failed: {e}"),
                        );
                        return false;
                    }
                }
            } else {
                None
            };
            let next_conn_limiter = if new_runtime_state != old_runtime_state {
                match build_conn_limiter(&new_snap.runtime_state).await {
                    Ok(next) => Some(next),
                    Err(e) => {
                        tracing::error!(
                            trigger,
                            error = %e,
                            "reload rejected, runtime conn limiter rebuild failed"
                        );
                        history.record_rejected(
                            trigger,
                            cfg_path,
                            old_version,
                            next,
                            format!("runtime conn limiter rebuild failed: {e}"),
                        );
                        return false;
                    }
                }
            } else {
                None
            };
            // 熔断统计后端由独立签名判定是否重建，避免限流参数变化无故清除已有熔断保护态。
            let next_circuit_stats = if new_circuit_stats != old_circuit_stats {
                match build_circuit_stats(&new_snap.runtime_state).await {
                    Ok(next) => Some(next),
                    Err(e) => {
                        tracing::error!(
                            trigger,
                            error = %e,
                            "reload rejected, runtime circuit stats rebuild failed"
                        );
                        history.record_rejected(
                            trigger,
                            cfg_path,
                            old_version,
                            next,
                            format!("runtime circuit stats rebuild failed: {e}"),
                        );
                        return false;
                    }
                }
            } else {
                None
            };
            //  防重放后端:独立签名判定是否重建(local↔redis 切换或 fail_mode 变化)。
            let next_replay_guard = if new_replay_guard != old_replay_guard {
                match build_replay_guard(&new_snap.runtime_state).await {
                    Ok(next) => Some(next),
                    Err(e) => {
                        tracing::error!(
                            trigger,
                            error = %e,
                            "reload rejected, runtime replay guard rebuild failed"
                        );
                        history.record_rejected(
                            trigger,
                            cfg_path,
                            old_version,
                            next,
                            format!("runtime replay guard rebuild failed: {e}"),
                        );
                        return false;
                    }
                }
            } else {
                None
            };
            let next_dynamic_store = if new_dynamic_store != old_dynamic_store {
                match build_dynamic_store(&new_snap.runtime_state, cfg_path).await {
                    Ok(next) => Some(next),
                    Err(e) => {
                        tracing::error!(
                            trigger,
                            error = %e,
                            "reload rejected, runtime dynamic store rebuild failed"
                        );
                        history.record_rejected(
                            trigger,
                            cfg_path,
                            old_version,
                            next,
                            format!("runtime dynamic store rebuild failed: {e}"),
                        );
                        return false;
                    }
                }
            } else {
                None
            };
            let next_blacklist_cfg = new_snap.runtime_state.blacklist.clone();
            let next_interface_disable_cfg = new_snap.runtime_state.interface_disable.clone();
            if let Err(e) = crate::security::blacklist::validate_config(&next_blacklist_cfg) {
                tracing::error!(
                    trigger,
                    error = %e,
                    "reload rejected, runtime blacklist config invalid"
                );
                history.record_rejected(
                    trigger,
                    cfg_path,
                    old_version,
                    next,
                    format!("runtime blacklist config invalid: {e}"),
                );
                return false;
            }
            if let Err(e) = crate::security::guard::validate_interface_disable_config(
                &next_interface_disable_cfg,
            ) {
                tracing::error!(
                    trigger,
                    error = %e,
                    "reload rejected, runtime interface disable config invalid"
                );
                history.record_rejected(
                    trigger,
                    cfg_path,
                    old_version,
                    next,
                    format!("runtime interface disable config invalid: {e}"),
                );
                return false;
            }
            let blacklist_store = next_dynamic_store
                .clone()
                .unwrap_or_else(|| runtime.dynamic_store.current());
            let interface_disable_store = blacklist_store.clone();
            let next_blacklist_ips = if next_blacklist_cfg.enabled {
                match crate::security::blacklist::load_blacklist_ips(
                    blacklist_store.as_ref(),
                    &next_blacklist_cfg.collection,
                )
                .await
                {
                    Ok(ips) => Some(ips),
                    Err(e) => {
                        tracing::error!(
                            trigger,
                            error = %e,
                            "reload rejected, runtime blacklist reload failed"
                        );
                        history.record_rejected(
                            trigger,
                            cfg_path,
                            old_version,
                            next,
                            format!("runtime blacklist reload failed: {e}"),
                        );
                        return false;
                    }
                }
            } else {
                None
            };
            let next_interface_disable_guard = if next_interface_disable_cfg.enabled {
                match crate::security::guard::load_dynamic_interface_guard(
                    interface_disable_store.as_ref(),
                    &next_interface_disable_cfg.collection,
                )
                .await
                {
                    Ok(guard) => Some(guard),
                    Err(e) => {
                        tracing::error!(
                            trigger,
                            error = %e,
                            "reload rejected, runtime interface disable reload failed"
                        );
                        history.record_rejected(
                            trigger,
                            cfg_path,
                            old_version,
                            next,
                            format!("runtime interface disable reload failed: {e}"),
                        );
                        return false;
                    }
                }
            } else {
                None
            };
            #[cfg(feature = "managed-registration")]
            let prepared_registration = if registration_changed {
                // 准备只联系候选连接，尚不摘除旧目标或取得持久注册写权。
                match runtime
                    .discovery
                    .prepare_registration_update(&new_snap)
                    .await
                {
                    Ok(prepared) => Some(prepared),
                    Err(error) => {
                        tracing::error!(trigger, %error, "registration candidate prepare failed");
                        history.record_rejected(
                            trigger,
                            cfg_path,
                            old_version,
                            next,
                            "discovery.registrations candidate preparation failed",
                        );
                        return false;
                    }
                }
            } else {
                None
            };
            let routes = new_snap.router.len();
            let guards = new_snap.interface_guard.rule_count();
            #[cfg(feature = "grpc-edge")]
            let prepared_edge_relay = if edge_relay_changed {
                match prepare_edge_cluster_reload(
                    runtime,
                    old_edge_cluster.clone(),
                    new_snap.grpc_edge_cluster.clone(),
                    old_edge_nacos,
                    new_snap.discovery.nacos.clone(),
                )
                .await
                {
                    Ok(prepared) => Some(prepared),
                    Err(error) => {
                        tracing::error!(trigger, error = %error, "gRPC edge relay prepare failed; old generation restored");
                        history.record_rejected(
                            trigger,
                            cfg_path,
                            old_version,
                            next,
                            format!("grpc_edge_cluster candidate prepare failed: {error:#}"),
                        );
                        return false;
                    }
                }
            } else {
                None
            };
            if let Some(config_watcher) = config_watcher {
                // 新依赖必须在快照可见前纳入精确复查，避免发布后的 Secret/schema 轮换落入空窗。
                // 原生注册只加速同一观察范围，系统事件循环阻塞时精确复查仍能确认候选。
                if let Err(error) = config_watcher
                    .reconcile(new_snap.config_watch.clone())
                    .await
                {
                    #[cfg(feature = "grpc-edge")]
                    if let Some(prepared) = prepared_edge_relay {
                        if let Err(error) = prepared.abort().await {
                            tracing::error!(%error, "old edge transport could not resume after candidate rejection");
                        }
                    }
                    tracing::error!(trigger, error = %error, "local config watcher reconcile failed; keeping old snapshot");
                    history.record_rejected(
                        trigger,
                        cfg_path,
                        old_version,
                        next,
                        format!("local config watcher reconcile failed: {error:#}"),
                    );
                    return false;
                }
            }
            let new_snap = Arc::new(new_snap);
            let archive_snapshot = new_snap.clone();
            let archive_history = history.clone();
            let archive_guard = apply_guard.clone();
            // 慢盘归档不能占用请求工作线程或持有文件事务。即使等待者退出，写权也保留到归档结束，
            // 避免另一候选在同一归档代上同时落盘。
            let prepared_archive = tokio::task::spawn_blocking(move || {
                let _archive_guard = archive_guard;
                // 受限启动只替换管理快照，归档和首个成功事件由当前租期内的实际接流确认登记。
                (!awaiting_startup).then(|| archive_history.prepare_archive(&archive_snapshot))
            })
            .await;
            let (mut prepared_archive, mut publication_error) = match prepared_archive {
                Ok(prepared) => (prepared, None),
                Err(error) => (
                    None,
                    Some(format!("configuration archive worker stopped: {error}")),
                ),
            };
            let mut retired_log = None;
            let mut archive = None;
            let archive_ready =
                prepared_archive.is_some() || (awaiting_startup && publication_error.is_none());
            // 在文件事务外排空撤回范围，等待超时不改变持久决定，亦不能跳过监听补偿。
            #[cfg(feature = "node-journal")]
            let mut withdrawals = Vec::new();
            #[cfg(feature = "node-journal")]
            let archive_ready = if archive_ready && history.catalog_state.get().is_some() {
                let previous = snap.load().plugins.clone();
                let budget = nabudget::RequestBudget::from_now(std::time::Duration::from_secs(5));
                match budget
                    .run(previous.drain_withdrawals(&new_snap.plugins))
                    .await
                {
                    Ok(Ok(permits)) => {
                        withdrawals = permits;
                        true
                    }
                    _ => {
                        publication_error = Some("catalog withdrawal could not drain".to_owned());
                        false
                    }
                }
            } else {
                archive_ready
            };
            let published = archive_ready && history.with_stable_local_files(|| {
                // 归档完成后仍要在文件事务内复验权威和期限，禁止准备期间失权或到期的候选开放路由。
                if candidate_fingerprint.is_none()
                    || (awaiting_startup && (history.plugin_restoration() != restoration
                        || snap.load().startup_open()
                        || new_snap.startup_open()))
                    || config_fingerprint(cfg_path).ok() != candidate_fingerprint
                    || snap.load().version != old_version
                {
                    return false;
                }
                // 目录事实也可能在异步准备期间变化；最终发布前复验，未知动作不能被旧候选绕过。
                if history.validate_candidate(&new_snap).is_err() {
                    return false;
                }
                // 来源状态与路由使用同一 ArcSwap；资源准备跨过有效期时拒绝整个候选，不延长旧证据。
                #[cfg(feature = "config-providers")]
                if new_snap
                    .providers
                    .as_ref()
                    .is_some_and(|providers| !providers.is_fresh())
                {
                    return false;
                }
                // 资源准备和最终文件门均已通过；先确认持久文件决定完成，再在同一文件事务内发布快照。
                #[cfg(feature = "node-journal")]
                let completed = if let Some(owner) = history.catalog_state.get() {
                    owner.publish(&snap.load(), &new_snap, &mut withdrawals)
                } else {
                    history.complete_local_publication(&new_snap)
                };
                #[cfg(not(feature = "node-journal"))]
                let completed = history.complete_local_publication(&new_snap);
                if let Err(error) = completed {
                    tracing::error!(%error, "local file publication completion was not confirmed");
                    return false;
                }
                if change_log {
                    // 其它候选门禁已经完成，文件不可用时旧快照与旧日志继续服务。
                    match runtime
                        .process_log
                        .as_ref()
                        .expect("log owner checked before preparing resources")
                        .install(&new_snap.process_log)
                    {
                        Ok(previous) => {
                            retired_log = previous;
                        }
                        Err(error) => {
                            publication_error =
                                Some(format!("process log output rejected: {error:#}"));
                            return false;
                        }
                    }
                }
                if next_admin_audit.is_some() {
                    // 先关闭旧审计追加，再发布新 owner，禁止在校验过的 spool 上迟到双写。
                    runtime
                        .admin_audit
                        .as_ref()
                        .expect("prepared audit replacement has active owner")
                        .begin_transition();
                }
                // 资源出队的最终授权复验与这次换版互斥；先发布撤权事实，旧流之后不能再释放旧秘密。
                #[cfg(feature = "xds-server")]
                let _xds_server_publication =
                    runtime.xds_server.as_ref().map(|m| m.publication_guard());
                #[cfg(feature = "admin-grpc")]
                let _management_publication = runtime
                    .management
                    .as_ref()
                    .map(|manager| manager.publication_guard());
                // 外发操作绑定原目的地；先撤销旧通知资格，再把新平台配置开放给动作节点。
                runtime
                    .blacklist
                    .notifications
                    .apply(new_snap.acl_notifications.clone());
                let publish = || {
                    // 同一提交点关闭旧入口并同步在途撤权，反向启动的业务门仍由管理通道确认。
                    let previous_plugins = snap.load().plugins.clone();
                    previous_plugins.handover(&new_snap.plugins, old_version, || {
                        snap.store(new_snap.clone());
                    });
                };
                if awaiting_startup {
                    publish();
                } else {
                    archive = Some(history.publish_archive(
                        next,
                        prepared_archive.take().expect("archive worker completed"),
                        publish,
                    ));
                }
                if !reuse_scoped_log {
                    new_snap.scoped_log.activate();
                }
                // 新快照已经对请求可见；收据提交失败只能保留未知，不能走候选未发布的监听补偿分支。
                if !awaiting_startup {
                    if let Err(error) = history.confirm_action_publication(&new_snap) {
                        tracing::error!(%error, "node action publication result remains unresolved");
                    }
                }
                true
            });
            #[cfg(feature = "node-journal")]
            drop(withdrawals);
            if !published {
                // 候选从未取得发布权；撤销候选传输并恢复旧监听，随后恢复旧依赖观察集合。
                #[cfg(feature = "grpc-edge")]
                if let Some(prepared) = prepared_edge_relay {
                    if let Err(error) = prepared.abort().await {
                        tracing::error!(%error, "old edge transport could not resume after candidate drift");
                    }
                }
                if let Some(watcher) = config_watcher {
                    if let Err(error) = watcher.reconcile(old_config_watch).await {
                        tracing::error!(%error, "old config observation could not be restored");
                    }
                }
                if let Some(archive) = prepared_archive {
                    // 具名候选撤回需要删除专属原文，释放文件事务后再清理，旧代请求可继续执行。
                    let _ = tokio::task::spawn_blocking(move || drop(archive)).await;
                }
                history.record_rejected(
                    trigger,
                    cfg_path,
                    old_version,
                    next,
                    publication_error
                        .as_deref()
                        .unwrap_or("configuration authority changed during resource preparation"),
                );
                return false;
            }
            #[cfg(feature = "lua-scripts")]
            // 只有成功交换快照后才提供发布通知资格，不让等待启动的管理快照提前开流。
            new_snap.notify_plugins_published();
            #[cfg(feature = "xds-client")]
            if let Some(prepared) = prepared_xds {
                // 快照已关闭旧 authority 的业务语义；立即撤销旧 task，
                // 再让候选身份从空 ACK 状态重新取证，迟到 stream 不能写新 owner 域。
                prepared.commit();
            }
            #[cfg(feature = "xds-server")]
            if let Some(prepared) = prepared_xds_server {
                // 身份和资源投影已经随快照生效；此后才开放候选监听并停止旧地址接收。
                prepared.commit();
            }
            #[cfg(feature = "admin-grpc")]
            if let Some(prepared) = prepared_management {
                // 完整身份和成员已随快照发布，候选此时才可开始接收，旧地址立即失去RPC授权。
                prepared.commit().await;
            }
            if let (Some(active), Some(candidate)) = (&runtime.access_log, &next_access_log) {
                active.replace(candidate);
            }
            if let (Some(active), Some(candidate)) = (&runtime.admin_audit, &next_admin_audit) {
                active.replace(candidate).await;
            }
            if let (Some(active), Some(candidate)) = (&runtime.http_cache, next_http_cache) {
                active.replace(candidate);
            }
            if let (Some(active), Some(candidate)) = (&runtime.telemetry, next_telemetry) {
                let drain = Duration::from_millis(
                    new_snap
                        .proxies
                        .iter()
                        .map(|proxy| proxy.timeouts.drain_timeout_ms)
                        .max()
                        .unwrap_or(30_000)
                        .max(1),
                );
                active.replace(candidate, drain);
            }
            if let Some(active) = &runtime.telemetry {
                active.bind_log(&new_snap.scoped_log);
            }
            #[cfg(feature = "grpc-edge")]
            if let Some(prepared) = prepared_edge_relay {
                prepared.commit().await;
            }
            if let Some(prepared) = prepared_listener_topology {
                // prepare 已完成所有可能失败的 bind/TLS 构建；commit 只启动新 accept task，
                // 再通知旧 task 停 accept。旧 task 已交出的连接各自持有 IO/快照继续 drain。
                prepared.commit();
            }
            if let Some(next) = next_rate_limiter {
                runtime.rate_limiter.replace(next);
            }
            if let Some(next) = next_conn_limiter {
                runtime.conn_limiter.replace(next);
            }
            if let Some(next) = next_circuit_stats {
                runtime.circuit_stats.replace(next);
            }
            if let Some(next) = next_replay_guard {
                runtime.replay_guard.replace(next);
            }
            if let Some(next) = next_dynamic_store {
                runtime.dynamic_store.replace(next);
            }
            if let Err(e) = runtime.blacklist.apply_config(&next_blacklist_cfg) {
                tracing::error!(trigger, error = %e, "blacklist config apply failed after validation");
            }
            if let Some(ips) = next_blacklist_ips {
                runtime.blacklist.replace_entries(ips);
            } else {
                runtime.blacklist.clear();
            }
            if let Err(e) = runtime
                .interface_disable
                .apply_config(&next_interface_disable_cfg)
            {
                tracing::error!(trigger, error = %e, "interface disable config apply failed after validation");
            }
            if let Some(guard) = next_interface_disable_guard {
                runtime.interface_disable.replace_guard(guard);
            } else {
                runtime.interface_disable.clear();
            }
            // 集合和预载缓存均已决定后再唤醒，读者先订阅当前来源并重读，封住换代期间漏事件的窗口。
            runtime.dynamic_store.request_refresh();
            runtime.discovery.reconcile(&new_snap);
            #[cfg(feature = "managed-registration")]
            if let Some(prepared) = prepared_registration {
                // 只有监听与快照均提交后才进入写权交接，未知结果保持新注册关闭。
                if let Err(error) = runtime
                    .discovery
                    .activate_registration_update(&new_snap, prepared)
                    .await
                {
                    tracing::error!(trigger, %error, "registration handoff did not acquire active publication");
                }
            }
            if let Some(proxy) = &runtime.proxy {
                proxy.reconcile_runtime_identities(&new_snap);
            }
            if new_snap.long_connections.drain_on_config_change {
                let grace = Duration::from_millis(new_snap.long_connections.drain_grace_ms);
                let scheduled = runtime.conn_registry.schedule_drain_stale(next, grace);
                tracing::info!(
                    version = next,
                    scheduled,
                    grace_ms = new_snap.long_connections.drain_grace_ms,
                    "scheduled stale long-connection drain after config reload"
                );
            }
            version.store(next, Ordering::Relaxed);
            let event_trigger = trigger.to_owned();
            let event_path = cfg_path.to_owned();
            // 历史淘汰会删除具名归档，旧 writer 也可能需要刷盘。只在发布锁外的阻塞任务回收。
            let _ = tokio::task::spawn_blocking(move || {
                if let Some(archive) = archive {
                    history.record_published(
                        &event_trigger,
                        &event_path,
                        old_version,
                        &new_snap,
                        archive,
                    );
                }
                drop(retired_log);
            })
            .await;
            tracing::info!(
                trigger,
                version = next,
                routes,
                interface_rules = guards,
                "config reloaded"
            );
            true
        }
        // 拒绝整个非法候选并保留旧快照，不能向数据面发布半完成配置。
        Err(e) => {
            let reason = crate::extensions::platform::rejection_summary(&e);
            tracing::error!(trigger, error = %reason, "reload rejected, keep old config");
            history.record_rejected(trigger, cfg_path, old_version, next, reason);
            false
        }
    }
}

/// 业务作用：找出远程配置候选试图覆盖的首个本机 bootstrap 权威字段。
///
/// 比较基线使用当前已生效快照：进程启动时它来自本地文件；本地受信通道若显式调整 bootstrap
/// 配置并成功换版，后续远程候选也必须继续与新的本地基线一致。被拒候选不会污染基线。
///
/// 参数说明：
/// - `current`：当前已发布的本地权限基线。
/// - `candidate`：来自配置中心或集群命令、尚未提交的完整候选。
///
/// 返回：首个越过本地权限边界的配置域；未改变启动权威时为空。
pub(crate) fn remote_bootstrap_change(
    current: &GatewaySnapshot,
    candidate: &GatewaySnapshot,
) -> Option<&'static str> {
    // 普通远程文档没有逐节点插件批准，任何安装、授权、实际部署或路由计划改变都必须拒绝。
    if !current.plugins.same_inventory(&candidate.plugins) {
        return Some("plugins");
    }
    shared_bootstrap_change(current, candidate)
}

/// 业务作用：为普通远程文档和单独核准的插件动作检查共同的启动权威边界。
///
/// 参数说明:
/// - `current`：当前节点已生效的启动配置。
/// - `candidate`：仍在私有工作区中的本机候选。
///
/// 返回：首个不能远程更改的配置域。调用方还须单独验证插件清单不变或持有逐节点批准。
pub(crate) fn shared_bootstrap_change(
    current: &GatewaySnapshot,
    candidate: &GatewaySnapshot,
) -> Option<&'static str> {
    if current.admin_auth != candidate.admin_auth {
        return Some("admin.auth");
    }
    // 即便已经批准插件变更，也不允许切换配置语义或审批权威。
    if current.plugins.unified() != candidate.plugins.unified()
        || (current.plugins.unified() && current.admin_approval != candidate.admin_approval)
    {
        return Some("plugins");
    }
    if current.admin_operations != candidate.admin_operations {
        // 配置中心不能恢复本地关闭的写入口，也不能切换持久操作权威。
        return Some("admin.operations");
    }
    #[cfg(feature = "admin-grpc")]
    if !crate::admin::management::same_authority(
        current.admin_management.as_deref(),
        candidate.admin_management.as_deref(),
    ) {
        // 远程业务配置不能重定向管理流量或替换节点信任，否则会扩大配置中心写入者的控制权限。
        return Some("admin.management authority");
    }
    if !current.admin_audit.same_bootstrap(&candidate.admin_audit) {
        return Some("admin.audit");
    }
    if rate_limiter_config_signature(&current.runtime_state)
        != rate_limiter_config_signature(&candidate.runtime_state)
        || circuit_stats_config_signature(&current.runtime_state)
            != circuit_stats_config_signature(&candidate.runtime_state)
        || replay_guard_config_signature(&current.runtime_state)
            != replay_guard_config_signature(&candidate.runtime_state)
    {
        return Some("runtime_state.rate_limiter/redis");
    }
    if dynamic_store_config_signature(&current.runtime_state)
        != dynamic_store_config_signature(&candidate.runtime_state)
    {
        return Some("runtime_state.store");
    }
    if crate::cache::http::runtime_config_signature(&current.runtime_state.http_cache)
        != crate::cache::http::runtime_config_signature(&candidate.runtime_state.http_cache)
    {
        return Some("runtime_state.http_cache connection/prefix/channel");
    }
    if crate::observability::telemetry::config_signature(&current.telemetry)
        != crate::observability::telemetry::config_signature(&candidate.telemetry)
    {
        return Some("telemetry exporter/sampling");
    }
    if !current.access_log.same_sink_topology(&candidate.access_log) {
        return Some("access_log queue/sink topology");
    }
    if let Some(field) = crate::config::centers::restart_field(current, candidate) {
        return Some(field);
    }
    if !crate::upstream::managed_registration::same_topology(current, candidate) {
        return Some("discovery.registrations");
    }
    if !same_discovery_bootstrap(current, candidate) {
        return Some("discovery.nacos connection/identity");
    }
    if !same_config_source_bootstrap(&current.config_source.nacos, &candidate.config_source.nacos) {
        return Some("config_source.nacos");
    }
    #[cfg(feature = "config-providers")]
    if match (&current.providers, &candidate.providers) {
        (None, None) => false,
        (Some(current), Some(candidate)) => !current.same_authority(candidate),
        _ => true,
    } {
        return Some("configuration provider authority");
    }
    if !same_tls_secret_references(current, candidate) {
        return Some("TLS private-key/credential path");
    }
    None
}

/// 业务作用：比较发现后端的启动期参数，防止仅换快照却保留指向旧后端的任务。
fn same_discovery_bootstrap(current: &GatewaySnapshot, candidate: &GatewaySnapshot) -> bool {
    let current = &current.discovery.nacos;
    let candidate = &candidate.discovery.nacos;
    current.enabled == candidate.enabled
        && current.server_addr == candidate.server_addr
        && current.namespace == candidate.namespace
        && current.group == candidate.group
        && current.app_name == candidate.app_name
        && current.discovery_ip == candidate.discovery_ip
        && current.username == candidate.username
        && current.password == candidate.password
}

/// 业务作用：识别配置来源的启动期变化，避免活动 watcher 与已发布事实源不一致。
///
/// 参数说明：
/// - `current`：当前本地权威绑定的配置订阅参数。
/// - `candidate`：远端候选要求使用的配置订阅参数。
///
/// 返回：全部启动参数相同时为真；远端不能改写本机预填但未启用的参数。
fn same_config_source_bootstrap(
    current: &NacosConfigSourceCfg,
    candidate: &NacosConfigSourceCfg,
) -> bool {
    crate::config::centers::same_nacos_config_bootstrap(current, candidate)
}

/// 业务作用：比较证书秘密引用，使内容刷新与引用目标切换采用正确的重载路径。
fn same_tls_secret_references(current: &GatewaySnapshot, candidate: &GatewaySnapshot) -> bool {
    if current.proxies.len() != candidate.proxies.len() {
        return false;
    }
    current
        .proxies
        .iter()
        .zip(candidate.proxies.iter())
        .all(
            |(current, candidate)| match (&current.tls, &candidate.tls) {
                (None, None) => true,
                (Some(current), Some(candidate)) => {
                    current.key_file == candidate.key_file
                        && current.keypair_manifest_file == candidate.keypair_manifest_file
                        && current.client_auth == candidate.client_auth
                        && current.certs.len() == candidate.certs.len()
                        && current
                            .certs
                            .iter()
                            .zip(candidate.certs.iter())
                            .all(|(current, candidate)| current.key_file == candidate.key_file)
                        && match (&current.acme, &candidate.acme) {
                            (None, None) => true,
                            (Some(current), Some(candidate)) => {
                                current.directory_ca_file == candidate.directory_ca_file
                                    && current.account_credentials_file
                                        == candidate.account_credentials_file
                                    && current.dns01 == candidate.dns01
                            }
                            _ => false,
                        }
                }
                _ => false,
            },
        )
}

/// 业务作用：串行消费所有配置来源事件，执行内容去重并确保全进程只有一条本地 reload 提交链。
///
/// 参数说明：
/// - `state`：聚合发布权威、watcher 和首版指纹
/// - `rx`：控制有界事件合并。
/// - `debounce`：控制有界事件合并。
///
/// 返回：任务持续运行至所有事件发送端关闭；单次失败只记录拒绝并继续服务后续候选。
async fn reload_worker(
    state: ReloadWorkerState,
    mut rx: mpsc::Receiver<ReloadEvent>,
    debounce: Duration,
) {
    let ReloadWorkerState {
        cfg_path,
        snap,
        version,
        runtime,
        history,
        config_watcher,
        initial_fingerprint,
    } = state;
    let mut last_hashes = HashMap::new();
    if let Some(hash) = initial_fingerprint {
        last_hashes.insert(cfg_path.clone(), hash);
    }

    loop {
        let (refresh_ms, refresh_cfg_path) = {
            let active = snap.load();
            (
                active.remote_secret_refresh_ms,
                active.source_config_path.as_ref().clone(),
            )
        };
        let first = if let Some(refresh_ms) = refresh_ms {
            tokio::select! {
                event = rx.recv() => {
                    let Some(event) = event else {
                        break;
                    };
                    event
                }
                _ = tokio::time::sleep(Duration::from_millis(refresh_ms)) => {
                    ReloadEvent::RemoteSecret {
                        cfg_path: refresh_cfg_path
                    }
                }
            }
        } else {
            let Some(event) = rx.recv().await else {
                break;
            };
            event
        };
        if !debounce.is_zero() {
            tokio::time::sleep(debounce).await;
        }
        let trigger = drain_reload_events(first, &mut rx);
        let source_cfg_path = trigger.cfg_path(&cfg_path);

        let applied = match config_fingerprint(&source_cfg_path) {
            Ok(hash)
                if !matches!(trigger, ReloadEvent::RemoteSecret {
                    ..
                })
                    && last_hashes.get(&source_cfg_path) == Some(&hash)
                    // 相同原文仍可能承载待发布动作；未知 head 也不能去重，后续完整发布门负责拒绝。
                    && !history.action_publication_pending().unwrap_or(true) =>
            {
                tracing::debug!(
                    trigger = trigger.as_str(),
                    cfg = %source_cfg_path.display(),
                    "reload skipped; config unchanged"
                );
                true
            }
            Ok(hash) => {
                // 具名 Nacos 使用同一选择器，但每代模块文件路径不同，必须同步更新依赖观察。
                let rewatch = trigger.uses_local_watch()
                    || (matches!(trigger, ReloadEvent::Nacos { .. })
                        && source_cfg_path == cfg_path);
                let local_watcher = rewatch.then_some(config_watcher.as_ref()).flatten();
                if apply_reload_with_watch(
                    &source_cfg_path,
                    &snap,
                    &version,
                    &runtime,
                    trigger.as_str(),
                    &history,
                    local_watcher,
                )
                .await
                {
                    last_hashes.insert(source_cfg_path, hash);
                    true
                } else {
                    false
                }
            }
            Err(e) => {
                tracing::error!(
                    trigger = trigger.as_str(),
                    cfg = %source_cfg_path.display(),
                    error = %e,
                    "reload rejected before build; cannot fingerprint config"
                );
                // 此候选未得到指纹，拒绝收据保持空指纹，避免重读并把后来到达的原文记到本次失败。
                let active = snap.load().version;
                history.for_candidate(None).record_rejected(
                    trigger.as_str(),
                    &source_cfg_path,
                    active,
                    active.saturating_add(1),
                    format!("cannot fingerprint config: {e}"),
                );
                false
            }
        };
        if let ReloadEvent::Nacos {
            applied: Some(reply),
            ..
        } = trigger
        {
            // 队列受理没有发布权；观察器必须收到实际结果才能切换远端订阅清单。
            let _ = reply.send(applied);
        }
    }
}

/// 业务作用：在去抖窗口后合并已经排队的 reload 事件，减少同一磁盘动作造成的重复候选构建。
///
/// 参数说明：
/// - `first`：是本轮首事件
/// - `rx`：是唯一 worker 的事件接收端。
///
/// 返回：按来源优先级合并后的单一事件，不丢失 Nacos 私有候选路径。
fn drain_reload_events(first: ReloadEvent, rx: &mut mpsc::Receiver<ReloadEvent>) -> ReloadEvent {
    let mut trigger = first;
    while let Ok(next) = rx.try_recv() {
        trigger = merge_reload_events(trigger, next);
    }
    trigger
}

/// 业务作用：确定两个 reload 事件的合并优先级，防止本地噪声覆盖已物化的远端候选路径。
///
/// 参数说明：
/// - `current`：是当前聚合结果
/// - `next`：是随后到达的事件。
///
/// 返回：Nacos 候选优先，其次主配置、附加依赖、SIGHUP 和远程刷新；保留被选事件路径。
fn merge_reload_events(current: ReloadEvent, next: ReloadEvent) -> ReloadEvent {
    if matches!(
        current,
        ReloadEvent::Nacos {
            applied: Some(_),
            ..
        }
    ) {
        return current;
    }
    match next {
        ReloadEvent::Nacos {
            ..
        } => next,
        ReloadEvent::File => match current {
            ReloadEvent::Nacos {
                ..
            } => current,
            ReloadEvent::File
            | ReloadEvent::Dependency
            | ReloadEvent::Sighup
            | ReloadEvent::RemoteSecret {
                ..
            } => ReloadEvent::File,
        },
        ReloadEvent::Dependency => match current {
            ReloadEvent::Nacos {
                ..
            }
            | ReloadEvent::File => current,
            ReloadEvent::Dependency
            | ReloadEvent::Sighup
            | ReloadEvent::RemoteSecret {
                ..
            } => ReloadEvent::Dependency,
        },
        ReloadEvent::Sighup => match current {
            ReloadEvent::Nacos {
                ..
            }
            | ReloadEvent::File
            | ReloadEvent::Dependency => current,
            ReloadEvent::Sighup
            | ReloadEvent::RemoteSecret {
                ..
            } => ReloadEvent::Sighup,
        },
        ReloadEvent::RemoteSecret {
            ..
        } => current,
    }
}

/// 业务作用：用同一配置计划建立 naml 通知与精确路径复查，避免首个 profile 创建遗漏后长期停留在旧版。
///
/// 参数说明：
/// - `initial_plan`：来自启动成功快照。
/// - `initial_fingerprint`：与启动快照一起提交的原文指纹。
/// - `remote_named`：具名 Nacos 已通过推送观察业务原文，本机只需精确路径复查。
/// - `tx`：是统一 reload worker 的有界事件入口。
///
/// 返回：精确观察线程启动后返回对账句柄；线程创建失败时返回 `None`，SIGHUP 仍可工作。
fn spawn_file_watch(
    initial_plan: ConfigWatchPlan,
    initial_fingerprint: Option<u64>,
    remote_named: bool,
    tx: mpsc::Sender<ReloadEvent>,
) -> Option<ConfigWatchReconciler> {
    let (command_tx, command_rx) = thread_channel::sync_channel(1);
    let (ready_tx, ready_rx) = thread_channel::sync_channel(1);
    let native = if remote_named {
        None
    } else {
        spawn_native_file_watch(initial_plan.clone(), tx.clone())
    };
    if let Err(error) = std::thread::Builder::new()
        .name("gateway-config-watch".to_owned())
        .spawn(move || {
            run_file_watch(
                initial_plan,
                initial_fingerprint,
                tx,
                command_rx,
                ready_tx,
                native,
            )
        })
    {
        tracing::error!(%error, "local config watcher thread unavailable; file hot reload disabled");
        return None;
    }
    // 首个活动代已通过完整校验。只等待精确路径基线，不等待原生事件循环启动。
    if matches!(
        ready_rx.recv_timeout(Duration::from_millis(250)),
        Err(thread_channel::RecvTimeoutError::Disconnected)
    ) {
        return None;
    }
    Some(ConfigWatchReconciler {
        tx: command_tx,
    })
}

/// 业务作用：在独立线程管理 naml 原生通知，保留精确路径复查的独立运行权。
///
/// 参数说明：
/// - `initial_plan`：首个活动快照的观察范围。
/// - `tx`：接收文件变更提示的发布队列。
///
/// 返回：最新观察计划的通知端；原生线程创建失败时精确路径继续复查。
fn spawn_native_file_watch(
    initial_plan: ConfigWatchPlan,
    tx: mpsc::Sender<ReloadEvent>,
) -> Option<watch::Sender<Arc<ConfigWatchPlan>>> {
    let (plans, updates) = watch::channel(Arc::new(initial_plan));
    let result = std::thread::Builder::new()
        .name("gateway-config-native-watch".to_owned())
        .spawn(move || run_native_file_watch(updates, tx));
    if let Err(error) = result {
        tracing::warn!(%error, "native config notification thread unavailable");
        return None;
    }
    Some(plans)
}

/// 业务作用：增量登记原生目录，过滤落后于精确观察计划的通知。
///
/// 参数说明：
/// - `updates`：发布任务所需的最新观察计划。
/// - `tx`：接收仍在当前观察计划内的变更提示。
///
/// 返回：观察计划入口关闭后退出；注册失败时等待新计划，精确复查仍可触发重载。
fn run_native_file_watch(
    mut updates: watch::Receiver<Arc<ConfigWatchPlan>>,
    tx: mpsc::Sender<ReloadEvent>,
) {
    let installed = Arc::new(ArcSwapOption::empty());
    let requested = updates.clone();
    let confirmed = installed.clone();
    let hint = move |event| {
        // 底层注册可能迟到，只有与当前精确计划一致的原生提示才能触发重载。
        if confirmed
            .load()
            .as_ref()
            .is_some_and(|plan| Arc::ptr_eq(plan, &requested.borrow()))
        {
            // 原生线程不可等待发布队列，队列满时由精确路径复查补发。
            let _ = tx.try_send(ReloadEvent::from_yml_watch(event));
        }
    };
    let mut watcher: Option<YmlWatcher> = None;
    loop {
        let plan = updates.borrow_and_update().clone();
        let result = match &mut watcher {
            Some(watcher) => watcher.reconcile(plan.sources(), plan.dependencies()),
            None => {
                YmlWatcher::new(plan.sources(), plan.dependencies(), hint.clone()).map(|native| {
                    watcher = Some(native);
                })
            }
        };
        match result {
            Ok(()) => installed.store(Some(plan)),
            Err(error) => {
                tracing::warn!(%error, "native config notifications unavailable; precise path checks remain active");
            }
        }
        if futures::executor::block_on(updates.changed()).is_err() {
            break;
        }
    }
}

/// 业务作用：串行确认精确依赖的变更并补发通知，不让原生监听阻塞配置发布。
///
/// 参数说明：
/// - `initial_plan`：首个活动快照的观察范围。
/// - `initial_fingerprint`：首个活动快照的原文指纹。
/// - `tx`：接收本地配置变更的发布队列。
/// - `commands`：发布前的观察对账请求，发送端关闭即撤销观察权。
/// - `ready`：只有首个观察范围成功登记才通知启动方。
/// - `native`：可选的原生观察计划通知端，发送最新计划无需等待系统事件循环。
///
/// 返回：观察入口关闭时退出，并通知原生线程回收其资源。
fn run_file_watch(
    initial_plan: ConfigWatchPlan,
    initial_fingerprint: Option<u64>,
    tx: mpsc::Sender<ReloadEvent>,
    commands: thread_channel::Receiver<ConfigWatchCommand>,
    ready: thread_channel::SyncSender<()>,
    native: Option<watch::Sender<Arc<ConfigWatchPlan>>>,
) {
    // 原生监听注册期间可能错过通知，先为现有和缺失目标建立对照。
    let mut sources = FileObservations::default();
    let mut dependencies = FileObservations::default();
    sources.reconcile(initial_plan.sources().watch_files());
    dependencies.reconcile(initial_plan.dependencies().iter().map(PathBuf::as_path));
    tracing::info!(
        base = %initial_plan.sources().base_file().display(),
        profile_candidates = initial_plan.sources().profile_watch_files().len(),
        dependencies = initial_plan.dependencies().len(),
        "watching naml configuration sources"
    );
    let _ = ready.send(());
    // 监听登记后再比对启动快照，覆盖快照构建与首次目录观察之间的变更。
    let mut pending = match config_fingerprint(initial_plan.sources().base_file()) {
        Ok(current) if initial_fingerprint.is_some_and(|active| active != current) => {
            Some(ReloadEvent::File)
        }
        Ok(_) => None,
        Err(error) => {
            tracing::warn!(%error, "initial config fingerprint recheck failed");
            Some(ReloadEvent::File)
        }
    };
    let mut next_check = Instant::now();
    loop {
        if Instant::now() >= next_check {
            let sources_changed = sources.changed();
            let dependencies_changed = dependencies.changed();
            if sources_changed {
                pending = Some(ReloadEvent::File);
            } else if dependencies_changed && pending.is_none() {
                pending = Some(ReloadEvent::Dependency);
            }
            if let Some(event) = pending.take() {
                match tx.try_send(event) {
                    Ok(()) => {}
                    // 复查基线已前进，保留提示直到发布队列有余量。
                    Err(mpsc::error::TrySendError::Full(event)) => pending = Some(event),
                    Err(mpsc::error::TrySendError::Closed(_)) => return,
                }
            }
            next_check = Instant::now() + RECHECK_INTERVAL;
        }
        match commands.recv_timeout(next_check.saturating_duration_since(Instant::now())) {
            Ok(ConfigWatchCommand {
                plan,
                completed,
            }) => {
                // 先登记精确目标，发布者收到回执后才能开放使用这些依赖的新快照。
                sources.reconcile(plan.sources().watch_files());
                dependencies.reconcile(plan.dependencies().iter().map(PathBuf::as_path));
                if let Some(native) = &native {
                    native.send_replace(Arc::new(plan));
                }
                let _ = completed.send(());
            }
            Err(thread_channel::RecvTimeoutError::Timeout) => {}
            Err(thread_channel::RecvTimeoutError::Disconnected) => return,
        }
    }
}

/// 业务作用：把进程已持有的 SIGHUP 转成唯一配置发布者可以处理的事件。
/// 参数说明：
/// - `hup`：开放监听前注册的信号流，保存启动阶段已经到达的请求。
/// - `tx`：配置发布者的有界事件入口。
///
/// 返回：启动信号转发任务，事件入口关闭即释放进程接收器。
fn spawn_sighup(mut hup: tokio::signal::unix::Signal, tx: mpsc::Sender<ReloadEvent>) {
    tokio::spawn(async move {
        while hup.recv().await.is_some() {
            if tx.send(ReloadEvent::Sighup).await.is_err() {
                break;
            }
        }
    });
}

/// 业务作用：在独立控制线程观察 Nacos，仅物化远端候选，不覆盖操作者的启动文件。
///
/// 参数说明：
/// - `bootstrap_cfg_path`：固定来源和目录
/// - `cfg`：初始快照已验证且取得总开关授权的 Nacos 配置，线程不重新读取开关。
/// - `tx`：通知 reload
/// - `history`：提供文件事务。
/// - `dynamic`：提供独立配置中心读取观测，不改变实例目录。
///
/// 返回：启动观察线程；线程或 runtime 创建失败只记录错误，不开放未经验证的配置。
fn spawn_nacos_config_watch(
    bootstrap_cfg_path: PathBuf,
    cfg: NacosConfigSourceCfg,
    tx: mpsc::Sender<ReloadEvent>,
    history: ConfigHistory,
    dynamic: Arc<DynamicUpstreamStore>,
) {
    // Nacos SDK 配置 watch 组合出的 future 在真实 feature 下不保证满足 `tokio::spawn` 的 Send 约束。
    // 它是低频控制面任务,放进独立 current-thread runtime 可隔离该约束,也不占用数据面 worker。
    let spawn_result = std::thread::Builder::new()
        .name("gateway-nacos-config-watch".to_string())
        .spawn(move || {
            let runtime = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(runtime) => runtime,
                Err(e) => {
                    tracing::error!(error = %e, "Nacos config watch runtime init failed");
                    return;
                }
            };
            runtime.block_on(run_nacos_config_watch_loop(
                bootstrap_cfg_path,
                cfg,
                tx,
                history,
                dynamic,
            ));
        });
    if let Err(e) = spawn_result {
        tracing::error!(error = %e, "spawn Nacos config watch thread failed");
    }
}

/// 业务作用：维持远端配置观察，依赖失联时按固定退避重连并保留已上线快照。
///
/// 参数说明：
/// - `bootstrap_cfg_path`：固定来源
/// - `cfg`：初始快照冻结的订阅身份和文档目录。
/// - `tx`：提交通知
/// - `history`：提供进程统一文件事务。
/// - `dynamic`：保留同一bootstrap的实际读取结果。
///
/// 返回：来源未启用或配置非法时结束，否则持续观察。
async fn run_nacos_config_watch_loop(
    bootstrap_cfg_path: PathBuf,
    cfg: NacosConfigSourceCfg,
    tx: mpsc::Sender<ReloadEvent>,
    history: ConfigHistory,
    dynamic: Arc<DynamicUpstreamStore>,
) {
    if !cfg.enabled {
        return;
    }
    if let Err(e) = validate_nacos_config_source(&cfg) {
        tracing::error!(error = %e, "Nacos config source disabled; invalid config_source.nacos");
        return;
    }
    let backoff = Duration::from_millis(cfg.reconnect_backoff_ms.max(100));
    loop {
        if let Err(e) =
            run_nacos_config_watch_once(&bootstrap_cfg_path, &cfg, &tx, &history, &dynamic).await
        {
            tracing::warn!(error = %e, "Nacos config watch failed; reconnecting");
        }
        tokio::time::sleep(backoff).await;
    }
}

/// 业务作用：订阅配置变更并周期复核远端事实，使可选节点候选的创建和删除都能收敛。
///
/// 参数说明：
/// - `bootstrap_cfg_path`：定位物化目录
/// - `cfg`：是固定来源
/// - `tx`：通知 reload owner
/// - `history`：串行化物化与发布。
/// - `dynamic`：接收实际连接和完整读取观测，物化与发布仍独立裁决。
///
/// 返回：连接、完整读取、物化或通知失败时退出并由外层退避重连，失败不发布混合文档。
async fn run_nacos_config_watch_once(
    bootstrap_cfg_path: &Path,
    cfg: &NacosConfigSourceCfg,
    tx: &mpsc::Sender<ReloadEvent>,
    history: &ConfigHistory,
    dynamic: &DynamicUpstreamStore,
) -> Result<()> {
    let props = nacos_config_props(cfg);
    let client = nasa::config::nacos::NacosConfigClient::connect(&props).await;
    if client.is_err() {
        dynamic.configuration_observations.record(cfg, false);
    }
    let client = client?;
    let refs = nacos_config_refs(cfg);
    let watched = client.watch_many_channel(refs.clone()).await;
    if watched.is_err() {
        dynamic.configuration_observations.record(cfg, false);
    }
    let (_guard, mut rx) = watched?;
    // 订阅缓存可保留已删除文档，不能成为撤回候选的事实源。专用读取连接不注册 listener，
    // 每次 fetch 都复核服务端完整集合；通知只是加速信号，不授予发布权。
    let reader = nasa::config::nacos::NacosConfigClient::connect(&props).await;
    if reader.is_err() {
        dynamic.configuration_observations.record(cfg, false);
    }
    let reader = reader?;
    let fetched = tokio::time::timeout(Duration::from_secs(10), reader.fetch_many(&refs))
        .await
        .context("Nacos configuration read deadline exceeded")
        .and_then(|value| value);
    dynamic
        .configuration_observations
        .record(cfg, fetched.is_ok());
    let mut current = fetched?;
    let cfg_path = history.with_exclusive_local_files(|| {
        materialize_nacos_config_bundle(bootstrap_cfg_path, cfg, &current)
    })?;
    tx.send(ReloadEvent::Nacos {
        cfg_path,
        applied: None,
    })
    .await?;
    let mut reconcile = tokio::time::interval(Duration::from_secs(2));
    reconcile.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    reconcile.tick().await;
    loop {
        tokio::select! {
            changed = rx.changed() => {
                changed?;
            }
            _ = reconcile.tick() => {}
        }
        let fetched = tokio::time::timeout(Duration::from_secs(10), reader.fetch_many(&refs))
            .await
            .context("Nacos configuration read deadline exceeded")
            .and_then(|value| value);
        // 配置内容未变仍是真正远端确认；物化或发布失败不能倒改这次读取结果。
        dynamic
            .configuration_observations
            .record(cfg, fetched.is_ok());
        let next = fetched?;
        if next == current {
            continue;
        }
        // 完整读取成功后才替换物化内容；required 文档缺席或依赖故障都保留上一次有效集合。
        let cfg_path = history.with_exclusive_local_files(|| {
            materialize_nacos_config_bundle(bootstrap_cfg_path, cfg, &next)
        })?;
        tx.send(ReloadEvent::Nacos {
            cfg_path,
            applied: None,
        })
        .await?;
        current = next;
    }
}

/// 业务作用：构造 Nacos 配置中心连接参数。
///
/// 参数说明：
/// - `cfg`: `config_source.nacos` 配置。
pub(crate) fn nacos_config_props(cfg: &NacosConfigSourceCfg) -> nasa::config::nacos::NacosProps {
    let mut props = nasa::config::nacos::NacosProps::new(&cfg.server_addr)
        .with_namespace(&cfg.namespace)
        .with_group(&cfg.group)
        .with_app_name(&cfg.app_name);
    if !cfg.username.is_empty() || !cfg.password.is_empty() {
        props = props.with_auth(&cfg.username, &cfg.password);
    }
    props
}

/// 业务作用：构造网关统一配置需要 watch 的 Nacos dataId 列表。
///
/// 参数说明：
/// - `cfg`: `config_source.nacos` 配置。
fn nacos_config_refs(cfg: &NacosConfigSourceCfg) -> Vec<nasa::config::nacos::ConfigRef> {
    let node_id = std::env::var("GW_NODE_ID").ok();
    nacos_config_refs_for_node(cfg, node_id.as_deref())
}

/// 业务作用：根据可选稳定节点身份构造 Nacos 必需全局 bundle 与可选 canary override 订阅集。
///
/// 参数说明：
/// - `cfg`：是配置源
/// - `node_id`：为空时只订阅全局事实。
///
/// 返回：原子 bundle 模式返回一个必需文档和至多一个可选 override；兼容模式返回三个必需 YAML 文档。
fn nacos_config_refs_for_node(
    cfg: &NacosConfigSourceCfg,
    node_id: Option<&str>,
) -> Vec<nasa::config::nacos::ConfigRef> {
    if !cfg.bundle_data_id.trim().is_empty() {
        let mut refs = vec![
            nasa::config::nacos::ConfigRef::required(cfg.bundle_data_id.clone())
                .with_group(cfg.group.clone())
                .with_file_extension("json"),
        ];
        if let Some(node_id) = node_id {
            if let Ok(data_id) = nacos_canary_data_id(cfg, node_id) {
                // 节点专属 override 不存在是正常稳态；其它依赖错误由 nanacos 保持失败闭合。
                refs.push(
                    nasa::config::nacos::ConfigRef::optional(data_id)
                        .with_group(cfg.group.clone())
                        .with_file_extension("json"),
                );
            } else {
                tracing::error!("GW_NODE_ID cannot be used for Nacos canary config; only base bundle will be watched");
            }
        }
        return refs;
    }
    vec![
        nasa::config::nacos::ConfigRef::required(cfg.gateway_data_id.clone())
            .with_group(cfg.group.clone())
            .with_file_extension("yaml"),
        nasa::config::nacos::ConfigRef::required(cfg.interface_guard_data_id.clone())
            .with_group(cfg.group.clone())
            .with_file_extension("yaml"),
        nasa::config::nacos::ConfigRef::required(cfg.sentinel_rules_data_id.clone())
            .with_group(cfg.group.clone())
            .with_file_extension("yaml"),
    ]
}

/// 业务作用：为指定网关节点派生唯一的 Nacos canary override dataId，使候选配置只影响被选节点。
///
/// 参数说明：
/// - `cfg`：提供全局原子 bundle 身份
/// - `node_id`：是成员注册和本节点环境共享的稳定身份。
///
/// 返回：输入合法时返回长度有界且不会与全局 bundle 冲突的 dataId；缺少原子 bundle 或非法身份时失败。
pub(crate) fn nacos_canary_data_id(cfg: &NacosConfigSourceCfg, node_id: &str) -> Result<String> {
    let node_id = node_id.trim();
    anyhow::ensure!(
        !cfg.bundle_data_id.trim().is_empty(),
        "Nacos canary rollout requires bundle_data_id"
    );
    anyhow::ensure!(
        !node_id.is_empty()
            && node_id.len() <= 128
            && node_id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.')),
        "Nacos canary node_id must contain 1..=128 ASCII letters, digits, '.', '_' or '-'"
    );
    let data_id = format!("{}.canary.{node_id}", cfg.bundle_data_id.trim());
    anyhow::ensure!(
        data_id.len() <= 256,
        "Nacos canary dataId exceeds 256 bytes"
    );
    Ok(data_id)
}

/// Nacos 单 dataId 原子配置 bundle。三份原文作为 JSON string 一次 CAS，watcher 不会
/// 观察到跨 dataId 的新旧混合窗口。
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AtomicNacosConfigBundle {
    pub(crate) schema_version: u32,
    pub(crate) bundle_version: String,
    pub(crate) gateway: String,
    pub(crate) interface_guard: String,
    pub(crate) sentinel_rules: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ReleasedCanaryOverride {
    schema_version: u32,
    state: String,
    rollout_id: String,
}

/// 业务作用：识别已经原子释放的节点覆盖层，使其安全回退全局配置。
///
/// 参数说明：
/// - `content`：是受信配置服务返回的完整文档。
///
/// 返回：严格匹配释放合同才返回原 rollout 身份；其它文档仍须按正常 bundle 校验，不能宽松回退。
pub(crate) fn released_canary_owner(content: &str) -> Option<String> {
    let release: ReleasedCanaryOverride = serde_json::from_str(content).ok()?;
    (release.schema_version == 1
        && release.state == "released"
        && !release.rollout_id.is_empty()
        && release.rollout_id.len() <= 128
        && release
            .rollout_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.')))
    .then_some(release.rollout_id)
}

/// 业务作用：生成不含配置或凭据的覆盖层释放标记，用于带 MD5 比较的原子 CAS。
///
/// 参数说明：
/// - `rollout_id`：是当前发布唯一身份。
///
/// 返回：可由读取端识别的 JSON；非法身份拒绝编码。
pub(crate) fn encode_canary_release(rollout_id: &str) -> Result<String> {
    let content = serde_json::to_string(&ReleasedCanaryOverride {
        schema_version: 1,
        state: "released".into(),
        rollout_id: rollout_id.into(),
    })?;
    anyhow::ensure!(
        released_canary_owner(&content).is_some(),
        "invalid canary release identity"
    );
    Ok(content)
}

/// 业务作用：解析作为单一 Nacos 事实源的配置包，拒绝缺失成员或格式不完整的候选。
pub(crate) fn parse_atomic_nacos_bundle(content: &str) -> Result<AtomicNacosConfigBundle> {
    let bundle: AtomicNacosConfigBundle =
        serde_json::from_str(content).context("parse Nacos atomic config bundle JSON")?;
    anyhow::ensure!(
        bundle.schema_version == 1,
        "Nacos atomic config bundle uses unsupported schema_version {}",
        bundle.schema_version
    );
    anyhow::ensure!(
        !bundle.bundle_version.trim().is_empty(),
        "Nacos atomic config bundle_version must not be empty"
    );
    for (name, document) in [
        ("gateway", &bundle.gateway),
        ("interface_guard", &bundle.interface_guard),
        ("sentinel_rules", &bundle.sentinel_rules),
    ] {
        anyhow::ensure!(
            !document.trim().is_empty(),
            "Nacos atomic config bundle document `{name}` must not be empty"
        );
    }
    Ok(bundle)
}

/// 业务作用：把主配置和附属规则编码到同一文档，供 Nacos 原子发布使用。
pub(crate) fn encode_atomic_nacos_bundle(
    bundle_version: impl Into<String>,
    docs: &crate::control::history::ArchivedDocs,
) -> Result<String> {
    let bundle = AtomicNacosConfigBundle {
        schema_version: 1,
        bundle_version: bundle_version.into(),
        gateway: docs.gateway.clone(),
        interface_guard: docs.interface_guard.clone(),
        sentinel_rules: docs.sentinel_rules.clone(),
    };
    parse_atomic_nacos_bundle(&serde_json::to_string(&bundle)?)?;
    serde_json::to_string(&bundle).context("serialize Nacos atomic config bundle")
}

/// 业务作用：将 Nacos bundle 物化为网关现有 loader 可读取的三文件目录。
///
/// 参数说明：
/// - `bootstrap_cfg_path`: 本地 bootstrap `gateway.yml`,用于解析相对物化目录。
/// - `cfg`: Nacos 配置中心来源。
/// - `bundle`: nasa 返回的远端配置 bundle。
fn materialize_nacos_config_bundle(
    bootstrap_cfg_path: &Path,
    cfg: &NacosConfigSourceCfg,
    bundle: &nasa::config::nacos::ConfigBundle,
) -> Result<PathBuf> {
    let dir = resolve_relative(bootstrap_cfg_path, &cfg.materialized_dir);
    fs::create_dir_all(&dir)
        .with_context(|| format!("create Nacos config materialized dir {}", dir.display()))?;
    let documents = if cfg.bundle_data_id.trim().is_empty() {
        (
            bundle_required_doc(bundle, &cfg.gateway_data_id)?.to_string(),
            bundle_required_doc(bundle, &cfg.interface_guard_data_id)?.to_string(),
            bundle_required_doc(bundle, &cfg.sentinel_rules_data_id)?.to_string(),
        )
    } else {
        let node_id = std::env::var("GW_NODE_ID").ok();
        let selected = select_atomic_nacos_bundle(bundle, cfg, node_id.as_deref())?;
        let atomic = parse_atomic_nacos_bundle(selected)?;
        (
            atomic.gateway,
            atomic.interface_guard,
            atomic.sentinel_rules,
        )
    };
    write_atomic(&dir.join("gateway.yml"), documents.0.as_bytes())?;
    write_atomic(&dir.join("interface-guard.yml"), documents.1.as_bytes())?;
    write_atomic(&dir.join("sentinel-rules.yml"), documents.2.as_bytes())?;
    Ok(dir.join("gateway.yml"))
}

/// 业务作用：为当前节点选择原子 Nacos 配置文档，使 canary 存在时覆盖全局基线。
///
/// 参数说明：
/// - `bundle`：是同一轮拉取事实
/// - `cfg`：提供全局 dataId
/// - `node_id`：为节点稳定身份。
///
/// 返回：未释放的节点 override 优先；缺席、已原子释放或无节点身份时使用全局 bundle；全局文档缺失时失败。
fn select_atomic_nacos_bundle<'a>(
    bundle: &'a nasa::config::nacos::ConfigBundle,
    cfg: &NacosConfigSourceCfg,
    node_id: Option<&str>,
) -> Result<&'a str> {
    let base = bundle_required_doc(bundle, &cfg.bundle_data_id)?;
    Ok(node_id
        .and_then(|node_id| nacos_canary_data_id(cfg, node_id).ok())
        .and_then(|data_id| bundle_optional_doc(bundle, &data_id))
        .filter(|content| released_canary_owner(content).is_none())
        .unwrap_or(base))
}

/// 业务作用：从 Nacos bundle 中读取可选文档，供节点专属 canary override 覆盖全局原子 bundle。
///
/// 参数说明：
/// - `bundle`：是同一轮完整拉取
/// - `data_id`：是节点专属可选文档身份。
///
/// 返回：文档存在时返回正文，不存在时返回 `None`，由调用方安全回退全局 bundle。
fn bundle_optional_doc<'a>(
    bundle: &'a nasa::config::nacos::ConfigBundle,
    data_id: &str,
) -> Option<&'a str> {
    bundle
        .documents
        .iter()
        .find(|doc| doc.source.data_id == data_id)
        .map(|doc| doc.content.as_str())
}

/// 业务作用：从 Nacos bundle 中取必需文档。
///
/// 参数说明：
/// - `bundle`: nasa 返回的远端配置 bundle。
/// - `data_id`: 必需 dataId。
fn bundle_required_doc<'a>(
    bundle: &'a nasa::config::nacos::ConfigBundle,
    data_id: &str,
) -> Result<&'a str> {
    bundle
        .documents
        .iter()
        .find(|doc| doc.source.data_id == data_id)
        .map(|doc| doc.content.as_str())
        .with_context(|| format!("Nacos config bundle missing required dataId `{data_id}`"))
}

/// 业务作用：校验 Nacos 配置中心来源,在启动 watch 前 fail-fast。
///
/// 参数说明：
/// - `cfg`: `config_source.nacos` 配置。
fn validate_nacos_config_source(cfg: &NacosConfigSourceCfg) -> Result<()> {
    if !cfg.enabled {
        return Ok(());
    }
    validate_non_empty("config_source.nacos.server_addr", &cfg.server_addr)?;
    validate_non_empty("config_source.nacos.group", &cfg.group)?;
    if cfg.bundle_data_id.trim().is_empty() {
        validate_non_empty("config_source.nacos.gateway_data_id", &cfg.gateway_data_id)?;
        validate_non_empty(
            "config_source.nacos.interface_guard_data_id",
            &cfg.interface_guard_data_id,
        )?;
        validate_non_empty(
            "config_source.nacos.sentinel_rules_data_id",
            &cfg.sentinel_rules_data_id,
        )?;
    } else {
        validate_non_empty("config_source.nacos.bundle_data_id", &cfg.bundle_data_id)?;
    }
    validate_non_empty(
        "config_source.nacos.materialized_dir",
        &cfg.materialized_dir,
    )?;
    if cfg.bundle_data_id.trim().is_empty() {
        let mut ids = std::collections::HashSet::new();
        for data_id in [
            &cfg.gateway_data_id,
            &cfg.interface_guard_data_id,
            &cfg.sentinel_rules_data_id,
        ] {
            if !ids.insert(data_id.as_str()) {
                anyhow::bail!("duplicate Nacos config dataId `{data_id}`");
            }
        }
    }
    Ok(())
}

/// 业务作用：校验非空配置项。
///
/// 参数说明：
/// - `field`: 配置项名。
/// - `value`: 配置项值。
fn validate_non_empty(field: &str, value: &str) -> Result<()> {
    if value.trim().is_empty() {
        anyhow::bail!("{field} must not be empty");
    }
    Ok(())
}

/// 业务作用：原子写文件,避免 reload worker 读到半截物化内容。
///
/// 参数说明：
/// - `path`: 目标文件路径。
/// - `bytes`: 文件内容。
pub(crate) fn write_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    let Some(parent) = path.parent() else {
        anyhow::bail!("invalid materialized config path {}", path.display());
    };
    fs::create_dir_all(parent)
        .with_context(|| format!("create materialized config dir {}", parent.display()))?;
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .context("materialized config path has invalid file name")?;
    let tmp = parent.join(format!(".{file_name}.tmp"));
    fs::write(&tmp, bytes).with_context(|| format!("write temp config {}", tmp.display()))?;
    fs::rename(&tmp, path).with_context(|| {
        format!(
            "publish temp config {} to {}",
            tmp.display(),
            path.display()
        )
    })
}

/// 业务作用：比较当前与候选快照的 edge relay 常驻拓扑。
#[cfg(feature = "grpc-edge")]
fn same_edge_relay_topology(
    current: Option<&crate::edge::config::GrpcEdgeClusterPlan>,
    candidate: Option<&crate::edge::config::GrpcEdgeClusterPlan>,
) -> bool {
    match (current, candidate) {
        (None, None) => true,
        (Some(current), Some(candidate)) => current.same_runtime_topology(candidate),
        _ => false,
    }
}

#[cfg(feature = "grpc-edge")]
enum PreparedEdgeTransport {
    None,
    Relay(Arc<crate::edge::relay::EdgeRelay>),
    #[cfg(feature = "redis-runtime")]
    RedisPubsub(Arc<crate::edge::redis_bus::EdgeRedisBus>),
    #[cfg(feature = "redis-runtime")]
    RedisStream(Arc<crate::edge::redis_bus::EdgeRedisStreamBus>),
}

#[cfg(feature = "grpc-edge")]
struct PreparedEdgeClusterReload {
    candidate: PreparedEdgeTransport,
    proxy: Arc<crate::proxy::GatewayProxy>,
    paused_relay: Option<Arc<crate::edge::relay::EdgeRelay>>,
    resume_nacos: Option<crate::config::model::NacosDiscoveryCfg>,
}

#[cfg(feature = "grpc-edge")]
impl PreparedEdgeClusterReload {
    /// 业务作用：候选失去发布权时撤销准备的传输，并恢复为同端口准备而暂停的旧代。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：旧监听及成员观察恢复成功；恢复失败保留错误，不声称旧代已重新可用。
    async fn abort(self) -> anyhow::Result<()> {
        match self.candidate {
            PreparedEdgeTransport::None => {}
            PreparedEdgeTransport::Relay(relay) => relay.shutdown_now().await,
            #[cfg(feature = "redis-runtime")]
            PreparedEdgeTransport::RedisPubsub(bus) => bus.shutdown().await,
            #[cfg(feature = "redis-runtime")]
            PreparedEdgeTransport::RedisStream(bus) => bus.shutdown().await,
        }
        if let Some(relay) = self.paused_relay {
            // 必须先释放候选 socket，才能恢复旧端口；旧快照始终是唯一业务权威。
            relay.resume_transport().await?;
            if let Some(nacos) = self.resume_nacos {
                relay.start_nacos_membership(nacos)?;
            }
            relay.activate_interest();
        }
        Ok(())
    }

    /// 业务作用：发布已准备的 edge 候选代，再异步排空 relay/Redis 旧代。
    ///
    /// 参数说明: 无。
    ///
    /// `self` 已持有完成 bind/连接/订阅准备的候选代。
    ///
    /// 返回：无返回值；新请求在 slot 切换后只能选候选代，旧 owner 立即失去新工作权。
    async fn commit(self) {
        let old_relay = self.proxy.clear_edge_relay();
        #[cfg(feature = "redis-runtime")]
        let old_pubsub = self.proxy.clear_edge_redis_bus();
        #[cfg(feature = "redis-runtime")]
        let old_stream = self.proxy.clear_edge_redis_stream();
        if let Some(relay) = &old_relay {
            // 新快照已经失去旧 owner；先停 accept/dial，排干既有链路可在候选激活后继续。
            relay.pause_transport().await;
        }
        #[cfg(feature = "redis-runtime")]
        if let Some(bus) = &old_pubsub {
            bus.shutdown().await;
        }
        #[cfg(feature = "redis-runtime")]
        if let Some(bus) = &old_stream {
            bus.shutdown().await;
        }
        match self.candidate {
            PreparedEdgeTransport::None => {}
            PreparedEdgeTransport::Relay(relay) => {
                // slot 与快照已经失去旧 owner；候选此刻才开始 accept/dial/interest，不会在 prepare 期双写 Hub。
                relay
                    .activate()
                    .expect("prepared edge relay activation cannot fail");
                self.proxy.attach_edge_relay(relay);
            }
            #[cfg(feature = "redis-runtime")]
            PreparedEdgeTransport::RedisPubsub(bus) => match bus.activate().await {
                Ok(()) => self.proxy.attach_edge_redis_bus(bus),
                Err(error) => {
                    tracing::error!(error = %format!("{error:#}"), "prepared edge Redis Pub/Sub activation failed; generation remains protected")
                }
            },
            #[cfg(feature = "redis-runtime")]
            PreparedEdgeTransport::RedisStream(bus) => match bus.activate().await {
                Ok(()) => self.proxy.attach_edge_redis_stream(bus),
                Err(error) => {
                    tracing::error!(error = %format!("{error:#}"), "prepared edge Redis Stream activation failed; generation remains protected")
                }
            },
        }
        if let Some(relay) = old_relay {
            tokio::spawn(relay.drain_and_shutdown());
        }
    }
}

#[cfg(feature = "grpc-edge")]
/// 业务作用：准备 relay、Redis Pub/Sub、Redis Stream 或关闭态候选，失败时恢复旧 relay listener。
///
/// 参数说明：
/// - `runtime`：提供当前 Proxy
/// - `old_plan`：是换代两侧可选计划
/// - `candidate_plan`：是换代两侧可选计划
/// - `old_nacos`：用于分别恢复或启动成员事实源。
/// - `candidate_nacos`：用于分别恢复或启动成员事实源。
///
/// 返回：候选传输的绑定、建连与所需订阅全部就绪时返回可提交对象。
async fn prepare_edge_cluster_reload(
    runtime: &ReloadRuntime,
    old_plan: Option<Arc<crate::edge::config::GrpcEdgeClusterPlan>>,
    candidate_plan: Option<Arc<crate::edge::config::GrpcEdgeClusterPlan>>,
    old_nacos: crate::config::model::NacosDiscoveryCfg,
    candidate_nacos: crate::config::model::NacosDiscoveryCfg,
) -> anyhow::Result<PreparedEdgeClusterReload> {
    use crate::config::model::{GrpcEdgeClusterModeCfg, GrpcEdgeMembershipCfg};

    let proxy = runtime
        .proxy
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("edge cluster reload requires a running data plane"))?
        .clone();
    let old_relay = proxy.current_edge_relay();
    let same_listener =
        old_plan
            .as_ref()
            .zip(candidate_plan.as_ref())
            .is_some_and(|(old, candidate)| {
                old.mode == GrpcEdgeClusterModeCfg::Relay
                    && candidate.mode == GrpcEdgeClusterModeCfg::Relay
                    && old.relay_listen == candidate.relay_listen
            });
    if same_listener {
        old_relay
            .as_ref()
            .context("active relay generation is missing")?
            .pause_transport()
            .await;
    }

    let prepared = async {
        let Some(plan) = candidate_plan else {
            return Ok(PreparedEdgeTransport::None);
        };
        match plan.mode {
            GrpcEdgeClusterModeCfg::None => Ok(PreparedEdgeTransport::None),
            GrpcEdgeClusterModeCfg::Relay => {
                let relay =
                    crate::edge::relay::EdgeRelay::prepare(plan.clone(), proxy.grpc_edge_hub())
                        .await
                        .context("prepare candidate relay generation")?;
                if plan.membership == GrpcEdgeMembershipCfg::Nacos {
                    if let Err(error) = relay.prepare_nacos_membership(candidate_nacos) {
                        relay.shutdown_now().await;
                        return Err(error).context("prepare candidate relay Nacos membership");
                    }
                }
                Ok(PreparedEdgeTransport::Relay(relay))
            }
            GrpcEdgeClusterModeCfg::RedisPubsub => {
                #[cfg(feature = "redis-runtime")]
                {
                    let bus =
                        crate::edge::redis_bus::EdgeRedisBus::prepare(plan, proxy.grpc_edge_hub())
                            .await
                            .context("prepare candidate edge Redis Pub/Sub generation")?;
                    Ok(PreparedEdgeTransport::RedisPubsub(bus))
                }
                #[cfg(not(feature = "redis-runtime"))]
                anyhow::bail!("edge Redis Pub/Sub requires redis-runtime")
            }
            GrpcEdgeClusterModeCfg::RedisStream => {
                #[cfg(feature = "redis-runtime")]
                {
                    let bus = crate::edge::redis_bus::EdgeRedisStreamBus::prepare(
                        plan,
                        proxy.grpc_edge_hub(),
                    )
                    .await
                    .context("prepare candidate edge Redis Stream generation")?;
                    Ok(PreparedEdgeTransport::RedisStream(bus))
                }
                #[cfg(not(feature = "redis-runtime"))]
                anyhow::bail!("edge Redis Stream requires redis-runtime")
            }
        }
    }
    .await;

    match prepared {
        Ok(candidate) => Ok(PreparedEdgeClusterReload {
            candidate,
            proxy,
            paused_relay: same_listener.then_some(old_relay).flatten(),
            resume_nacos: (same_listener
                && old_plan
                    .as_ref()
                    .is_some_and(|plan| plan.membership == GrpcEdgeMembershipCfg::Nacos))
            .then_some(old_nacos),
        }),
        Err(error) => {
            if same_listener {
                let old = old_relay.expect("same listener has active relay");
                old.resume_transport()
                    .await
                    .context("restore old relay transport")?;
                if old_plan
                    .as_ref()
                    .is_some_and(|plan| plan.membership == GrpcEdgeMembershipCfg::Nacos)
                {
                    old.start_nacos_membership(old_nacos)
                        .context("restore old relay Nacos membership")?;
                }
                old.activate_interest();
            }
            Err(error)
        }
    }
}
