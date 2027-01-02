//! 动态服务发现运行态。
//!
//! 请求路径不访问注册中心。后台任务监听 Nacos 或轮询 Consul/Eureka/DNS/Kubernetes，
//! 将来源无关的实例转换为网关上游，并向 [`DynamicUpstreamStore`] 发布不可变快照。

#[cfg(feature = "managed-registration")]
use std::collections::BTreeMap;
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

#[cfg(feature = "managed-registration")]
use anyhow::ensure;
use anyhow::{bail, Context};
use arc_swap::ArcSwap;
use bytes::BytesMut;
use futures::StreamExt;
use serde_json::Value;
use tokio::sync::Mutex as AsyncMutex;

use crate::config::model::{
    ConsulDiscoveryCfg, DiscoveryCfg, DnsDiscoveryCfg, EurekaDiscoveryCfg, KubernetesDiscoveryCfg,
    NacosDiscoveryCfg,
};
use crate::config::GatewaySnapshot;
use crate::observability::logging::scoped::{Module, ModuleLog};
use crate::observability::metrics::{Metrics, RegistryBackendMetric, RegistryPollMetric};
use crate::upstream::dynamic::ServicePublisher;
use crate::upstream::managed_discovery;
#[cfg(feature = "managed-registration")]
use crate::upstream::managed_registration;
use crate::upstream::{
    discovery_instances_to_upstreams, registry_instances_to_upstreams, DynamicUpstreamStore,
    NacosWatchSpec, RegistryInstance, RegistryKind, RegistryWatchSpec,
};

/// 后台服务发现任务管理器；请求热路径只读取它发布的不可变实例快照。
pub struct NacosDiscoveryManager {
    dynamic: Arc<DynamicUpstreamStore>,
    metrics: Arc<Metrics>,
    tasks: Mutex<HashMap<String, WatchTask>>,
    registry_tasks: Mutex<HashMap<String, RegistryTask>>,
    managed_owner: OnceLock<nasa::discovery::runtime::DiscoveryOwner>,
    managed_tasks: Mutex<HashMap<String, ManagedWatchTask>>,
    #[cfg(feature = "grpc-edge")]
    edge_registry_relay: OnceLock<std::sync::Weak<crate::edge::relay::EdgeRelay>>,
    #[cfg(feature = "managed-registration")]
    managed_registration: AsyncMutex<Option<RegistrationRuntime>>,
    #[cfg(feature = "managed-registration")]
    registration_context: OnceLock<RegistrationContext>,
    #[cfg(feature = "managed-registration")]
    registration_shutdown: tokio_util::sync::CancellationToken,
    log: ModuleLog,
}

#[cfg(feature = "managed-registration")]
struct RegistrationRuntime {
    owner: nasa::discovery::runtime::DiscoveryOwner,
    writer: Option<managed_registration::authority::Writer>,
    #[cfg(feature = "grpc-edge")]
    edge: Option<std::sync::Weak<crate::edge::relay::EdgeRelay>>,
    release_confirmed: bool,
}

#[cfg(feature = "managed-registration")]
#[derive(Clone)]
struct RegistrationContext {
    snapshot: Arc<ArcSwap<GatewaySnapshot>>,
    ready: Arc<AtomicBool>,
    active_health: Arc<crate::upstream::health::ActiveHealthChecker>,
    additional_ready: Arc<dyn Fn() -> bool + Send + Sync>,
}

#[cfg(feature = "managed-registration")]
pub(crate) struct PreparedRegistration {
    owner: nasa::discovery::runtime::DiscoveryOwner,
    plan: RegistrationPlan,
}

#[cfg(feature = "managed-registration")]
struct RegistrationPlan {
    layout: [u8; 32],
    identity: String,
    keys: BTreeMap<String, String>,
    #[cfg(feature = "grpc-edge")]
    edge: Option<EdgeRegistration>,
}

#[cfg(all(feature = "managed-registration", feature = "grpc-edge"))]
struct EdgeRegistration {
    relay: Arc<crate::edge::relay::EdgeRelay>,
    eligibility: nasa::discovery::runtime::Eligibility,
    requires_binding: bool,
}

const MAX_REGISTRY_RESPONSE_BYTES_HARD: usize = 16 * 1024 * 1024;
const MANAGED_WITHDRAW_BUDGET: Duration = Duration::from_secs(6);
const MANAGED_CLOSE_BUDGET: Duration = Duration::from_secs(5);
const MANAGED_RELEASE_BUDGET: Duration = Duration::from_secs(6);
#[cfg(feature = "managed-registration")]
const MANAGED_PUBLISH_BUDGET: Duration = Duration::from_secs(25);
const MAX_REGISTRY_INSTANCES_HARD: usize = 4_096;

/// 业务作用：解析 registry SecretSource 并 fail-fast 校验所有后台资源预算。
///
/// 参数说明：
/// - `cfg`：已应用发现总开关的后端声明，只验证实际启用的能力。
/// - `config_dir`：文件型凭据的受控相对目录。
///
/// 返回：能力、预算与凭据均有效时生成不可变 snapshot 输入；缺少编译能力或声明非法时
/// 拒绝候选。后台 worker 沿用已解析凭据，不在轮询路径重复读取环境或文件。
pub(crate) fn build_runtime_config(
    mut cfg: DiscoveryCfg,
    config_dir: &std::path::Path,
) -> anyhow::Result<DiscoveryCfg> {
    if cfg.nacos.enabled {
        // 制品缺少传输能力时必须在发布快照前拒绝，不能等后台订阅失败后留下无实例路由。
        anyhow::ensure!(
            cfg!(feature = "nacos-sdk"),
            "discovery.nacos.enabled requires building gateway with feature `nacos-sdk`"
        );
        anyhow::ensure!(
            !cfg.nacos.server_addr.trim().is_empty(),
            "discovery.nacos.server_addr cannot be empty"
        );
        validate_poll_budget(
            "nacos",
            cfg.nacos.poll_interval_ms,
            1_000,
            cfg.nacos.stale_ttl_ms,
        )?;
        anyhow::ensure!(
            (100..=3_600_000).contains(&cfg.nacos.reconnect_backoff_ms),
            "discovery.nacos.reconnect_backoff_ms must be within 100..=3600000"
        );
        anyhow::ensure!(
            cfg.nacos.stale_ttl_ms <= 365 * 24 * 60 * 60 * 1_000,
            "discovery.nacos.stale_ttl_ms must be <=31536000000"
        );
        if cfg.nacos.self_register.enabled {
            anyhow::ensure!(
                (100..=60_000).contains(&cfg.nacos.self_register.deregister_timeout_ms),
                "discovery.nacos.self_register.deregister_timeout_ms must be within 100..=60000"
            );
        }
        cfg.nacos.password = crate::security::secret::resolve_text(
            &cfg.nacos.password,
            config_dir,
            "discovery.nacos.password",
        )?;
    }
    if cfg.consul.enabled {
        validate_http_registry(
            "consul",
            &mut cfg.consul.base_url,
            cfg.consul.poll_interval_ms,
            cfg.consul.request_timeout_ms,
            cfg.consul.stale_ttl_ms,
            cfg.consul.max_response_bytes,
            cfg.consul.max_instances,
        )?;
        cfg.consul.token = crate::security::secret::resolve_text(
            &cfg.consul.token,
            config_dir,
            "discovery.consul.token",
        )?;
    }
    if cfg.eureka.enabled {
        validate_http_registry(
            "eureka",
            &mut cfg.eureka.base_url,
            cfg.eureka.poll_interval_ms,
            cfg.eureka.request_timeout_ms,
            cfg.eureka.stale_ttl_ms,
            cfg.eureka.max_response_bytes,
            cfg.eureka.max_instances,
        )?;
        cfg.eureka.password = crate::security::secret::resolve_text(
            &cfg.eureka.password,
            config_dir,
            "discovery.eureka.password",
        )?;
    }
    if cfg.dns.enabled {
        validate_poll_budget(
            "dns",
            cfg.dns.poll_interval_ms,
            cfg.dns.request_timeout_ms,
            cfg.dns.stale_ttl_ms,
        )?;
        if !(1..=MAX_REGISTRY_INSTANCES_HARD).contains(&cfg.dns.max_addresses) {
            bail!("discovery.dns.max_addresses must be within 1..={MAX_REGISTRY_INSTANCES_HARD}");
        }
    }
    if cfg.kubernetes.enabled {
        validate_http_registry(
            "kubernetes",
            &mut cfg.kubernetes.api_server,
            cfg.kubernetes.poll_interval_ms,
            cfg.kubernetes.request_timeout_ms,
            cfg.kubernetes.stale_ttl_ms,
            cfg.kubernetes.max_response_bytes,
            cfg.kubernetes.max_instances,
        )?;
        anyhow::ensure!(
            !cfg.kubernetes.namespace.trim().is_empty(),
            "discovery.kubernetes.namespace cannot be empty"
        );
        cfg.kubernetes.bearer_token = crate::security::secret::resolve_text(
            &cfg.kubernetes.bearer_token,
            config_dir,
            "discovery.kubernetes.bearer_token",
        )?;
        if !cfg.kubernetes.ca_certificate.is_empty() {
            cfg.kubernetes.ca_certificate = crate::security::secret::resolve_text(
                &cfg.kubernetes.ca_certificate,
                config_dir,
                "discovery.kubernetes.ca_certificate",
            )?;
        }
    }
    Ok(cfg)
}

/// 业务作用：在启动后台发现前验证固定 registry endpoint、凭据与传输边界。
fn validate_http_registry(
    name: &str,
    base_url: &mut String,
    poll_interval_ms: u64,
    request_timeout_ms: u64,
    stale_ttl_ms: u64,
    max_response_bytes: usize,
    max_instances: usize,
) -> anyhow::Result<()> {
    validate_poll_budget(name, poll_interval_ms, request_timeout_ms, stale_ttl_ms)?;
    let parsed = reqwest::Url::parse(base_url)
        .with_context(|| format!("discovery.{name} endpoint is not a URL"))?;
    anyhow::ensure!(
        matches!(parsed.scheme(), "http" | "https") && parsed.host_str().is_some(),
        "discovery.{name} endpoint must be http(s) with an authority"
    );
    anyhow::ensure!(
        parsed.username().is_empty() && parsed.password().is_none(),
        "discovery.{name} endpoint must not embed credentials"
    );
    *base_url = base_url.trim_end_matches('/').to_owned();
    anyhow::ensure!(
        (1..=MAX_REGISTRY_RESPONSE_BYTES_HARD).contains(&max_response_bytes),
        "discovery.{name}.max_response_bytes must be within 1..={MAX_REGISTRY_RESPONSE_BYTES_HARD}"
    );
    anyhow::ensure!(
        (1..=MAX_REGISTRY_INSTANCES_HARD).contains(&max_instances),
        "discovery.{name}.max_instances must be within 1..={MAX_REGISTRY_INSTANCES_HARD}"
    );
    Ok(())
}

/// 业务作用：限制注册中心轮询时限、间隔和响应容量，避免后台发现形成无界资源占用。
fn validate_poll_budget(
    name: &str,
    poll_interval_ms: u64,
    request_timeout_ms: u64,
    stale_ttl_ms: u64,
) -> anyhow::Result<()> {
    anyhow::ensure!(
        (100..=3_600_000).contains(&poll_interval_ms),
        "discovery.{name}.poll_interval_ms must be within 100..=3600000"
    );
    anyhow::ensure!(
        (50..=60_000).contains(&request_timeout_ms),
        "discovery.{name}.request_timeout_ms must be within 50..=60000"
    );
    anyhow::ensure!(
        stale_ttl_ms == 0 || stale_ttl_ms >= poll_interval_ms,
        "discovery.{name}.stale_ttl_ms must be 0 or at least poll_interval_ms"
    );
    anyhow::ensure!(
        stale_ttl_ms <= 365 * 24 * 60 * 60 * 1_000,
        "discovery.{name}.stale_ttl_ms must be <=31536000000"
    );
    Ok(())
}

/// 网关节点自注册管理器。
pub struct GatewaySelfRegistration {
    guard: Arc<AsyncMutex<Option<nasa::discovery::nacos::RegistrationGuard>>>,
    task: tokio::task::JoinHandle<()>,
}

impl GatewaySelfRegistration {
    /// 业务作用：启动网关节点自注册后台任务，并确保注册广告与所有 readiness 权威门一致。
    ///
    /// 参数说明：
    /// - `snap`：感知配置热更
    /// - `ready`：分别提供 listener、关键上游和 xDS 等附加控制权门禁。
    /// - `active_health`：分别提供 listener、关键上游和 xDS 等附加控制权门禁。
    /// - `additional_ready`：分别提供 listener、关键上游和 xDS 等附加控制权门禁。
    ///
    /// 返回：持有后台 task 与当前 Nacos registration guard 的管理器。
    pub fn spawn(
        snap: Arc<ArcSwap<GatewaySnapshot>>,
        ready: Arc<AtomicBool>,
        active_health: Arc<crate::upstream::health::ActiveHealthChecker>,
        additional_ready: Arc<dyn Fn() -> bool + Send + Sync>,
    ) -> Self {
        let guard = Arc::new(AsyncMutex::new(None));
        let task_guard = guard.clone();
        let task = tokio::spawn(async move {
            run_gateway_self_registration(snap, ready, active_health, additional_ready, task_guard)
                .await;
        });
        Self {
            guard,
            task,
        }
    }

    /// 业务作用：优雅停机时显式注销当前注册实例。
    ///
    /// 参数说明：
    /// - `timeout_ms`: 注销等待上限。
    pub async fn deregister(self, timeout_ms: u64) {
        self.task.abort();
        let Some(guard) = self.guard.lock().await.take() else {
            return;
        };
        let timeout = Duration::from_millis(timeout_ms.max(100));
        match tokio::time::timeout(timeout, guard.deregister()).await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => tracing::warn!(error = %e, "gateway self-registration deregister failed"),
            Err(_) => tracing::warn!("gateway self-registration deregister timed out"),
        }
    }
}

#[derive(Clone, Debug)]
struct GatewayRegistrationSpec {
    cfg: NacosDiscoveryCfg,
    service_name: String,
    instance: nasa::discovery::Instance,
}

impl GatewayRegistrationSpec {
    /// 业务作用：判定两次广告是否指向【同一个 Nacos 注册身份】。
    ///
    /// 身份相同的 weight/health/metadata 变化可通过 RegistrationGuard 原位 refresh，不需要
    /// deregister→register；只有本函数判定不同才必须替换注册身份。
    ///
    /// 参数说明：
    /// - `other`: 本轮期望广告的注册规格。
    fn same_nacos_registration_identity(&self, other: &Self) -> bool {
        self.service_name == other.service_name
            && self.instance.ip == other.instance.ip
            && self.instance.port == other.instance.port
            && self.instance.ephemeral == other.instance.ephemeral
            && self.instance.cluster_name == other.instance.cluster_name
            && self.cfg.server_addr == other.cfg.server_addr
            && self.cfg.namespace == other.cfg.namespace
            && self.cfg.group == other.cfg.group
            && self.cfg.app_name == other.cfg.app_name
            && self.cfg.discovery_ip == other.cfg.discovery_ip
            && self.cfg.username == other.cfg.username
            && self.cfg.password == other.cfg.password
    }

    /// 业务作用：比较实际注册身份与元数据，忽略不影响注册内容的本地运行差异。
    fn same_nacos_registration_payload(&self, other: &Self) -> bool {
        self.instance.weight.to_bits() == other.instance.weight.to_bits()
            && self.instance.healthy == other.instance.healthy
            && self.instance.enabled == other.instance.enabled
            && self.instance.metadata == other.instance.metadata
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum RegistrationAction {
    None,
    Register,
    Deregister,
    Refresh,
    Replace,
}

/// 业务作用：计算本轮需要对 Nacos 做的最小注册动作。
///
/// 同身份 payload（包括自动 version 和运维 metadata）变化走原位 Refresh；地址/连接身份变化才
/// Replace。这样配置版本可被 consistency 端点及时看到，又不会因每次 reload 摘掉节点。
///
/// 参数说明：
/// - `registered`: 当前已生效的注册规格(`None` = 未注册)。
/// - `desired`: 本轮期望的注册规格(`None` = 本轮不应广告本节点)。
fn registration_action(
    registered: Option<&GatewayRegistrationSpec>,
    desired: Option<&GatewayRegistrationSpec>,
) -> RegistrationAction {
    match (registered, desired) {
        (None, None) => RegistrationAction::None,
        (None, Some(_)) => RegistrationAction::Register,
        (Some(_), None) => RegistrationAction::Deregister,
        (Some(current), Some(next)) if !current.same_nacos_registration_identity(next) => {
            RegistrationAction::Replace
        }
        (Some(current), Some(next)) if !current.same_nacos_registration_payload(next) => {
            RegistrationAction::Refresh
        }
        (Some(_), Some(_)) => RegistrationAction::None,
    }
}

/// 业务作用：持续把“真实可接流量”的本节点广告到 Nacos，并在任一 readiness 门关闭时注销。
///
/// 参数说明：
/// - `snap`：共同形成有效就绪证据
/// - `ready`：共同形成有效就绪证据
/// - `active_health`：共同形成有效就绪证据
/// - `additional_ready`：共同形成有效就绪证据
/// - `guard`：持有当前外部注册副作用，供换身份与停机补偿。
///
/// 返回：后台循环正常不返回；task 被取消时由上层显式注销残留 registration。
async fn run_gateway_self_registration(
    snap: Arc<ArcSwap<GatewaySnapshot>>,
    ready: Arc<AtomicBool>,
    active_health: Arc<crate::upstream::health::ActiveHealthChecker>,
    additional_ready: Arc<dyn Fn() -> bool + Send + Sync>,
    guard: Arc<AsyncMutex<Option<nasa::discovery::nacos::RegistrationGuard>>>,
) {
    let mut registered: Option<GatewayRegistrationSpec> = None;
    loop {
        let current = snap.load();
        let desired = if gateway_advertised_ready(
            current.as_ref(),
            ready.load(Ordering::Acquire),
            &active_health,
            additional_ready(),
        ) {
            build_gateway_registration_spec(current.as_ref())
        } else {
            // 发现面与 `/readyz` 统一采用严格语义：listener 未就绪或任一 critical
            // route 无可用上游都不广告节点，恢复后由本循环重新注册。
            Ok(None)
        };
        match desired {
            Ok(desired) => match registration_action(registered.as_ref(), desired.as_ref()) {
                RegistrationAction::None => {}
                RegistrationAction::Deregister => {
                    if let Some(old) = registered.take() {
                        deregister_current_gateway(
                            &guard,
                            old.cfg.self_register.deregister_timeout_ms,
                        )
                        .await;
                    }
                }
                RegistrationAction::Register => {
                    let spec = desired.expect("registration action requires desired spec");
                    match register_gateway_spec(&spec).await {
                        Ok(new_guard) => {
                            *guard.lock().await = Some(new_guard);
                            tracing::info!(
                                service = %spec.service_name,
                                ip = %spec.instance.ip,
                                port = spec.instance.port,
                                "gateway self-registration applied"
                            );
                            registered = Some(spec);
                        }
                        Err(e) => {
                            tracing::warn!(error = %e, "gateway self-registration failed; retrying");
                        }
                    }
                }
                RegistrationAction::Refresh => {
                    let spec = desired.expect("registration refresh requires desired spec");
                    match refresh_gateway_registration(&guard, &spec).await {
                        Ok(()) => registered = Some(spec),
                        Err(e) => tracing::warn!(
                            error = %e,
                            "gateway self-registration refresh failed; keeping previous registration"
                        ),
                    }
                }
                RegistrationAction::Replace => {
                    if let Some(old) = registered.take() {
                        deregister_current_gateway(
                            &guard,
                            old.cfg.self_register.deregister_timeout_ms,
                        )
                        .await;
                    }
                    let spec = desired.expect("registration replace requires desired spec");
                    match register_gateway_spec(&spec).await {
                        Ok(new_guard) => {
                            *guard.lock().await = Some(new_guard);
                            tracing::info!(
                                service = %spec.service_name,
                                ip = %spec.instance.ip,
                                port = spec.instance.port,
                                "gateway self-registration applied"
                            );
                            registered = Some(spec);
                        }
                        Err(e) => {
                            tracing::warn!(error = %e, "gateway self-registration failed; retrying");
                        }
                    }
                }
            },
            Err(e) => {
                if let Some(old) = registered.take() {
                    deregister_current_gateway(&guard, old.cfg.self_register.deregister_timeout_ms)
                        .await;
                }
                tracing::warn!(error = %e, "gateway self-registration config invalid; retrying");
            }
        }

        let backoff_ms = snap.load().discovery.nacos.reconnect_backoff_ms.max(100);
        tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
    }
}

/// 业务作用：按当前就绪状态更新网关成员广告，未满足依赖条件时不继续对外宣告可用。
async fn refresh_gateway_registration(
    guard: &Arc<AsyncMutex<Option<nasa::discovery::nacos::RegistrationGuard>>>,
    spec: &GatewayRegistrationSpec,
) -> anyhow::Result<()> {
    let mut slot = guard.lock().await;
    let current = slot
        .as_mut()
        .context("gateway registration guard is missing")?;
    let timeout = Duration::from_millis(spec.cfg.self_register.deregister_timeout_ms.max(100));
    tokio::time::timeout(timeout, current.refresh(spec.instance.clone()))
        .await
        .context("gateway self-registration refresh timed out")??;
    tracing::debug!(
        service = %spec.service_name,
        version = ?spec.instance.metadata.get("gateway.version"),
        "gateway self-registration metadata refreshed in place"
    );
    Ok(())
}

/// 业务作用：统一 self-registration 与 `/readyz` 的监听、插件、控制权和关键上游门禁口径。
///
/// 参数说明：
/// - `snap`：决定插件接流资格和关键依赖的当前快照。
/// - `listener_ready`：监听器是否已经就绪。
/// - `active_health`：关键上游的主动健康状态。
/// - `additional_ready`：附加控制面就绪门是否通过。
///
/// 返回：所有门禁同时通过时才允许对外广告节点。
fn gateway_advertised_ready(
    snap: &GatewaySnapshot,
    listener_ready: bool,
    active_health: &crate::upstream::health::ActiveHealthChecker,
    additional_ready: bool,
) -> bool {
    listener_ready
        && additional_ready
        // 每轮重取活动代证据，不能让历史注册成功替代本机当前的撤权租约。
        && snap.plugins.traffic_ready()
        && crate::upstream::health::critical_upstreams_not_ready(snap, active_health).is_empty()
}

/// 业务作用：撤销当前持有的网关注册，让停机或失去就绪的节点停止接收新流量。
async fn deregister_current_gateway(
    guard: &Arc<AsyncMutex<Option<nasa::discovery::nacos::RegistrationGuard>>>,
    timeout_ms: u64,
) {
    let Some(current) = guard.lock().await.take() else {
        return;
    };
    let timeout = Duration::from_millis(timeout_ms.max(100));
    match tokio::time::timeout(timeout, current.deregister()).await {
        Ok(Ok(())) => {}
        Ok(Err(e)) => tracing::warn!(error = %e, "gateway self-registration deregister failed"),
        Err(_) => tracing::warn!("gateway self-registration deregister timed out"),
    }
}

/// 业务作用：进程启动时刻(Unix 毫秒)。只取一次:注册 payload 每次 refresh 都要带同一个值,
/// 否则集群视图会把同一节点误判成"刚重启"。
fn process_started_at_ms() -> u128 {
    static STARTED_AT_MS: std::sync::OnceLock<u128> = std::sync::OnceLock::new();
    *STARTED_AT_MS.get_or_init(|| {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|elapsed| elapsed.as_millis())
            .unwrap_or_default()
    })
}

/// 业务作用：仅从活动快照生成节点注册事实，配置中预填的保留元数据不能伪造上线证据。
///
/// 参数说明：
/// - `snap`：是已验证并发布的快照。
///
/// 返回：启用自注册时返回注册声明；关闭时无声明，地址或身份非法时失败。
fn build_gateway_registration_spec(
    snap: &GatewaySnapshot,
) -> anyhow::Result<Option<GatewayRegistrationSpec>> {
    let mut cfg = snap.discovery.nacos.clone();
    if !cfg.enabled || !cfg.self_register.enabled {
        return Ok(None);
    }
    anyhow::ensure!(
        !cfg.server_addr.trim().is_empty(),
        "discovery.nacos.server_addr is required when self_register is enabled"
    );
    let service_name = trimmed_non_empty(Some(&cfg.self_register.service_name))
        .unwrap_or_else(|| cfg.app_name.trim().to_string());
    anyhow::ensure!(
        !service_name.is_empty(),
        "discovery.nacos.self_register.service_name or app_name is required"
    );
    let listen: SocketAddr = snap
        .listen
        .parse()
        .with_context(|| format!("invalid default proxy listen `{}`", snap.listen))?;
    let ip = resolve_gateway_registration_ip(&cfg, listen)?;
    let port = if cfg.self_register.port == 0 {
        listen.port()
    } else {
        cfg.self_register.port
    };
    anyhow::ensure!(port != 0, "self_register port cannot be 0");
    anyhow::ensure!(
        cfg.self_register.weight.is_finite() && cfg.self_register.weight >= 0.0,
        "self_register weight must be finite and >= 0"
    );

    let mut metadata = cfg.self_register.metadata.clone();
    metadata.insert("gateway.version".to_string(), snap.version.to_string());
    metadata.insert(
        "gateway.schema_version".to_string(),
        snap.schema_version.to_string(),
    );
    metadata.insert("gateway.listen".to_string(), snap.listen.clone());
    // 保留字段必须来自活动快照；缺少证据时清除用户元数据，不能以声明冒充实际应用。
    metadata.remove("gateway.fingerprint");
    metadata.remove("gateway.bundle_sha256");
    if let Some(fingerprint) = snap.config_fingerprint {
        metadata.insert("gateway.fingerprint".to_string(), fingerprint.to_string());
    }
    if let Some(digest) = &snap.config_bundle_digest {
        metadata.insert("gateway.bundle_sha256".to_string(), digest.clone());
    }
    metadata.insert(
        "gateway.started_at_ms".to_string(),
        process_started_at_ms().to_string(),
    );
    metadata.insert(
        "gateway.admin_listen".to_string(),
        snap.admin_listen.clone(),
    );
    if let Some(edge) = snap.grpc_edge_cluster.as_deref() {
        if edge.membership == crate::config::model::GrpcEdgeMembershipCfg::Nacos {
            let advertised_ip: IpAddr = ip
                .parse()
                .context("validated gateway registration ip became invalid")?;
            let relay_ip = if edge.relay_listen.ip().is_unspecified() {
                advertised_ip
            } else {
                edge.relay_listen.ip()
            };
            let relay_addr = SocketAddr::new(relay_ip, edge.relay_listen.port());
            metadata.insert("gateway.edge.protocol".to_string(), "1".to_string());
            metadata.insert(
                "gateway.edge.cluster_id".to_string(),
                edge.cluster_id.to_string(),
            );
            metadata.insert("gateway.edge.node_id".to_string(), edge.node_id.to_string());
            metadata.insert(
                "gateway.edge.relay_addr".to_string(),
                relay_addr.to_string(),
            );
        }
    }
    if let Ok(node_id) = std::env::var("GW_NODE_ID") {
        if let Some(node_id) = trimmed_non_empty(Some(&node_id)) {
            metadata.insert("gateway.node_id".to_string(), node_id);
        }
    }

    let cluster = trimmed_non_empty(cfg.self_register.cluster.as_deref());
    // `nasa` 注册时会用 NacosProps.discovery_ip 覆盖 Instance.ip;注册专用 props 必须写入最终 IP,
    // 否则 self_register.ip 会被 discovery_ip 反向覆盖。
    cfg.discovery_ip = Some(ip.clone());
    let instance = nasa::discovery::Instance::new(ip, port)
        .with_weight(cfg.self_register.weight)
        .with_ephemeral(cfg.self_register.ephemeral)
        .with_cluster_opt(cluster)
        .with_metadata_map(metadata);
    Ok(Some(GatewayRegistrationSpec {
        cfg,
        service_name,
        instance,
    }))
}

/// 业务作用：从显式配置或监听地址确定可广告 IP，拒绝不适合作为成员地址的目标。
fn resolve_gateway_registration_ip(
    cfg: &NacosDiscoveryCfg,
    listen: SocketAddr,
) -> anyhow::Result<String> {
    let configured = trimmed_non_empty(cfg.self_register.ip.as_deref())
        .or_else(|| trimmed_non_empty(cfg.discovery_ip.as_deref()));
    if let Some(ip) = configured {
        let parsed: IpAddr = ip
            .parse()
            .with_context(|| format!("invalid gateway self-register ip `{ip}`"))?;
        anyhow::ensure!(
            !parsed.is_unspecified(),
            "gateway self-register ip cannot be unspecified"
        );
        return Ok(parsed.to_string());
    }

    let listen_ip = listen.ip();
    anyhow::ensure!(
        !listen_ip.is_unspecified(),
        "gateway self-register ip is required when default proxy listen is wildcard"
    );
    Ok(listen_ip.to_string())
}

/// 业务作用：规范可选发现标识的空白与缺省语义，避免空名称参与注册。
fn trimmed_non_empty(value: Option<&str>) -> Option<String> {
    value.and_then(|value| {
        let value = value.trim();
        (!value.is_empty()).then(|| value.to_string())
    })
}

/// 业务作用：把冻结的网关成员规格提交给 Nacos，注册权威由返回句柄的生命周期持有。
async fn register_gateway_spec(
    spec: &GatewayRegistrationSpec,
) -> anyhow::Result<nasa::discovery::nacos::RegistrationGuard> {
    let props = nacos_props(&spec.cfg);
    let client = nasa::discovery::nacos::NacosDiscoveryClient::connect(&props).await?;
    client
        .register(&spec.service_name, spec.instance.clone())
        .await
}

impl NacosDiscoveryManager {
    /// 业务作用：读取已批准管理来源的当前发现证据，管理查询不取得注册、本地拨号或发布资格。
    /// 参数说明：
    /// - `source`：管理面同代配置明确批准的连接和服务引用。
    /// - `deadline`：所有来源共用的完整观测截止时刻。
    ///
    /// 返回：当前后端确认且仍有效的确切来源快照。失联、失权或未就绪时不返回旧成员。
    pub(crate) async fn registry_membership(
        &self,
        source: &crate::config::model::RegistryServiceRef,
        deadline: tokio::time::Instant,
    ) -> anyhow::Result<nasa::discovery::runtime::Snapshot> {
        let observation = self.observe_registry_membership(source, deadline).await?;
        // 严格读取拒绝最近一次查询失败所留下的宽限快照，不把网络故障当成成员证据。
        Ok(observation.snapshot(true)?)
    }

    /// 业务作用：保留确切具名中心和服务的共享观察，用于长期复验成员资格。
    /// 参数说明:
    /// - `source`：使用方单独批准的连接和服务引用。
    /// - `deadline`：本轮建立观察的统一截止时刻。
    ///
    /// 返回：同一个具名 owner 中的只读观察，连接、服务或权限无效时拒绝。
    pub(crate) async fn observe_registry_membership(
        &self,
        source: &crate::config::model::RegistryServiceRef,
        deadline: tokio::time::Instant,
    ) -> anyhow::Result<nasa::discovery::runtime::Observation> {
        let owner = self
            .managed_owner
            .get()
            .context("managed discovery unavailable")?;
        let client = owner.client(Some(&source.qualifier))?;
        Ok(client.observe(&source.service, deadline).await?)
    }

    /// 业务作用: 为摘流、既有业务排空及写权回收分配同一个停止期限。
    ///
    /// 参数说明:
    /// - `data_drain`：当前业务监听允许已有连接继续的总时长。
    ///
    /// 返回: 本轮停机绝对截止时刻，后续各阶段只能缩短自己的预算。
    pub fn managed_shutdown_deadline(data_drain: Duration) -> tokio::time::Instant {
        tokio::time::Instant::now()
            + MANAGED_WITHDRAW_BUDGET
            + data_drain
            + MANAGED_CLOSE_BUDGET
            + MANAGED_RELEASE_BUDGET
    }

    /// 业务作用：以默认指标注册表构造管理器。
    pub fn new(dynamic: Arc<DynamicUpstreamStore>) -> Arc<Self> {
        Self::with_metrics(dynamic, Arc::new(Metrics::default()))
    }

    /// 业务作用：构造共享管理器并接入进程级低基数指标。
    pub fn with_metrics(dynamic: Arc<DynamicUpstreamStore>, metrics: Arc<Metrics>) -> Arc<Self> {
        Arc::new(Self {
            dynamic,
            metrics,
            tasks: Mutex::new(HashMap::new()),
            registry_tasks: Mutex::new(HashMap::new()),
            managed_owner: OnceLock::new(),
            managed_tasks: Mutex::new(HashMap::new()),
            #[cfg(feature = "grpc-edge")]
            edge_registry_relay: OnceLock::new(),
            #[cfg(feature = "managed-registration")]
            managed_registration: AsyncMutex::new(None),
            #[cfg(feature = "managed-registration")]
            registration_context: OnceLock::new(),
            #[cfg(feature = "managed-registration")]
            registration_shutdown: tokio_util::sync::CancellationToken::new(),
            log: ModuleLog::default(),
        })
    }

    /// 业务作用：把真实中继的证书与启动代接到受管注册，注册和观察仍由同一宿主隔离调度。
    /// 参数说明:
    /// - `relay`：已经绑定内部监听的具名成员中继。
    ///
    /// 返回：仅首次绑定有效；重复主体不能复用同一组注册写入。
    #[cfg(feature = "grpc-edge")]
    pub(crate) fn attach_edge_registry_relay(
        &self,
        relay: &Arc<crate::edge::relay::EdgeRelay>,
    ) -> anyhow::Result<()> {
        self.edge_registry_relay
            .set(Arc::downgrade(relay))
            .map_err(|_| anyhow::anyhow!("Edge registry relay already attached"))
    }

    /// 业务作用: 在网关首次接流前分别准备出站观察及注册连接，外部注册仍需实际监听和持久写权。
    ///
    /// 参数说明:
    /// - `cfg`：启动快照中已编译的发现配置。
    ///
    /// 返回: 具名中心均按各自的启动条件准备完毕，否则拒绝启动。
    pub async fn prepare_managed(&self, cfg: &DiscoveryCfg) -> anyhow::Result<()> {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
        let Some(owner) = managed_discovery::prepare(cfg, deadline).await? else {
            return Ok(());
        };
        #[cfg(feature = "managed-registration")]
        let registration_owner = match managed_registration::prepare_owner(cfg, deadline).await {
            Ok(candidate) => candidate,
            Err(error) => {
                // 必需注册连接无法确认时不接流，也不留下此次启动创建的出站发现任务。
                let _ = owner
                    .begin_close(tokio::time::Instant::now() + Duration::from_secs(3))
                    .wait()
                    .await;
                return Err(error);
            }
        };
        let observer = owner.observer();
        if let Err(duplicate) = self.managed_owner.set(owner) {
            let _ = duplicate
                .begin_close(tokio::time::Instant::now() + Duration::from_secs(3))
                .wait()
                .await;
            bail!("managed discovery owner is already active");
        }
        self.dynamic
            .managed_observer
            .set(observer)
            .map_err(|_| anyhow::anyhow!("managed discovery observer is already active"))?;
        #[cfg(feature = "managed-registration")]
        if let Some(owner) = registration_owner {
            *self.managed_registration.lock().await = Some(RegistrationRuntime {
                owner,
                writer: None,
                #[cfg(feature = "grpc-edge")]
                edge: None,
                release_confirmed: false,
            });
        }
        Ok(())
    }

    /// 业务作用: 实际监听就绪后，以已持久提交的排他写权向多处中心发布网关节点。
    ///
    /// 参数说明:
    /// - `snap`：提供监听与安全计划当前代的原子配置。
    /// - `ready`：真实监听的就绪和停机信号。
    /// - `active_health`：关键上游使用的健康证据。
    /// - `additional_ready`：附加控制权的实时限制。
    ///
    /// 返回: 必需目标确认后继续启动。权限冲突、超时或结果不明时关闭本轮写入。
    #[cfg(feature = "managed-registration")]
    pub async fn publish_managed(
        &self,
        snap: Arc<ArcSwap<GatewaySnapshot>>,
        ready: Arc<AtomicBool>,
        active_health: Arc<crate::upstream::health::ActiveHealthChecker>,
        additional_ready: Arc<dyn Fn() -> bool + Send + Sync>,
    ) -> anyhow::Result<()> {
        let context = RegistrationContext {
            snapshot: snap,
            ready,
            active_health,
            additional_ready,
        };
        let current = context.snapshot.load_full();
        self.registration_context
            .set(context)
            .map_err(|_| anyhow::anyhow!("managed registration eligibility already installed"))?;
        if current.discovery.registrations.is_empty() {
            return Ok(());
        }
        let mut registration = self.managed_registration.lock().await;
        let publication = registration
            .as_mut()
            .context("managed registration owner absent")?;
        let plan = self.freeze_registration(&current, &publication.owner)?;
        if let Err(error) = self.publish_registration(&current, publication, plan).await {
            // 发布超时可能已有部分目标接纳，先启动撤销，再按逐目标确认归还写权。
            drop(registration);
            let deadline = Self::managed_shutdown_deadline(Duration::ZERO);
            self.withdraw_managed(deadline).await;
            self.close_managed(deadline).await;
            return Err(error).context("publish managed gateway registrations");
        }
        Ok(())
    }

    /// 业务作用：将候选注册计划锁定到节点真实接流事实和唯一布局，冻结后仍不触发外部写入。
    /// 参数说明:
    /// - `snapshot`：准备启用的完整本地配置。
    /// - `owner`：仍处于连接准备态的注册 owner。
    ///
    /// 返回：已绑定实际监听和写者标识的完整计划，不能在其它配置布局中继续发布。
    #[cfg(feature = "managed-registration")]
    fn freeze_registration(
        &self,
        snapshot: &GatewaySnapshot,
        owner: &nasa::discovery::runtime::DiscoveryOwner,
    ) -> anyhow::Result<RegistrationPlan> {
        use nasa::discovery::runtime::Eligibility;

        let layout = snapshot
            .registration_layout
            .context("managed registration layout absent")?;
        let context = self
            .registration_context
            .get()
            .context("managed registration eligibility absent")?
            .clone();
        // 配置换代时先失去原布局的续约权，普通业务热更保留相同注册事实。
        let eligibility = Eligibility::from_check(move || {
            let active = context.snapshot.load();
            active.registration_layout == Some(layout)
                && gateway_advertised_ready(
                    &active,
                    context.ready.load(Ordering::Acquire),
                    &context.active_health,
                    (context.additional_ready)(),
                )
        });
        #[cfg(feature = "grpc-edge")]
        let edge_eligibility = eligibility.clone();
        let (mut plans, keys) = managed_registration::live_plan(snapshot, eligibility)?;
        let identity = managed_registration::authority::writer_identity()?;
        #[cfg(feature = "grpc-edge")]
        let edge = if let Some(plan) = snapshot
            .grpc_edge_cluster
            .as_ref()
            .filter(|plan| !plan.registry_sources.is_empty())
        {
            let tls = plan
                .tls
                .as_ref()
                .context("Edge registry candidate TLS absent")?;
            // 准备期只冻结现役证书与启动代，旧 relay 仍保有当前有效的注册资格。
            let relay = self
                .edge_registry_relay
                .get()
                .context("Edge registry relay not attached")?
                .upgrade()
                .context("Edge registry relay unavailable")?;
            let requires_binding = snapshot
                .discovery
                .registration_authority
                .as_ref()
                .is_some_and(|authority| authority.hot_handoff);
            relay.prepare_registry_records(
                &mut plans,
                &tls.certificate_sha256,
                requires_binding,
            )?;
            Some(EdgeRegistration {
                relay,
                eligibility: edge_eligibility,
                requires_binding,
            })
        } else {
            None
        };
        for target in &mut plans {
            target
                .plan
                .instance
                .metadata
                .insert("gateway.registration.writer".to_owned(), identity.clone());
        }
        // 先冻结整组合法目标，再持久占有其真实注册键。任一环节失败都没有远端写入。
        owner.freeze_registrations(plans)?;
        Ok(RegistrationPlan {
            layout,
            identity,
            keys,
            #[cfg(feature = "grpc-edge")]
            edge,
        })
    }

    /// 业务作用：只在计划仍是活动布局且已持久占有全部目标键后才发布网关注册。
    /// 参数说明:
    /// - `snapshot`：实际已经发布和绑定监听的配置。
    /// - `publication`：持有本次注册任务生命周期的作用域。
    /// - `plan`：冻结的布局标识、写者及需要占有的远端键。
    ///
    /// 返回：必需目标确认时成功，否则调用者根据当前真实证据关闭并保留未知写权。
    #[cfg(feature = "managed-registration")]
    async fn publish_registration(
        &self,
        snapshot: &GatewaySnapshot,
        publication: &mut RegistrationRuntime,
        plan: RegistrationPlan,
    ) -> anyhow::Result<()> {
        let authority = snapshot
            .discovery
            .registration_authority
            .as_ref()
            .context("managed registration authority absent")?;
        let RegistrationPlan {
            layout,
            identity,
            keys,
            #[cfg(feature = "grpc-edge")]
            edge,
        } = plan;
        #[cfg(feature = "grpc-edge")]
        let edge = edge.map(|edge| (edge, identity.clone()));
        self.dynamic.registration_observer.store(Some(Arc::new(
            managed_registration::Observation {
                layout,
                observer: publication.owner.observer(),
            },
        )));
        // 先完成 PostgreSQL 同步提交再启用 provider 的写入任务。
        let claim =
            managed_registration::authority::Writer::claim(&authority.database_url, identity, keys);
        let writer = tokio::select! {
            biased;
            _ = self.registration_shutdown.cancelled() => bail!("managed registration publication cancelled"),
            result=tokio::time::timeout(MANAGED_RELEASE_BUDGET, claim) => {
                result.context("managed registration writer acquisition timed out")??
            }
        };
        publication.writer = Some(writer);
        let result = tokio::select! {
            biased;
            _ = self.registration_shutdown.cancelled() => bail!("managed registration publication cancelled"),
            result=publication.owner.publish(tokio::time::Instant::now() + MANAGED_PUBLISH_BUDGET) => result
        };
        if let Err(error) = result {
            if let Some(status) = publication.owner.observer().snapshot() {
                for target in status
                    .registrations
                    .iter()
                    .filter(|target| !target.is_ready())
                {
                    self.log.record(|| {
                        tracing::warn!(
                            target_id = %target.id,
                            qualifier = %target.connection,
                            state = ?target.state,
                            error_code = ?target.error.as_ref().map(|error| error.code),
                            "managed registration startup confirmation unavailable"
                        );
                    });
                }
            }
            return Err(error).context("confirm managed gateway registrations");
        }
        #[cfg(feature = "grpc-edge")]
        if let Some((edge, identity)) = edge {
            // 只有持久写权与当前组的发布均确认后，活跃中继才可等待远端同代证据并重新接流。
            edge.relay
                .bind_registry_writer(identity, edge.eligibility, edge.requires_binding)?;
            // 成员任务已持有发现管理器，运行记录只保留弱引用以便二者能独立退出。
            publication.edge = Some(Arc::downgrade(&edge.relay));
        }
        Ok(())
    }

    /// 业务作用：预先打开候选注册组所需的连接并冻结其目标，保留当前注册写者继续服务。
    /// 参数说明:
    /// - `snapshot`：已通过本地热交接范围检查的候选配置。
    ///
    /// 返回：可以在快照公布后接续的注册计划；准备出错时当前写者及就绪状态不变。
    #[cfg(feature = "managed-registration")]
    pub(crate) async fn prepare_registration_update(
        &self,
        snapshot: &GatewaySnapshot,
    ) -> anyhow::Result<PreparedRegistration> {
        ensure!(
            self.managed_registration
                .lock()
                .await
                .as_ref()
                .is_some_and(|active| { active.writer.is_some() || active.release_confirmed }),
            "managed registration has no confirmed writer to hand over"
        );
        let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
        let owner = tokio::select! {
            biased;
            _ = self.registration_shutdown.cancelled() => bail!("managed registration shutdown in progress"),
            owner=managed_registration::prepare_owner(&snapshot.discovery, deadline) => {
                owner?.context("managed registration candidate absent")?
            }
        };
        let plan = self.freeze_registration(snapshot, &owner)?;
        Ok(PreparedRegistration {
            owner,
            plan,
        })
    }

    /// 业务作用：快照和监听已经切换后，停止旧目标并按真实证据归还写权，再启用新注册。
    /// 参数说明:
    /// - `snapshot`：本次正式发布的配置。
    /// - `prepared`：未触发写入且已经冻结的候选注册 owner。
    ///
    /// 返回：旧写者完成注销及权威归还、且新组必需目标确认时成功。旧结果未知时保留阻断。
    #[cfg(feature = "managed-registration")]
    pub(crate) async fn activate_registration_update(
        &self,
        snapshot: &GatewaySnapshot,
        prepared: PreparedRegistration,
    ) -> anyhow::Result<()> {
        let context = self
            .registration_context
            .get()
            .context("managed registration eligibility absent")?;
        ensure!(
            context.snapshot.load().registration_layout == Some(prepared.plan.layout),
            "managed registration candidate no longer owns the active layout"
        );
        let mut registration = self.managed_registration.lock().await;
        let previous = registration
            .as_mut()
            .context("managed registration writer absent")?;
        let deadline = Self::managed_shutdown_deadline(Duration::ZERO);
        // 新的本地布局已生效，旧资格先停止；未确认的远端结果不能由新的写者身份覆盖。
        let transfer = async {
            self.quiesce_registration(previous, deadline).await;
            self.retire_registration(previous, deadline, true).await
        };
        tokio::select! {
            biased;
            _ = self.registration_shutdown.cancelled() => bail!("managed registration shutdown in progress"),
            result = transfer => result?,
        }
        let PreparedRegistration {
            owner,
            plan,
        } = prepared;
        let next = registration.insert(RegistrationRuntime {
            owner,
            writer: None,
            #[cfg(feature = "grpc-edge")]
            edge: None,
            release_confirmed: false,
        });
        if let Err(error) = self.publish_registration(snapshot, next, plan).await {
            if !self.registration_shutdown.is_cancelled() {
                // 部分发布也可能产生远端记录，只能按当前写者的证据回收，不能复活旧组。
                let deadline = Self::managed_shutdown_deadline(Duration::ZERO);
                let cleanup = async {
                    self.quiesce_registration(next, deadline).await;
                    self.retire_registration(next, deadline, false).await
                };
                tokio::select! {
                    biased;
                    // 由停机流程使用自身期限继续核对实际写权；取消等待不视为归还。
                    _ = self.registration_shutdown.cancelled() => {},
                    result = cleanup => {
                        if let Err(close_error) = result {
                            self.log.record(|| tracing::warn!(%close_error, "registration candidate withdrawal incomplete"));
                        }
                    }
                }
            }
            return Err(error);
        }
        Ok(())
    }

    /// 业务作用: 停机时先撤去外部注册和写入资格，数据连接排空期间仍可使用发现观察。
    ///
    /// 参数说明:
    /// - `deadline`：本次停机共享的绝对期限，覆盖后续数据排空和关闭。
    ///
    /// 返回: 在固定期限内收集逐目标注销证据，之后由关闭路径按证据归还持久写权。
    #[cfg(feature = "managed-registration")]
    pub async fn withdraw_managed(&self, deadline: tokio::time::Instant) {
        // 停机优先于热交接，尚未归还的目标继续由原 PostgreSQL 记录持有。
        self.registration_shutdown.cancel();
        let registration = self.managed_registration.lock().await;
        if let Some(publication) = registration.as_ref() {
            self.quiesce_registration(publication, deadline).await;
        }
    }

    /// 业务作用：立即停止当前注册组的新增写入，并在有限等待内请求摘除。
    /// 参数说明:
    /// - `publication`：本进程实际持有的注册 owner。
    /// - `deadline`：本次交接或停机的统一最晚时刻。
    ///
    /// 返回：已请求停止。等待超时仍需依据最终关闭报告核对写权。
    #[cfg(feature = "managed-registration")]
    async fn quiesce_registration(
        &self,
        publication: &RegistrationRuntime,
        deadline: tokio::time::Instant,
    ) {
        #[cfg(feature = "grpc-edge")]
        if let Some(edge) = publication.edge.as_ref().and_then(std::sync::Weak::upgrade) {
            // 旧身份先退出中继资格，留在注册中心的延迟记录不能维持它的链路。
            edge.revoke_registry_writer();
        }
        if publication.writer.is_none() {
            return;
        }
        // 摘流必须在关闭出站观察之前，避免在途业务因目录提前终止而失去正常回源范围。
        let drained = publication.owner.begin_quiesce(deadline);
        let until = deadline.min(tokio::time::Instant::now() + MANAGED_WITHDRAW_BUDGET);
        match tokio::time::timeout_at(until, drained.wait()).await {
            Ok(Ok(_)) => {}
            Ok(Err(error)) => self.log.record(|| {
                tracing::warn!(%error, "managed registration withdrawal incomplete");
            }),
            Err(_) => self.log.record(|| {
                tracing::warn!("managed registration withdrawal moving to connection drain");
            }),
        }
    }

    /// 业务作用: 数据面排空后分别关闭出站发现和注册，使用同一个已经锁定的停机上限。
    ///
    /// 参数说明:
    /// - `deadline`：先于摘流确定的绝对期限，关闭和写权归还共用。
    ///
    /// 返回: 在固定停机时限内等待发现 owner 完成关闭；错误记入独立上游日志。
    pub async fn close_managed(&self, deadline: tokio::time::Instant) {
        #[cfg(feature = "managed-registration")]
        tokio::join!(
            self.close_discovery(deadline),
            self.close_registration(deadline)
        );
        #[cfg(not(feature = "managed-registration"))]
        self.close_discovery(deadline).await;
    }

    /// 业务作用：关闭只读发现任务，业务排空前由上述停机顺序保留其观察权。
    /// 参数说明:
    /// - `deadline`：整个停机过程共用的绝对截止时刻。
    ///
    /// 返回：确认关闭或记录失败；不使用出站观察结果归还任何注册写权。
    async fn close_discovery(&self, deadline: tokio::time::Instant) {
        let Some(owner) = self.managed_owner.get() else {
            return;
        };
        let close = owner.begin_close(deadline);
        let until = deadline.min(tokio::time::Instant::now() + MANAGED_CLOSE_BUDGET);
        match tokio::time::timeout_at(until, close.wait()).await {
            Ok(Ok(_)) => {}
            Ok(Err(error)) => {
                self.log
                    .record(|| tracing::warn!(%error, "managed discovery shutdown incomplete"));
            }
            Err(_) => self.log.record(|| {
                tracing::warn!("managed discovery shutdown deadline exceeded");
            }),
        }
    }

    /// 业务作用：关闭真实注册 owner，仅按该写者的注销确认归还持久写权。
    /// 参数说明:
    /// - `deadline`：覆盖关闭、结果核对和写权归还的共同期限。
    ///
    /// 返回：已确认注销的目标释放排他键，写入未知或关闭超时继续保留原权威。
    #[cfg(feature = "managed-registration")]
    async fn close_registration(&self, deadline: tokio::time::Instant) {
        let mut registration = self.managed_registration.lock().await;
        let Some(publication) = registration.as_mut() else {
            return;
        };
        if let Err(error) = self.retire_registration(publication, deadline, false).await {
            self.log
                .record(|| tracing::warn!(%error, "managed registration shutdown incomplete"));
        }
    }

    /// 业务作用：读取原 owner 的完整关闭结果，为下一代写入核对全部实际注册键的归还。
    /// 参数说明:
    /// - `publication`：正在退役且曾拥有对应写权的注册任务。
    /// - `deadline`：本次流程统一截止时刻。
    /// - `require_complete`：热交接须证明所有目标都已归还，正常停机只释放确有证据的目标。
    ///
    /// 返回：归还已确认的目标；热交接时任一目标残留、写权不明或超时均拒绝接手。
    #[cfg(feature = "managed-registration")]
    async fn retire_registration(
        &self,
        publication: &mut RegistrationRuntime,
        deadline: tokio::time::Instant,
        require_complete: bool,
    ) -> anyhow::Result<()> {
        if let Some(writer) = &publication.writer {
            // 关闭结果尚未返回时也记录原写者。取消等待或关闭失败不能丢失仍受保护的目标。
            self.dynamic
                .registration_withdrawal
                .store(Some(Arc::new(writer.withdrawal(None))));
        }
        let close = publication.owner.begin_close(deadline);
        let until = deadline.min(tokio::time::Instant::now() + MANAGED_CLOSE_BUDGET);
        let report = tokio::time::timeout_at(until, close.wait())
            .await
            .context("managed registration shutdown deadline exceeded")??;
        // 仅保留原写者自己的证据，未知写入继续由 PostgreSQL 中的键阻止接管。
        if let Some(writer) = publication.writer.take() {
            let mut withdrawal = writer.withdrawal(Some(&report));
            // 事务可能已提交但回应中断，归还开始前先把这些目标发布为待查。
            self.dynamic
                .registration_withdrawal
                .store(Some(Arc::new(withdrawal.clone())));
            tokio::time::timeout_at(
                deadline.min(tokio::time::Instant::now() + MANAGED_RELEASE_BUDGET),
                writer.release(&report.registrations),
            )
            .await
            .context("managed registration authority release timed out")??;
            withdrawal.confirm_release();
            publication.release_confirmed = withdrawal.fully_released();
            self.dynamic
                .registration_withdrawal
                .store(Some(Arc::new(withdrawal)));
        }
        for target in report
            .registrations
            .iter()
            .filter(|target| target.state != nasa::discovery::runtime::RegistrationState::Removed)
        {
            self.log.record(|| {
                tracing::warn!(target = %target.id, state = ?target.state, "managed registration retained its authority");
            });
        }
        // 有缺失的关闭或权威证据时，不把“已开始退出”当作新写者可以接管。
        ensure!(
            !require_complete || publication.release_confirmed,
            "managed registration predecessor was not fully released"
        );
        Ok(())
    }

    /// 业务作用：按当前不可变策略快照调整 Nacos watch 任务集合。
    /// 这里只同步安排任务；启动与建连在异步任务内执行，配置重载不等待注册中心 I/O。
    ///
    /// 参数说明：
    /// - `snap`：已经发布、确定当前发现绑定的配置快照。
    ///
    /// 返回：先撤销退休订阅的同步写权，再建立缺少的发布者；外部订阅在后台完成。
    pub fn reconcile(&self, snap: &GatewaySnapshot) {
        self.log.update(&snap.scoped_log, Module::Upstream);
        // 配置已提交后先推进同绑定凭据权限；保留订阅不能延续旧 lease，也不能伪造一次发现确认。
        self.dynamic.reconcile_credentials(&snap.upstreams);
        self.reconcile_managed(snap);
        let cfg = snap.discovery.nacos.clone();
        let cfg_key = NacosTaskKey::from(&cfg);
        let mut desired = if cfg.enabled {
            snap.upstreams.nacos_watch_specs()
        } else {
            Vec::new()
        };
        desired.sort_by(|a, b| a.logical_service.cmp(&b.logical_service));

        let mut tasks = self.tasks.lock().expect("nacos discovery mutex poisoned");
        tasks.retain(|logical_service, task| {
            let keep = desired.iter().any(|spec| {
                spec.logical_service == *logical_service
                    && *spec == task.spec
                    && task.cfg_key == cfg_key
                    && task
                        .publisher
                        .is_current_for(snap.upstreams.discovery_binding(logical_service))
            });
            if !keep {
                // 先在目录发布门撤销原权威，再中止网络任务；旧退出不能删除已被另一来源接管的条目。
                task.publisher.revoke();
                task.handle.abort();
            }
            keep
        });

        if !cfg.enabled {
            drop(tasks);
            self.reconcile_polling_registries(snap);
            return;
        }
        if cfg.server_addr.trim().is_empty() {
            self.log.record(|| {
                tracing::error!("Nacos discovery enabled but discovery.nacos.server_addr is empty")
            });
            drop(tasks);
            self.reconcile_polling_registries(snap);
            return;
        }

        for spec in desired {
            if tasks.contains_key(&spec.logical_service) {
                continue;
            }
            let binding = snap
                .upstreams
                .discovery_binding(&spec.logical_service)
                .expect("validated Nacos service has a discovery binding");
            let publisher = self.dynamic.claim_service(&spec.logical_service, binding);
            let handle = spawn_nacos_watch(
                cfg.clone(),
                spec.clone(),
                publisher.clone(),
                self.log.clone(),
            );
            tasks.insert(
                spec.logical_service.clone(),
                WatchTask {
                    spec,
                    cfg_key: cfg_key.clone(),
                    publisher,
                    handle,
                },
            );
        }
        drop(tasks);
        self.reconcile_polling_registries(snap);
    }

    /// 业务作用: 对账每个来源各自的发布权，默认来源切换时保留其他候选的已确认事实。
    ///
    /// 参数说明:
    /// - `snap`：已发布的业务配置和所有获准来源。
    ///
    /// 返回: 先撤销失配槽位的发布权，再启动新增或更换映射的订阅，不给任何旧任务续权。
    fn reconcile_managed(&self, snap: &GatewaySnapshot) {
        let Some(owner) = self.managed_owner.get() else {
            return;
        };
        let desired = snap
            .upstreams
            .managed_watch_specs()
            .map(|spec| (spec.candidate.slot.clone(), spec))
            .collect::<HashMap<_, _>>();
        let mut tasks = self
            .managed_tasks
            .lock()
            .expect("managed discovery mutex poisoned");
        tasks.retain(|slot, task| {
            let binding = desired.get(slot).map(|spec| spec.candidate.binding);
            let keeps_binding = task.publisher.is_current_for(binding);
            if !keeps_binding {
                // 必须先收回同步发布权，网络回包可能已经越过任务取消点。
                task.publisher.revoke();
                task.handle.abort();
            }
            keeps_binding
        });
        for (slot, spec) in desired {
            if tasks.contains_key(&slot) {
                continue;
            }
            let Ok(client) = owner.client(Some(&spec.candidate.target.qualifier)) else {
                continue;
            };
            let publisher = self.dynamic.claim_service(&slot, spec.candidate.binding);
            let handle = tokio::spawn(managed_discovery::watch(client, spec, publisher.clone()));
            tasks.insert(
                slot,
                ManagedWatchTask {
                    publisher,
                    handle,
                },
            );
        }
    }

    /// 业务作用：对账活动服务的轮询任务，停止不再需要的来源并创建缺少的订阅。
    ///
    /// 参数说明：
    /// - `snap`：已经发布的服务与后端发现配置。
    ///
    /// 返回：原 owner 撤销后中止旧任务；仅为合法的当前来源领取新写权。
    fn reconcile_polling_registries(&self, snap: &GatewaySnapshot) {
        let mut desired = snap.upstreams.registry_watch_specs();
        desired.sort_by(|a, b| a.logical_service.cmp(&b.logical_service));
        let mut tasks = self
            .registry_tasks
            .lock()
            .expect("registry discovery mutex poisoned");
        tasks.retain(|logical_service, task| {
            let keep = desired.iter().any(|spec| {
                spec.logical_service == *logical_service
                    && *spec == task.spec
                    && polling_backend(&snap.discovery, spec.kind)
                        .as_ref()
                        .is_some_and(|backend| backend == &task.backend)
                    && task
                        .publisher
                        .is_current_for(snap.upstreams.discovery_binding(logical_service))
            });
            if !keep {
                // 先在目录发布门撤销原权威，再中止网络任务；旧退出不能删除已被另一来源接管的条目。
                task.publisher.revoke();
                task.handle.abort();
            }
            keep
        });
        for spec in desired {
            if tasks.contains_key(&spec.logical_service) {
                continue;
            }
            let Some(backend) = polling_backend(&snap.discovery, spec.kind) else {
                self.log.record(|| {
                    tracing::error!(
                        service = %spec.logical_service,
                        registry = ?spec.kind,
                        "dynamic service references a disabled registry backend"
                    )
                });
                // 没有当前来源配置就没有领取或删除权，旧 task 已按其原 owner 撤销。
                continue;
            };
            let binding = snap
                .upstreams
                .discovery_binding(&spec.logical_service)
                .expect("validated polling service has a discovery binding");
            let publisher = self.dynamic.claim_service(&spec.logical_service, binding);
            let handle = spawn_registry_poll(
                backend.clone(),
                spec.clone(),
                publisher.clone(),
                self.metrics.clone(),
                self.log.clone(),
            );
            tasks.insert(
                spec.logical_service.clone(),
                RegistryTask {
                    spec,
                    backend,
                    publisher,
                    handle,
                },
            );
        }
    }
}

struct WatchTask {
    spec: NacosWatchSpec,
    cfg_key: NacosTaskKey,
    publisher: ServicePublisher,
    handle: tokio::task::JoinHandle<()>,
}

struct ManagedWatchTask {
    publisher: ServicePublisher,
    handle: tokio::task::JoinHandle<()>,
}

#[derive(Clone, PartialEq, Eq)]
struct NacosTaskKey {
    server_addr: String,
    namespace: String,
    group: String,
    app_name: String,
    discovery_ip: Option<String>,
    username: String,
    password: String,
    poll_interval_ms: u64,
    reconnect_backoff_ms: u64,
}

impl From<&NacosDiscoveryCfg> for NacosTaskKey {
    /// 业务作用：把服务 watch 合同转换为任务身份，使相同来源共享稳定订阅而不同来源保持隔离。
    fn from(cfg: &NacosDiscoveryCfg) -> Self {
        Self {
            server_addr: cfg.server_addr.clone(),
            namespace: cfg.namespace.clone(),
            group: cfg.group.clone(),
            app_name: cfg.app_name.clone(),
            discovery_ip: cfg.discovery_ip.clone(),
            username: cfg.username.clone(),
            password: cfg.password.clone(),
            poll_interval_ms: cfg.poll_interval_ms,
            reconnect_backoff_ms: cfg.reconnect_backoff_ms,
        }
    }
}

struct RegistryTask {
    spec: RegistryWatchSpec,
    backend: PollingBackend,
    publisher: ServicePublisher,
    handle: tokio::task::JoinHandle<()>,
}

#[derive(Clone, PartialEq, Eq)]
enum PollingBackend {
    Consul(ConsulDiscoveryCfg),
    Eureka(EurekaDiscoveryCfg),
    Dns(DnsDiscoveryCfg),
    Kubernetes(KubernetesDiscoveryCfg),
}

/// 业务作用：识别服务使用的轮询发现类型，Nacos watch 不被误当作周期 HTTP 来源。
fn polling_backend(cfg: &DiscoveryCfg, kind: RegistryKind) -> Option<PollingBackend> {
    match kind {
        RegistryKind::Consul if cfg.consul.enabled => {
            Some(PollingBackend::Consul(cfg.consul.clone()))
        }
        RegistryKind::Eureka if cfg.eureka.enabled => {
            Some(PollingBackend::Eureka(cfg.eureka.clone()))
        }
        RegistryKind::Dns if cfg.dns.enabled => Some(PollingBackend::Dns(cfg.dns.clone())),
        RegistryKind::Kubernetes if cfg.kubernetes.enabled => {
            Some(PollingBackend::Kubernetes(cfg.kubernetes.clone()))
        }
        _ => None,
    }
}

/// 业务作用：启动具有独立时限和退避的后台轮询，失败时按 freshness 合同保留或撤销旧实例。
///
/// 参数说明：
/// - `backend`：本代已解析的注册中心权限和读取预算。
/// - `spec`：本代逻辑服务及实例转换策略。
/// - `publisher`：只对本代服务有效的发布权。
/// - `metrics`：接收真正获权发布和来源故障的低基数观测。
/// - `log`：随已发布上游模块更新的文件归属。
///
/// 返回：后台任务句柄；失权时结束，不再重连或发布。
fn spawn_registry_poll(
    backend: PollingBackend,
    spec: RegistryWatchSpec,
    publisher: ServicePublisher,
    metrics: Arc<Metrics>,
    log: ModuleLog,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let client = match build_registry_http_client(&backend) {
            Ok(client) => client,
            Err(error) => {
                log.record(|| tracing::error!(service = %spec.logical_service, %error, "build registry HTTP client failed"));
                return;
            }
        };
        let interval = Duration::from_millis(registry_poll_interval_ms(&backend));
        let timeout = Duration::from_millis(registry_timeout_ms(&backend));
        while publisher.is_current() {
            let attempt =
                tokio::time::timeout(timeout, fetch_registry_instances(&client, &backend, &spec))
                    .await;
            // 实际读取与候选安装是不同证据；失权后不能把旧查询记到新来源，也不能推进旧实例年龄。
            if !publisher.record_query(matches!(&attempt, Ok(Ok(_)))) {
                return;
            }
            match attempt {
                Ok(Ok(discovered)) => match registry_instances_to_upstreams(&spec, discovered) {
                    Ok(upstreams) => {
                        let count = upstreams.len();
                        if !publisher.publish(upstreams) {
                            // 当前目录已被接管，旧响应不能发布，也不能计作当前来源的一次成功。
                            return;
                        }
                        metrics.inc_registry_poll(
                            registry_metric_backend(spec.kind),
                            RegistryPollMetric::Success,
                        );
                        log.record(|| {
                            tracing::debug!(
                                service = %spec.logical_service,
                                registry = ?spec.kind,
                                instances = count,
                                "registry upstream snapshot applied"
                            )
                        });
                    }
                    Err(error) => {
                        metrics.inc_registry_poll(
                            registry_metric_backend(spec.kind),
                            RegistryPollMetric::InvalidSnapshot,
                        );
                        log.record(|| {
                            tracing::warn!(
                                service = %spec.logical_service,
                                registry = ?spec.kind,
                                %error,
                                "invalid registry snapshot; keeping last-known-good"
                            )
                        });
                    }
                },
                Ok(Err(error)) => {
                    metrics.inc_registry_poll(
                        registry_metric_backend(spec.kind),
                        RegistryPollMetric::Error,
                    );
                    log.record(|| {
                        tracing::warn!(
                            service = %spec.logical_service,
                            registry = ?spec.kind,
                            %error,
                            "registry poll failed; keeping last-known-good"
                        )
                    });
                }
                Err(_) => {
                    metrics.inc_registry_poll(
                        registry_metric_backend(spec.kind),
                        RegistryPollMetric::Timeout,
                    );
                    log.record(|| {
                        tracing::warn!(
                            service = %spec.logical_service,
                            registry = ?spec.kind,
                            timeout_ms = registry_timeout_ms(&backend),
                            "registry poll timed out; keeping last-known-good"
                        )
                    });
                }
            }
            tokio::time::sleep(interval).await;
        }
    })
}

/// 业务作用：把发现类型映射为固定指标分类，不把任意 endpoint 写入标签。
fn registry_metric_backend(kind: RegistryKind) -> RegistryBackendMetric {
    match kind {
        RegistryKind::Consul => RegistryBackendMetric::Consul,
        RegistryKind::Eureka => RegistryBackendMetric::Eureka,
        RegistryKind::Dns => RegistryBackendMetric::Dns,
        RegistryKind::Kubernetes => RegistryBackendMetric::Kubernetes,
    }
}

/// 业务作用：构建固定发现用途的 HTTP 客户端，限制跳转和连接行为。
fn build_registry_http_client(backend: &PollingBackend) -> anyhow::Result<reqwest::Client> {
    let mut builder = reqwest::Client::builder().redirect(reqwest::redirect::Policy::none());
    if let PollingBackend::Kubernetes(cfg) = backend {
        if !cfg.ca_certificate.is_empty() {
            let certificate = crate::tls::trust::http_ca(cfg.ca_certificate.as_bytes())
                .context("parse discovery.kubernetes.ca_certificate")?;
            builder = builder.add_root_certificate(certificate);
        }
    }
    builder.build().context("build registry HTTP client")
}

/// 业务作用：取得声明的后台读取间隔，使不同 registry 遵守各自轮询预算。
fn registry_poll_interval_ms(backend: &PollingBackend) -> u64 {
    match backend {
        PollingBackend::Consul(cfg) => cfg.poll_interval_ms,
        PollingBackend::Eureka(cfg) => cfg.poll_interval_ms,
        PollingBackend::Dns(cfg) => cfg.poll_interval_ms,
        PollingBackend::Kubernetes(cfg) => cfg.poll_interval_ms,
    }
}

/// 业务作用：取得当前 registry 的单次读取时限，防止失联来源长期占用任务。
fn registry_timeout_ms(backend: &PollingBackend) -> u64 {
    match backend {
        PollingBackend::Consul(cfg) => cfg.request_timeout_ms,
        PollingBackend::Eureka(cfg) => cfg.request_timeout_ms,
        PollingBackend::Dns(cfg) => cfg.request_timeout_ms,
        PollingBackend::Kubernetes(cfg) => cfg.request_timeout_ms,
    }
}

/// 业务作用：按已编译发现类型读取实例并转换为统一目录，不在请求热路径访问 registry。
async fn fetch_registry_instances(
    client: &reqwest::Client,
    backend: &PollingBackend,
    spec: &RegistryWatchSpec,
) -> anyhow::Result<Vec<RegistryInstance>> {
    match backend {
        PollingBackend::Consul(cfg) => fetch_consul(client, cfg, spec).await,
        PollingBackend::Eureka(cfg) => fetch_eureka(client, cfg, spec).await,
        PollingBackend::Dns(cfg) => fetch_dns(cfg, spec).await,
        PollingBackend::Kubernetes(cfg) => fetch_kubernetes(client, cfg, spec).await,
    }
}

/// 业务作用：从固定 Consul 服务读取健康实例，在响应与实例数量预算内转换为中立声明。
async fn fetch_consul(
    client: &reqwest::Client,
    cfg: &ConsulDiscoveryCfg,
    spec: &RegistryWatchSpec,
) -> anyhow::Result<Vec<RegistryInstance>> {
    let service = percent_encoding::utf8_percent_encode(
        &spec.registry_service,
        percent_encoding::NON_ALPHANUMERIC,
    );
    let mut url = reqwest::Url::parse(&format!("{}/v1/health/service/{service}", cfg.base_url))?;
    {
        let mut query = url.query_pairs_mut();
        if cfg.passing_only {
            query.append_pair("passing", "true");
        }
        if !cfg.datacenter.is_empty() {
            query.append_pair("dc", &cfg.datacenter);
        }
        if !cfg.tag.is_empty() {
            query.append_pair("tag", &cfg.tag);
        }
    }
    let mut request = client
        .get(url)
        .header(reqwest::header::ACCEPT, "application/json");
    if !cfg.token.is_empty() {
        request = request.header("x-consul-token", &cfg.token);
    }
    let value = fetch_bounded_json(request, cfg.max_response_bytes).await?;
    let Some(items) = value.as_array() else {
        if value.is_null() {
            return Ok(Vec::new());
        }
        bail!("Consul response must be a JSON array");
    };
    if items.len() > cfg.max_instances {
        bail!("Consul response exceeds max_instances");
    }
    let mut instances = Vec::with_capacity(items.len());
    for item in items {
        let service = item.get("Service").context("Consul item missing Service")?;
        let node = item.get("Node").unwrap_or(&Value::Null);
        let host = string_field(service, "Address")
            .or_else(|| string_field(node, "Address"))
            .context("Consul instance missing address")?;
        let port = u16_field(service.get("Port")).context("Consul instance missing port")?;
        let passing = item
            .get("Checks")
            .and_then(Value::as_array)
            .map(|checks| {
                checks
                    .iter()
                    .all(|check| string_field(check, "Status").as_deref() == Some("passing"))
            })
            .unwrap_or(true);
        let weight = service
            .get("Weights")
            .and_then(|weights| weights.get("Passing"))
            .and_then(Value::as_u64)
            .and_then(|value| u32::try_from(value).ok())
            .unwrap_or(1)
            .max(1);
        let metadata = string_map(service.get("Meta"));
        instances.push(RegistryInstance {
            host,
            port,
            weight,
            down: !passing,
            backup: metadata_bool_value(&metadata, "gateway.backup"),
            metadata,
        });
    }
    Ok(instances)
}

/// 业务作用：从固定 Eureka 应用读取实例，验证身份与服务端口后形成完整快照。
async fn fetch_eureka(
    client: &reqwest::Client,
    cfg: &EurekaDiscoveryCfg,
    spec: &RegistryWatchSpec,
) -> anyhow::Result<Vec<RegistryInstance>> {
    let app = percent_encoding::utf8_percent_encode(
        &spec.registry_service,
        percent_encoding::NON_ALPHANUMERIC,
    );
    let url = format!("{}/eureka/apps/{app}", cfg.base_url);
    let mut request = client
        .get(url)
        .header(reqwest::header::ACCEPT, "application/json");
    if !cfg.username.is_empty() || !cfg.password.is_empty() {
        request = request.basic_auth(&cfg.username, Some(&cfg.password));
    }
    let value = fetch_bounded_json(request, cfg.max_response_bytes).await?;
    let application = value.get("application").or_else(|| {
        value
            .get("applications")
            .and_then(|apps| apps.get("application"))
    });
    let Some(application) = application else {
        if value.is_null() {
            return Ok(Vec::new());
        }
        bail!("Eureka response missing application");
    };
    let applications: Vec<&Value> = match application {
        Value::Array(values) => values.iter().collect(),
        other => vec![other],
    };
    let mut instances = Vec::new();
    for application in applications {
        let Some(raw_instances) = application.get("instance") else {
            continue;
        };
        let items: Vec<&Value> = match raw_instances {
            Value::Array(values) => values.iter().collect(),
            other => vec![other],
        };
        for item in items {
            if instances.len() >= cfg.max_instances {
                bail!("Eureka response exceeds max_instances");
            }
            if string_field(item, "status").is_some_and(|status| !status.eq_ignore_ascii_case("UP"))
            {
                continue;
            }
            let host = string_field(item, "ipAddr")
                .or_else(|| string_field(item, "hostName"))
                .context("Eureka instance missing ipAddr/hostName")?;
            let port = u16_field(item.get("port")).context("Eureka instance missing port")?;
            let metadata = string_map(item.get("metadata"));
            instances.push(RegistryInstance {
                host,
                port,
                weight: 1,
                down: false,
                backup: metadata_bool_value(&metadata, "gateway.backup"),
                metadata,
            });
        }
    }
    Ok(instances)
}

/// 业务作用：通过 nasa 的 DNS provider 读取地址，并施加网关实例目录的容量与排序约束。
///
/// 参数说明：
/// - `cfg`：提供地址数量上限
/// - `spec`：提供配置快照中固定的域名和端口。
///
/// 返回：成功返回去重的地址目录；解析失败、空结果或超限拒绝本次更新，由 watcher 保留有效旧状态。
async fn fetch_dns(
    cfg: &DnsDiscoveryCfg,
    spec: &RegistryWatchSpec,
) -> anyhow::Result<Vec<RegistryInstance>> {
    let port = spec
        .port
        .context("DNS registry service requires registry_port")?;
    anyhow::ensure!(port > 0, "DNS registry_port cannot be zero");
    use nasa::discovery::{DiscoveryClient, DnsDiscovery, DnsService};

    let provider = DnsDiscovery::new(std::collections::BTreeMap::from([(
        "gateway-upstream".to_owned(),
        DnsService {
            host: spec.registry_service.clone(),
            port,
        },
    )]))?;
    let resolved = provider.discover("gateway-upstream").await?;
    // Provider 负责解析；网关保持按数值地址排序的既有实例顺序，避免 DNS 返回顺序扰动负载分布。
    let mut addresses = resolved
        .into_iter()
        .map(|instance| {
            instance
                .ip
                .parse::<std::net::IpAddr>()
                .map(|ip| std::net::SocketAddr::new(ip, instance.port))
                .context("DNS provider returned an invalid IP address")
        })
        .collect::<anyhow::Result<Vec<_>>>()?;
    addresses.sort();
    addresses.dedup();
    // 超限候选不能截断后上线，否则同一域名在不同节点可能生成不一致的路由目录。
    if addresses.len() > cfg.max_addresses {
        bail!("DNS response exceeds max_addresses");
    }
    Ok(addresses
        .into_iter()
        .map(|address| RegistryInstance {
            host: address.ip().to_string(),
            port: address.port(),
            weight: 1,
            down: false,
            backup: false,
            metadata: HashMap::from([("registry".to_owned(), "dns".to_owned())]),
        })
        .collect())
}

/// 业务作用：从 Kubernetes 服务端点目录读取可用实例，保持 namespace、端口与就绪条件一致。
async fn fetch_kubernetes(
    client: &reqwest::Client,
    cfg: &KubernetesDiscoveryCfg,
    spec: &RegistryWatchSpec,
) -> anyhow::Result<Vec<RegistryInstance>> {
    let namespace = spec.namespace.as_deref().unwrap_or(&cfg.namespace);
    let encoded_namespace =
        percent_encoding::utf8_percent_encode(namespace, percent_encoding::NON_ALPHANUMERIC);
    let service = percent_encoding::utf8_percent_encode(
        &spec.registry_service,
        percent_encoding::NON_ALPHANUMERIC,
    );
    let port_selector = match (spec.port_name.as_deref(), spec.port) {
        (Some(name), _) => KubernetesEndpointPortSelector::Name(name.to_owned()),
        (None, Some(port)) => {
            resolve_kubernetes_service_port(
                client,
                cfg,
                namespace,
                &spec.registry_service,
                port,
                spec.service_import,
            )
            .await?
        }
        (None, None) => KubernetesEndpointPortSelector::Single,
    };
    let value = if spec.service_import {
        Value::Null
    } else {
        let url = format!(
            "{}/api/v1/namespaces/{encoded_namespace}/endpoints/{service}",
            cfg.api_server
        );
        fetch_kubernetes_object(client, cfg, url).await?
    };
    let subsets = value
        .get("subsets")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    if subsets.is_empty() {
        let selector = if spec.service_import {
            format!(
                "multicluster.kubernetes.io/service-name={}",
                spec.registry_service
            )
        } else {
            format!("kubernetes.io/service-name={}", spec.registry_service)
        };
        let encoded_selector =
            percent_encoding::utf8_percent_encode(&selector, percent_encoding::NON_ALPHANUMERIC);
        let slices_url = format!(
            "{}/apis/discovery.k8s.io/v1/namespaces/{encoded_namespace}/endpointslices?labelSelector={encoded_selector}",
            cfg.api_server
        );
        let slices = fetch_kubernetes_object(client, cfg, slices_url).await?;
        if let Some(instances) = parse_kubernetes_endpoint_slices(
            &slices,
            &port_selector,
            namespace,
            spec.service_import,
            cfg.max_instances,
        )? {
            return Ok(instances);
        }
    }
    let mut instances = Vec::new();
    for subset in subsets {
        let ports = subset
            .get("ports")
            .and_then(Value::as_array)
            .context("Kubernetes endpoint subset missing ports")?;
        let port = select_kubernetes_endpoint_port(ports, &port_selector)?;
        let addresses = subset
            .get("addresses")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        for address in addresses {
            if instances.len() >= cfg.max_instances {
                bail!("Kubernetes response exceeds max_instances");
            }
            let host = string_field(&address, "ip")
                .or_else(|| string_field(&address, "hostname"))
                .context("Kubernetes endpoint address missing ip/hostname")?;
            let mut metadata = HashMap::from([
                ("registry".to_owned(), "kubernetes".to_owned()),
                ("namespace".to_owned(), namespace.to_owned()),
            ]);
            if let Some(name) = address
                .get("targetRef")
                .and_then(|target| string_field(target, "name"))
            {
                metadata.insert("target".to_owned(), name);
            }
            instances.push(RegistryInstance {
                host,
                port,
                weight: 1,
                down: false,
                backup: false,
                metadata,
            });
        }
    }
    Ok(instances)
}

/// 业务作用：解析 discovery.k8s.io/v1 EndpointSlice，为无 legacy Endpoints 的
/// selectorless、headless 和新集群 Service 提供真实后端。
///
/// 参数说明：
/// - `value`：按 service-name label 筛选的 EndpointSlice LIST。
/// - `port_selector`：由 Service port 或 targetPort 解析的端口选择器。
/// - `namespace`：写入低基数 metadata 的后端 namespace。
/// - `service_import`：是否按 MCS ServiceImport 处理端点语义。
/// - `max_instances`：允许发布的去重实例数硬上限。
///
/// 返回：API 不可用或 LIST 无对象时返回 None 以允许 legacy 结果；存在 slice 时返回
/// 去重后的 ready、非 terminating 地址（可为空）；坏结构或超限返回错误并保留 LKG。
fn parse_kubernetes_endpoint_slices(
    value: &Value,
    port_selector: &KubernetesEndpointPortSelector,
    namespace: &str,
    service_import: bool,
    max_instances: usize,
) -> anyhow::Result<Option<Vec<RegistryInstance>>> {
    if value.is_null() {
        return Ok(None);
    }
    let items = value
        .get("items")
        .and_then(Value::as_array)
        .context("Kubernetes EndpointSlice LIST missing items")?;
    if items.is_empty() {
        return Ok(None);
    }
    let mut instances = Vec::new();
    let mut seen = HashSet::new();
    for slice in items {
        let ports = slice
            .get("ports")
            .and_then(Value::as_array)
            .context("Kubernetes EndpointSlice missing ports")?;
        let port = match select_kubernetes_endpoint_port(ports, port_selector) {
            Ok(port) => port,
            Err(_) => continue,
        };
        // EndpointSlice 使用 omitempty；单栈集群中另一地址族的空 slice 会完全省略
        // endpoints。这里必须把缺省视为空集合，否则一个合法空 slice 会连带屏蔽同组
        // 已就绪地址，令整个 Service 错误进入无上游状态。
        let endpoints = slice
            .get("endpoints")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        for endpoint in endpoints {
            let ready = endpoint
                .pointer("/conditions/ready")
                .and_then(Value::as_bool)
                .unwrap_or(true);
            let terminating = endpoint
                .pointer("/conditions/terminating")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            if !ready || terminating {
                continue;
            }
            let addresses = endpoint
                .get("addresses")
                .and_then(Value::as_array)
                .context("Kubernetes EndpointSlice endpoint missing addresses")?;
            for address in addresses {
                let host = address
                    .as_str()
                    .filter(|host| !host.is_empty() && host.len() <= 253)
                    .context("Kubernetes EndpointSlice address is invalid")?;
                if !seen.insert((host.to_owned(), port)) {
                    continue;
                }
                anyhow::ensure!(
                    instances.len() < max_instances,
                    "Kubernetes EndpointSlice response exceeds max_instances"
                );
                let mut metadata = HashMap::from([
                    ("registry".to_owned(), "kubernetes".to_owned()),
                    ("namespace".to_owned(), namespace.to_owned()),
                ]);
                if service_import {
                    metadata.insert("service_import".to_owned(), "true".to_owned());
                    if let Some(cluster) = slice
                        .pointer("/metadata/labels/multicluster.kubernetes.io~1source-cluster")
                        .and_then(Value::as_str)
                    {
                        metadata.insert("cluster".to_owned(), cluster.to_owned());
                    }
                }
                if let Some(zone) = endpoint.get("zone").and_then(Value::as_str).or_else(|| {
                    endpoint
                        .pointer("/topology/topology.kubernetes.io~1zone")
                        .and_then(Value::as_str)
                }) {
                    metadata.insert("zone".to_owned(), zone.to_owned());
                }
                if let Some(name) = endpoint
                    .get("targetRef")
                    .and_then(|target| string_field(target, "name"))
                {
                    metadata.insert("target".to_owned(), name);
                }
                instances.push(RegistryInstance {
                    host: host.to_owned(),
                    port,
                    weight: 1,
                    down: false,
                    backup: false,
                    metadata,
                });
            }
        }
    }
    anyhow::ensure!(
        !instances.is_empty()
            || items.iter().all(|slice| {
                slice
                    .get("endpoints")
                    .and_then(Value::as_array)
                    .is_none_or(Vec::is_empty)
            }),
        "Kubernetes EndpointSlice set has no usable port or ready endpoint"
    );
    Ok(Some(instances))
}

/// 业务作用：按已解析的 Service port 选择 Endpoints/EndpointSlice 中的实际端口，
/// 保证两种发现对象使用相同 targetPort 语义。
///
/// 参数说明：
/// - `ports`：是对象端口数组
/// - `selector`：是 name、number 或唯一端口门禁。
///
/// 返回：匹配且合法的端口返回 u16；缺失、歧义或坏值返回错误。
fn select_kubernetes_endpoint_port(
    ports: &[Value],
    selector: &KubernetesEndpointPortSelector,
) -> anyhow::Result<u16> {
    match selector {
        KubernetesEndpointPortSelector::Name(name) => ports
            .iter()
            .find(|port| string_field(port, "name").as_deref() == Some(name.as_str()))
            .and_then(|port| u16_field(port.get("port")))
            .with_context(|| format!("Kubernetes endpoint has no port named `{name}`")),
        KubernetesEndpointPortSelector::Number(number) => ports
            .iter()
            .find(|port| u16_field(port.get("port")) == Some(*number))
            .and_then(|port| u16_field(port.get("port")))
            .with_context(|| format!("Kubernetes endpoint has no target port `{number}`")),
        KubernetesEndpointPortSelector::Single => {
            anyhow::ensure!(
                ports.len() == 1,
                "Kubernetes endpoint has multiple ports; registry_port_name is required"
            );
            u16_field(ports[0].get("port")).context("Kubernetes endpoint port invalid")
        }
    }
}

enum KubernetesEndpointPortSelector {
    Name(String),
    Number(u16),
    Single,
}

/// 业务作用：将 Service 或 ServiceImport 的虚拟端口解析为端点选择条件，避免把对外端口与 Pod 端口误作相等。
///
/// 参数说明：
/// - `client`：固定传输与身份的 Kubernetes API 客户端。
/// - `cfg`：固定 API endpoint、凭据与预算的发现配置。
/// - `namespace`：已经验证的后端 namespace。
/// - `service_name`：已经验证的后端 Service 名称。
/// - `service_port`：Route backendRef 声明的数字端口。
/// - `service_import`：是否从 ServiceImport 解析端口名称而非 core Service 的 targetPort。
///
/// 返回：Service port 存在时优先返回稳定 port name，无 name 时返回数字或命名
/// targetPort；单端口无名 ServiceImport 使用唯一端点端口。目标缺失、结构异常或端口不存在时拒绝更新。
async fn resolve_kubernetes_service_port(
    client: &reqwest::Client,
    cfg: &KubernetesDiscoveryCfg,
    namespace: &str,
    service_name: &str,
    service_port: u16,
    service_import: bool,
) -> anyhow::Result<KubernetesEndpointPortSelector> {
    let encoded_namespace =
        percent_encoding::utf8_percent_encode(namespace, percent_encoding::NON_ALPHANUMERIC);
    let service =
        percent_encoding::utf8_percent_encode(service_name, percent_encoding::NON_ALPHANUMERIC);
    let url = if service_import {
        format!("{}/apis/multicluster.x-k8s.io/v1alpha1/namespaces/{encoded_namespace}/serviceimports/{service}", cfg.api_server)
    } else {
        format!(
            "{}/api/v1/namespaces/{encoded_namespace}/services/{service}",
            cfg.api_server
        )
    };
    let value = fetch_kubernetes_object(client, cfg, url).await?;
    anyhow::ensure!(!value.is_null(), "Kubernetes Service does not exist");
    let ports = value
        .pointer("/spec/ports")
        .and_then(Value::as_array)
        .context("Kubernetes Service missing spec.ports")?;
    let port = ports
        .iter()
        .find(|port| u16_field(port.get("port")) == Some(service_port))
        .with_context(|| format!("Kubernetes Service has no port `{service_port}`"))?;
    if let Some(name) = string_field(port, "name").filter(|name| !name.is_empty()) {
        return Ok(KubernetesEndpointPortSelector::Name(name));
    }
    if service_import {
        // ServiceImport 不声明 targetPort；只有唯一无名端口时才可无歧义地采用远端端点端口。
        anyhow::ensure!(
            ports.len() == 1,
            "Kubernetes ServiceImport requires named ports when multiple ports exist"
        );
        return Ok(KubernetesEndpointPortSelector::Single);
    }
    match port.get("targetPort") {
        Some(Value::String(name)) if !name.is_empty() => {
            Ok(KubernetesEndpointPortSelector::Name(name.clone()))
        }
        Some(value) => u16_field(Some(value))
            .map(KubernetesEndpointPortSelector::Number)
            .context("Kubernetes Service targetPort is invalid"),
        None => Ok(KubernetesEndpointPortSelector::Number(service_port)),
    }
}

/// 业务作用：以统一凭据和响应大小门禁读取单个 Kubernetes core API 对象。
///
/// 参数说明：
/// - `client`：固定传输与身份的 Kubernetes API 客户端。
/// - `cfg`：提供 bearer token 与响应字节上限的发现配置。
/// - `url`：由安全编码的 namespace 与资源名称构造的 URL。
///
/// 返回：2xx 返回有界 JSON，404 返回 Null，transport、RBAC、超限或 JSON 错误失败。
async fn fetch_kubernetes_object(
    client: &reqwest::Client,
    cfg: &KubernetesDiscoveryCfg,
    url: String,
) -> anyhow::Result<Value> {
    let mut request = client
        .get(url)
        .header(reqwest::header::ACCEPT, "application/json");
    if !cfg.bearer_token.is_empty() {
        request = request.bearer_auth(&cfg.bearer_token);
    }
    fetch_bounded_json(request, cfg.max_response_bytes).await
}

/// 业务作用：在字节上限内读取 registry JSON，超限或畸形响应不能替换最后有效实例集。
async fn fetch_bounded_json(
    request: reqwest::RequestBuilder,
    max_bytes: usize,
) -> anyhow::Result<Value> {
    let response = request.send().await.context("send registry request")?;
    let status = response.status();
    if status == reqwest::StatusCode::NOT_FOUND {
        return Ok(Value::Null);
    }
    let declared_length = response.content_length();
    if let Some(length) = declared_length {
        if length > max_bytes as u64 {
            bail!("registry response Content-Length exceeds max_response_bytes");
        }
    }
    // 来源 JSON 必须完整读取后解析，因此只执行一次有界聚合；已知 Content-Length 时预分配，
    // 避免反复扩容。实际流式读取仍逐块检查上限，分块传输也不能绕过字节预算。
    let capacity = declared_length
        .and_then(|length| usize::try_from(length).ok())
        .unwrap_or(0)
        .min(max_bytes);
    let mut body = BytesMut::with_capacity(capacity);
    let mut stream = response.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.context("read registry response chunk")?;
        if body.len().saturating_add(chunk.len()) > max_bytes {
            bail!("registry response exceeds max_response_bytes");
        }
        body.extend_from_slice(&chunk);
    }
    anyhow::ensure!(status.is_success(), "registry returned HTTP {status}");
    serde_json::from_slice(&body).context("decode registry JSON")
}

/// 业务作用：从发现响应中读取指定文本字段，缺失或类型不符时不生成虚假身份。
fn string_field(value: &Value, field: &str) -> Option<String> {
    value.get(field).and_then(|value| match value {
        Value::String(value) => Some(value.clone()),
        Value::Number(value) => Some(value.to_string()),
        Value::Bool(value) => Some(value.to_string()),
        _ => None,
    })
}

/// 业务作用：读取可表示为端口的整数，拒绝溢出值进入实例地址。
fn u16_field(value: Option<&Value>) -> Option<u16> {
    let value = value?;
    let value = value.get("$").unwrap_or(value);
    value
        .as_u64()
        .and_then(|value| u16::try_from(value).ok())
        .or_else(|| value.as_str()?.parse().ok())
}

/// 业务作用：把受支持的文本元数据转换为目录字段，不保留任意 JSON 结构。
fn string_map(value: Option<&Value>) -> HashMap<String, String> {
    value
        .and_then(Value::as_object)
        .map(|object| {
            object
                .iter()
                .filter_map(|(key, value)| match value {
                    Value::String(value) => Some((key.clone(), value.clone())),
                    Value::Number(value) => Some((key.clone(), value.to_string())),
                    Value::Bool(value) => Some((key.clone(), value.to_string())),
                    _ => None,
                })
                .collect()
        })
        .unwrap_or_default()
}

/// 业务作用：按明确布尔语义解释发现元数据，非法值不隐式取得可用资格。
fn metadata_bool_value(metadata: &HashMap<String, String>, key: &str) -> bool {
    metadata
        .get(key)
        .is_some_and(|value| matches!(value.to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
}

/// 业务作用：启动 Nacos 实例订阅并在中断后受控重连，任务生命周期绑定当前发现配置。
///
/// 参数说明：
/// - `cfg`：本代已解析的 Nacos 连接与权限配置。
/// - `spec`：本代服务映射及实例转换策略。
/// - `publisher`：对本代目录的唯一发布与保鲜权。
/// - `log`：按当前已发布日志计划输出模块后台记录。
///
/// 返回：后台任务句柄；连接失败按原退避重连，失权停止继续工作。
fn spawn_nacos_watch(
    cfg: NacosDiscoveryCfg,
    spec: NacosWatchSpec,
    publisher: ServicePublisher,
    log: ModuleLog,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let reconnect_backoff = Duration::from_millis(cfg.reconnect_backoff_ms.max(100));
        while publisher.is_current() {
            if let Err(e) = run_nacos_watch_once(&cfg, &spec, &publisher, &log).await {
                // 订阅通道可在SDK内部查询失败后继续存活；只有实际查询才提供续期和连接观测。
                if !publisher.record_query(false) {
                    return;
                }
                log.record(|| {
                    tracing::warn!(
                        service = %spec.logical_service,
                        nacos_service = %spec.nacos_service,
                        error = %e,
                        "Nacos watch failed; keeping last-known-good and reconnecting"
                    )
                });
            }
            tokio::time::sleep(reconnect_backoff).await;
        }
    })
}

/// 业务作用：用Nacos通知唤醒完整远端查询，只有查询成功才能发布或延长原实例事实。
///
/// 参数说明：
/// - `cfg`：本次连接使用的固定 Nacos 权限与预算。
/// - `spec`：本代服务映射。
/// - `publisher`：发布事件及续期均须复验的原 owner。
/// - `log`：已发布的模块文件输出。
///
/// 返回：失权时正常结束；连接、查询或订阅失败交给外层退避，不延长最后确认事实。
async fn run_nacos_watch_once(
    cfg: &NacosDiscoveryCfg,
    spec: &NacosWatchSpec,
    publisher: &ServicePublisher,
    log: &ModuleLog,
) -> anyhow::Result<()> {
    let props = nacos_props(cfg);
    let client = nasa::discovery::nacos::NacosDiscoveryClient::connect(&props).await?;
    let wake = Arc::new(tokio::sync::Notify::new());
    let callback = wake.clone();
    let guard = client
        .subscribe_with_clusters(&spec.nacos_service, spec.clusters.clone(), move |_| {
            callback.notify_one()
        })
        .await?;
    let _guard = guard;
    let mut poll = tokio::time::interval(Duration::from_millis(cfg.poll_interval_ms.max(100)));
    poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    poll.tick().await;
    let mut previous = None;
    loop {
        if !publisher.is_current() {
            // 网络仍连接不构成当前发布权，旧通知不能给后来实例续期。
            return Ok(());
        }
        let snapshot = tokio::time::timeout(
            Duration::from_secs(10),
            client.discover_with_clusters(&spec.nacos_service, spec.clusters.clone()),
        )
        .await
        .context("Nacos discovery read deadline exceeded")??;
        if !publisher.record_query(true) {
            return Ok(());
        }
        if previous.as_ref() == Some(&snapshot) {
            // 内容未变仍需本轮真正远端查询；SDK通知或本地timer不能独立维持LKG。
            if !publisher.touch() {
                return Ok(());
            }
        } else {
            if log.record(|| apply_discovery_snapshot(publisher, spec, &snapshot)) {
                previous = Some(snapshot);
            }
        }
        tokio::select! {
            _ = wake.notified() => {}
            _ = poll.tick() => {}
        }
    }
}

/// 业务作用：从本地配置构造 Nacos 客户端参数，凭据与目标不能由业务请求覆盖。
pub(crate) fn nacos_props(cfg: &NacosDiscoveryCfg) -> nasa::discovery::nacos::NacosProps {
    let mut props = nasa::discovery::nacos::NacosProps::new(&cfg.server_addr)
        .with_namespace(&cfg.namespace)
        .with_group(&cfg.group)
        .with_app_name(&cfg.app_name)
        .with_discovery_ip_opt(cfg.discovery_ip.as_deref());
    if !cfg.username.is_empty() || !cfg.password.is_empty() {
        props = props.with_auth(&cfg.username, &cfg.password);
    }
    props
}

/// 业务作用：解析本网关自注册用的 Nacos 服务名(与 [`build_gateway_registration_spec`] 同一口径:
/// `self_register.service_name` 非空则用它,否则回退 `app_name`)。
///
/// 供 `/admin/cluster/consistency` 反查本网关集群成员时定位服务名。
///
/// 参数说明：
/// - `cfg`: `discovery.nacos` 配置。
///
/// 返回：
/// 服务名;`self_register`/`enabled` 关闭或名字为空时返回 `None`。
pub(crate) fn self_register_service_name(cfg: &NacosDiscoveryCfg) -> Option<String> {
    if !cfg.enabled || !cfg.self_register.enabled {
        return None;
    }
    trimmed_non_empty(Some(&cfg.self_register.service_name))
        .or_else(|| trimmed_non_empty(Some(&cfg.app_name)))
}

/// 业务作用：验证并原子替换指定服务的完整发现结果，避免数据面观察半份实例目录。
///
/// 参数说明：
/// - `publisher`：当前 SDK 订阅原先取得的发布权。
/// - `spec`：本代已冻结的转换合同。
/// - `instances`：SDK 交付的完整实例事件。
///
/// 返回：有效且仍获权时原子替换并返回真，非法或失权结果保持当前目录并返回假。
fn apply_discovery_snapshot(
    publisher: &ServicePublisher,
    spec: &NacosWatchSpec,
    instances: &[nasa::discovery::Instance],
) -> bool {
    match discovery_instances_to_upstreams(spec, instances) {
        Ok(upstreams) => {
            let count = upstreams.len();
            if !publisher.publish(upstreams) {
                // 旧 SDK 事件不能重新取得已被新订阅接管的名称，也不记录成一次有效发布。
                return false;
            }
            tracing::info!(
                service = %spec.logical_service,
                nacos_service = %spec.nacos_service,
                instances = count,
                "Nacos upstream snapshot applied"
            );
            true
        }
        Err(e) => {
            tracing::warn!(
                service = %spec.logical_service,
                nacos_service = %spec.nacos_service,
                error = %e,
                "skip invalid Nacos upstream snapshot"
            );
            false
        }
    }
}
