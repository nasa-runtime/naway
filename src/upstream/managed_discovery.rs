//! 按具名连接消费 NASA 的发现证据，网关只发布当前逻辑服务获准使用的端点。

use super::{
    dynamic::{Availability, BindingIdentity, DynamicServiceState, ServicePublisher},
    RegistryInstance, ServiceSnapshot, ServiceSource, UpstreamProtocol,
};
use crate::config::model::{DiscoveryCfg, RegistryServiceRef, StaticServiceCfg};
use crate::tls::UpstreamTlsProfile;
use anyhow::{bail, ensure, Context, Result};
use nasa::discovery::runtime::{
    assembly::DiscoveryConfig, DiscoveryHandle, DiscoveryOwner, Observation, Snapshot,
};
use std::{
    collections::{BTreeSet, HashMap},
    path::Path,
    time::Duration,
};
use tokio::time::Instant;

#[derive(Clone, PartialEq, Eq)]
pub(super) struct Sources {
    pub candidates: Vec<Candidate>,
    default: usize,
}

impl Sources {
    /// 业务作用: 为同代内没有独立选择许可的调用确定唯一来源。
    ///
    /// 参数说明: 无。
    ///
    /// 返回: 启动时已验证的默认来源，每次读取不受其他来源健康变化影响。
    pub(super) fn default(&self) -> &Candidate {
        &self.candidates[self.default]
    }
}

#[derive(Clone, PartialEq, Eq)]
pub(super) struct Candidate {
    pub alias: String,
    pub target: RegistryServiceRef,
    pub slot: String,
    pub binding: BindingIdentity,
}

impl Candidate {
    /// 业务作用: 在同次管理观测中核对来源、确认和期限，避免把未知状态回显成空集。
    ///
    /// 参数说明:
    /// - `directory`：只读且已冻结的发现事实。
    /// - `now`：本次观测统一采用的单调时刻。
    ///
    /// 返回: 已确认且未过期的原来源状态。空集仍返回确认状态，过期或失权返回空。
    pub(super) fn confirmed<'a>(
        &self,
        directory: &'a HashMap<String, DynamicServiceState>,
        now: std::time::Instant,
    ) -> Option<&'a DynamicServiceState> {
        directory.get(&self.slot).filter(|state| {
            state.availability(Some(self.binding), 0, now) == Availability::Available
        })
    }
}

#[derive(Clone)]
pub(super) struct WatchSpec {
    pub logical_service: String,
    pub candidate: Candidate,
    pub protocol: UpstreamProtocol,
    pub scheme: String,
    pub tls_profile: Option<UpstreamTlsProfile>,
    pub slow_start_ms: u64,
}

/// 业务作用: 在编译服务前解析具名连接凭据并验证实际可装配的公共发现合同。
///
/// 参数说明:
/// - `cfg`：候选版本的发现配置；总开关已裁剪不获准的连接。
/// - `config_dir`：受控的 SecretSource 路径基准。
///
/// 返回: 所有具名连接及访问材料合法时保留同代配置，否则在任何网络活动前拒绝。
pub(crate) fn validate(cfg: &mut DiscoveryCfg, config_dir: &Path) -> Result<()> {
    for (name, binding) in &mut cfg.connections {
        let credentials = binding.credential_ref.take();
        let (backend, key) = match binding.connection.provider.as_str() {
            "nacos" => (binding.connection.nacos.as_mut(), "password"),
            "consul" => (binding.connection.consul.as_mut(), "token"),
            "kubernetes" if credentials.is_none() => continue,
            _ => bail!(
                "discovery.connections.{name} has an unsupported provider or credential reference"
            ),
        };
        let backend = backend
            .and_then(serde_json::Value::as_object_mut)
            .with_context(|| format!("discovery.connections.{name} requires a provider object"))?;
        if let Some(reference) = credentials {
            // 连接只使用一种凭据来源，避免配置覆盖将另一个权限域的秘密交给当前中心。
            ensure!(
                !backend.contains_key(key)
                    && matches!(
                        reference.split_once("://").map(|(scheme, _)| scheme),
                        Some("env" | "file" | "k8s-file" | "vault-agent" | "literal")
                    ),
                "discovery.connections.{name}.credential_ref requires a single explicit SecretSource"
            );
            let value = crate::security::secret::resolve_text(
                &reference,
                config_dir,
                &format!("discovery.connections.{name}.credential_ref"),
            )?;
            ensure!(
                !value.is_empty(),
                "discovery.connections.{name}.credential_ref is empty"
            );
            backend.insert(key.to_owned(), serde_json::Value::String(value));
        } else {
            ensure!(
                backend
                    .get(key)
                    .is_none_or(|value| value.as_str() == Some("")),
                "discovery.connections.{name} requires credential_ref for provider credentials"
            );
        }
    }
    owner_config(cfg)
        .validate()
        .context("validate managed discovery connections")
}

/// 业务作用: 将逻辑上游批准的来源封装为独立目录，默认来源与其他候选由同一服务策略治理。
///
/// 参数说明:
/// - `name`：待编译逻辑上游。
/// - `service`：候选配置声明的来源及重试边界。
/// - `policy`：已规范化的来源、协议和端点转换策略。
/// - `discovery`：当前候选可使用的连接目录。
///
/// 返回: 每个已批准来源获得独立发布身份，未知来源、重复引用或缺少明确默认选择时拒绝候选。
pub(super) fn bind_service(
    name: &str,
    service: &StaticServiceCfg,
    policy: &ServiceSnapshot,
    discovery: &DiscoveryCfg,
) -> Result<Option<Sources>> {
    if policy.source != ServiceSource::Registry {
        ensure!(
            service.sources.is_empty()
                && service.retry_scope.is_none()
                && service.default_source.is_none(),
            "service `{name}` named sources require source=registry"
        );
        return Ok(None);
    }
    ensure!(
        (1..=16).contains(&service.sources.len())
            && service.retry_scope.as_deref().unwrap_or("same_source") == "same_source"
            && service.nacos_service.is_none()
            && service.registry_service.is_none()
            && !service.registry_service_import
            && service.registry_namespace.is_none()
            && service.registry_port.is_none()
            && service.registry_port_name.is_none()
            && service.clusters.is_empty(),
        "service `{name}` requires 1..=16 registry sources with same_source retry and no legacy overrides"
    );
    let mut aliases = BTreeSet::new();
    let mut targets = BTreeSet::new();
    let candidates = service
        .sources
        .iter()
        .map(|target| {
            let alias = target.resolved_alias();
            // 来源别名仅属于本服务。重复引用或不完整连接不能通过改名获得另一份选择资格。
            ensure!(
                (1..=128).contains(&alias.len())
                    && alias
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || b"-_.".contains(&byte))
                    && aliases.insert(alias)
                    && targets.insert((&target.qualifier, &target.service)),
                "service `{name}` has an invalid or duplicate registry source"
            );
            let connection = discovery
                .connections
                .get(&target.qualifier)
                .filter(|_| discovery.enabled)
                .with_context(|| {
                    format!("service `{name}` refers to an unavailable discovery connection")
                })?;
            ensure!(
                connection.connection.has_service(&target.service),
                "service `{name}` refers to an unknown registry service alias"
            );
            // 显式声明的来源始终使用互斥槽位。只切换默认来源不撤销已经确认的候选证据。
            let slot = if service.default_source.is_some() {
                format!("\0{name}\0{alias}")
            } else {
                name.to_owned()
            };
            Ok(Candidate {
                alias: alias.to_owned(),
                target: target.clone(),
                slot,
                binding: BindingIdentity::managed(name, policy, target),
            })
        })
        .collect::<Result<Vec<_>>>()?;
    let default = match service.default_source.as_deref() {
        Some(alias) => candidates
            .iter()
            .position(|candidate| candidate.alias == alias),
        None if candidates.len() == 1 => Some(0),
        None => None,
    }
    .with_context(|| {
        format!("service `{name}` requires default_source to identify a declared registry source")
    })?;
    Ok(Some(Sources {
        candidates,
        default,
    }))
}

/// 业务作用: 区分仅增删逻辑服务与变更发现权威，防止活动 owner 使用旧连接配置。
///
/// 参数说明:
/// - `current`：提供服务的活动配置。
/// - `next`：请求发布的新候选配置。
///
/// 返回: 后端、凭据、服务表及预算完全一致时可以复用原连接。
pub(crate) fn same_connections(current: &DiscoveryCfg, next: &DiscoveryCfg) -> bool {
    current.connections.len() == next.connections.len()
        && current.connections.iter().all(|(name, current)| {
            let Some(next) = next.connections.get(name) else {
                return false;
            };
            if current.registration_identity != next.registration_identity {
                return false;
            }
            match (
                serde_json::to_value(&current.connection),
                serde_json::to_value(&next.connection),
            ) {
                (Ok(current), Ok(next)) => current == next,
                _ => false,
            }
        })
}

/// 业务作用: 将网关已解析的连接目录交给共享发现 owner，统一实例和后台任务预算。
///
/// 参数说明:
/// - `cfg`：已通过本地验证的注册中心配置。
///
/// 返回: 仅包含获准连接的候选；连接名称不由服务数量或排序推断。
pub(super) fn owner_config(cfg: &DiscoveryCfg) -> DiscoveryConfig {
    DiscoveryConfig {
        enabled: cfg.enabled && !cfg.connections.is_empty(),
        connections: cfg
            .connections
            .iter()
            .map(|(name, binding)| (name.clone(), binding.connection.clone()))
            .collect(),
        registrations: cfg
            .registrations
            .iter()
            .map(|(name, target)| (name.clone(), target.0.clone()))
            .collect(),
        ..DiscoveryConfig::default()
    }
}

/// 业务作用: 在开放监听前启动具名发现的公共 owner，保留每条连接的启动要求。
///
/// 参数说明:
/// - `cfg`：启动快照中已验证的连接目录。
/// - `deadline`：与发布连接准备共用的启动期限。
///
/// 返回: 已进入服务态的共享发现 owner；必需连接失败时回收后台任务并终止启动。
pub(super) async fn prepare(
    cfg: &DiscoveryCfg,
    deadline: Instant,
) -> Result<Option<DiscoveryOwner>> {
    if cfg.connections.is_empty() {
        return Ok(None);
    }
    // 出站发现和注册写入的权限分别冻结。摘除注册时保留本 owner 的在途业务观察。
    let mut configuration = owner_config(cfg);
    configuration.registrations.clear();
    let owner = prepare_owner(configuration, deadline).await?;
    let started = async {
        owner.freeze_registrations(Vec::new())?;
        owner.publish(deadline).await
    }
    .await;
    if let Err(error) = started {
        // 从未对外注册，仍须关闭观察任务，失败的 owner 不获得目录发布权。
        let _ = owner
            .begin_close(Instant::now() + Duration::from_secs(3))
            .wait()
            .await;
        return Err(error).context("prepare managed discovery");
    }
    Ok(Some(owner))
}

/// 业务作用：准备已冻结用途的具名连接，在任何注册任务启动前确认访问能力。
/// 参数说明:
/// - `configuration`：本次用途的连接配置和所需注册声明。
/// - `deadline`：整个启动流程共用的最晚准备时间。
///
/// 返回：准备完成的 owner；失败时关闭候选，不让后续流程继承残留资源。
pub(super) async fn prepare_owner(
    configuration: DiscoveryConfig,
    deadline: Instant,
) -> Result<DiscoveryOwner> {
    let owner = configuration
        .build()
        .await
        .context("build discovery owner")?;
    if let Err(error) = owner.prepare(deadline).await {
        // 缺少必需访问能力时候选生命周期终止，不把部分连接的成功当作整组准备。
        let _ = owner
            .begin_close(Instant::now() + Duration::from_secs(3))
            .wait()
            .await;
        return Err(error).context("prepare managed discovery connections");
    }
    Ok(owner)
}
/// 业务作用: 将确切具名中心的共享观察投影到本服务的独立来源槽。
///
/// 参数说明:
/// - `client`：当前中心的只读句柄。
/// - `spec`：已经获准的服务别名和端点转换策略。
/// - `publisher`：本服务的该来源当前唯一的目录写权。
///
/// 返回: 原发布权退休时结束。证据失效立即撤下原端点，仍获权时只等待同一来源恢复。
pub(super) async fn watch(client: DiscoveryHandle, spec: WatchSpec, publisher: ServicePublisher) {
    let mut observation: Option<Observation> = None;
    let mut published = None;
    while publisher.is_current() {
        if observation.is_none() {
            match client
                .observe(
                    &spec.candidate.target.service,
                    Instant::now() + Duration::from_secs(5),
                )
                .await
            {
                Ok(acquired) => observation = Some(acquired),
                Err(_) => {
                    if !publisher.record_query(false) || !publisher.withdraw_observation() {
                        return;
                    }
                    tokio::time::sleep(Duration::from_millis(500)).await;
                    continue;
                }
            }
        }
        let observed = observation
            .as_mut()
            .expect("the service observation was just acquired");
        let Ok(snapshot) = observed.snapshot(false) else {
            // 证据过期或中心失联后收回旧端点；本地任务继续等待同一中心恢复。
            if !publisher.record_query(false) || !publisher.withdraw_observation() {
                return;
            }
            observation = None;
            published = None;
            continue;
        };
        let marker = (
            snapshot.epoch,
            snapshot.sequence,
            snapshot.observed_at,
            snapshot.valid_until,
        );
        if published != Some(marker) {
            match convert(&spec, &snapshot) {
                Ok(instances) => {
                    if !publisher.record_query(true)
                        || !publisher.publish_observed(
                            instances,
                            snapshot.observed_at.into_std(),
                            snapshot.valid_until.map(Instant::into_std),
                        )
                    {
                        return;
                    }
                }
                Err(_) => {
                    if !publisher.record_query(false) || !publisher.withdraw_observation() {
                        return;
                    }
                    tracing::warn!(
                        service = %spec.logical_service,
                        qualifier = %spec.candidate.target.qualifier,
                        "managed discovery returned an unusable upstream snapshot"
                    );
                }
            }
            published = Some(marker);
        }
        // 唤醒意味着可能产生新事实，续期只使用下一次读取中实际确认的证据。
        let _ = observed
            .changed(Instant::now() + Duration::from_secs(30))
            .await;
    }
}

/// 业务作用: 只从中心确认允许接流的实例构造本逻辑服务的真实拨号端点。
///
/// 参数说明:
/// - `spec`：当前服务冻结的传输协议和端点约束。
/// - `snapshot`：从所选中心获得的完整观察。
///
/// 返回: 地址、端口及传输边界均通过现有端点转换时返回稳定实例列表。
fn convert(spec: &WatchSpec, snapshot: &Snapshot) -> Result<Vec<super::UpstreamInstance>> {
    let instances = snapshot
        .instances()
        .iter()
        .filter(|instance| nasa::discovery::is_traffic_instance(instance))
        .map(|instance| RegistryInstance {
            host: instance.ip.clone(),
            port: instance.port,
            weight: super::f64_to_weight(instance.weight),
            down: false,
            backup: false,
            metadata: instance.metadata.clone(),
        });
    super::convert_registry_instances(
        &spec.scheme,
        spec.protocol,
        spec.slow_start_ms,
        &spec.tls_profile,
        instances,
    )
}
