//! 按具名连接消费 NASA 的发现证据，网关只发布当前逻辑服务获准使用的端点。

use super::{dynamic::ServicePublisher, RegistryInstance, ServiceSource, UpstreamProtocol};
use crate::config::model::{DiscoveryCfg, RegistryServiceRef, StaticServiceCfg};
use crate::tls::UpstreamTlsProfile;
use anyhow::{bail, ensure, Context, Result};
use nasa::discovery::runtime::{
    assembly::DiscoveryConfig, DiscoveryHandle, DiscoveryOwner, Observation, Snapshot,
};
use std::{path::Path, time::Duration};
use tokio::time::Instant;

#[derive(Clone)]
pub(super) struct WatchSpec {
    pub logical_service: String,
    pub target: RegistryServiceRef,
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

/// 业务作用: 验证逻辑上游只能使用确切中心内已登记的服务，并锁定回源尝试的来源。
///
/// 参数说明:
/// - `name`：待编译逻辑上游。
/// - `service`：上游声明和来源选择。
/// - `source`：已规范化的来源类型。
/// - `discovery`：当前候选可使用的连接目录。
///
/// 返回: 具名来源获得一条已批准的固定引用，原生来源不得携带具名约束。
pub(super) fn bind_service(
    name: &str,
    service: &StaticServiceCfg,
    source: ServiceSource,
    discovery: &DiscoveryCfg,
) -> Result<Option<RegistryServiceRef>> {
    if source != ServiceSource::Registry {
        ensure!(
            service.sources.is_empty() && service.retry_scope.is_none(),
            "service `{name}` named sources require source=registry"
        );
        return Ok(None);
    }
    let [target] = service.sources.as_slice() else {
        bail!("service `{name}` source=registry requires one explicit source");
    };
    ensure!(
        service.retry_scope.as_deref().unwrap_or("same_source") == "same_source"
            && service.nacos_service.is_none()
            && service.registry_service.is_none()
            && !service.registry_service_import
            && service.registry_namespace.is_none()
            && service.registry_port.is_none()
            && service.registry_port_name.is_none()
            && service.clusters.is_empty(),
        "service `{name}` must use one registry binding without legacy overrides"
    );
    // 未知或已关闭的具名连接不能退回默认中心，否则会把同名服务路由到不同权限域。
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
    Ok(Some(target.clone()))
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
///
/// 返回: 已进入服务态的共享发现 owner；必需连接失败时回收后台任务并终止启动。
pub(super) async fn prepare(cfg: &DiscoveryCfg) -> Result<Option<DiscoveryOwner>> {
    if cfg.connections.is_empty() {
        return Ok(None);
    }
    let owner = owner_config(cfg)
        .build()
        .await
        .context("build discovery owner")?;
    let deadline = Instant::now() + Duration::from_secs(15);
    let started = async {
        owner.prepare(deadline).await?;
        // 需要向注册中心写入时先只准备连接。监听、业务资格与排他写权就绪后才能单独发布。
        if cfg.registrations.is_empty() {
            owner.freeze_registrations(Vec::new())?;
            owner.publish(deadline).await?;
        }
        Ok::<_, nasa::discovery::runtime::managed::DiscoveryError>(())
    }
    .await;
    if let Err(error) = started {
        // 准备失败后先撤销本代任务，后续启动不能继承未完整建立的连接证据。
        let _ = owner
            .begin_close(Instant::now() + Duration::from_secs(3))
            .wait()
            .await;
        return Err(error).context("prepare managed discovery");
    }
    Ok(Some(owner))
}

/// 业务作用: 将确切具名中心的共享观察连续投影到本逻辑服务的发布槽。
///
/// 参数说明:
/// - `client`：当前中心的只读句柄。
/// - `spec`：已经获准的服务别名和端点转换策略。
/// - `publisher`：逻辑服务当前唯一的目录写权。
///
/// 返回: 原发布权退休或公共 owner 已关闭时结束；暂时失败保留恢复机会。
pub(super) async fn watch(client: DiscoveryHandle, spec: WatchSpec, publisher: ServicePublisher) {
    let mut observation: Option<Observation> = None;
    let mut published = None;
    while publisher.is_current() {
        if observation.is_none() {
            match client
                .observe(
                    &spec.target.service,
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
                        qualifier = %spec.target.qualifier,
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
