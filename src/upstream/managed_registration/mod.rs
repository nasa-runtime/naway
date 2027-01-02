//! 网关注册的持久写权、监听端点与本地接流证据。

#[cfg(feature = "managed-registration")]
pub(crate) mod authority;
mod consul;

use crate::config::{model::DiscoveryCfg, GatewaySnapshot, ProxyRuntime, StreamRuntime};
use anyhow::{bail, ensure, Context, Result};
use nasa::discovery::runtime::{
    assembly::{ConnectionConfig, ListenerEndpoint, RegistrationConfig},
    Eligibility, RegistrationSpec,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::{IpAddr, SocketAddr},
    path::Path,
};

#[cfg(feature = "managed-registration")]
pub(super) struct Observation {
    pub(super) layout: [u8; 32],
    pub(super) observer: nasa::discovery::runtime::RuntimeObserver,
}

/// 业务作用：为实际发布目标独立准备写侧连接，保持必需注册目标对启动的约束。
/// 参数说明:
/// - `cfg`：已通过作用域与远端键验证的配置。
/// - `deadline`：与出站发现共用的启动截止时刻。
///
/// 返回：尚未启用写入的注册 owner；无需注册时返回空。
#[cfg(feature = "managed-registration")]
pub(super) async fn prepare_owner(
    cfg: &DiscoveryCfg,
    deadline: tokio::time::Instant,
) -> Result<Option<nasa::discovery::runtime::DiscoveryOwner>> {
    if cfg.registrations.is_empty() {
        return Ok(None);
    }
    let mut configuration = super::managed_discovery::owner_config(cfg);
    // 不联系只读发现使用的连接，注册 owner 的关闭也不会撤销这些连接的观察。
    let targets = configuration
        .registrations
        .values()
        .map(|registration| registration.connection_ref.as_str())
        .collect::<BTreeSet<_>>();
    configuration
        .connections
        .retain(|name, _| targets.contains(name.as_str()));
    super::managed_discovery::prepare_owner(configuration, deadline)
        .await
        .map(Some)
}
/// 业务作用: 在节点发布前校验实际网关注册的配置、远端争用域及本地监听权威。
///
/// 参数说明:
/// - `cfg`：已验证具名连接的候选发现配置。
/// - `proxies`：候选 HTTP 与 HTTPS 监听端点。
/// - `streams`：候选 TCP 与 UDP 监听端点。
/// - `config_dir`：注册权威凭据的相对路径基准。
///
/// 返回: 连接、归属与端点条件可判定时接受。缺少共享写权或存在双写时拒绝启动。
pub(crate) fn validate(
    cfg: &mut DiscoveryCfg,
    proxies: &[ProxyRuntime],
    streams: &[StreamRuntime],
    config_dir: &Path,
) -> Result<()> {
    if cfg.registrations.is_empty() {
        ensure!(
            cfg.registration_authority.is_none(),
            "discovery.registration_authority requires named registration targets"
        );
        return Ok(());
    }
    ensure!(
        cfg!(feature = "managed-registration"),
        "discovery.registrations requires the managed-registration gateway feature"
    );
    ensure!(
        !cfg.nacos.enabled || !cfg.nacos.self_register.enabled,
        "named registrations and legacy Nacos self-registration cannot share a process"
    );
    let authority = cfg
        .registration_authority
        .as_mut()
        .context("named registrations require a shared discovery.registration_authority")?;
    authority.database_url = crate::security::secret::resolve_text(
        &authority.database_url,
        config_dir,
        "discovery.registration_authority.database_url",
    )?;
    ensure!(
        authority.database_url.starts_with("postgres://")
            || authority.database_url.starts_with("postgresql://"),
        "discovery.registration_authority.database_url must use PostgreSQL"
    );
    let listeners = listener_endpoints(cfg, proxies, streams)?;
    let eligibility = Eligibility::from_check(|| true);
    resolve(cfg, listeners, eligibility)?;
    Ok(())
}

/// 业务作用: 防止热更把尚在持有远端注册写权的目标切换为另一连接或监听端点。
///
/// 参数说明:
/// - `current`：当前运行状态所属快照。
/// - `next`：尚未获得对外资格的候选。
///
/// 返回: 连接分类、写权后端、目标和实际承载监听均相同时允许复用。
pub(crate) fn same_topology(current: &GatewaySnapshot, next: &GatewaySnapshot) -> bool {
    let old = &current.discovery;
    let new = &next.discovery;
    if old.registration_authority != new.registration_authority
        || old.registrations.len() != new.registrations.len()
        || !old.registrations.iter().all(|(key, target)| {
            let Some(other) = new.registrations.get(key) else {
                return false;
            };
            match (
                serde_json::to_value(&target.0),
                serde_json::to_value(&other.0),
            ) {
                (Ok(left), Ok(right)) => left == right,
                _ => false,
            }
        })
    {
        return false;
    }
    if old.registrations.is_empty() {
        return true;
    }
    match (
        listener_endpoints(old, &current.proxies, &current.stream_listeners),
        listener_endpoints(new, &next.proxies, &next.stream_listeners),
    ) {
        (Ok(old), Ok(new)) => old == new,
        _ => false,
    }
}

/// 业务作用：为写入资格及只读就绪观测固定同一套实际注册目标和本地监听。
/// 参数说明:
/// - `cfg`：已验证的候选发现和写权配置。
/// - `proxies`：候选 HTTP 监听。
/// - `streams`：候选 TCP 和 UDP 监听。
///
/// 返回：活动注册计划的固定摘要；没有具名目标时无写入身份。
#[cfg(feature = "managed-registration")]
pub(crate) fn layout(
    cfg: &DiscoveryCfg,
    proxies: &[ProxyRuntime],
    streams: &[StreamRuntime],
) -> Result<Option<[u8; 32]>> {
    use sha2::{Digest, Sha256};

    if cfg.registrations.is_empty() {
        return Ok(None);
    }
    let authority = cfg
        .registration_authority
        .as_ref()
        .context("managed registration authority absent")?;
    let listeners = listener_endpoints(cfg, proxies, streams)?;
    let targets: BTreeMap<_, _> = cfg
        .registrations
        .iter()
        .map(|(id, target)| (id, &target.0))
        .collect();
    let mut document = serde_json::to_value((
        &authority.database_url,
        authority.hot_handoff,
        &listeners,
        &targets,
    ))?;
    // 注册元数据的键顺序不影响权威，普通热更必须继续使用同一个实际写者。
    document.sort_all_objects();
    Ok(Some(Sha256::digest(serde_json::to_vec(&document)?).into()))
}

/// 业务作用：只接受在现有监听和原共享写权下能完成安全交接的本地注册拓扑。
/// 参数说明:
/// - `current`：当前活动配置与已经生效的本地发布许可。
/// - `candidate`：准备交接的完整同节点配置。
///
/// 返回：共享同一权威、稳定监听且具名中继的成员来源和证书一致时可以在线准备。
pub(crate) fn supports_hot(current: &GatewaySnapshot, candidate: &GatewaySnapshot) -> bool {
    #[cfg(feature = "grpc-edge")]
    if [current, candidate].iter().any(|snapshot| {
        snapshot
            .grpc_edge_cluster
            .as_ref()
            .is_some_and(|plan| !plan.registry_sources.is_empty())
    }) {
        let (Some(old), Some(new)) = (&current.grpc_edge_cluster, &candidate.grpc_edge_cluster)
        else {
            return false;
        };
        // 只更换同一现役 relay 的注册写者。来源、证书与监听变化需要另行建立中继资格。
        if !old.same_runtime_topology(new)
            || !matches!((&old.tls, &new.tls), (Some(old), Some(new))
                if old.certificate_sha256 == new.certificate_sha256)
        {
            return false;
        }
    }
    !current.discovery.registrations.is_empty()
        && !candidate.discovery.registrations.is_empty()
        && current
            .discovery
            .registration_authority
            .as_ref()
            .is_some_and(|authority| {
                authority.hot_handoff
                    && Some(authority) == candidate.discovery.registration_authority.as_ref()
            })
        && current.listen_topology() == candidate.listen_topology()
}

/// 业务作用: 从数据面已绑定的固定监听生成“同一宿主可接流”的完整注册计划。
///
/// 参数说明:
/// - `snapshot`：发起首次对外发布时的活动配置信息。
/// - `eligibility`：同步读取本地服务事实的共同资格。
///
/// 返回: 逐目标发布计划与待持久保留的规范远端键。
#[cfg(feature = "managed-registration")]
pub(super) fn live_plan(
    snapshot: &GatewaySnapshot,
    eligibility: Eligibility,
) -> Result<(Vec<RegistrationSpec>, BTreeMap<String, String>)> {
    let listeners = listener_endpoints(
        &snapshot.discovery,
        &snapshot.proxies,
        &snapshot.stream_listeners,
    )?;
    resolve(&snapshot.discovery, listeners, eligibility)
}

/// 业务作用: 读取目标实际引用的固定业务监听，拒绝端口不确定或同名入口歧义。
///
/// 参数说明:
/// - `cfg`：指定了监听引用的注册计划。
/// - `proxies`：本代所有 HTTP 代理。
/// - `streams`：本代所有 L4 监听。
///
/// 返回: 目标引用到固定本地端点的有限映射，管理监听不参与推导。
fn listener_endpoints(
    cfg: &DiscoveryCfg,
    proxies: &[ProxyRuntime],
    streams: &[StreamRuntime],
) -> Result<BTreeMap<String, SocketAddr>> {
    let mut listeners = BTreeMap::new();
    for (name, target) in &cfg.registrations {
        let listener = target
            .0
            .listener_ref
            .as_deref()
            .with_context(|| format!("registration {name} requires listener_ref"))?;
        ensure!(
            target
                .0
                .eligibility_ref
                .as_deref()
                .is_none_or(|reference| reference == listener),
            "registration {name} eligibility must belong to its own listener"
        );
        if listeners.contains_key(listener) {
            continue;
        }
        let proxy = proxies.iter().find(|proxy| proxy.id == listener);
        let stream = streams.iter().find(|stream| stream.id == listener);
        let endpoint = match (proxy, stream) {
            (Some(proxy), None) if proxy.plain_enabled => proxy.listen.as_str(),
            (Some(proxy), None) => proxy
                .tls
                .as_ref()
                .map(|tls| tls.listen.as_str())
                .context("TLS registration listener has no fixed TLS endpoint")?,
            (None, Some(stream)) => stream.listen.as_str(),
            _ => bail!("registration {name} listener reference is unknown or ambiguous"),
        };
        let bound: SocketAddr = endpoint
            .parse()
            .context("invalid registration listener socket")?;
        ensure!(
            bound.port() != 0,
            "registration {name} requires a fixed listener port"
        );
        listeners.insert(listener.to_owned(), bound);
    }
    Ok(listeners)
}

/// 业务作用: 以同一组本地监听与连接配置解析远端注册计划，集群别名不能扩大写入身份。
///
/// 参数说明:
/// - `cfg`：经过本地凭据与具名连接校验的发现配置。
/// - `listeners`：每个实际监听的固定 SocketAddr。
/// - `eligibility`：发布点复验的本地资格，预检时从不执行。
///
/// 返回: 解析后的计划及唯一规范键；未验证身份、地址或重复写入拒绝整组。
fn resolve(
    cfg: &DiscoveryCfg,
    listeners: BTreeMap<String, SocketAddr>,
    eligibility: Eligibility,
) -> Result<(Vec<RegistrationSpec>, BTreeMap<String, String>)> {
    let mut owner = super::managed_discovery::owner_config(cfg);
    let mut eligibility_by_listener = BTreeMap::new();
    let listeners = listeners
        .into_iter()
        .map(|(name, endpoint)| {
            eligibility_by_listener.insert(name.clone(), eligibility.clone());
            (
                name,
                ListenerEndpoint {
                    ip: endpoint.ip().to_string(),
                    port: endpoint.port(),
                },
            )
        })
        .collect::<BTreeMap<_, _>>();
    let mut scopes = BTreeMap::new();
    let mut identities = BTreeSet::new();
    let mut keys = BTreeMap::new();
    for (name, target) in &mut owner.registrations {
        let connection = cfg
            .connections
            .get(&target.connection_ref)
            .with_context(|| format!("registration {name} refers to an unknown connection"))?;
        let scope = connection
            .registration_identity
            .as_deref()
            .context("registration connection requires a physical registration_identity")?;
        naway_plugin::identifier(scope).context("invalid physical registration identity")?;
        let listener = target
            .listener_ref
            .as_ref()
            .and_then(|key| listeners.get(key))
            .context("registration listener must be explicitly bound")?;
        let ip: IpAddr = target
            .ip
            .as_deref()
            .unwrap_or(&listener.ip)
            .parse()
            .context("registration IP must be a concrete IP address")?;
        let port = target.port.unwrap_or(listener.port);
        let weight = target
            .nacos
            .as_ref()
            .map_or(1.0, |settings| settings.weight);
        ensure!(
            !ip.is_unspecified()
                && !ip.is_multicast()
                && port != 0
                && weight.is_finite()
                && weight >= 0.0
                && !target.metadata.contains_key("gateway.registration.writer"),
            "registration {name} uses an invalid address, weight or reserved metadata"
        );
        let provider = connection.connection.provider.as_str();
        let (address, key) = match provider {
            "nacos" => nacos_scope(&connection.connection, target, scope, ip, port)?,
            "consul" => {
                consul::registration_scope(&connection.connection, target, scope, ip, port)?
            }
            _ => bail!("registration {name} requires the Nacos or Consul provider"),
        };
        let address = reqwest::Url::parse(&address).context("invalid registration server URL")?;
        let host = address
            .host_str()
            .context("registration server host is missing")?;
        let service_port = address
            .port_or_known_default()
            .context("registration server port is missing")?;
        // 同一写入地址不允许借配置别名取得不同的物理注册身份。
        if let Some(previous) = scopes.insert((provider, host.to_owned(), service_port), scope) {
            ensure!(
                previous == scope,
                "same registry endpoint has different registration identities"
            );
        }
        ensure!(
            key.len() <= 1024 && identities.insert(key.clone()),
            "duplicate or oversized managed registration key"
        );
        keys.insert(name.clone(), key);
        target.ip = Some(ip.to_string());
        target.port = Some(port);
    }
    let specs = owner
        .resolve(&listeners, &eligibility_by_listener)
        .context("resolve named registration plans")?;
    Ok((specs, keys))
}

/// 业务作用: 将 Nacos 注册定位到实际命名空间、分组和服务，禁止用集群别名扩展写权。
///
/// 参数说明:
/// - `connection`：获准访问物理中心的连接配置。
/// - `target`：引用真实服务的注册目标。
/// - `scope`：部署方批准的物理中心身份。
/// - `ip`：通告给服务消费者的确定地址。
/// - `port`：通告给服务消费者的确定端口。
///
/// 返回: 返回注册地址和规范写权键；服务或地址不可确定时拒绝。
fn nacos_scope(
    connection: &ConnectionConfig,
    target: &RegistrationConfig,
    scope: &str,
    ip: IpAddr,
    port: u16,
) -> Result<(String, String)> {
    let provider = connection
        .nacos
        .as_ref()
        .context("registration requires a Nacos provider configuration")?;
    let address = provider
        .get("server_addr")
        .and_then(serde_json::Value::as_str)
        .context("registration requires an explicit Nacos server address")?;
    let service = provider
        .get("services")
        .and_then(|services| services.get(&target.service_name))
        .and_then(|service| service.get("name"))
        .and_then(serde_json::Value::as_str)
        .context("registration requires a configured Nacos service name")?;
    let namespace = provider
        .get("namespace")
        .and_then(serde_json::Value::as_str)
        .filter(|name| !name.is_empty())
        .unwrap_or("public");
    let group = provider
        .get("group")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("DEFAULT_GROUP");
    let key = serde_json::to_string(&("nacos", scope, namespace, group, service, ip, port))?;
    Ok((address.to_owned(), key))
}
