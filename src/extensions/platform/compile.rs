//! 候选一次性验证发布者、安装、单份授权和路由依赖。所有检查通过前不向数据面发布。

use super::model::{
    Binding, Extensions, FailureMode, Grant, Installation, References, RouteRequirement,
};
use super::selection::{Condition, PathLimits};
use super::{Bound, Catalog, MatchedTarget, Plan, RouteRecord, Stats, Step, MAX_REFERENCES};
use crate::config::model::{GatewayConfig, RouteCfg};
use crate::control::ownership::{OwnershipCatalog, PLATFORM};
use anyhow::{ensure, Context, Result};
use naway_plugin::headers::Contract;
use naway_plugin::{
    digest, empty_object, identifier, public_key, schema, unique, Hook, Package, Runtime,
    MAX_PACKAGE,
};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::path::{Component, Path};
use std::sync::Arc;

mod listener;
#[cfg(all(feature = "plugin-processor", feature = "mqtt-governance"))]
pub(super) use listener::owner as listener_owner;
pub(super) mod ordering;
pub(super) use ordering::Cycle;
#[cfg(feature = "lua-scripts")]
pub(super) mod variants;
mod writers;

type Key = (String, String);
type Index<T> = BTreeMap<Key, T>;

/// 管理候选只能沿用现役执行资格，或持有绑定两代完整计划与撤权水位的独立批准。
#[derive(Clone, Copy)]
pub(crate) enum Preparation {
    Inspect,
    Current,
    Approved([u8; 32]),
    #[cfg(feature = "node-actions")]
    Restore([u8; 32]),
}

/// 直接部署不携带管理约束。已有持久文件决定的首启和重载必须使用同一计划身份。
#[derive(Clone, Copy)]
pub(crate) enum Authority<'a> {
    Active(&'a Catalog, Preparation),
    #[cfg(feature = "node-actions")]
    Decision {
        revision: [u8; 32],
        start: bool,
    },
}

struct Installed<'a> {
    spec: &'a Installation,
    package: &'a Package,
    effective: Value,
    #[cfg(feature = "plugin-processor")]
    deployment: Option<Arc<super::processor::Deployment>>,
    #[cfg(feature = "native-plugins")]
    image: Option<super::processor::native::Material>,
}

struct Registry<'a> {
    #[cfg(feature = "plugin-processor")]
    rates: super::processor::rate::Rules,
    #[cfg(feature = "plugin-processor")]
    claims: super::processor::claims::Rules,
    #[cfg(feature = "plugin-processor")]
    seals: super::processor::seals::Rules,
    #[cfg(feature = "plugin-processor")]
    subrequests: super::processor::subrequests::Rules,
    #[cfg(feature = "plugin-processor")]
    settlements: super::processor::settlements::Rules,
    #[cfg(feature = "plugin-processor")]
    sessions: super::processor::session::Rules,
    #[cfg(feature = "plugin-processor")]
    pre_auth: super::processor::pre_auth::Rules,
    #[cfg(feature = "plugin-processor")]
    dependencies: super::processor::dependencies::Rules,
    #[cfg(feature = "plugin-processor")]
    body_work: super::processor::body_work::Rules,
    #[cfg(all(feature = "plugin-processor", feature = "http3"))]
    tunnels: super::processor::tunnels::Rules,
    #[cfg(all(feature = "plugin-processor", feature = "grpc-edge"))]
    fanout: super::processor::fanouts::Rules,
    #[cfg(feature = "plugin-processor")]
    delivery: super::processor::delivery::Rules,
    #[cfg(feature = "plugin-processor")]
    cache_misses: super::processor::cache_misses::Rules,
    #[cfg(feature = "plugin-processor")]
    pressure: super::processor::pressure::Rules,
    #[cfg(all(feature = "plugin-processor", feature = "mqtt-governance"))]
    protocol_operations: super::processor::protocol_operations::Rules,
    packages: BTreeMap<String, Package>,
    grants: Index<Arc<Grant>>,
    revoked: BTreeSet<Key>,
    requirements: Index<&'a RouteRequirement>,
    bindings: Index<Arc<Bound>>,
    #[cfg(feature = "lua-scripts")]
    route_variants: Index<variants::Draft>,
    catalog: Catalog,
}

/// 业务作用：对所有配置来源执行同一轮归属和制品校验，将结果随路由一起冻结。
///
/// 参数说明:
/// - `cfg`：所有静态来源与生成路由已物化的候选。
/// - `directory`：固定的受管制品路径根。
/// - `ownership`：同代工作区和路由权威。
/// - `authority`：管理候选的活动基线和准备资格，直接部署使用本机受信文件。
/// - `audit_key`：节点固定的审计材料，用于确认本机撤权顺序。
///
/// 返回：已核对依赖的管理目录。静态候选关闭接流，批准内容漂移时在启动执行器前拒绝。
pub(crate) fn compile(
    cfg: &mut GatewayConfig,
    sentinel: &crate::config::model::SentinelFile,
    directory: &Path,
    ownership: &OwnershipCatalog,
    authority: Option<Authority<'_>>,
    audit_key: &str,
) -> Result<Arc<Catalog>> {
    ensure!(
        (sentinel.managed.is_empty() && sentinel.managed_circuits.is_empty())
            || (cfg.schema_version == Some(5) && cfg!(feature = "plugin-processor")),
        "managed flow requires gateway schema v5 with plugin-processor"
    );
    if cfg.schema_version != Some(5) {
        // 旧配置不具备持久撤权和接流门禁，不能接受带离线期限的节点身份。
        ensure!(
            !cfg.admin
                .management
                .reporter
                .as_ref()
                .is_some_and(|reporter| reporter.plugin_lease_seconds.is_some()
                    || reporter
                        .targets
                        .iter()
                        .any(|target| target.plugin_revocation_address.is_some())),
            "plugin leases require a unified configuration"
        );
        #[cfg(feature = "node-actions")]
        // 插件文件决定不能通过缺失统一目录绕过已批准的执行计划。
        ensure!(
            !matches!(authority, Some(Authority::Decision { .. })),
            "plugin action requires a unified configuration"
        );
        // 保有独立阻断记录的节点不得借旧配置切换到不认识该水位的执行路径。
        if (cfg!(unix) && directory.join(super::storage::CHECKPOINT).try_exists()?)
            || super::storage::clustered(directory)?
        {
            anyhow::bail!("plugin authority requires a unified configuration");
        }
        ensure!(
            cfg.extensions.is_none()
                && cfg
                    .proxies
                    .iter()
                    .all(|proxy| proxy.connection_plugins.is_none()
                        && proxy.ingress_plugins.is_none()
                        && proxy.plugin_catalog.is_none())
                && cfg
                    .stream
                    .listeners
                    .iter()
                    .all(|listener| listener.plugins.is_none())
                && cfg
                    .routes
                    .iter()
                    .chain(cfg.proxies.iter().flat_map(|p| &p.routes))
                    .all(|r| r.plugins.is_none()
                        && r.variant_plan.is_none()
                        && r.entry_group.is_none()),
            "plugins require schema_version: 5"
        );
        return Ok(Arc::default());
    }
    // 不允许另一个来源在发布后单独替换路由，旧计划不能靠同名路由沿用。
    ensure!(
        !cfg.control_plane.xds.enabled,
        "xDS routing cannot replace a unified plugin plan"
    );
    ensure!(
        cfg.unrecognized
            .keys()
            .all(|key| matches!(key.as_str(), "yml" | "application")),
        "unrecognized gateway fields: {:?}",
        cfg.unrecognized.keys()
    );
    ensure!(
        cfg.proxies
            .iter()
            .all(|proxy| proxy.unrecognized.is_empty()),
        "unrecognized proxy field"
    );
    ensure!(
        cfg.proxies.is_empty() || cfg.routes.is_empty(),
        "ambiguous root routes and proxies"
    );
    let empty = Extensions::default();
    let spec = cfg.extensions.as_ref().unwrap_or(&empty);
    ensure!(
        spec.publishers.len() <= 128
            && spec.artifacts.len() <= 256
            && spec.grants.len() <= 1024
            && spec.installations.len() <= 512
            && spec.bindings.len() <= 2048
            && spec.route_requirements.len() <= 4096
            && spec.revocations.len() <= 1024
            && spec.templates.len() <= super::templates::MAX_TEMPLATES
            && spec.template_links.len() <= super::templates::MAX_LINKS,
        "plugin inventory exceeds budget"
    );
    // 先接入独立于候选的阻断顺序，之后才允许签发本代任何许可。
    #[cfg(feature = "admin-grpc")]
    let deployment = super::revocation::sync::Deployment::resolve(&cfg.admin.management, spec)?;
    #[cfg(feature = "admin-grpc")]
    ensure!(
        deployment.is_none()
            || (cfg.admin.audit.enabled && cfg.admin.audit.fsync && !audit_key.is_empty()),
        "plugin leases require signed durable audit"
    );
    #[cfg(not(feature = "admin-grpc"))]
    ensure!(
        !super::storage::clustered(directory)?
            && spec
                .grants
                .iter()
                .all(|grant| grant.max_offline_seconds.is_none()),
        "plugin cluster revocation requires admin-grpc"
    );
    #[cfg(feature = "admin-grpc")]
    ensure!(
        cfg!(unix) || !super::storage::clustered(directory)?,
        "plugin revocation storage requires Unix"
    );
    let control = super::revocation::Control::open(
        directory,
        audit_key,
        #[cfg(feature = "admin-grpc")]
        deployment,
    )?;
    ensure!(
        spec.rate_domains.is_empty() || cfg!(feature = "plugin-processor"),
        "rate domains require plugin-processor"
    );
    for domain in &spec.rate_domains {
        check_owner(ownership, &domain.workspace)?;
    }
    ensure!(
        spec.operation_domains.is_empty() || cfg!(feature = "plugin-processor"),
        "operation domains require plugin-processor"
    );
    for domain in &spec.operation_domains {
        check_owner(ownership, &domain.workspace)?;
    }
    ensure!(
        spec.response_seals.is_empty() || cfg!(feature = "plugin-processor"),
        "response seals require plugin-processor"
    );
    for seal in &spec.response_seals {
        check_owner(ownership, &seal.workspace)?;
    }
    ensure!(
        spec.subrequest_policies.is_empty() || cfg!(feature = "plugin-processor"),
        "subrequest policies require plugin-processor"
    );
    for policy in &spec.subrequest_policies {
        check_owner(ownership, &policy.workspace)?;
    }
    ensure!(
        spec.usage_settlements.is_empty() || cfg!(feature = "plugin-processor"),
        "usage settlements require plugin-processor"
    );
    for policy in &spec.usage_settlements {
        check_owner(ownership, &policy.workspace)?;
    }
    ensure!(
        spec.session_policies.is_empty()
            || cfg!(all(feature = "plugin-processor", feature = "lua-scripts")),
        "session policies require plugin-processor and lua-scripts"
    );
    for policy in &spec.session_policies {
        check_owner(ownership, &policy.workspace)?;
    }
    ensure!(
        spec.pre_auth_policies.is_empty() || cfg!(feature = "plugin-processor"),
        "pre-auth policies require plugin-processor"
    );
    for policy in &spec.pre_auth_policies {
        check_owner(ownership, &policy.workspace)?;
    }
    ensure!(
        spec.dependency_policies.is_empty() || cfg!(feature = "plugin-processor"),
        "dependency policies require plugin-processor"
    );
    for policy in &spec.dependency_policies {
        check_owner(ownership, &policy.workspace)?;
    }
    ensure!(
        spec.body_work_policies.is_empty() || cfg!(feature = "plugin-processor"),
        "body work policies require plugin-processor"
    );
    for policy in &spec.body_work_policies {
        check_owner(ownership, &policy.workspace)?;
    }
    ensure!(
        spec.tunnel_policies.is_empty()
            || cfg!(all(feature = "plugin-processor", feature = "http3")),
        "tunnel policies require plugin-processor and http3"
    );
    for policy in &spec.tunnel_policies {
        check_owner(ownership, &policy.workspace)?;
    }
    ensure!(
        spec.fanout_policies.is_empty()
            || cfg!(all(
                feature = "plugin-processor",
                feature = "grpc-edge",
                feature = "lua-scripts"
            )),
        "fanout policies require plugin-processor, grpc-edge and lua-scripts"
    );
    for policy in &spec.fanout_policies {
        check_owner(ownership, &policy.workspace)?;
    }
    ensure!(
        spec.delivery_policies.is_empty() || cfg!(feature = "plugin-processor"),
        "delivery policies require plugin-processor"
    );
    for policy in &spec.delivery_policies {
        check_owner(ownership, &policy.workspace)?;
    }
    ensure!(
        spec.protocol_operation_policies.is_empty()
            || cfg!(all(
                feature = "plugin-processor",
                feature = "mqtt-governance"
            )),
        "protocol operation policies require plugin-processor and mqtt-governance"
    );
    for policy in &spec.protocol_operation_policies {
        check_owner(ownership, &policy.workspace)?;
    }
    ensure!(
        spec.pressure_policies.is_empty() || cfg!(feature = "plugin-processor"),
        "pressure policies require plugin-processor"
    );
    for policy in &spec.pressure_policies {
        check_owner(ownership, &policy.workspace)?;
    }
    ensure!(
        spec.cache_miss_policies.is_empty() || cfg!(feature = "plugin-processor"),
        "cache miss policies require plugin-processor"
    );
    for policy in &spec.cache_miss_policies {
        check_owner(ownership, &policy.workspace)?;
    }
    let mut registry = Registry {
        #[cfg(feature = "lua-scripts")]
        route_variants: Index::new(),
        #[cfg(feature = "plugin-processor")]
        rates: super::processor::rate::Rules::new(spec, sentinel)?,
        #[cfg(feature = "plugin-processor")]
        claims: super::processor::claims::Rules::new(spec, directory)?,
        #[cfg(feature = "plugin-processor")]
        seals: super::processor::seals::Rules::new(spec, directory)?,
        #[cfg(feature = "plugin-processor")]
        subrequests: super::processor::subrequests::Rules::new(spec)?,
        #[cfg(feature = "plugin-processor")]
        settlements: super::processor::settlements::Rules::new(spec)?,
        #[cfg(feature = "plugin-processor")]
        sessions: super::processor::session::Rules::new(spec)?,
        #[cfg(feature = "plugin-processor")]
        pre_auth: super::processor::pre_auth::Rules::new(spec)?,
        #[cfg(feature = "plugin-processor")]
        dependencies: super::processor::dependencies::Rules::new(spec)?,
        #[cfg(feature = "plugin-processor")]
        body_work: super::processor::body_work::Rules::new(spec)?,
        #[cfg(all(feature = "plugin-processor", feature = "http3"))]
        tunnels: super::processor::tunnels::Rules::new(spec)?,
        #[cfg(all(feature = "plugin-processor", feature = "grpc-edge"))]
        fanout: super::processor::fanouts::Rules::new(spec)?,
        #[cfg(feature = "plugin-processor")]
        delivery: super::processor::delivery::Rules::new(spec)?,
        #[cfg(feature = "plugin-processor")]
        cache_misses: super::processor::cache_misses::Rules::new(spec)?,
        #[cfg(feature = "plugin-processor")]
        pressure: super::processor::pressure::Rules::new(spec)?,
        #[cfg(all(feature = "plugin-processor", feature = "mqtt-governance"))]
        protocol_operations: super::processor::protocol_operations::Rules::new(spec)?,
        packages: BTreeMap::new(),
        grants: BTreeMap::new(),
        revoked: BTreeSet::new(),
        requirements: BTreeMap::new(),
        bindings: BTreeMap::new(),
        catalog: Catalog {
            control,
            ..Catalog::default()
        },
    };
    registry.load_packages(spec, directory)?;
    for template in &spec.templates {
        // 模板引用已验证的同代制品。发布模板自身不准备执行器，也不扩大任何现有授权。
        ensure!(
            template.workspace == crate::control::ownership::PLATFORM
                || ownership.binding(&template.workspace).is_some(),
            "unknown template workspace"
        );
        template.validate(&registry.packages)?;
        registry.catalog.templates.push(template.summary());
    }
    for link in &spec.template_links {
        link.validate(&spec.templates)?;
        registry.catalog.template_links.push(link.summary());
    }
    registry.authorize(spec, ownership)?;
    registry
        .catalog
        .generation
        .revocations(&registry.revoked, &registry.catalog.control);
    registry.prepare(spec, ownership, directory, cfg)?;
    if cfg.proxies.is_empty() {
        ensure!(
            cfg.routes.iter().all(|r| r.entry_group.is_none()),
            "entry group needs an explicit proxy"
        );
        let limits = cfg
            .server
            .as_ref()
            .map(|s| PathLimits::from(&s.limits))
            .unwrap_or_default();
        registry.routes(
            "default",
            &mut cfg.routes,
            ownership,
            limits,
            &cfg.upstreams,
        )?;
    } else {
        for proxy in &mut cfg.proxies {
            registry.routes(
                &proxy.id,
                &mut proxy.routes,
                ownership,
                PathLimits::from(&proxy.limits),
                &cfg.upstreams,
            )?;
        }
    }
    #[cfg(feature = "plugin-processor")]
    registry.rates.finish()?;
    #[cfg(feature = "plugin-processor")]
    registry.claims.finish()?;
    #[cfg(feature = "plugin-processor")]
    registry.seals.finish()?;
    #[cfg(feature = "plugin-processor")]
    registry.subrequests.finish()?;
    #[cfg(feature = "plugin-processor")]
    registry.settlements.finish()?;
    #[cfg(feature = "plugin-processor")]
    registry.sessions.finish()?;
    #[cfg(feature = "plugin-processor")]
    registry.pre_auth.finish()?;
    #[cfg(feature = "plugin-processor")]
    registry.dependencies.finish()?;
    #[cfg(feature = "plugin-processor")]
    registry.body_work.finish()?;
    #[cfg(all(feature = "plugin-processor", feature = "http3"))]
    registry.tunnels.finish()?;
    #[cfg(all(feature = "plugin-processor", feature = "grpc-edge"))]
    registry.fanout.finish()?;
    #[cfg(feature = "plugin-processor")]
    registry.delivery.finish()?;
    #[cfg(feature = "plugin-processor")]
    registry.cache_misses.finish()?;
    #[cfg(feature = "plugin-processor")]
    registry.pressure.finish()?;
    registry.listeners(&cfg.stream.listeners, ownership)?;
    #[cfg(all(feature = "plugin-processor", feature = "mqtt-governance"))]
    registry.protocol_operations.finish()?;
    registry.connections(&cfg.proxies, ownership)?;
    registry.ingress(&cfg.proxies, ownership)?;
    registry.catalogs(&cfg.proxies, ownership)?;
    ensure!(
        registry.requirements.is_empty(),
        "protected plugin route missing from candidate"
    );
    for route in &registry.catalog.routes {
        if route.plan.conditional_http {
            if let Some(name) = &route.plan.conditional_service {
                ensure!(
                    cfg.upstreams
                        .services
                        .get(name)
                        .is_some_and(|service| service.protocol.as_ref().is_none_or(
                            |raw| matches!(
                                raw.trim().to_ascii_lowercase().as_str(),
                                "auto" | "http" | "http1" | "h1" | "h2" | "h2c" | "http2"
                            )
                        )),
                    "conditional headers require a fixed HTTP/1 or HTTP/2 service"
                );
            }
        }
        if route.plan.grpc_method.is_some() {
            // HTTP/1 降级无法维持消息与尾部状态，发布前要求明确的 HTTP/2 传输。
            let target = route
                .plan
                .grpc_service
                .as_deref()
                .and_then(|service| cfg.upstreams.services.get(service));
            ensure!(
                target.is_some_and(|service| matches!(
                    service.protocol.as_deref(),
                    Some("h2" | "h2c" | "http2")
                ) && service
                    .tls
                    .as_ref()
                    .is_none_or(|tls| !tls.insecure_skip_verify)),
                "gRPC plugin routes require a managed HTTP/2 service"
            );
        }
    }
    registry.catalog.unified = true;
    registry.catalog.inventory.collect(spec)?;
    if let Some(Authority::Active(active, _)) = authority {
        // 新增或扩大原生权限自身尚待审批，不能借候选握手先运行库的构造函数。
        registry.catalog.validate_preparation(active)?;
        #[cfg(feature = "plugin-processor")]
        active.generation.validate_rates(&registry.catalog)?;
        #[cfg(feature = "rate-ledger-pgsql")]
        registry.catalog.validate_rate_postgres_handoff(active)?;
        #[cfg(feature = "plugin-processor")]
        super::processor::claims::validate_handoff(active, &registry.catalog)?;
    }
    #[cfg(feature = "plugin-processor")]
    super::processor::validate_quotas(&registry.catalog, &cfg.runtime_state.rate_limiter)?;
    #[cfg(feature = "plugin-processor")]
    super::processor::validate_account_targets(&registry.catalog, &cfg.upstreams)?;
    #[cfg(feature = "plugin-processor")]
    super::processor::validate_targets(&registry.catalog, &cfg.upstreams)?;
    // 审阅只能计算声明与容量。只有未改变插件的常规构建、受信部署或逐项吻合的批准才能启动执行器。
    let start = match authority {
        None => true,
        #[cfg(feature = "node-actions")]
        Some(Authority::Decision {
            revision,
            start,
        }) => {
            // 首轮只允许对受信原文取证。修订失效时保留管理入口，不为该候选创建任何执行器。
            registry.catalog.decision = Some(revision);
            registry.catalog.recovery_only = registry.catalog.revision().digest() != revision;
            ensure!(
                !start || !registry.catalog.recovery_only,
                "plugin action no longer matches the committed plan"
            );
            start
        }
        Some(Authority::Active(_, Preparation::Inspect)) => false,
        #[cfg(feature = "node-actions")]
        Some(Authority::Active(_, Preparation::Restore(revision))) => {
            // 回退材料来自原操作的持久基线，当前撤权和受信部署仍必须与原计划相符。
            ensure!(
                registry.catalog.revision().digest() == revision,
                "plugin rollback plan differs"
            );
            true
        }
        Some(Authority::Active(active, Preparation::Current)) => {
            active.same_inventory(&registry.catalog)
        }
        Some(Authority::Active(active, Preparation::Approved(lock))) => {
            ensure!(
                active.transition_lock(&registry.catalog) == lock,
                "plugin approval no longer matches the plan"
            );
            true
        }
    };
    // 管理端允许保管有离线期限的目标定义，但没有自己的同步通道时只能审阅，不可替数据面执行。
    #[cfg(feature = "admin-grpc")]
    let start = start
        && (registry.catalog.control.replica.is_some()
            || spec
                .grants
                .iter()
                .all(|grant| grant.max_offline_seconds.is_none()));
    #[cfg(all(
        feature = "admin-grpc",
        any(
            feature = "lua-scripts",
            all(unix, feature = "wasm-plugins"),
            feature = "plugin-processor"
        )
    ))]
    let deferred = start
        && registry
            .catalog
            .control
            .replica
            .as_ref()
            .is_some_and(|replica| replica.clock.ticket().is_err());
    #[cfg(all(
        feature = "admin-grpc",
        any(
            feature = "lua-scripts",
            all(unix, feature = "wasm-plugins"),
            feature = "plugin-processor"
        )
    ))]
    let prepare = start && !deferred;
    #[cfg(all(
        not(feature = "admin-grpc"),
        any(
            feature = "lua-scripts",
            all(unix, feature = "wasm-plugins"),
            feature = "plugin-processor"
        )
    ))]
    let prepare = start;
    #[cfg(feature = "lua-scripts")]
    {
        // 先完成审批和全分支的预算核对，再运行独立校验入口。未获准备资格的快照只保留静态视图。
        registry.check_variant_capacity()?;
        if prepare {
            registry.select_variants(&mut cfg.routes, &mut cfg.proxies)?;
        }
        ensure!(
            !start || prepare || registry.route_variants.is_empty(),
            "route variant selection requires synchronized grants"
        );
        if registry.catalog.routes.iter().any(|record| {
            record
                .plan
                .steps
                .iter()
                .any(|step| matches!(step.binding.binding.phase.as_str(), "drain" | "dispose"))
        }) {
            registry.catalog.generation.observe_retirement();
        }
    }
    #[cfg(any(feature = "lua-scripts", all(unix, feature = "wasm-plugins")))]
    registry.prepare_workers(prepare)?;
    #[cfg(feature = "plugin-processor")]
    super::processor::prepare(&registry.catalog, prepare)?;
    if !start {
        // 不分配任何执行槽位，避免只读快照在误用时以空链通过授权。
        registry.catalog.generation.restrict_to_review();
        return Ok(Arc::new(registry.catalog));
    }
    #[cfg(all(
        feature = "admin-grpc",
        any(
            feature = "lua-scripts",
            all(unix, feature = "wasm-plugins"),
            feature = "plugin-processor"
        )
    ))]
    if deferred {
        ensure!(
            registry.catalog.catalogs.is_empty(),
            "catalog execution requires synchronized grants"
        );
        // 冷启动可先开放管理通道追赶水位，在线变更不得把未预热的计划作为批准成功交付。
        ensure!(
            !matches!(
                authority,
                Some(Authority::Active(_, Preparation::Approved(_)))
            ),
            "plugin revocation lease required for activation"
        );
        registry.catalog.reserve(&registry.packages)?;
    }
    // 同一绑定可以挂在不同路由，冻结逐路由的占用来源后才允许向请求签发租约。
    registry.catalog.generation.link(&registry.catalog)?;
    Ok(Arc::new(registry.catalog))
}

impl<'a> Registry<'a> {
    /// 业务作用：从受控目录有界读取每个精确版本，核验内容和发布身份，禁止同名同版映射不同字节。
    ///
    /// 参数说明:
    /// - `spec`：这一代的信任根与制品锁。
    /// - `directory`：候选原始配置所在目录。
    ///
    /// 返回：包含未安装版本的已验证制品库；任一材料缺失或签名不符时失败。
    fn load_packages(&mut self, spec: &Extensions, directory: &Path) -> Result<()> {
        let mut keys = BTreeMap::new();
        for (namespace, key) in &spec.publishers {
            identifier(namespace)?;
            keys.insert(namespace, public_key(key)?);
        }
        self.catalog.imports = super::distribution::Trust::compile(spec)?;
        if spec.artifacts.is_empty() {
            return Ok(());
        }
        let dir = cap_std::fs::Dir::open_ambient_dir(
            if directory.as_os_str().is_empty() {
                Path::new(".")
            } else {
                directory
            },
            cap_std::ambient_authority(),
        )?;
        let mut versions = BTreeSet::new();
        let mut remaining = 128 * 1024 * 1024_usize;
        for artifact in &spec.artifacts {
            ensure!(
                versions.insert((&artifact.namespace, &artifact.plugin)),
                "duplicate plugin version"
            );
            let key = keys
                .get(&artifact.namespace)
                .context("untrusted plugin namespace")?;
            let path = Path::new(&artifact.file);
            ensure!(
                !artifact.file.is_empty()
                    && artifact.file.len() <= 512
                    && path
                        .components()
                        .all(|part| matches!(part, Component::Normal(_))),
                "package requires a relative path under the configuration directory"
            );
            let max = remaining.min(MAX_PACKAGE);
            let metadata = dir.symlink_metadata(path)?;
            ensure!(
                metadata.is_file() && metadata.len() <= max as u64,
                "plugin must be a bounded regular file"
            );
            let mut raw = Vec::new();
            dir.open(path)?.take(max as u64 + 1).read_to_end(&mut raw)?;
            ensure!(raw.len() <= max, "plugin inventory byte budget");
            remaining -= raw.len();
            let package =
                Package::verify(&raw, &artifact.namespace, key).context("verify signed plugin")?;
            // 明确封禁的制品不因其他文件名、缓存命中或恢复旧配置而获得安装资格。
            self.catalog.check_artifact(&package, path)?;
            // 原文签名只证明发布方，版本和摘要还必须同时落在本次安装方的精确锁内。
            ensure!(
                package.artifact == artifact.artifact
                    && package.manifest.plugin() == artifact.plugin,
                "plugin artifact does not match lock"
            );
            self.catalog
                .artifacts
                .push(super::distribution::describe(&package));
            // 参数解释按签名包保留唯一默认层，不在每个绑定中复制完整清单。
            self.catalog.layers.defaults.insert(
                package.artifact.clone(),
                (
                    package.namespace.clone(),
                    package.manifest.config_defaults.clone(),
                ),
            );
            ensure!(
                self.packages
                    .insert(package.artifact.clone(), package)
                    .is_none(),
                "duplicate artifact"
            );
        }
        Ok(())
    }

    /// 业务作用：核定每份授权对制品、入口、路由和资源的独立上限，包含暂时未使用的授权。
    ///
    /// 参数说明:
    /// - `spec`：同一权威声明的授权、保护要求和撤权记录。
    /// - `ownership`：不可从请求中推断的工作区目录。
    ///
    /// 返回：完整的授权索引、管理投影及需消耗的保护要求。越权或歧义引用阻断候选。
    fn authorize(&mut self, spec: &'a Extensions, ownership: &OwnershipCatalog) -> Result<()> {
        for grant in &spec.grants {
            check_owner(ownership, &grant.workspace)?;
            identifier(&grant.id)?;
            let package = self
                .packages
                .get(&grant.artifact)
                .context("grant references missing artifact")?;
            let entry = package
                .manifest
                .hooks
                .iter()
                .find(|hook| hook.entry == grant.entry && hook.phase == grant.phase)
                .context("unknown grant entry or phase")?;
            check_grant(grant, package, entry)
                .with_context(|| format!("invalid grant {}", grant.id))?;
            for route in &grant.scope.routes {
                let workspace = if matches!(grant.phase.as_str(), "discover" | "validate_config")
                    && grant.scope.proxy == "catalog"
                    || matches!(grant.phase.as_str(), "ingress" | "before_route")
                        && grant.scope.proxy == "ingress"
                    || listener::CONNECTION.contains(&grant.phase.as_str())
                        && grant.scope.proxy == "listener"
                {
                    listener::proxy_owner(ownership, route)?
                } else if listener::phase(&grant.phase) {
                    // 监听器和 HTTP 路由可能同名，必须按被批准动作选择真实归属目录。
                    ensure!(grant.scope.proxy == "stream", "invalid stream grant scope");
                    listener::owner(ownership, route)?
                } else {
                    owner(ownership, &grant.scope.proxy, route)?
                };
                ensure!(
                    workspace == grant.workspace,
                    "grant scope crosses route owner"
                );
            }
            let key = (grant.workspace.clone(), grant.id.clone());
            ensure!(
                self.grants.insert(key, Arc::new(grant.clone())).is_none(),
                "duplicate grant id"
            );
        }
        for revoked in &spec.revocations {
            let key = (revoked.workspace.clone(), revoked.grant.clone());
            ensure!(
                self.grants.contains_key(&key) && self.revoked.insert(key),
                "unknown or duplicate revoked grant"
            );
        }
        for (key, grant) in &self.grants {
            let namespace = &self.packages[&grant.artifact].namespace;
            let owner = ownership
                .binding(&grant.workspace)
                .map(|binding| binding.owner);
            let access = self
                .catalog
                .control
                .issue(grant.clone(), namespace, owner)?;
            self.catalog.accesses.insert(key.clone(), access);
            let mut view = json!({
                "workspace":grant.workspace,"id":grant.id,"artifact":grant.artifact,
                "entry":grant.entry,"phase":grant.phase,"scope":grant.scope,"limits":grant.limits,
                "capabilities":grant.capabilities,"revoked":self.revoked.contains(key),"expires_at_ms":grant.expires_at_ms,
                "max_offline_seconds":grant.max_offline_seconds,
                "read_headers":grant.read_headers,"write_headers":grant.write_headers,
                "read_trailers":grant.read_trailers,"write_trailers":grant.write_trailers,
                "config_read":grant.config_read,"overridable_paths":grant.overridable_paths,
                "services":grant.services,"prepare":grant.prepare,"target_fields":grant.target_fields,
                "audiences":grant.audiences,"principal":grant.principal,"principal_read":grant.principal_read,"principal_output":grant.principal_output,
                "admission":grant.admission,"native":grant.native,
                "rate":grant.rate,"max_retry_delay_ms":grant.max_retry_delay_ms,
                "signing_templates":grant.signing_templates,
                "inputs":grant.inputs,"outputs":grant.outputs,"log_templates":grant.log_templates
            });
            if let Some(source) = &grant.registry_source {
                view["registry_source"] = serde_json::to_value(source)?;
            }
            if let Some(lookup) = &grant.principal_lookup {
                view["principal_lookup"] = serde_json::to_value(lookup)?;
            }
            if !grant.registry_sources.is_empty() {
                view["registry_sources"] = serde_json::to_value(&grant.registry_sources)?;
            }
            self.catalog.grants.push(view);
        }
        let mut ids = BTreeSet::new();
        for rule in &spec.route_requirements {
            identifier(&rule.id)?;
            unique(&rule.required_bindings, MAX_REFERENCES)?;
            unique(&rule.required_rates, MAX_REFERENCES)?;
            unique(&rule.required_queues, MAX_REFERENCES)?;
            unique(&rule.required_concurrency, MAX_REFERENCES)?;
            unique(&rule.required_circuits, 1)?;
            if let Some(operation) = &rule.operation_claim {
                identifier(operation)?;
                ensure!(
                    rule.authentication.is_some() && rule.authorization.is_some(),
                    "operation claim requires authentication and authorization"
                );
            }
            if let Some(seal) = &rule.response_seal {
                identifier(seal)?;
            }
            if let Some(policy) = &rule.subrequest_policy {
                identifier(policy)?;
            }
            if let Some(policy) = &rule.usage_settlement {
                identifier(policy)?;
            }
            if let Some(policy) = &rule.session_policy {
                identifier(policy)?;
            }
            if let Some(policy) = &rule.pre_auth_policy {
                identifier(policy)?;
            }
            if let Some(policy) = &rule.dependency_policy {
                identifier(policy)?;
            }
            if let Some(policy) = &rule.body_work_policy {
                identifier(policy)?;
            }
            if let Some(policy) = &rule.tunnel_policy {
                identifier(policy)?;
                ensure!(
                    cfg!(all(feature = "plugin-processor", feature = "http3")),
                    "tunnel policy unavailable"
                );
            }
            if let Some(policy) = &rule.fanout_policy {
                identifier(policy)?;
                ensure!(
                    cfg!(all(
                        feature = "plugin-processor",
                        feature = "grpc-edge",
                        feature = "lua-scripts"
                    )),
                    "fanout policy unavailable"
                );
            }
            if let Some(policy) = &rule.pressure_policy {
                identifier(policy)?;
            }
            if let Some(policy) = &rule.cache_miss_policy {
                identifier(policy)?;
            }
            if let Some(policy) = &rule.delivery_policy {
                identifier(policy)?;
            }
            let managed = !rule.required_rates.is_empty()
                || !rule.required_queues.is_empty()
                || !rule.required_concurrency.is_empty()
                || !rule.required_circuits.is_empty()
                || rule.operation_claim.is_some()
                || rule.response_seal.is_some()
                || rule.subrequest_policy.is_some()
                || rule.usage_settlement.is_some()
                || rule.session_policy.is_some()
                || rule.pre_auth_policy.is_some()
                || rule.dependency_policy.is_some()
                || rule.body_work_policy.is_some()
                || rule.tunnel_policy.is_some()
                || rule.fanout_policy.is_some()
                || rule.delivery_policy.is_some()
                || rule.pressure_policy.is_some()
                || rule.cache_miss_policy.is_some();
            ensure!(
                !managed || (cfg!(feature = "plugin-processor") && rule.resource.is_some()),
                "managed policy needs an independent resource requirement"
            );
            ensure!(
                (!rule.required_bindings.is_empty() || rule.authentication.is_some() || managed)
                    && ids.insert((&rule.workspace, &rule.id)),
                "empty or duplicate route requirement"
            );
            ensure!(
                cfg!(feature = "plugin-processor") && rule.authentication.is_some()
                    || (rule.authentication.is_none()
                        && rule.upstream_identity.is_none()
                        && rule.authorization.is_none()
                        && rule.quota.is_none()
                        && rule.signing.is_none()
                        && (rule.resource.is_none() || managed)),
                "identity policies require plugin-processor and authentication"
            );
            let target = &rule.target;
            ensure!(
                owner(ownership, &target.proxy, &target.route)? == rule.workspace,
                "route requirement owner mismatch"
            );
            ensure!(
                self.requirements
                    .insert((target.proxy.clone(), target.route.clone()), rule)
                    .is_none(),
                "duplicate protected target"
            );
        }
        Ok(())
    }

    /// 业务作用：合成安装参数，核对绑定选定的唯一授权，形成可供路由显式引用的入口。
    ///
    /// 参数说明:
    /// - `spec`：全部安装及绑定定义。
    /// - `ownership`：允许登记的工作区集合。
    /// - `directory`：部署方维护处理器信任记录的配置目录。
    ///
    /// 返回：有效安装和绑定逐一入索引；未绑定实例只出现在管理目录。
    fn prepare(
        &mut self,
        spec: &Extensions,
        ownership: &OwnershipCatalog,
        directory: &Path,
        _cfg: &GatewayConfig,
    ) -> Result<()> {
        #[cfg(feature = "plugin-processor")]
        let deployments = super::processor::Deployments::load(spec, directory)?;
        let parameter_sources = super::parameters::Sources::compile(spec, ownership, directory)?;
        let mut installations = Index::new();
        #[cfg(feature = "native-plugins")]
        let mut images = super::processor::native::Cache::new(directory, &spec.publishers);
        for item in &spec.installations {
            identifier(&item.id)?;
            check_owner(ownership, &item.workspace)?;
            let package = self
                .packages
                .get(&item.artifact)
                .context("installation artifact missing")?;
            ensure!(
                package.namespace == item.namespace && package.manifest.plugin() == item.plugin,
                "installation version or publisher mismatch"
            );
            // 安装只允许一种执行方式，禁止把原生启动参数附到未获执行资格的包上。
            ensure!(
                item.native.is_some() == matches!(package.manifest.runtime, Runtime::Native { .. }),
                "native installation mismatch"
            );
            match &package.manifest.runtime {
                Runtime::Lua {
                    ..
                } => {
                    ensure!(
                        cfg!(feature = "lua-scripts"),
                        "installation requires an available isolated Lua worker (lua-scripts)"
                    );
                    ensure!(
                        item.service_ref.is_none(),
                        "Lua cannot use a remote service"
                    );
                }
                Runtime::Wasm {
                    ..
                } => {
                    // 本地模块不能借远端配置取得未经入口合同批准的连接。
                    ensure!(
                        cfg!(all(unix, feature = "wasm-plugins")),
                        "installation requires an available isolated Wasm worker (wasm-plugins)"
                    );
                    ensure!(
                        item.service_ref.is_none(),
                        "Wasm cannot use a remote service"
                    );
                }
                #[cfg(feature = "plugin-processor")]
                Runtime::Grpc {
                    ..
                }
                | Runtime::Http {
                    ..
                } => {
                    ensure!(item.service_ref.is_some(), "missing processor service");
                }
                #[cfg(feature = "native-plugins")]
                Runtime::Native {
                    ..
                } => {
                    ensure!(
                        item.service_ref.is_none(),
                        "native plugin cannot use a remote service"
                    );
                }
                #[cfg(not(feature = "native-plugins"))]
                _ => anyhow::bail!("installation requires an available plugin runtime"),
            }
            #[cfg(feature = "native-plugins")]
            let image = if let Some(native) = &item.native {
                // 未启用的安装也须核对目标材料，静态解析不会启动库或取得调用权。
                Some(images.select(package, native, &item.workspace)?)
            } else {
                None
            };
            #[cfg(feature = "native-plugins")]
            let selection = image.as_ref().map(super::processor::native::selection);
            #[cfg(not(feature = "native-plugins"))]
            let selection = Value::Null;
            #[cfg(feature = "plugin-processor")]
            let deployment = deployments.select(item, package)?;
            unique(&item.grants, 64)?;
            for id in &item.grants {
                let grant = self
                    .grants
                    .get(&(item.workspace.clone(), id.clone()))
                    .context("unknown installation grant")?;
                ensure!(
                    grant.artifact == item.artifact,
                    "grant targets a different artifact"
                );
                if let Some(service) = &item.service_ref {
                    ensure!(
                        grant.services.contains(service),
                        "processor service outside grant"
                    );
                }
                if let Some(native) = &item.native {
                    ensure!(
                        grant
                            .native
                            .as_ref()
                            .is_some_and(|approval| native.isolation_profile
                                == approval.isolation_profile
                                && native.workers <= approval.max_workers),
                        "native_grant_capacity"
                    );
                }
            }
            schema::validate(&package.schema, &item.config, true)?;
            let sourced = parameter_sources.resolve(item, &package.schema)?;
            let mut effective = package.manifest.config_defaults.clone();
            schema::merge(&mut effective, &item.config);
            schema::merge(&mut effective, &sourced);
            schema::validate(&package.schema, &effective, false)?;
            let identity = (item.workspace.clone(), item.id.clone());
            if !item.parameter_bindings.is_empty() {
                self.catalog
                    .layers
                    .parameters
                    .insert(identity.clone(), sourced);
            }
            self.catalog
                .layers
                .installations
                .insert(identity.clone(), item.config.clone());
            // 安装未挂载时也要锁定默认值、部署映射及本机选片，预审、批准和节点观察共用同一身份。
            self.catalog.inventory.record(
                super::Kind::Installation,
                &item.workspace,
                "",
                &item.id,
                &(
                    item,
                    &effective,
                    &selection,
                    #[cfg(feature = "plugin-processor")]
                    deployment.as_deref(),
                ),
            )?;
            let installed = Installed {
                spec: item,
                package,
                effective,
                #[cfg(feature = "plugin-processor")]
                deployment,
                #[cfg(feature = "native-plugins")]
                image,
            };
            ensure!(
                installations.insert(identity, installed).is_none(),
                "duplicate installation"
            );
            self.catalog.installations.push(json!({
                "id":item.id,"workspace":item.workspace,"namespace":item.namespace,
                "plugin":item.plugin,"artifact":item.artifact,"grants":item.grants,
                "service_ref":item.service_ref,"native":item.native,"selection":selection,
                "config_fields":item.config.as_object().map(|obj|obj.keys().collect::<Vec<_>>())
            }));
        }
        for binding in &spec.bindings {
            identifier(&binding.id)?;
            ordering::validate(binding)
                .with_context(|| format!("plugin binding {}", binding.id))
                .context("binding_order_invalid")?;
            if binding.builtin.is_some() {
                #[cfg(not(feature = "plugin-processor"))]
                anyhow::bail!("builtin rate requires plugin-processor");
                #[cfg(feature = "plugin-processor")]
                {
                    check_owner(ownership, &binding.workspace)?;
                    let bound = if binding.phase == "operation_claim" {
                        self.claims
                            .builtin(binding, _cfg, &self.catalog, ownership)?
                    } else if binding.phase == "seal_response" {
                        self.seals
                            .builtin(binding, _cfg, &self.catalog, ownership)?
                    } else if binding.phase == "authorize_subrequest" {
                        self.subrequests
                            .builtin(binding, _cfg, &self.catalog, ownership)?
                    } else if binding.phase == "usage_settle" {
                        self.settlements
                            .builtin(binding, &self.catalog, ownership)?
                    } else if binding.phase == "session_revalidate" {
                        self.sessions.builtin(binding, &self.catalog, ownership)?
                    } else if binding.phase == "route_pre_auth" {
                        self.pre_auth
                            .builtin(binding, _cfg, &self.catalog, ownership)?
                    } else if binding.phase == "dependency_admit" {
                        self.dependencies
                            .builtin(binding, &self.catalog, ownership)?
                    } else if binding.phase == "body_work_admit" {
                        self.body_work.builtin(binding, &self.catalog, ownership)?
                    } else if binding.phase == "tunnel_stream_admit" {
                        #[cfg(feature = "http3")]
                        {
                            self.tunnels.builtin(binding, &self.catalog, ownership)?
                        }
                        #[cfg(not(feature = "http3"))]
                        anyhow::bail!("tunnel admission requires http3");
                    } else if binding.phase == "fanout_admit" {
                        #[cfg(feature = "grpc-edge")]
                        {
                            self.fanout
                                .builtin(binding, _cfg, &self.catalog, ownership)?
                        }
                        #[cfg(not(feature = "grpc-edge"))]
                        anyhow::bail!("fanout admission requires grpc-edge");
                    } else if binding.phase == "protocol_operation_admit" {
                        #[cfg(feature = "mqtt-governance")]
                        {
                            self.protocol_operations
                                .builtin(binding, &self.catalog, ownership)?
                        }
                        #[cfg(not(feature = "mqtt-governance"))]
                        anyhow::bail!("protocol operation admission requires mqtt-governance");
                    } else if binding.phase == "pressure_policy" {
                        self.pressure.builtin(binding, &self.catalog, ownership)?
                    } else if binding.phase == "cache_miss_admit" {
                        self.cache_misses
                            .builtin(binding, &self.catalog, ownership)?
                    } else if binding.phase == "delivery_grant" {
                        self.delivery.builtin(binding, &self.catalog, ownership)?
                    } else {
                        self.rates.builtin(
                            binding,
                            _cfg,
                            &self.catalog,
                            ownership,
                            spec.diagnostics.warn_on_err,
                        )?
                    };
                    self.catalog.accesses.insert(
                        (binding.workspace.clone(), bound.grant.id.clone()),
                        bound.access.clone(),
                    );
                    self.catalog.bindings.push(json!({"id":binding.id,"workspace":binding.workspace,"grant":bound.grant.id,
                        "builtin":binding.builtin,"phase":binding.phase,"entry":binding.entry,"methods":bound.methods,
                        "order":binding.order,"failure_mode":binding.failure_mode,"timeout_ms":binding.timeout_ms,
                        "config_fields":bound.config.as_object().map(|o|o.keys().collect::<Vec<_>>()),"warn_on_err":bound.warn_on_err,
                        "revoked":bound.blocked()}));
                    ensure!(
                        self.bindings
                            .insert(
                                (binding.workspace.clone(), binding.id.clone()),
                                Arc::new(bound)
                            )
                            .is_none(),
                        "duplicate binding id"
                    );
                    continue;
                }
            }
            let installed = installations
                .get(&(binding.workspace.clone(), binding.installation.clone()))
                .context("missing installation in binding workspace")?;
            ensure!(
                installed.spec.grants.contains(&binding.grant),
                "binding does not select an installation grant"
            );
            let key = (binding.workspace.clone(), binding.grant.clone());
            let grant = self.grants.get(&key).context("missing binding grant")?;
            let bound = bind(
                installed,
                grant,
                binding,
                self.revoked.contains(&key),
                &self.catalog.accesses[&key],
                spec.diagnostics.warn_on_err,
            )
            .with_context(|| format!("invalid plugin binding {}", binding.id))?;
            self.catalog.bindings.push(json!({
                "id":binding.id,"workspace":binding.workspace,"installation":binding.installation,
                "grant":binding.grant,"phase":binding.phase,"entry":binding.entry,
                "methods":bound.methods,"order":binding.order,"when":binding.when,
                "before":binding.before,"after":binding.after,
                "failure_mode":binding.failure_mode,"timeout_ms":binding.timeout_ms,
                "config_fields":binding.config.as_object().map(|obj|obj.keys().collect::<Vec<_>>()),
                "config_paths":grant.overridable_paths.iter().filter(|path|binding.config.pointer(path).is_some()).collect::<Vec<_>>(),
                "inputs":binding.inputs,"warn_on_err":bound.warn_on_err,"revoked":bound.revoked
            }));
            ensure!(
                self.bindings
                    .insert(
                        (binding.workspace.clone(), binding.id.clone()),
                        Arc::new(bound)
                    )
                    .is_none(),
                "duplicate binding id"
            );
        }
        Ok(())
    }

    /// 业务作用：对每个实际路由重新解析启用范围，包括门户生成的路由和未启用的引用。
    ///
    /// 参数说明:
    /// - `proxy`：候选固定的路由入口。
    /// - `routes`：该入口已经物化的全部路由。
    /// - `ownership`：同一代已构建的对象归属。
    /// - `limits`：当前监听入口的路径检查预算。
    /// - `upstreams`：同一代可执行的回源及重试配置。
    ///
    /// 返回：原地写入计划，有预批方案时保留待正式选择的完整分支；无引用且无保护要求时不挂载运行时。
    fn routes(
        &mut self,
        proxy: &str,
        routes: &mut [RouteCfg],
        ownership: &OwnershipCatalog,
        limits: PathLimits,
        upstreams: &crate::config::model::UpstreamsCfg,
    ) -> Result<()> {
        #[cfg(feature = "plugin-processor")]
        super::processor::check_resources(proxy, routes, self.requirements.values().copied())?;
        for route in routes {
            route.unified_plugins = true;
            ensure!(
                route.variant_plan.is_none()
                    || (cfg!(feature = "lua-scripts") && route.plugins.is_some()),
                "route variant plan requires explicit plugin references and lua-scripts"
            );
            ensure!(
                route.unrecognized.is_empty(),
                "unknown fields on route {}: {:?}",
                route.id,
                route.unrecognized.keys()
            );
            // 再次检查派生路由，来源生成器不得借内部结构继续走旧回调。
            ensure!(
                route.wasm_plugins.is_empty()
                    && route.script_plugins.is_empty()
                    && route.external_plugins.is_empty()
                    && route.ext_proc.is_none()
                    && route.ws_frame.as_ref().is_none_or(
                        |ws| ws.client_plugins.is_empty() && ws.server_plugins.is_empty()
                    ),
                "incompatible generated plugin path"
            );
            let required = self
                .requirements
                .remove(&(proxy.to_owned(), route.id.clone()));
            let Some(references) = &route.plugins else {
                ensure!(
                    required.is_none(),
                    "required plugins missing on route {}",
                    route.id
                );
                // 未挂载插件的路由只登记受限查询所需的坐标和摘要，不向数据面增加执行计划。
                if self.catalog.unbound.len() < 4096 {
                    if let Ok(workspace) = owner(ownership, proxy, &route.id) {
                        let key = (workspace.to_owned(), proxy.to_owned(), route.id.clone());
                        let digest = digest(&serde_json::to_vec(&(
                            "unbound",
                            &key,
                            &route.uri,
                            &route.predicates,
                        ))?);
                        self.catalog.unbound.insert(key, digest);
                    }
                }
                continue;
            };
            let workspace = owner(ownership, proxy, &route.id)?;
            let fixed = || {
                plan(
                    &self.bindings,
                    self.catalog.generation.clone(),
                    workspace,
                    proxy,
                    route,
                    references,
                    required,
                )
                .with_context(|| format!("route {proxy}/{} plugin plan", route.id))
            };
            #[cfg(feature = "lua-scripts")]
            let (mut plan, variant) = match &route.variant_plan {
                Some(source) => self
                    .compile_variants(
                        workspace, proxy, route, references, required, limits, source,
                    )
                    .map(|(plan, draft)| (plan, Some(draft)))?,
                None => (fixed()?, None),
            };
            #[cfg(not(feature = "lua-scripts"))]
            let mut plan = fixed()?;
            plan.path_limits = limits;
            #[cfg(feature = "plugin-processor")]
            self.rates
                .link(workspace, proxy, route, ownership, required, &mut plan)?;
            #[cfg(feature = "plugin-processor")]
            self.claims.link(route, required, &mut plan)?;
            #[cfg(feature = "plugin-processor")]
            self.seals.link(route, required, &mut plan)?;
            #[cfg(feature = "plugin-processor")]
            self.subrequests.link(route, required, &mut plan)?;
            #[cfg(feature = "plugin-processor")]
            self.settlements.link(route, required, &mut plan)?;
            #[cfg(feature = "plugin-processor")]
            self.sessions.link(route, required, &mut plan)?;
            #[cfg(feature = "plugin-processor")]
            self.pre_auth.link(route, required, &mut plan)?;
            #[cfg(feature = "plugin-processor")]
            self.dependencies.link(route, required, &mut plan)?;
            #[cfg(feature = "plugin-processor")]
            self.body_work.link(route, required, &mut plan)?;
            #[cfg(all(feature = "plugin-processor", feature = "http3"))]
            self.tunnels.link(route, required, &mut plan)?;
            #[cfg(all(feature = "plugin-processor", feature = "grpc-edge"))]
            self.fanout.link(route, required, &mut plan)?;
            #[cfg(feature = "plugin-processor")]
            self.delivery.link(route, required, &mut plan)?;
            #[cfg(feature = "plugin-processor")]
            self.cache_misses.link(route, required, &mut plan)?;
            #[cfg(feature = "plugin-processor")]
            self.pressure.link(route, required, &mut plan)?;
            if plan.decides_retry() {
                let service = route
                    .uri
                    .strip_prefix("lb://")
                    .and_then(|name| upstreams.services.get(name))
                    .context("retry service missing")?;
                let policy = crate::upstream::NextUpstreamPolicy::parse(
                    service.next_upstream.as_deref(),
                    service.next_upstream_tries,
                    service.next_upstream_backoff_ms,
                )?;
                ensure!(
                    service.instances.len() >= 2
                        && policy.has_trigger()
                        && policy.max_attempts() > 1,
                    "retry_decide requires a retryable service with two or more nodes"
                );
                // 选择范围、重试触发条件和预算任一变化都需要重新核对试跑与审批证据。
                plan.digest = digest(&serde_json::to_vec(&(
                    "retry.v1",
                    &plan.digest,
                    &service.next_upstream,
                    policy.tries,
                    policy.backoff_ms,
                    service.retry_budget.as_ref().map(|b| {
                        (
                            b.enabled,
                            b.budget_percent,
                            b.min_retry_concurrency,
                            b.min_retries_per_window,
                            b.window_ms,
                        )
                    }),
                    service
                        .instances
                        .iter()
                        .map(|n| (&n.uri, n.healthy, n.down, n.backup, n.weight))
                        .collect::<Vec<_>>(),
                ))?);
                plan.retry = Some(Box::new(policy));
            }
            freeze_route_plan(&mut plan, route, proxy, limits)?;
            #[cfg(all(feature = "lua-scripts", feature = "plugin-processor"))]
            if variant.is_some() {
                // 受管动作持有计划内的槽位位置，不能借助静态替代分支移交给另一套位置。
                ensure!(
                    !variants::uses_managed_actions(&plan),
                    "route variants cannot relocate managed actions"
                );
            }
            let plan = Arc::new(plan);
            ensure!(
                self.catalog.routes.len() < 4096,
                "plugin route limit exceeded"
            );
            // 同名路由扩大匹配范围会改变获准流量，须与该路由的引用开关和制品锁一同复核。
            #[cfg(feature = "lua-scripts")]
            let (approval, summary) = match variant {
                Some(draft) => {
                    let (approval, summary, draft) =
                        draft.seal(plan.clone(), self.catalog.routes.len())?;
                    ensure!(
                        self.route_variants
                            .insert((proxy.to_owned(), route.id.clone()), draft)
                            .is_none(),
                        "duplicate route variant coordinate"
                    );
                    (approval, Some(summary))
                }
                None => (plan.digest.clone(), None),
            };
            #[cfg(not(feature = "lua-scripts"))]
            let approval = &plan.digest;
            self.catalog.inventory.record(
                super::Kind::Route,
                workspace,
                proxy,
                &route.id,
                &(&route.predicates, &approval),
            )?;
            self.catalog.routes.push(RouteRecord {
                proxy: proxy.to_owned(),
                route: route.id.clone(),
                workspace: workspace.to_owned(),
                principal_traffic: route
                    .traffic_limit
                    .as_ref()
                    .is_some_and(|traffic| traffic.key == "principal"),
                plan: plan.clone(),
                #[cfg(feature = "lua-scripts")]
                variants: summary,
            });
            route.plugin_plan = Some(plan);
        }
        Ok(())
    }

    /// 业务作用：按已启用的唯一绑定核算本地进程总量，只有取得准备资格的计划才建立受限进程。
    ///
    /// 参数说明:
    /// - `start`：本代是否取得执行资格，静态审阅只检查材料与容量。
    ///
    /// 返回：容量或材料不满足时拒绝，正式准备还要求全部工作进程就绪。
    #[cfg(any(feature = "lua-scripts", all(unix, feature = "wasm-plugins")))]
    fn prepare_workers(&mut self, start: bool) -> Result<()> {
        // 目录入口也占用独立的首进程，须纳入同一代的 128 个进程上限。
        #[cfg(feature = "lua-scripts")]
        let mut capacity: usize = self
            .catalog
            .catalogs
            .values()
            .map(super::candidate::Release::capacity)
            .sum();
        #[cfg(not(feature = "lua-scripts"))]
        let mut capacity = 0;
        let mut seen = BTreeSet::new();
        // 先在完整授权的候选上运行控制面，再准备业务执行器。纯预览不会创建进程。
        #[cfg(feature = "lua-scripts")]
        if start {
            self.catalog.evaluate_catalogs(&self.packages)?;
        }
        for route in &self.catalog.routes {
            for step in &route.plan.steps {
                if matches!(
                    step.binding.binding.phase.as_str(),
                    "discover" | "validate_config"
                ) {
                    continue;
                }
                let bound = &step.binding;
                // 声明了准备检查的候选必须完成正式检查，撤权时不能将它视为已经就绪。
                ensure!(
                    !start || bound.binding.phase != "prepare" || !bound.blocked(),
                    "plugin preparation grant unavailable"
                );
                if bound.blocked() || !seen.insert((&bound.binding.workspace, &bound.binding.id)) {
                    continue;
                }
                #[cfg(feature = "plugin-processor")]
                if bound.decision.is_some()
                    || bound.remote_headers.is_some()
                    || bound.rate.is_some()
                    || bound.binding.builtin.is_some()
                {
                    continue;
                }
                let package = self
                    .packages
                    .get(&bound.artifact)
                    .context("local plugin artifact unavailable")?;
                let Some(source) =
                    super::worker::Source::from_package(package, &bound.binding.entry)?
                else {
                    continue;
                };
                capacity += bound.grant.limits.max_in_flight;
                ensure!(capacity <= 128, "local plugin process capacity exceeded");
                // 正式池与隔离试跑都锁定签名制品和入口，不能借用同包另一个入口的字节。
                self.catalog
                    .trial_sources
                    .entry(bound.worker_key())
                    .or_insert_with(|| source.clone());
                if !start {
                    continue;
                }
                // 在创建进程前取得本授权的准备许可，撤权可唤醒并终止尚未交付的进程。
                let opening = bound.access.preparing()?;
                let pool = super::worker::prepare_source(bound, &source)?;
                opening.validate()?;
                self.catalog
                    .generation
                    .register(bound, super::lifecycle::Executor::Worker(pool))?;
            }
        }
        Ok(())
    }
}

/// 业务作用：在未启用工作区目录时只允许本机平台域，不能以任意字符串伪造一个租户。
///
/// 参数说明:
/// - `catalog`：当前网关归属目录。
/// - `workspace`：安装方声明的工作区。
///
/// 返回：平台域或已登记的工作区有效，未知身份直接拒绝。
pub(super) fn check_owner(catalog: &OwnershipCatalog, workspace: &str) -> Result<()> {
    ensure!(
        workspace == PLATFORM || catalog.binding(workspace).is_some(),
        "unknown plugin workspace"
    );
    Ok(())
}

/// 业务作用：按真实代理与路由解析执行归属，不采用入口声明自行指定的身份。
///
/// 参数说明:
/// - `catalog`：已冻结的所有权目录。
/// - `proxy`：路由所属代理。
/// - `route`：固定路由名。
///
/// 返回：权威工作区名；开启归属管理后找不到路由即拒绝。
pub(super) fn owner<'a>(
    catalog: &'a OwnershipCatalog,
    proxy: &str,
    route: &str,
) -> Result<&'a str> {
    if !catalog.enabled() {
        return Ok(PLATFORM);
    }
    Ok(&catalog
        .route_owner(proxy, route)
        .context("unknown plugin route owner")?
        .workspace)
}

/// 业务作用：按入口检查单份批准，拒绝为了满足包要求而从多个 Grant 拼凑权限。
///
/// 参数说明:
/// - `grant`：安装方授予的字段、方法、路由和资源上限。
/// - `package`：对应摘要的不可变包。
/// - `entry`：包内唯一入口。
///
/// 返回：授权完整覆盖声明且不含未知字段或无界预算时成功。
fn check_grant(grant: &Grant, package: &Package, entry: &Hook) -> Result<()> {
    ensure!(
        grant
            .max_offline_seconds
            .is_none_or(|seconds| (3..=60).contains(&seconds)),
        "invalid plugin grant offline window"
    );
    // 截止时刻须能在管理界面和执行节点间无损往返。过去的有效时刻保留为已失效声明。
    ensure!(
        grant
            .expires_at_ms
            .is_none_or(|end| (1..=253_402_300_799_999).contains(&end)),
        "invalid plugin grant deadline"
    );
    identifier(&grant.scope.proxy)?;
    if matches!(entry.phase.as_str(), "connection_open" | "connection_close") {
        ensure!(
            grant
                .scope
                .methods
                .iter()
                .all(|method| (method == "QUIC") == (entry.protocols == ["quic"])),
            "connection transport outside manifest"
        );
    }
    unique(&grant.scope.routes, 1024)?;
    ensure!(!grant.scope.routes.is_empty(), "empty grant scope");
    for route in &grant.scope.routes {
        identifier(route)?;
    }
    methods(&grant.scope.methods)?;
    let native = matches!(package.manifest.runtime, Runtime::Native { .. });
    ensure!(native == grant.native.is_some(), "native grant mismatch");
    ensure!(
        grant.max_retry_delay_ms.is_some() == (entry.phase == "retry_decide")
            && grant.max_retry_delay_ms.is_none_or(|ms| ms <= 60000),
        "retry decision requires an explicit delay limit"
    );
    let selects_source = entry
        .requires
        .iter()
        .any(|item| item == "upstream.source.select");
    ensure!(
        if selects_source {
            matches!(package.manifest.runtime, Runtime::Lua { .. })
                && grant.registry_source.is_none()
                && (1..=16).contains(&grant.registry_sources.len())
        } else {
            grant.registry_sources.is_empty()
        },
        "source selection requires its own bounded Lua approval"
    );
    let mut aliases = BTreeSet::new();
    let mut targets = BTreeSet::new();
    for source in grant.registry_source.iter().chain(&grant.registry_sources) {
        // 来源列表只能交给明确声明选址且绑定到唯一业务服务的入口。
        ensure!(
            entry.phase == "select_upstream"
                && grant.services.len() == 1
                && aliases.insert(source.resolved_alias())
                && targets.insert((&source.qualifier, &source.service)),
            "registry source approval requires distinct bindings for one service"
        );
        for name in [source.resolved_alias(), &source.qualifier, &source.service] {
            ensure!(
                (1..=128).contains(&name.len())
                    && name
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || b"-_.".contains(&byte)),
                "invalid registry source approval"
            );
        }
    }
    let mut required = entry.requires.clone();
    if let Some(approval) = &grant.native {
        // 启动权限只交给监督器，业务入口不能自行申请或转交执行宿主命令的资格。
        ensure!(
            cfg!(feature = "native-plugins")
                && approval.isolation_profile == "native-local-v1"
                && (1..=16).contains(&approval.max_workers)
                && !entry.requires.iter().any(|name| name == "native.execute"),
            "unsupported native execution grant"
        );
        required.push("native.execute".to_owned());
    }
    for (requested, approved) in [
        (&required, &grant.capabilities),
        (&entry.reads.headers, &grant.read_headers),
        (&entry.writes.headers, &grant.write_headers),
        (&entry.reads.trailers, &grant.read_trailers),
        (&entry.writes.trailers, &grant.write_trailers),
    ] {
        unique(approved, 32)?;
        ensure!(
            requested.iter().all(|key| approved.contains(key))
                && approved.iter().all(|key| requested.contains(key)),
            "capability or header grant mismatch"
        );
    }
    for (slots, allowed) in [
        (&entry.inputs, &grant.inputs),
        (&entry.outputs, &grant.outputs),
    ] {
        unique(allowed, 16)?;
        ensure!(
            slots.keys().all(|key| allowed.contains(key)) && allowed.len() == slots.len(),
            "property slots not granted"
        );
    }
    if let Some(projection) = &entry.reads.config {
        projection.covered_by(grant.config_read.as_ref())?;
    }
    if let Some(limit) = &grant.config_read {
        schema::check_projection(&package.schema, limit)?;
        ensure!(
            entry.reads.config.is_some(),
            "unused configuration read grant"
        );
    }
    schema::non_overlapping(&grant.overridable_paths)?;
    ensure!(
        grant
            .overridable_paths
            .iter()
            .all(|p| package.manifest.overridable_paths.contains(p)),
        "unsupported binding override"
    );
    let remote = matches!(
        package.manifest.runtime,
        Runtime::Grpc { .. } | Runtime::Http { .. }
    );
    let limits = &grant.limits;
    ensure!(
        (1..=5000).contains(&limits.timeout_ms)
            && (1..=if remote {
                256
            } else {
                16
            })
                .contains(&limits.max_in_flight)
            && (64..=128 * 1024).contains(&limits.max_input_bytes)
            && (2..=128 * 1024).contains(&limits.max_output_bytes)
            && limits
                .max_memory_bytes
                .is_none_or(|n| (256 * 1024..=16 * 1024 * 1024).contains(&n))
            && limits
                .max_instructions
                .is_none_or(|n| (100..=10_000_000).contains(&n)),
        "unsupported plugin budget"
    );
    let export = entry.phase == "request_headers" && entry.reads.principal.is_some();
    ensure!(
        grant.principal_lookup.is_none()
            || (entry.phase == "authorize"
                && (matches!(&package.manifest.runtime, Runtime::Grpc { .. })
                    || package.manifest.runtime.https_decision())),
        "managed lookup consumer requires a remote authorization entry"
    );
    ensure!(
        export == grant.principal_output.is_some(),
        "principal output grant mismatch"
    );
    if let Some(output) = &grant.principal_output {
        ensure!(
            cfg!(all(feature = "lua-scripts", feature = "plugin-processor"))
                && !remote
                && !native
                && entry.reads.principal == grant.principal_read,
            "principal export requires an exact local projection and authentication support"
        );
        for name in [
            &output.service,
            &output.issuer,
            &output.kind,
            &output.audience,
        ] {
            identifier(name)?;
        }
    }
    ensure!(
        grant.rate.is_some() == entry.rate.is_some()
            && grant.prepare.as_ref().is_some_and(|p| p.allow_rate_check) == entry.rate.is_some(),
        "rate check and provider authority must be explicit"
    );
    if entry.rate.is_some() {
        #[cfg(feature = "plugin-processor")]
        super::processor::rate::validate_grant(grant)?;
        #[cfg(not(feature = "plugin-processor"))]
        anyhow::bail!("rate policy requires plugin-processor");
    } else if (remote && !package.manifest.runtime.remote_headers()) || native {
        #[cfg(feature = "plugin-processor")]
        super::processor::check_grant(grant, package, entry)?;
        #[cfg(not(feature = "plugin-processor"))]
        anyhow::bail!("decision grant requires plugin-processor");
    } else {
        unique(&grant.target_fields, 4)?;
        ensure!(
            grant.target_fields.len() == entry.reads.target.len()
                && entry
                    .reads
                    .target
                    .iter()
                    .all(|field| grant.target_fields.contains(field)),
            "route match target fields not granted"
        );
        ensure!(
            (if remote {
                unique(&grant.services, 16)?;
                for service in &grant.services {
                    identifier(service)?;
                }
                !grant.services.is_empty()
                    && grant.prepare.as_ref().is_some_and(|p| p.allow_describe)
                    && limits.max_memory_bytes.is_none()
                    && limits.max_instructions.is_none()
                    && limits.max_output_bytes >= 64
            } else {
                grant.prepare.is_none()
                    && if matches!(entry.phase.as_str(), "select_upstream" | "retry_decide") {
                        grant.services.len() == 1
                    } else {
                        grant.services.is_empty()
                    }
            }) && grant.audiences.is_empty()
                && grant.principal.is_none()
                && grant.admission.is_none()
                && grant.signing_templates.is_empty()
                && grant.principal_read.is_some() == export,
            "unexpected processor grant on header entry"
        );
        Contract::compile(&package.manifest, entry, &grant.log_templates)?;
    }
    Ok(())
}

/// 业务作用：校验显式的 HTTP 方法集合，不进行大小写修正或空集放宽。
///
/// 参数说明:
/// - `raw`：授权或绑定声明的方法列表。
///
/// 返回：合法、唯一的大写方法集合有效，否则拒绝。
fn methods(raw: &[String]) -> Result<()> {
    unique(raw, 32)?;
    ensure!(
        !raw.is_empty()
            && raw.iter().all(|name| name.len() <= 32
                && name == &name.to_ascii_uppercase()
                && http::Method::from_bytes(name.as_bytes()).is_ok()),
        "invalid HTTP method set"
    );
    Ok(())
}

/// 业务作用：将单入口绑定的有效参数、只读投影和执行条件一次性冻结。
///
/// 参数说明:
/// - `installed`：已选精确版本和安装参数。
/// - `grant`：当前入口唯一批准。
/// - `binding`：本次执行的声明。
/// - `revoked`：是否已被工作区撤销。
/// - `access`：独立的时限与应急阻断许可。
/// - `warn`：宿主默认的低敏故障日志策略。
///
/// 返回：可被显式引用的入口；绑定不得放宽方法、参数、字段和期限。
fn bind(
    installed: &Installed<'_>,
    grant: &Arc<Grant>,
    binding: &Binding,
    revoked: bool,
    access: &Arc<super::revocation::Access>,
    warn: bool,
) -> Result<Bound> {
    ensure!(
        binding.phase == grant.phase && binding.entry == grant.entry,
        "binding entry does not match grant"
    );
    let manifest = &installed.package.manifest;
    let entry = manifest
        .hooks
        .iter()
        .find(|e| e.entry == binding.entry)
        .context("unknown entry")?;
    ensure!(
        binding.timeout_ms > 0 && binding.timeout_ms <= grant.limits.timeout_ms,
        "binding exceeds grant timeout"
    );
    let selected = if binding.methods.is_empty() {
        &grant.scope.methods
    } else {
        methods(&binding.methods)?;
        ensure!(
            binding
                .methods
                .iter()
                .all(|name| grant.scope.methods.contains(name)),
            "method outside grant"
        );
        &binding.methods
    };
    ensure!(
        !matches!(
            binding.phase.as_str(),
            "prepare"
                | "route_matched"
                | "request_body"
                | "response_body"
                | "request_body_stream"
                | "response_body_stream"
                | "handle"
                | "select_upstream"
                | "retry_decide"
                | "rate_limit"
                | "discover"
                | "validate_config"
                | "ingress"
                | "before_route"
                | "select_route"
                | "tls_client_hello"
                | "tls_established"
                | "connection_open"
                | "stream_preread"
                | "stream_route"
                | "udp_session_open"
                | "udp_datagram"
                | "edge_subscribe"
                | "edge_publish"
                | "edge_push"
                | "sse_event"
                | "ws_upgrade"
                | "ws_message_in"
                | "ws_message_out"
                | "grpc_start"
                | "grpc_message_in"
                | "grpc_message_out"
                | "cache_lookup"
                | "cache_store"
                | "request_trailers"
                | "response_trailers"
        ) || binding.failure_mode == FailureMode::Closed,
        "preparation, route match and entity hooks cannot fail open"
    );
    ensure!(
        !matches!(
            binding.phase.as_str(),
            "activate"
                | "drain"
                | "dispose"
                | "complete"
                | "attempt_result"
                | "on_error"
                | "grpc_end"
                | "stream_end"
                | "connection_close"
                | "stream_close"
                | "udp_session_close"
                | "ws_close"
        ) || binding.failure_mode == FailureMode::Open,
        "observer and error hooks must not gate delivery"
    );
    let when = binding
        .when
        .as_ref()
        .map(|raw| Condition::compile(&binding.phase, raw))
        .transpose()?;
    let schema = &installed.package.schema;
    schema::validate(schema, &binding.config, true)?;
    let effective = schema::override_fields(
        &installed.effective,
        &binding.config,
        &grant.overridable_paths,
    )?;
    schema::validate(schema, &effective, false)?;
    // 先验证完整参数，再冻结本入口的视图。没有读权的入口不得收到其他入口的配置。
    let config = match &entry.reads.config {
        Some(read) => read.project(&effective)?,
        None => empty_object(),
    };
    ensure!(
        serde_json::to_vec(&config)?.len() <= grant.limits.max_input_bytes,
        "configuration exceeds input budget"
    );
    #[cfg(feature = "plugin-processor")]
    let remote_headers = if manifest.runtime.remote_headers() {
        Some(super::processor::Headers::new(
            installed
                .deployment
                .clone()
                .context("header deployment missing")?,
            manifest,
            entry,
            grant,
            &config,
        )?)
    } else {
        None
    };
    #[cfg(feature = "plugin-processor")]
    let rate = entry
        .rate
        .as_ref()
        .map(|rate| super::processor::rate::Binding::new(installed.deployment.clone(), rate))
        .transpose()?;
    #[cfg(feature = "plugin-processor")]
    let provider = match &manifest.runtime {
        Runtime::Grpc {
            ..
        }
        | Runtime::Http {
            ..
        } if remote_headers.is_none() && rate.is_none() => {
            Some(super::processor::Provider::Remote(
                installed
                    .deployment
                    .clone()
                    .context("processor deployment missing")?,
            ))
        }
        #[cfg(feature = "native-plugins")]
        Runtime::Native {
            release,
            ..
        } => Some(super::processor::Provider::Native(
            super::processor::native::Program::new(
                installed
                    .image
                    .clone()
                    .context("native selection missing")?,
                installed
                    .spec
                    .native
                    .as_ref()
                    .context("native installation missing")?,
                grant,
                release,
            )?,
        )),
        _ => None,
    };
    #[cfg(feature = "plugin-processor")]
    let decision = provider
        .map(|provider| {
            super::processor::Decision::new(provider, grant, manifest, entry, binding, &config)
        })
        .transpose()?;
    let header_contract = || Contract::compile(manifest, entry, &grant.log_templates);
    #[cfg(feature = "plugin-processor")]
    let contract = if decision.is_some() || rate.is_some() {
        super::processor::diagnostic_contract(manifest, entry, grant)?
    } else {
        header_contract()?
    };
    #[cfg(not(feature = "plugin-processor"))]
    let contract = header_contract()?;
    ensure!(
        binding.inputs.keys().eq(entry.inputs.keys()),
        "binding must connect all declared inputs"
    );
    for input in binding.inputs.values() {
        identifier(&input.installation)?;
        identifier(&input.entry)?;
        identifier(&input.output)?;
        if let Some(binding) = &input.binding {
            identifier(binding)?;
        }
    }
    let warn_on_err = binding
        .warn_on_err
        .or(installed.spec.warn_on_err)
        .unwrap_or(warn);
    let mut canonical = binding.clone();
    canonical.before.sort_unstable();
    canonical.after.sort_unstable();
    let mut normalized = serde_json::to_value(canonical)?;
    normalized["when"] = serde_json::to_value(&when)?;
    let identity = digest(&serde_json::to_vec(&(
        installed.spec,
        grant,
        normalized,
        revoked,
        warn_on_err,
        #[cfg(feature = "plugin-processor")]
        installed.deployment.as_deref(),
        #[cfg(feature = "native-plugins")]
        installed
            .image
            .as_ref()
            .map(super::processor::native::selection),
    ))?);
    Ok(Bound {
        binding: binding.clone(),
        grant: grant.clone(),
        access: access.clone(),
        slot: std::sync::OnceLock::new(),
        plugin: installed.spec.plugin.clone(),
        artifact: installed.spec.artifact.clone(),
        methods: selected.iter().cloned().collect(),
        when,
        config,
        contract,
        #[cfg(feature = "plugin-processor")]
        decision,
        #[cfg(feature = "plugin-processor")]
        remote_headers,
        #[cfg(feature = "plugin-processor")]
        rate,
        #[cfg(feature = "plugin-processor")]
        claim: false,
        #[cfg(feature = "plugin-processor")]
        response_seal: false,
        input_contracts: entry.inputs.clone(),
        output_contracts: entry.outputs.clone(),
        warn_on_err,
        revoked,
        identity,
    })
}

/// 业务作用：冻结普通路由或单个候选方案的路径预算、输入图和配置身份，便于审批精确复验。
/// 参数说明：
/// - `plan`：已按实际启用引用装配的计划。
/// - `route`：所有方案共同使用的业务路由。
/// - `proxy`：实际监听入口的配置标识。
/// - `limits`：同代代理的地址和路径限制。
///
/// 返回：路径范围可执行时更新计划摘要，否则拒绝候选。
fn freeze_route_plan(
    plan: &mut Plan,
    route: &RouteCfg,
    proxy: &str,
    limits: PathLimits,
) -> Result<()> {
    plan.path_limits = limits;
    for step in &plan.steps {
        if let Some(Condition::Path {
            literal,
            ..
        }) = &step.binding.when
        {
            limits.check(literal).with_context(|| {
                format!(
                    "route {proxy}/{} binding {}",
                    route.id, step.binding.binding.id
                )
            })?;
        }
    }
    plan.digest = digest(&serde_json::to_vec(&(
        "headers.v2",
        "normalize_path.v1",
        limits,
        &plan.digest,
        &route.predicates,
        &plan.references,
        plan.steps
            .iter()
            .map(|s| {
                (
                    &s.binding.binding.id,
                    &s.binding.methods,
                    &s.binding.when,
                    &s.inputs,
                    &s.binding.config,
                    &s.binding.contract.write_headers,
                )
            })
            .collect::<Vec<_>>(),
    ))?);
    Ok(())
}

/// 业务作用：将路由的显式引用解析成单一入口集合，按照阶段、数据与显式依赖、业务顺序和稳定 ID 排列。
///
/// 参数说明:
/// - `bindings`：已验证的工作区绑定索引。
/// - `generation`：发布后签发请求租约的同代注册表。
/// - `workspace`：命中路由所属工作区。
/// - `proxy`：本路由唯一入口。
/// - `route`：实际路由和静态方法覆盖。
/// - `references`：路由原文的阶段引用，保留关闭关系。
/// - `requirement`：即使移除引用也必须满足的保护要求。
///
/// 返回：可直接执行的有序入口；歧义、循环、越权或保护不完整均阻断整条路由。
fn plan(
    bindings: &Index<Arc<Bound>>,
    generation: Arc<super::lifecycle::Generation>,
    workspace: &str,
    proxy: &str,
    route: &RouteCfg,
    references: &References,
    requirement: Option<&RouteRequirement>,
) -> Result<Plan> {
    let mut used = BTreeSet::new();
    let mut active = BTreeMap::new();
    let mut records = Vec::new();
    let mut identities = Vec::new();
    for (phase, selections) in references {
        super::stages::require_route(phase)?;
        for selection in selections {
            ensure!(
                used.insert(&selection.binding) && used.len() <= MAX_REFERENCES,
                "duplicate or excessive binding references"
            );
            let bound = bindings
                .get(&(workspace.to_owned(), selection.binding.clone()))
                .context("binding not found in route workspace")?;
            // 停用引用仍要锁定身份和归属，否则重新启用时可能悄然指向另一项安装。
            ensure!(
                bound.binding.phase == *phase
                    && bound.grant.scope.proxy == proxy
                    && bound.grant.scope.routes.contains(&route.id),
                "binding outside approved route or phase"
            );
            records.push(
                json!({"binding":selection.binding,"enabled":selection.enabled,"phase":phase}),
            );
            identities.push((&bound.identity, selection.enabled));
            if selection.enabled {
                active.insert(selection.binding.clone(), bound.clone());
            }
        }
    }
    if references.contains_key("select_route") {
        ensure!(
            route.layer.as_ref().is_some_and(|l| l.branch)
                && references.len() == 1
                && requirement.is_none()
                && active.values().filter(|e| e.contract.event_choice).count() <= 1,
            "child selector requires an exclusive branch binding"
        );
    }
    let required: BTreeSet<_> = requirement
        .into_iter()
        .flat_map(|r| r.required_bindings.iter().cloned())
        .collect();
    #[cfg(feature = "plugin-processor")]
    let protection = super::processor::Protection::compile(proxy, route, requirement, &active)?;
    let before_attempt = active
        .values()
        .any(|entry| entry.binding.phase == "before_attempt");
    #[cfg(feature = "plugin-processor")]
    ensure!(
        !before_attempt || protection.is_some(),
        "before_attempt requires a protected HTTP route"
    );
    let attempt_result = active
        .values()
        .any(|entry| entry.binding.phase == "attempt_result");
    #[cfg(feature = "plugin-processor")]
    // 结果仅从受保护协议提交门导出，未经过该门的连接不能推断业务交付状态。
    ensure!(
        !attempt_result || protection.is_some(),
        "attempt_result requires a protected HTTP route"
    );
    let error_mappers = active
        .values()
        .filter(|entry| entry.binding.phase == "on_error")
        .count();
    // 单一错误响应只能由本路由的一种合同决定。
    ensure!(
        error_mappers <= 1,
        "multiple on_error bindings for one route"
    );
    let on_error = error_mappers == 1;
    let complete = active
        .values()
        .any(|entry| entry.binding.phase == "complete");
    #[cfg(feature = "plugin-processor")]
    let required = required
        .into_iter()
        .chain(
            active
                .iter()
                .filter(|(_, entry)| entry.decision.is_some())
                .map(|(id, _)| id.clone()),
        )
        .collect::<BTreeSet<_>>();
    // 必需入口要覆盖整条路由的全部方法。管理台可选项与候选门禁必须来自同一判定。
    let can_require = |bound: &Bound| {
        bound.binding.failure_mode == FailureMode::Closed
            && !matches!(
                bound.binding.phase.as_str(),
                "prepare"
                    | "request_body"
                    | "response_body"
                    | "request_body_stream"
                    | "response_body_stream"
                    | "cache_lookup"
                    | "cache_store"
                    | "request_trailers"
                    | "response_trailers"
                    | "fallback_select"
            )
            && bound.when.is_none()
            && route
                .predicates
                .iter()
                .filter_map(|p| p.strip_prefix("Method="))
                .any(|raw| raw.split(',').all(|m| bound.methods.contains(m.trim())))
    };
    for id in &required {
        let bound = active
            .get(id)
            .context("required binding is absent or disabled")?;
        ensure!(
            can_require(bound),
            "required binding cannot skip, fail open or omit route methods"
        );
    }
    let mut sources = BTreeMap::new();
    let mut writers = writers::Writers::default();
    for (id, entry) in &active {
        writers.insert(proxy, &route.id, entry)?;
        let mut links = BTreeMap::new();
        for (name, input) in &entry.binding.inputs {
            let mut matching = active.values().filter(|candidate| {
                candidate.binding.installation == input.installation
                    && candidate.binding.entry == input.entry
                    && input
                        .binding
                        .as_ref()
                        .is_none_or(|wanted| *wanted == candidate.binding.id)
                    && candidate.output_contracts.contains_key(&input.output)
            });
            let producer = matching.next().context("required output producer absent")?;
            ensure!(matching.next().is_none(), "ambiguous output producer");
            ensure!(
                producer.output_contracts[&input.output] == entry.input_contracts[name]
                    && producer.contract.outputs[&input.output] == entry.contract.inputs[name],
                "incompatible property contract or enum"
            );
            // 生产者不会被跳过且覆盖所有消费路径，依赖才能作为必需输入。
            ensure!(
                producer.binding.failure_mode == FailureMode::Closed
                    && producer.when.is_none()
                    && entry.methods.is_subset(&producer.methods)
                    && (producer.binding.phase != "before_attempt"
                        || entry.binding.phase == "before_attempt")
                    && !(entry.binding.phase == "request_headers"
                        && producer.binding.phase == "response_headers"),
                "property producer can be skipped or runs too late"
            );
            links.insert(
                name.clone(),
                (producer.binding.id.clone(), input.output.clone()),
            );
        }
        sources.insert(id.clone(), links);
    }
    let prerequisites = ordering::prerequisites(
        &active,
        sources.iter().map(|(id, links)| {
            (
                id.as_str(),
                links.values().map(|(source, _)| source.as_str()),
            )
        }),
    )
    .context("binding_order_invalid")?;
    let mut steps = Vec::new();
    let mut scheduled = BTreeMap::new();
    for stage in naway_plugin::stages::STAGES {
        let phase = stage.name;
        if !references.contains_key(phase) {
            continue;
        }
        let count = active
            .values()
            .filter(|entry| entry.binding.phase == phase)
            .count();
        for _ in 0..count {
            // 数据与显式前置共同决定就绪资格，order 不能越过任何一条约束。
            let chosen = active
                .values()
                .filter(|entry| {
                    entry.binding.phase == phase
                        && !scheduled.contains_key(&entry.binding.id)
                        && prerequisites[entry.binding.id.as_str()]
                            .iter()
                            .all(|source| scheduled.contains_key(*source))
                })
                .min_by_key(|entry| (entry.binding.order, &entry.binding.id))
                .ok_or_else(|| ordering::unscheduled(phase, &active, &prerequisites, &scheduled))?;
            let inputs = sources[&chosen.binding.id]
                .iter()
                .map(|(name, (source, output))| (name.clone(), (scheduled[source], output.clone())))
                .collect();
            scheduled.insert(chosen.binding.id.clone(), steps.len());
            steps.push(Step {
                binding: chosen.clone(),
                reservations: Arc::default(),
                explicit_requirement: requirement
                    .is_some_and(|policy| policy.required_bindings.contains(&chosen.binding.id)),
                can_require: can_require(chosen),
                inputs,
                metrics: Stats::default(),
            });
        }
    }
    ensure!(steps.len() == active.len(), "incomplete plugin schedule");
    if active.values().any(|entry| entry.contract.edge) {
        use crate::config::model::GrpcEdgeActionCfg as Action;
        // 必须在已有宿主身份与精确方法边界内收紧范围。桥接订阅和原生订阅不能有未授权的方向。
        let edge = route
            .grpc_edge
            .as_ref()
            .filter(|edge| edge.enabled)
            .context("Edge hooks require an enabled Edge route")?;
        ensure!(
            cfg!(feature = "grpc-edge")
                && route.ws_frame.is_none()
                && active.values().all(|entry| {
                    let action = match entry.binding.phase.as_str() {
                        "edge_subscribe" => Action::Subscribe,
                        "edge_publish" => Action::Publish,
                        "edge_push" => Action::Push,
                        "fanout_admit" => {
                            return entry.binding.builtin.is_some()
                                && entry.methods.contains("POST")
                        }
                        "prepare" | "activate" | "drain" | "dispose" | "route_matched"
                        | "complete" => return true,
                        _ => return false,
                    };
                    edge.allowed_actions.contains(&action)
                        && entry.methods.contains("POST")
                        && (action != Action::Subscribe
                            || edge.ws_bridge_path.is_none()
                            || entry.methods.contains("GET"))
                }),
            "Edge hooks require a matching action and grants covering native and bridge methods"
        );
    }
    if active
        .values()
        .any(|entry| entry.contract.sse_event || entry.contract.stream_end)
    {
        // 事件解析必须独占未经变换的最终表示。终态只对应确实纳入解析的 GET 事件流。
        ensure!(
            route.filters.is_empty()
                && route.ws_frame.is_none()
                && route.predicates.iter().any(|value| value == "Method=GET")
                && active.values().any(|entry| entry.contract.sse_event)
                && active.values().all(|entry| {
                    match entry.binding.phase.as_str() {
                        "sse_event" | "stream_end" => entry.methods.contains("GET"),
                        "prepare" | "activate" | "drain" | "dispose" | "route_matched"
                        | "complete" | "response_headers" => true,
                        _ => false,
                    }
                }),
            "SSE requires GET, an event policy and exclusive response ownership"
        );
    }
    if active
        .values()
        .any(|entry| entry.binding.phase.starts_with("ws_"))
    {
        // 消息入口依赖宿主的帧重组和预算。握手授权不能在透明复制、特殊终端或其它实体链间复用。
        ensure!(
            route.ws_frame.is_some() && route.filters.is_empty()
                && route.predicates.iter().any(|value| value == "Method=GET")
                && active.values().filter(|entry| entry.binding.phase == "ws_upgrade").count() == 1
                && active.values().all(|entry| {
                    match entry.binding.phase.as_str() {
                        "ws_upgrade" | "ws_message_in" | "ws_message_out" | "ws_close"
                        | "session_revalidate" => entry.methods.contains("GET"),
                        "prepare" | "activate" | "drain" | "dispose" | "route_matched" | "complete" => true,
                        _ => false,
                    }
                }),
            "WebSocket hooks require one GET upgrade, explicit frame limits and exclusive session ownership"
        );
    }
    let grpc_method = if active
        .values()
        .any(|entry| entry.binding.phase.starts_with("grpc_"))
    {
        // 消息授权只覆盖一个固定 RPC。不能通过改写、宽泛路径或普通实体阶段消费协议帧。
        let methods = route
            .predicates
            .iter()
            .filter_map(|value| value.strip_prefix("PathExact="))
            .collect::<Vec<_>>();
        ensure!(
            methods.len() == 1
                && naway_plugin::headers::rpc_method(methods[0])
                && route.predicates.iter().any(|value| value == "Method=POST")
                && route.uri.starts_with("lb://")
                && route.filters.is_empty()
                && active.values().all(|entry| {
                    match entry.binding.phase.as_str() {
                        "grpc_start" | "grpc_message_in" | "grpc_message_out" | "grpc_end" => {
                            entry.methods.contains("POST")
                        }
                        "prepare" | "activate" | "drain" | "dispose" | "route_matched"
                        | "request_headers" | "response_headers" | "complete" => true,
                        _ => false,
                    }
                }),
            "gRPC hooks require one exact POST method and exclusive message ownership"
        );
        Some(methods[0].to_owned())
    } else {
        None
    };
    let plan_digest = digest(&serde_json::to_vec(&(
        workspace,
        proxy,
        &route.id,
        &route.uri,
        identities,
        requirement,
    ))?);
    // 固定方法是调用许可的一部分，改换 RPC 必须使旧的审批和试跑摘要失效。
    let digest = if let Some(method) = &grpc_method {
        digest(&serde_json::to_vec(&(&plan_digest, method))?)
    } else {
        plan_digest
    };
    let matched_target = steps
        .iter()
        .any(|step| {
            !step.binding.contract.read_target.is_empty()
                || matches!(
                    step.binding.binding.phase.as_str(),
                    "route_matched"
                        | "handle"
                        | "complete"
                        | "attempt_result"
                        | "retry_decide"
                        | "on_error"
                )
        })
        .then(|| MatchedTarget {
            workspace: workspace.to_owned(),
            proxy: proxy.to_owned(),
            route: route.id.clone(),
        });
    #[cfg(feature = "plugin-processor")]
    {
        let mut retries = active.values().filter(|entry| entry.contract.retry_decide);
        if let Some(retry) = retries.next() {
            let service = route
                .uri
                .strip_prefix("lb://")
                .context("retry requires a fixed service")?;
            ensure!(
                retries.next().is_none()
                    && protection.is_some()
                    && can_require(retry)
                    && retry.grant.services == [service]
                    && required.contains(&retry.binding.id)
                    && retry
                        .methods
                        .iter()
                        .all(|m| matches!(m.as_str(), "GET" | "HEAD")),
                "retry_decide requires one mandatory protected read-only binding for this service"
            );
        }
        let mut selectors = active
            .values()
            .filter(|entry| entry.contract.select_upstream);
        if let Some(selector) = selectors.next() {
            // 仅受保护的业务发送路径能把选址授权带到同步交付门；拒绝跨服务、缺失方法或多个选择者。
            let service = route
                .uri
                .strip_prefix("lb://")
                .context("selection requires a fixed service")?;
            ensure!(
                selectors.next().is_none()
                    && protection.is_some()
                    && can_require(selector)
                    && selector.grant.services == [service]
                    && required.contains(&selector.binding.id),
                "selection requires one mandatory protected binding for this service"
            );
        }
    }
    let mut handlers = active
        .values()
        .filter(|entry| entry.binding.phase == "handle");
    if let Some(handler) = handlers.next() {
        // 成功本地响应只能来自唯一的终端，方法覆盖不完整或执行器失效都不能落入普通转发。
        ensure!(
            handlers.next().is_none() && can_require(handler)
                && route.uri.is_empty()
                && handler.methods.iter().all(|method| matches!(method.as_str(), "GET" | "HEAD" | "POST" | "PUT" | "PATCH" | "DELETE"))
                && !active.values().any(|step| matches!(step.binding.phase.as_str(), "sign_attempt" | "before_attempt" | "attempt_result" | "retry_decide" | "request_body_stream" | "request_trailers")),
            "handle requires one local terminal covering all route methods without streaming upload or forwarding steps"
        );
    }
    for phase in ["cache_lookup", "cache_store"] {
        ensure!(
            active
                .values()
                .filter(|entry| entry.binding.phase == phase)
                .count()
                <= 1,
            "only one cache decision per phase is supported"
        );
    }
    let request_entity = active
        .values()
        .any(|entry| entry.binding.phase == "request_body");
    let response_entity = active
        .values()
        .any(|entry| entry.binding.phase == "response_body");
    let request_trailers = active
        .values()
        .any(|entry| entry.binding.phase == "request_trailers");
    let response_trailers = active
        .values()
        .any(|entry| entry.binding.phase == "response_trailers");
    // 尾部决定放行时，每个获准方法都必须在首次业务发送前已经完整读取请求。
    for entry in active
        .values()
        .filter(|entry| entry.binding.phase == "request_trailers" && entry.contract.reject)
    {
        ensure!(
            entry
                .methods
                .iter()
                .all(|method| active.values().any(|other| {
                    other.binding.phase == "request_body" && other.methods.contains(method)
                })),
            "request trailer rejection requires buffered request body for every method"
        );
    }
    let request_stream = active
        .values()
        .any(|entry| entry.binding.phase == "request_body_stream");
    let response_stream = active
        .values()
        .any(|entry| entry.binding.phase == "response_body_stream");
    ensure!(
        !(request_entity && request_stream || response_entity && response_stream),
        "buffered and streaming entity hooks cannot share a direction"
    );
    #[cfg(feature = "plugin-processor")]
    ensure!(
        !(request_entity || request_stream || request_trailers)
            || protection
                .as_ref()
                .is_none_or(|policy| policy.requirement.signing.is_none()),
        "request_body cannot change the empty-entity signing contract"
    );
    let request_steps = steps.iter().any(|step| {
        !matches!(
            step.binding.binding.phase.as_str(),
            "prepare"
                | "activate"
                | "complete"
                | "on_error"
                | "drain"
                | "dispose"
                | "pressure_policy"
        )
    });
    #[cfg(feature = "plugin-processor")]
    let remote_headers = active.values().any(|bound| bound.remote_headers.is_some());
    #[cfg(not(feature = "plugin-processor"))]
    let remote_headers = false;
    let conditional_http = remote_headers
        || writers.conditional
        || active
            .values()
            .any(|b| matches!(b.when, Some(Condition::Path { .. })));
    if conditional_http {
        let mut declared = route
            .predicates
            .iter()
            .filter_map(|item| item.strip_prefix("Method="));
        let allowed = declared
            .next()
            .context("conditional headers require explicit route methods")?
            .split(',')
            .map(str::trim)
            .collect::<BTreeSet<_>>();
        ensure!(
            declared.next().is_none()
                && !allowed.contains("CONNECT")
                && active
                    .values()
                    .filter(|entry| matches!(entry.when, Some(Condition::Path { .. })))
                    .all(|entry| entry
                        .methods
                        .iter()
                        .any(|name| allowed.contains(name.as_str()))),
            "conditional header plan requires a reachable HTTP method"
        );
        ensure!(
            route.layer.is_none()
                && route.grpc_edge.is_none()
                && grpc_method.is_none()
                && !active.values().any(|entry| entry.contract.handle
                    || entry.contract.edge
                    || entry.contract.sse_event
                    || !entry.contract.ws_protocols.is_empty())
                && ["http://", "https://", "lb://"]
                    .iter()
                    .any(|prefix| route.uri.starts_with(prefix))
                && !route.uri.contains(['{', '}', '$']),
            "conditional header plan requires ordinary HTTP forwarding"
        );
    }
    Ok(Plan {
        conditional_http,
        conditional_service: route
            .uri
            .strip_prefix("lb://")
            .filter(|_| conditional_http)
            .map(str::to_owned),
        path_limits: PathLimits::default(),
        grpc_service: grpc_method
            .as_ref()
            .and_then(|_| route.uri.strip_prefix("lb://").map(str::to_owned)),
        grpc_method,
        trace_layout: Default::default(),
        generation,
        digest,
        references: records,
        steps,
        request_steps,
        required,
        matched_target,
        before_attempt,
        attempt_result,
        retry: None,
        #[cfg(feature = "plugin-processor")]
        rates: Vec::new(),
        #[cfg(feature = "plugin-processor")]
        circuit: None,
        #[cfg(feature = "plugin-processor")]
        claim: None,
        #[cfg(feature = "plugin-processor")]
        response_seal: None,
        #[cfg(feature = "plugin-processor")]
        subrequests: None,
        #[cfg(feature = "plugin-processor")]
        usage_settlement: None,
        #[cfg(feature = "plugin-processor")]
        session_revalidation: None,
        #[cfg(feature = "plugin-processor")]
        pre_auth: None,
        #[cfg(feature = "plugin-processor")]
        dependencies: None,
        #[cfg(feature = "plugin-processor")]
        body_work: None,
        #[cfg(all(feature = "plugin-processor", feature = "http3"))]
        tunnels: None,
        #[cfg(all(feature = "plugin-processor", feature = "grpc-edge"))]
        fanout: None,
        #[cfg(feature = "plugin-processor")]
        delivery: None,
        #[cfg(feature = "plugin-processor")]
        cache_miss: None,
        #[cfg(feature = "plugin-processor")]
        pressure: None,
        on_error,
        complete,
        request_entity,
        response_entity,
        request_stream,
        response_stream,
        request_trailers,
        response_trailers,
        #[cfg(feature = "plugin-processor")]
        protection,
    })
}
