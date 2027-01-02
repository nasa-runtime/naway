//! 规则身份、实现与路由授权相交后才生成流量保护操作。
#[cfg(feature = "rate-ledger-pgsql")]
mod cluster;
mod invoke;
mod ledger;
mod remote;
#[cfg(feature = "rate-ledger-pgsql")]
pub(crate) use cluster::SendPermit;
pub(crate) use invoke::Rejection;
pub(in crate::extensions::platform) use invoke::{acquire_concurrency, admit};
pub(super) use ledger::Ledger;
pub(super) use remote::Checked;

use super::super::model::{self, Extensions, FailureMode, RateDomain};
use super::{Bound, Deployment, Grant, Plan, RouteRequirement};
use crate::config::model::{GatewayConfig, ManagedCircuit, ManagedFlow, RouteCfg, SentinelFile};
use anyhow::{ensure, Context, Result};
use naway_plugin::{digest, identifier, rate::RatePolicy, RateContract};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{Arc, OnceLock},
};

pub(in crate::extensions::platform) enum Binding {
    Builtin(Box<dyn RatePolicy>),
    Queue(crate::runtime::sentinel::queue::Policy),
    Concurrency(u64),
    Circuit(Box<dyn naway_plugin::circuit::Policy>),
    Fallback(Box<dyn naway_plugin::fallback::Policy>),
    Remote(Box<remote::Provider>),
}

impl Binding {
    /// 业务作用: 把签名入口关联到部署方批准的远程执行服务。
    ///
    /// 参数说明:
    /// - `deployment`：经过部署配置解析的服务和副本。
    /// - `contract`：签名清单声明的速率合同。
    ///
    /// 返回: 返回尚待协商的服务提供者。缺少部署记录时阻止绑定。
    pub(in crate::extensions::platform) fn new(
        deployment: Option<Arc<Deployment>>,
        contract: &RateContract,
    ) -> Result<Self> {
        Ok(Self::Remote(Box::new(remote::Provider {
            deployment: deployment.context("rate deployment missing")?,
            contract: contract.clone(),
            limits: OnceLock::new(),
        })))
    }
    /// 业务作用: 在协商阶段识别仅需准备本地算法的绑定。
    ///
    /// 参数说明: 无。
    ///
    /// 返回: 远程绑定返回获准服务；内置绑定没有网络服务。
    pub(in crate::extensions::platform) fn remote(&self) -> Option<&remote::Provider> {
        if let Self::Remote(remote) = self {
            Some(remote)
        } else {
            None
        }
    }
}

/// 业务作用: 核对受管速率的目标元组，防止从不同策略的权限中拼出新执行范围。
///
/// 参数说明:
/// - `grant`：部署方授予本入口的准备、声明和执行权限。
///
/// 返回: 校验通过后才可准备服务。缺少必需权限、越界或重复目标时拒绝。
pub(in crate::extensions::platform) fn validate_grant(grant: &Grant) -> Result<()> {
    let rate = grant.rate.as_ref().context("rate grant missing")?;
    ensure!(
        grant
            .prepare
            .as_ref()
            .is_some_and(|p| p.allow_describe && p.allow_rate_check)
            && !grant.services.is_empty()
            && grant.principal.is_none()
            && grant.principal_read.is_none()
            && grant.signing_templates.is_empty()
            && grant.target_fields.is_empty()
            && grant.admission.is_none()
            && grant.audiences.is_empty()
            && grant.limits.max_memory_bytes.is_none()
            && grant.limits.max_instructions.is_none()
            && (1..=65536).contains(&rate.max_state_bytes)
            && (1..=1024).contains(&rate.targets.len()),
        "invalid rate authority"
    );
    naway_plugin::unique(&grant.services, 16)?;
    for id in &grant.services {
        identifier(id)?;
    }
    let mut seen = BTreeSet::new();
    for t in &rate.targets {
        identifier(&t.domain)?;
        identifier(&t.policy)?;
        ensure!(
            t.mode == "managed"
                && matches!(t.key.as_deref().unwrap_or("route"), "route" | "principal")
                && grant.scope.routes.contains(&t.route)
                && grant.scope.methods.contains(&t.method)
                && seen.insert((&t.route, &t.method, &t.domain, &t.policy)),
            "invalid rate target"
        );
    }
    Ok(())
}

pub(in crate::extensions::platform) struct Operation {
    pub(in crate::extensions::platform) position: usize,
    key: String,
    contract: String,
    rule: ManagedFlow,
    domain: RateDomain,
    #[cfg(feature = "rate-ledger-pgsql")]
    postgres: Option<Arc<cluster::Backend>>,
}
/// 业务作用: 由规则的控制行为确定真正关联的阶段，避免同一规则同时扣减和排队。
///
/// 参数说明:
/// - `rule`：已解析的受管流控声明。
///
/// 返回: 返回速率、排队或并发对应的独立入口。
fn phase(rule: &ManagedFlow) -> &'static str {
    if rule.parameters.contains_key("limit") {
        "concurrency_acquire"
    } else if rule.parameters.get("behavior").and_then(Value::as_str) == Some("queue") {
        "queue_schedule"
    } else {
        "rate_limit"
    }
}

impl Operation {
    /// 业务作用: 让发布者同时检查计量状态与同身份队列的交接条件。
    ///
    /// 参数说明:
    /// - `bound`：候选已准备的执行绑定。
    /// - `ledger`：活动代的本机计量权威。
    /// - `queues`：已产生的调度状态。
    /// - `concurrency`：原请求仍可能持有许可的本机权威。
    ///
    /// 返回: 余额、预约、放行间隔和既有并发持有者可安全承接时为真。
    pub(super) fn compatible(
        &self,
        bound: &Bound,
        ledger: &Ledger,
        queues: Option<&crate::runtime::sentinel::queue::local::Local>,
        concurrency: Option<&crate::runtime::state::LocalConnLimiter>,
    ) -> bool {
        let policy = match &bound.rate {
            Some(Binding::Queue(policy)) => Some(*policy),
            _ => None,
        };
        ledger.compatible(self)
            && queues.is_none_or(|queues| queues.compatible(&self.key, policy))
            && (matches!(&bound.rate, Some(Binding::Concurrency(_)))
                || concurrency.is_none_or(|authority| !authority.occupied(&self.key)))
    }

    /// 业务作用: 为管理端投影已编译的速率操作及其前序依赖。
    ///
    /// 参数说明: 无。
    ///
    /// 返回: 返回策略、提供者、绑定和域等可回显字段，不暴露算法状态。
    pub(in crate::extensions::platform) fn describe(&self) -> Value {
        let result = json!({"policy":self.rule.id,"provider":self.rule.provider.kind,"binding":self.rule.provider.binding,
            "domain":self.domain.id,"scope":self.domain.scope,"key":self.rule.key,"phase":phase(&self.rule),"after":self.rule.after});
        #[cfg(feature = "rate-ledger-pgsql")]
        let result = if let Some(approval) = self.postgres_approval() {
            let mut result = result;
            result["postgres"] = approval;
            result
        } else {
            result
        };
        result
    }

    /// 业务作用：给部署审批提供共享账本的精确域与批准引用。
    /// 参数说明: 无。
    ///
    /// 返回：共享配置具有批准坐标，本机配置没有外部权威。
    #[cfg(feature = "rate-ledger-pgsql")]
    pub(in crate::extensions::platform) fn postgres_approval(&self) -> Option<Value> {
        self.postgres.as_ref().map(|backend| backend.describe())
    }

    /// 业务作用：在发布候选前确认原共享计量仍由同一外部权威承担。
    /// 参数说明:
    /// - `next`：同一路由候选中的速率操作。
    ///
    /// 返回：无需接续共享状态，或者候选中仍存在原域与原权威时为真。
    #[cfg(feature = "rate-ledger-pgsql")]
    pub(in crate::extensions::platform) fn postgres_handoff(&self, next: &[Self]) -> bool {
        self.postgres.as_ref().is_none_or(|current| {
            next.iter()
                .filter_map(|op| op.postgres.as_ref())
                .any(|candidate| current.same_authority(candidate))
        })
    }

    /// 业务作用：核对发送凭据是否由当前共享计量规则签发。
    /// 参数说明:
    /// - `permit`：同一个 HTTP 请求携带的持久允许凭据。
    ///
    /// 返回：本机规则无需数据库凭据，共享规则只接受本绑定签发的原凭据。
    #[cfg(feature = "rate-ledger-pgsql")]
    pub(in crate::extensions::platform) fn accepts_postgres_send(
        &self,
        permit: Option<&SendPermit>,
    ) -> bool {
        self.postgres
            .as_ref()
            .is_none_or(|backend| permit.is_some_and(|permit| permit.matches(backend)))
    }
}

/// 业务作用：在候选正式准备时验证所有批准的权威，通过后才能登记可用业务执行器。
/// 参数说明:
/// - `catalog`：尚未开放请求的插件目录。
/// - `driver`：按需启动的独立准备驱动，避免在宿主异步线程上阻塞数据库连接。
///
/// 返回：启用的共享计量均有有效域时通过，任一缺失时保持候选关闭。
#[cfg(feature = "rate-ledger-pgsql")]
pub(in crate::extensions::platform) fn prepare_postgres(
    catalog: &super::super::Catalog,
    driver: &std::sync::LazyLock<std::io::Result<tokio::runtime::Runtime>>,
) -> Result<()> {
    use futures::{stream, StreamExt, TryStreamExt};
    use std::time::Duration;
    let pending: Vec<_> = catalog
        .routes
        .iter()
        .flat_map(|record| {
            record.plan.rates.iter().filter_map(|op| {
                let bound = &record.plan.steps[op.position].binding;
                op.postgres
                    .as_ref()
                    .filter(|_| !bound.blocked())
                    .map(|backend| (bound.clone(), backend.clone()))
            })
        })
        .collect();
    if pending.is_empty() {
        return Ok(());
    }
    let driver = driver
        .as_ref()
        .map_err(|_| anyhow::anyhow!("processor runtime unavailable"))?;
    let (tx, rx) = std::sync::mpsc::sync_channel(1);
    let task =
        driver.spawn(async move {
            let jobs = stream::iter(pending).map(|(bound, backend)| async move {
            let preparing = bound.access.preparing()?;
            // 候选授权撤销可取消数据库握手，旧结果不能重新打开发布门。
            tokio::select! {
                biased;
                _ = preparing.cancelled() => anyhow::bail!("PostgreSQL rate approval revoked"),
                result = backend.prepare() => result?,
            }
            preparing.validate()
        }).buffer_unordered(8).try_collect::<Vec<_>>();
            let _ = tx.send(tokio::time::timeout(Duration::from_secs(8), jobs).await);
        });
    rx.recv_timeout(Duration::from_secs(9))
        .inspect_err(|_| task.abort())???;
    Ok(())
}

type Key = (String, String);
pub(in crate::extensions::platform) struct Rules {
    domains: BTreeMap<Key, RateDomain>,
    #[cfg(feature = "rate-ledger-pgsql")]
    databases: BTreeMap<String, Arc<cluster::Database>>,
    flows: BTreeMap<Key, Vec<ManagedFlow>>,
    attached: BTreeSet<Key>,
    builtins: BTreeMap<String, ManagedFlow>,
    circuits: BTreeMap<Key, ManagedCircuit>,
    circuit_builtins: BTreeMap<String, ManagedCircuit>,
}

/// 业务作用: 确定规则实际覆盖的显式 HTTP 方法。
///
/// 参数说明:
/// - `route`：需要接入速率操作的静态路由。
///
/// 返回: 返回唯一且受支持的方法列表。缺少明确方法或存在重复时拒绝。
fn methods(route: &RouteCfg) -> Result<Vec<String>> {
    let mut sets = route
        .predicates
        .iter()
        .filter_map(|p| p.strip_prefix("Method="));
    let methods = sets
        .next()
        .context("rate_limit requires explicit methods")?
        .split(',')
        .map(|v| v.trim().to_owned())
        .collect::<Vec<_>>();
    naway_plugin::unique(&methods, 32)?;
    ensure!(
        sets.next().is_none()
            && !methods.is_empty()
            && methods.iter().all(|m| matches!(
                m.as_str(),
                "GET" | "HEAD" | "POST" | "PUT" | "PATCH" | "DELETE"
            )),
        "unsupported rate_limit method"
    );
    Ok(methods)
}

/// 业务作用: 从发行声明校验并准备一份纯计算或调度策略。
///
/// 参数说明:
/// - `binding`：真实路由引用的发行入口。
/// - `source`：发行注册表的查找坐标。
/// - `config`：实际规则的有效参数。
/// - `rule`：当前策略及状态边界。
/// - `domain`：部署方批准的宿主容量。
///
/// 返回: 返回准备好的执行器、参数契约、实现与状态格式。超出批准范围时拒绝。
fn prepare_builtin(
    binding: &model::Binding,
    source: &model::Builtin,
    config: &Value,
    rule: &ManagedFlow,
    domain: &RateDomain,
) -> Result<(Binding, Value, &'static [u8], &'static str)> {
    if binding.phase == "concurrency_acquire" {
        let entry = super::super::BUILTIN_CONCURRENCY
            .iter()
            .find(|r| r.id == source.id && r.api == source.api && r.entry == binding.entry)
            .context("unknown builtin concurrency provider")?;
        let schema = (entry.schema)();
        naway_plugin::schema::check(&schema)?;
        naway_plugin::schema::validate(&schema, config, false)?;
        let limit = (entry.prepare)(config)?;
        ensure!(
            (1..=domain.max_pending as u64).contains(&limit),
            "concurrency exceeds approved bounds"
        );
        return Ok((
            Binding::Concurrency(limit),
            schema,
            entry.implementation,
            "concurrency.lease.v1",
        ));
    }
    if binding.phase == "queue_schedule" {
        let entry = super::super::BUILTIN_QUEUES
            .iter()
            .find(|r| r.id == source.id && r.api == source.api && r.entry == binding.entry)
            .context("unknown builtin queue provider")?;
        let schema = (entry.schema)();
        naway_plugin::schema::check(&schema)?;
        naway_plugin::schema::validate(&schema, config, false)?;
        let schedule = (entry.prepare)(config)?;
        ensure!(
            (1..=3_600_000_000).contains(&schedule.min_gap_us)
                && (1..=domain.max_pending).contains(&schedule.max_pending)
                && (1..=60_000).contains(&schedule.max_wait_ms),
            "queue policy exceeds approved bounds"
        );
        let policy = crate::runtime::sentinel::queue::Policy {
            interval_us: schedule.min_gap_us,
            capacity: schedule.max_pending,
            max_wait: std::time::Duration::from_millis(schedule.max_wait_ms),
        };
        return Ok((
            Binding::Queue(policy),
            schema,
            entry.implementation,
            "queue.schedule.v1",
        ));
    }

    let entry = super::super::BUILTIN_RATES
        .iter()
        .find(|r| r.id == source.id && r.api == source.api && r.entry == binding.entry)
        .context("unknown builtin rate provider")?;
    let schema = (entry.schema)();
    naway_plugin::schema::check(&schema)?;
    naway_plugin::schema::validate(&schema, config, false)?;
    let policy = (entry.prepare)(config)?;
    ensure!(
        policy.state_bytes() <= rule.state.max_state_bytes
            && policy.idle_ms() <= rule.state.idle_ttl_ms
            && policy.max_retry_ms() <= domain.max_retry_ms,
        "builtin rate state or retention exceeds budget"
    );
    Ok((
        Binding::Builtin(policy),
        schema,
        entry.implementation,
        entry.format,
    ))
}

#[derive(Clone, Copy, serde::Serialize)]
#[serde(untagged)]
enum BuiltinRule<'a> {
    Flow(&'a ManagedFlow),
    Circuit(&'a ManagedCircuit),
}

impl Rules {
    /// 业务作用: 从同一个配置候选登记速率规则和容量域。
    ///
    /// 参数说明:
    /// - `spec`：当前候选的插件、绑定与受管资源声明。
    /// - `doc`：与候选同时解析的 Sentinel 规则。
    ///
    /// 返回: 返回待按路由物化的规则目录。重复、越界或未知提供者会阻断候选。
    pub(in crate::extensions::platform) fn new(
        spec: &Extensions,
        doc: &SentinelFile,
    ) -> Result<Self> {
        let mut domains = BTreeMap::new();
        let mut total = 0usize;
        ensure!(
            spec.rate_domains.len() <= 1024
                && doc.managed.len() + doc.managed_circuits.len() <= 4096,
            "rate inventory capacity"
        );
        for d in &spec.rate_domains {
            identifier(&d.id)?;
            let storage = match (d.scope.as_str(), &d.postgres) {
                ("local", None) => true,
                #[cfg(feature = "rate-ledger-pgsql")]
                ("cluster", Some(settings)) => {
                    cluster::validate(settings)?;
                    d.max_active_keys == 1
                }
                _ => false,
            };
            ensure!(
                storage
                    && (1..=ledger::MAX_BUCKETS).contains(&d.max_active_keys)
                    && (1..=65536).contains(&d.max_state_bytes)
                    && (1..=256).contains(&d.max_pending)
                    && (1..=1_000_000).contains(&d.max_receipts)
                    && (1..=60_000).contains(&d.max_snapshot_age_ms)
                    && (1..=3_600_000).contains(&d.max_retry_ms)
                    && (u64::from(d.max_retry_ms)..=86_400_000).contains(&d.receipt_ttl_ms)
                    && d.max_receipt_bytes >= d.max_receipts * ledger::RECEIPT_BYTES
                    && domains
                        .insert((d.workspace.clone(), d.id.clone()), d.clone())
                        .is_none(),
                "invalid or duplicate rate domain"
            );
            total = total
                .checked_add(d.max_receipt_bytes)
                .context("rate budget overflow")?;
        }
        ensure!(total <= 512 * 1024 * 1024, "rate receipt capacity");
        let mut flows: BTreeMap<Key, Vec<ManagedFlow>> = BTreeMap::new();
        let mut builtins = BTreeMap::new();
        for r in &doc.managed {
            for id in [
                &r.id,
                &r.route,
                &r.proxy,
                &r.provider.binding,
                &r.state.domain,
            ] {
                identifier(id)?;
            }
            naway_plugin::unique(&r.after, 16)?;
            let valid_key = match r.key.as_str() {
                "route" => r.state.max_active_keys == 1,
                "principal" => {
                    phase(r) == "rate_limit"
                        && (1..=ledger::MAX_BUCKETS).contains(&r.state.max_active_keys)
                }
                _ => false,
            };
            ensure!(
                valid_key
                    && (r.state.scope == "local"
                        || (cfg!(feature = "rate-ledger-pgsql")
                            && r.state.scope == "cluster"
                            && r.key == "route"
                            && phase(r) == "rate_limit"))
                    && (1..=65536).contains(&r.state.max_state_bytes)
                    && (1..=86_400_000).contains(&r.state.idle_ttl_ms)
                    && r.state.max_conflict_retries <= 8,
                "unsupported rate dimensions or limits"
            );
            let matches = spec
                .bindings
                .iter()
                .filter(|b| b.id == r.provider.binding && b.phase == phase(r));
            ensure!(matches.count() > 0, "unknown rate binding");
            match r.provider.kind.as_str() {
                "builtin" => {
                    ensure!(
                        builtins.insert(r.id.clone(), r.clone()).is_none(),
                        "duplicate builtin rate"
                    );
                }
                "plugin" => ensure!(
                    r.parameters.is_empty(),
                    "external rate cannot set built-in parameters"
                ),
                _ => anyhow::bail!("unknown rate provider"),
            }
            if r.enabled {
                flows
                    .entry((r.proxy.clone(), r.route.clone()))
                    .or_default()
                    .push(r.clone());
            }
        }
        let mut circuits = BTreeMap::new();
        let mut circuit_builtins = BTreeMap::new();
        for rule in &doc.managed_circuits {
            for id in [&rule.id, &rule.proxy, &rule.route, &rule.state.domain] {
                identifier(id)?;
            }
            // 在准备之前证明整对来自同一获准目标，不能取得无处结算的许可。
            ensure!(
                rule.providers.fallback.is_some() == rule.fallback.is_some()
                    && rule.providers.acquire.binding != rule.providers.record.binding
                    && rule.state.scope == "local"
                    && rule.state.max_active_keys == 1
                    && (512..=65_536).contains(&rule.state.max_state_bytes)
                    && (1..=86_400_000).contains(&rule.state.idle_ttl_ms)
                    && rule.state.max_conflict_retries == 0,
                "invalid builtin circuit provider or state"
            );
            for (phase, provider) in [
                ("circuit_acquire", &rule.providers.acquire),
                ("circuit_record", &rule.providers.record),
            ]
            .into_iter()
            .chain(
                rule.providers
                    .fallback
                    .as_ref()
                    .map(|provider| ("fallback_select", provider)),
            ) {
                identifier(&provider.binding)?;
                ensure!(
                    provider.kind == "builtin"
                        && spec
                            .bindings
                            .iter()
                            .any(|b| b.id == provider.binding && b.phase == phase)
                        && circuit_builtins
                            .insert(provider.binding.clone(), rule.clone())
                            .is_none(),
                    "missing or shared circuit binding"
                );
            }
            if rule.enabled {
                ensure!(
                    circuits
                        .insert((rule.proxy.clone(), rule.route.clone()), rule.clone())
                        .is_none(),
                    "only one managed circuit per route"
                );
            }
        }
        Ok(Self {
            domains,
            #[cfg(feature = "rate-ledger-pgsql")]
            databases: BTreeMap::new(),
            flows,
            attached: BTreeSet::new(),
            builtins,
            circuits,
            circuit_builtins,
        })
    }

    // 内置入口只提供该条规则的算法。状态写权由对应账本核验。
    /// 业务作用: 从发行注册表准备已绑定到实际路由的内置算法。
    ///
    /// 参数说明:
    /// - `b`：选择发行入口的绑定。
    /// - `cfg`：用于定位实际路由和方法的候选配置。
    /// - `catalog`：候选的授权与执行目录。
    /// - `ownership`：确定工作区及其所有者的权威目录。
    /// - `warn`：执行故障日志的缺省开关。
    ///
    /// 返回: 返回受管本地绑定。注册、权限、参数或容量不符时拒绝准备。
    pub(in crate::extensions::platform) fn builtin(
        &self,
        b: &model::Binding,
        cfg: &GatewayConfig,
        catalog: &super::Catalog,
        ownership: &crate::control::ownership::OwnershipCatalog,
        warn: bool,
    ) -> Result<Bound> {
        let source = b.builtin.as_ref().context("missing builtin")?;
        ensure!(
            cfg!(panic = "unwind")
                && b.installation.is_empty()
                && b.grant.is_empty()
                && b.config == json!({})
                && matches!(
                    b.phase.as_str(),
                    "rate_limit"
                        | "queue_schedule"
                        | "concurrency_acquire"
                        | "circuit_acquire"
                        | "circuit_record"
                        | "fallback_select"
                )
                && b.inputs.is_empty()
                && b.order == 0
                && b.when.is_none()
                && b.failure_mode == FailureMode::Closed
                && (1..=5000).contains(&b.timeout_ms),
            "invalid builtin rate binding"
        );
        let (rule, proxy, route_id, state, parameters) = if matches!(
            b.phase.as_str(),
            "circuit_acquire" | "circuit_record" | "fallback_select"
        ) {
            let rule = self
                .circuit_builtins
                .get(&b.id)
                .context("missing managed circuit rule")?;
            (
                BuiltinRule::Circuit(rule),
                &rule.proxy,
                &rule.route,
                &rule.state,
                &rule.parameters,
            )
        } else {
            let mut matching = self.builtins.values().filter(|r| {
                r.provider.binding == b.id
                    && phase(r) == b.phase
                    && super::super::compile::owner(ownership, &r.proxy, &r.route).ok()
                        == Some(&b.workspace)
            });
            let flow = matching
                .next()
                .context("builtin binding requires a corresponding rule")?;
            ensure!(
                matching.next().is_none(),
                "give each builtin policy a distinct binding"
            );
            (
                BuiltinRule::Flow(flow),
                &flow.proxy,
                &flow.route,
                &flow.state,
                &flow.parameters,
            )
        };
        ensure!(
            super::super::compile::owner(ownership, proxy, route_id)? == b.workspace,
            "builtin target workspace mismatch"
        );
        let routes = if cfg.proxies.is_empty() && proxy == "default" {
            &cfg.routes
        } else {
            &cfg.proxies
                .iter()
                .find(|p| p.id == *proxy)
                .context("missing rate proxy")?
                .routes
        };
        let route = routes
            .iter()
            .find(|r| r.id == *route_id)
            .context("missing rate route")?;
        let methods = methods(route)?;
        ensure!(
            b.methods.is_empty() || b.methods == methods,
            "builtin method mismatch"
        );
        let fallback = match rule {
            BuiltinRule::Circuit(rule) if b.phase == "fallback_select" => {
                Some(rule.fallback.as_ref().context("missing fallback policy")?)
            }
            _ => None,
        };
        let config = if let Some(fallback) = fallback {
            super::fallback::project(fallback)?
        } else {
            serde_json::to_value(parameters)?
        };
        let domain = self
            .domains
            .get(&(b.workspace.clone(), state.domain.clone()))
            .context("missing local rate domain")?;
        // 只为已验证归属的目标运行发行版算法，异常不能把未准备的实例写入候选。
        let (policy, schema, implementation, format) =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| match rule {
                BuiltinRule::Flow(flow) => prepare_builtin(b, source, &config, flow, domain),
                BuiltinRule::Circuit(circuit) => {
                    if let Some(fallback) = fallback {
                        super::fallback::prepare(b, source, &config, fallback)
                    } else {
                        super::circuit::prepare(b, source, &config, circuit, domain)
                    }
                }
            }))
            .map_err(|_| anyhow::anyhow!("builtin rate preparation failed"))??;
        let artifact = digest(implementation);
        let grant = Arc::new(Grant {
            id: format!("@builtin.{}", b.id),
            workspace: b.workspace.clone(),
            artifact: artifact.clone(),
            phase: b.phase.clone(),
            entry: b.entry.clone(),
            scope: model::Scope {
                proxy: proxy.clone(),
                routes: vec![route.id.clone()],
                methods: methods.clone(),
            },
            limits: model::Limits {
                timeout_ms: b.timeout_ms,
                max_in_flight: domain.max_pending,
                max_input_bytes: domain.max_state_bytes,
                max_output_bytes: domain.max_state_bytes,
                ..Default::default()
            },
            ..Default::default()
        });
        let access = catalog.control.issue(
            grant.clone(),
            "naway",
            ownership.binding(&b.workspace).map(|v| v.owner),
        )?;
        let identity = digest(&serde_json::to_vec(&(b, &*grant, rule, format, schema))?);
        Ok(Bound {
            binding: b.clone(),
            grant,
            access,
            slot: OnceLock::new(),
            plugin: source.id.clone(),
            artifact,
            methods: methods.into_iter().collect(),
            when: None,
            config,
            contract: Default::default(),
            decision: None,
            remote_headers: None,
            rate: Some(policy),
            claim: false,
            response_seal: false,
            input_contracts: Default::default(),
            output_contracts: Default::default(),
            warn_on_err: b.warn_on_err.unwrap_or(warn),
            revoked: false,
            identity,
        })
    }

    /// 业务作用: 为命中路由编排唯一的串行计量操作，并锁定其状态归属。
    ///
    /// 参数说明:
    /// - `workspace`：经宿主解析的路由工作区。
    /// - `proxy`：拥有路由的代理标识。
    /// - `route`：用于复核方法、路径和回源形态的路由。
    /// - `ownership`：用于隔离租户、环境和工作区计量状态的候选归属。
    /// - `requirement`：预先批准的强制策略集合。
    /// - `plan`：等待关联受管速率步骤的执行计划。
    ///
    /// 返回: 满足覆盖、授权、排序和容量时将操作写入候选计划，否则拒绝。
    pub(in crate::extensions::platform) fn link(
        &mut self,
        workspace: &str,
        proxy: &str,
        route: &RouteCfg,
        ownership: &crate::control::ownership::OwnershipCatalog,
        requirement: Option<&RouteRequirement>,
        plan: &mut Plan,
    ) -> Result<()> {
        self.link_circuit(workspace, proxy, route, requirement, plan)?;
        let mut pending = self
            .flows
            .remove(&(proxy.to_owned(), route.id.clone()))
            .unwrap_or_default();
        let mut positions = BTreeSet::new();
        let required = requirement
            .map(|r| r.required_rates.as_slice())
            .unwrap_or_default();
        let required_queues = requirement
            .map(|r| r.required_queues.as_slice())
            .unwrap_or_default();
        let required_concurrency = requirement
            .map(|r| r.required_concurrency.as_slice())
            .unwrap_or_default();
        let bindings = plan
            .steps
            .iter()
            .enumerate()
            .filter(|(_, step)| {
                step.binding
                    .rate
                    .as_ref()
                    .is_some_and(|b| !matches!(b, Binding::Circuit(_) | Binding::Fallback(_)))
            })
            .map(|(i, _)| i)
            .collect::<BTreeSet<_>>();
        if pending.is_empty() {
            ensure!(
                bindings.is_empty()
                    && required.is_empty()
                    && required_queues.is_empty()
                    && required_concurrency.is_empty(),
                "rate_limit missing enabled rule"
            );
            return Ok(());
        }
        ensure!(
            pending.len() <= super::super::MAX_REFERENCES
                && pending
                    .iter()
                    .filter(|r| phase(r) == "queue_schedule")
                    .count()
                    <= 1,
            "rate chain or queue capacity"
        );
        super::policy::direct_route(route)?;
        let uri = route.uri.parse::<http::Uri>()?;
        ensure!(
            matches!(uri.scheme_str(), Some("http" | "https"))
                && uri.authority().is_some_and(|a| !a.as_str().contains('@'))
                && uri.query().is_none()
                && matches!(uri.path(), "" | "/")
                && route.entry_group.is_none()
                && route.early_data.is_none()
                && route.predicates.len() == 2
                && route.predicates.iter().any(|p| p
                    .strip_prefix("PathExact=")
                    .is_some_and(super::policy::literal))
                && plan.steps.iter().all(|s| matches!(
                    s.binding.binding.phase.as_str(),
                    "rate_limit"
                        | "queue_schedule"
                        | "concurrency_acquire"
                        | "circuit_acquire"
                        | "circuit_record"
                        | "fallback_select"
                        | "authenticate"
                        | "authorize"
                        | "admit"
                        | "request_headers"
                        | "response_headers"
                        | "route_matched"
                        | "on_error"
                        | "complete"
                        | "operation_claim"
                )),
            "rate_limit requires an exact ordinary HTTP route without redirects or early data"
        );
        let methods = methods(route)?;
        let owner = ownership.route_owner(proxy, &route.id);
        let mut ordered = BTreeSet::new();
        while !pending.is_empty() {
            // 规则依赖只能收窄现有顺序，不能提前取得排队或并发资源。
            let stage = ["rate_limit", "queue_schedule", "concurrency_acquire"]
                .into_iter()
                .find(|stage| pending.iter().any(|rule| *stage == phase(rule)))
                .context("missing managed admission stage")?;
            let mut ready = pending
                .iter()
                .enumerate()
                .filter(|(_, r)| phase(r) == stage && r.after.iter().all(|v| ordered.contains(v)));
            let index = ready
                .next()
                .context("rate dependency cycle or missing predecessor")?
                .0;
            ensure!(
                ready.next().is_none(),
                "ambiguous rate order, declare after"
            );
            let r = pending.remove(index);
            ordered.insert(r.id.clone());
            let position = plan
                .steps
                .iter()
                .position(|s| s.binding.binding.id == r.provider.binding)
                .context("rate binding not enabled on this route")?;
            positions.insert(position);
            let bound = &plan.steps[position].binding;
            let d = self
                .domains
                .get(&(workspace.to_owned(), r.state.domain.clone()))
                .context("rate domain not in this workspace")?;
            ensure!(
                self.attached.insert((workspace.to_owned(), d.id.clone()))
                    && r.state.scope == d.scope
                    && r.state.max_active_keys <= d.max_active_keys
                    && r.state.max_state_bytes <= d.max_state_bytes
                    && bound.binding.order == 0
                    && bound.when.is_none()
                    && bound.binding.timeout_ms <= d.receipt_ttl_ms
                    && bound.binding.phase == phase(&r)
                    && methods.iter().all(|m| bound.methods.contains(m)),
                "rate domain, method, order or capacity mismatch"
            );
            // 主体桶必须由路由自己的强制身份链提供，匿名或可跳过的策略不能建立主体状态。
            let principal_contract = if r.key == "principal" {
                ensure!(required.contains(&r.id), "principal rate must be required");
                let auth = requirement
                    .and_then(|required| required.authentication.as_ref())
                    .filter(|auth| auth.mode == "required")
                    .context("principal rate requires credential authentication")?;
                Some(auth)
            } else {
                None
            };
            let format = match bound.rate.as_ref().context("not a rate binding")? {
                Binding::Builtin(_) => {
                    ensure!(r.provider.kind == "builtin", "rate provider mismatch");
                    "builtin"
                }
                Binding::Queue(_) => {
                    ensure!(r.provider.kind == "builtin", "queue provider mismatch");
                    "queue.schedule.v1"
                }
                Binding::Concurrency(_) => {
                    ensure!(
                        r.provider.kind == "builtin",
                        "concurrency provider mismatch"
                    );
                    "concurrency.lease.v1"
                }
                Binding::Circuit(_) | Binding::Fallback(_) => {
                    anyhow::bail!("degrade binding in flow policy")
                }
                Binding::Remote(provider) => {
                    let grant = bound.grant.rate.as_ref().context("missing rate grant")?;
                    ensure!(
                        r.provider.kind == "plugin"
                            && methods
                                .iter()
                                .all(|method| grant.targets.iter().any(|t| t.route == route.id
                                    && &t.method == method
                                    && t.domain == d.id
                                    && t.policy == r.id
                                    && t.mode == "managed"
                                    && t.key.as_deref().unwrap_or("route") == r.key)),
                        "rate target not granted"
                    );
                    provider.link(bound, &r, d, grant.max_state_bytes)?;
                    &provider.contract.state_format
                }
            };
            let key = digest(&serde_json::to_vec(&(
                owner, workspace, proxy, &route.id, &r.id,
            ))?);
            let contract = digest(&serde_json::to_vec(&(
                &bound.artifact,
                // 内置桶自行承接参数变化。外部实现未证明跨配置兼容前不能复用其状态。
                bound
                    .binding
                    .builtin
                    .is_none()
                    .then_some((&bound.config, &r.state)),
                &bound.binding.entry,
                format,
                &d.id,
                &r.state.scope,
                &r.key,
                principal_contract,
            ))?);
            #[cfg(feature = "rate-ledger-pgsql")]
            let postgres = if let Some(settings) = &d.postgres {
                // 共享状态只能通过独立批准的固定业务入口接入，同一路由的回源持有确切账本凭据。
                ensure!(
                    required.contains(&r.id)
                        && bound.binding.timeout_ms <= 5000
                        && plan.rates.iter().all(|rate| rate.postgres.is_none()),
                    "PostgreSQL rate requires one mandatory shared policy per route"
                );
                let database = self
                    .databases
                    .entry(settings.database_env.clone())
                    .or_default()
                    .clone();
                let domain_key = digest(&serde_json::to_vec(&(&key, &d.id))?);
                let state_contract = digest(&serde_json::to_vec(&(
                    &contract,
                    &bound.config,
                    &r,
                    &route.uri,
                    &route.predicates,
                    d.max_pending,
                    d.max_receipts,
                    d.max_receipt_bytes,
                    d.receipt_ttl_ms,
                    d.max_snapshot_age_ms,
                    d.max_retry_ms,
                    bound.binding.timeout_ms,
                ))?);
                let grant_ref = digest(&serde_json::to_vec(&(&bound.identity, &settings.grant))?);
                Some(Arc::new(cluster::Backend::new(
                    database,
                    settings.clone(),
                    domain_key,
                    state_contract,
                    grant_ref,
                    cluster::Limits {
                        pending: d.max_pending as i64,
                        receipts: d.max_receipts as i64,
                        state_bytes: r.state.max_state_bytes,
                        snapshot_age_ms: d.max_snapshot_age_ms,
                        idle_ms: r.state.idle_ttl_ms as i64,
                        receipt_ms: d.receipt_ttl_ms as i64,
                        retry_ms: d.max_retry_ms,
                    },
                )))
            } else {
                None
            };
            plan.digest = digest(&serde_json::to_vec(&(
                "rate.v1",
                &plan.digest,
                &r,
                d,
                &contract,
            ))?);
            plan.required.insert(r.provider.binding.clone());
            plan.rates.push(Operation {
                position,
                key,
                contract,
                rule: r,
                domain: d.clone(),
                #[cfg(feature = "rate-ledger-pgsql")]
                postgres,
            });
        }
        ensure!(
            bindings == positions
                && required.iter().all(|id| plan
                    .rates
                    .iter()
                    .any(|op| op.rule.id == *id && phase(&op.rule) == "rate_limit"))
                && required_queues.iter().all(|id| plan
                    .rates
                    .iter()
                    .any(|op| op.rule.id == *id && phase(&op.rule) == "queue_schedule"))
                && required_concurrency.iter().all(|id| plan
                    .rates
                    .iter()
                    .any(|op| op.rule.id == *id && phase(&op.rule) == "concurrency_acquire")),
            "orphan rate binding or missing required policy"
        );
        // 限流入口没有属性输入或输出。仅重新排列这些位置，保持其他步骤的依赖索引不变。
        // 同一外部绑定可服务多项策略，步骤按第一次实际调用排列。
        let mut seen = BTreeSet::new();
        let mut slots = positions.into_iter();
        for op in &plan.rates {
            let id = &op.rule.provider.binding;
            if seen.insert(id) {
                let slot = slots.next().context("missing rate step")?;
                let index = plan
                    .steps
                    .iter()
                    .position(|s| s.binding.binding.id == *id)
                    .context("missing rate binding")?;
                plan.steps.swap(slot, index);
            }
        }
        for op in &mut plan.rates {
            op.position = plan
                .steps
                .iter()
                .position(|s| s.binding.binding.id == op.rule.provider.binding)
                .context("missing rate position")?;
        }
        plan.conditional_http = true;
        Ok(())
    }

    /// 业务作用: 在实际路由上关联不可拆分的熔断申请与记录入口。
    /// 参数说明:
    /// - `workspace`：路由权威归属。
    /// - `proxy`：拥有实际路由的代理。
    /// - `route`：候选的固定回源路由。
    /// - `requirement`：独立配置的路由保护下限。
    /// - `plan`：已确认位置的绑定计划。
    ///
    /// 返回: 整对入口可执行且合同唯一时关联到计划；缺失或歧义使候选失败。
    fn link_circuit(
        &mut self,
        workspace: &str,
        proxy: &str,
        route: &RouteCfg,
        requirement: Option<&RouteRequirement>,
        plan: &mut Plan,
    ) -> Result<()> {
        let required = requirement.map_or(&[][..], |r| &r.required_circuits[..]);
        let mut entries = plan.steps.iter().enumerate().filter(|(_, step)| {
            matches!(
                step.binding.rate,
                Some(Binding::Circuit(_) | Binding::Fallback(_))
            )
        });
        let Some(rule) = self.circuits.remove(&(proxy.to_owned(), route.id.clone())) else {
            ensure!(
                required.is_empty() && entries.next().is_none(),
                "orphan circuit binding or missing required policy"
            );
            return Ok(());
        };
        super::policy::direct_route_with_cache(route)?;
        let uri = route.uri.parse::<http::Uri>()?;
        // 固定且单次发送才能将一个许可与唯一真实响应对应。其它尝试拓扑须先有独立结算合同。
        ensure!(
            matches!(uri.scheme_str(), Some("http" | "https"))
                && uri.authority().is_some_and(|a| !a.as_str().contains('@'))
                && uri.query().is_none()
                && matches!(uri.path(), "" | "/")
                && route.entry_group.is_none()
                && route.early_data.is_none()
                && route.predicates.len() == 2
                && route.predicates.iter().any(|p| p
                    .strip_prefix("PathExact=")
                    .is_some_and(super::policy::literal))
                && plan.steps.iter().all(|s| matches!(
                    s.binding.binding.phase.as_str(),
                    "rate_limit"
                        | "queue_schedule"
                        | "concurrency_acquire"
                        | "circuit_acquire"
                        | "circuit_record"
                        | "fallback_select"
                        | "authenticate"
                        | "authorize"
                        | "admit"
                        | "request_headers"
                        | "response_headers"
                        | "route_matched"
                        | "on_error"
                        | "complete"
                        | "cache_lookup"
                        | "cache_miss_admit"
                        | "cache_store"
                )),
            "managed circuit requires an exact ordinary HTTP route with a single origin"
        );
        let domain = self
            .domains
            .get(&(workspace.to_owned(), rule.state.domain.clone()))
            .context("circuit domain not in this workspace")?;
        ensure!(
            domain.scope == "local" && domain.max_active_keys == 1,
            "circuit domain requires a single state"
        );
        let (acquire, a) = entries.next().context("missing circuit_acquire")?;
        let (record, r) = entries.next().context("missing circuit_record")?;
        // 上游以 5xx 结束不能证明写操作没有生效。仅安全读取可改写已发送的失败表示。
        ensure!(
            rule.fallback
                .as_ref()
                .is_none_or(|fallback| fallback.failures.is_empty())
                || a.binding
                    .methods
                    .iter()
                    .all(|method| matches!(method.as_str(), "GET" | "HEAD")),
            "final upstream fallback requires GET or HEAD"
        );
        let fallback = super::fallback::link(&rule, entries.next())?;
        ensure!(
            entries.next().is_none()
                && a.binding.binding.id == rule.providers.acquire.binding
                && r.binding.binding.id == rule.providers.record.binding
                && a.binding.binding.builtin == r.binding.binding.builtin
                && a.binding.artifact == r.binding.artifact
                && a.binding.config == r.binding.config
                && a.binding.methods == r.binding.methods
                && required.iter().all(|id| id == &rule.id)
                && self
                    .attached
                    .insert((workspace.to_owned(), domain.id.clone())),
            "managed circuit requires both roles, one provider and an exclusive domain"
        );
        let contract = digest(&serde_json::to_vec(&(
            "circuit.samples.v1",
            &a.binding.artifact,
            &a.binding.config,
            &route.uri,
            &route.predicates,
            &rule.state,
            domain,
        ))?);
        let key = digest(&serde_json::to_vec(&(
            workspace, proxy, &route.id, &rule.id,
        ))?);
        plan.digest = digest(&serde_json::to_vec(&(&plan.digest, &rule, &contract))?);
        plan.required.insert(rule.providers.acquire.binding);
        plan.required.insert(rule.providers.record.binding);
        plan.circuit = Some(super::circuit::Operation {
            acquire,
            record,
            fallback,
            policy: rule.id,
            domain: domain.id.clone(),
            key,
            contract,
            max_samples: super::circuit::samples(rule.state.max_state_bytes),
            max_pending: domain.max_pending,
        });
        plan.conditional_http = true;
        Ok(())
    }

    /// 业务作用: 在候选发布前核对每条声明都已找到真实路由。
    ///
    /// 参数说明: 无。
    ///
    /// 返回: 不存在未消费声明时通过；孤立规则会阻止发布。
    pub(in crate::extensions::platform) fn finish(&self) -> Result<()> {
        ensure!(
            self.flows.is_empty() && self.circuits.is_empty(),
            "managed rate rule has no matching route"
        );
        Ok(())
    }
}
