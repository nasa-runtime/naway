//! 每次实际申请可信授权依赖前核对目的地址、用途和期限。

use super::{
    super::{lifecycle::Lease, model, trace::Trace, Bound, Catalog, HeaderPermit, Plan},
    host_builtin,
};
use crate::{
    config::model::{OpaEngineCfg, RouteCfg},
    control::ownership::OwnershipCatalog,
    security::opa::OpaPolicy,
};
use anyhow::{ensure, Context, Result};
use http::request::Parts;
use naway_builtin_boundary_policy::DEPENDENCY;
use naway_plugin::{dependency_admit::Input, digest, identifier};
use std::{
    collections::BTreeMap,
    sync::{atomic::Ordering, Arc},
    time::Duration,
};

pub(in crate::extensions::platform) struct Rules(
    BTreeMap<(String, String), model::DependencyPolicy>,
);

pub(in crate::extensions::platform) struct Operation {
    position: usize,
    policy: model::DependencyPolicy,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum LookupKind {
    Redis,
    Https,
}

impl LookupKind {
    /// 业务作用：为真实请求及其准入策略确定唯一受管认证传输。
    /// 参数说明:
    /// - `grant`：已获准并确认含查询许可的入口合同。
    ///
    /// 返回：批准 `service.call` 时使用 HTTPS，其余受管入口按独立 Redis 合同处理。
    pub(super) fn for_grant(grant: &model::Grant) -> Self {
        if super::http_accounts::selected(grant) {
            Self::Https
        } else {
            Self::Redis
        }
    }
}

/// 业务作用：将认证依赖的读取许可绑定到其具体传输合同。
/// 参数说明:
/// - `rule`：独立批准的依赖策略。
///
/// 返回：声明 Redis 或 HTTPS 时返回相应目标，OPA 使用自己的目的地址合同。
fn lookup_target(rule: &model::DependencyPolicy) -> Option<(LookupKind, &model::DependencyLookup)> {
    rule.redis_lookup
        .as_ref()
        .map(|target| (LookupKind::Redis, target))
        .or_else(|| {
            rule.http_lookup
                .as_ref()
                .map(|target| (LookupKind::Https, target))
        })
}

impl Rules {
    /// 业务作用: 冻结由部署方独立批准的依赖作用域及预算。
    ///
    /// 参数说明:
    /// - `spec`：同代扩展目录。
    ///
    /// 返回: 目标身份和有限预算均可验证时得到绑定索引。
    pub(in crate::extensions::platform) fn new(spec: &model::Extensions) -> Result<Self> {
        ensure!(
            spec.dependency_policies.len() <= 128,
            "too many dependency policies"
        );
        let mut items = BTreeMap::new();
        for item in &spec.dependency_policies {
            for id in [&item.id, &item.proxy, &item.route, &item.binding] {
                identifier(id)?;
            }
            // 每份许可只认一个依赖用途，不能借另一个阶段的目的地址取得读取资格。
            match (&item.uri, &item.path, &item.redis_lookup, &item.http_lookup) {
                (Some(_), Some(_), None, None) => {}
                (None, None, Some(target), None) if cfg!(feature = "redis-runtime") => {
                    for value in [&target.alias, &target.resource, &target.revision] {
                        identifier(value)?;
                    }
                }
                (None, None, None, Some(target)) => {
                    for value in [&target.alias, &target.resource, &target.revision] {
                        identifier(value)?;
                    }
                }
                _ => anyhow::bail!("dependency admission requires one managed target"),
            }
            ensure!(
                (10..=30_000).contains(&item.timeout_ms)
                    && items
                        .insert((item.workspace.clone(), item.binding.clone()), item.clone())
                        .is_none(),
                "invalid dependency policy timeout or binding"
            );
        }
        Ok(Self(items))
    }

    /// 业务作用: 只对真实归属路由签发固定授权依赖的使用许可。
    ///
    /// 参数说明:
    /// - `binding`：部署方启用的内置依赖入口声明。
    /// - `catalog`：同代权限目录。
    /// - `ownership`：路由实际归属的权威。
    ///
    /// 返回: 入口及归属均符合批准范围时生成一个本地绑定。
    pub(in crate::extensions::platform) fn builtin(
        &self,
        binding: &model::Binding,
        catalog: &Catalog,
        ownership: &OwnershipCatalog,
    ) -> Result<Bound> {
        let policy = self
            .0
            .get(&(binding.workspace.clone(), binding.id.clone()))
            .context("dependency policy missing")?;
        host_builtin::Contract {
            id: DEPENDENCY.id,
            api: DEPENDENCY.api,
            entry: DEPENDENCY.entry,
            implementation: DEPENDENCY.implementation,
            proxy: &policy.proxy,
            route: &policy.route,
            methods: &["GET".to_owned()],
            max_in_flight: 128,
        }
        .issue(binding, policy, catalog, ownership)
    }

    /// 业务作用: 将依赖准入绑定到路由中获准的单一 OPA 求值或认证读取。
    ///
    /// 参数说明:
    /// - `route`：一个公开 HTTP 路由。
    /// - `requirement`：独立持有的依赖保护要求。
    /// - `plan`：实际启用的有序插件操作。
    ///
    /// 返回: 配置与真实依赖严格一致时关联固定目标，匿名降级及共享依赖未受管时拒绝候选。
    pub(in crate::extensions::platform) fn link(
        &mut self,
        route: &RouteCfg,
        requirement: Option<&model::RouteRequirement>,
        plan: &mut Plan,
    ) -> Result<()> {
        let expected = requirement.and_then(|rule| rule.dependency_policy.as_deref());
        let mut steps = plan
            .steps
            .iter()
            .enumerate()
            .filter(|(_, step)| step.binding.binding.phase == "dependency_admit");
        let Some((position, step)) = steps.next() else {
            ensure!(expected.is_none(), "required dependency admission missing");
            return Ok(());
        };
        let binding = &step.binding.binding;
        let mut rule = self
            .0
            .remove(&(binding.workspace.clone(), binding.id.clone()))
            .context("dependency policy not independently approved")?;
        let resource = requirement
            .and_then(|item| item.resource.as_ref())
            .context("dependency route resource missing")?;
        let path = route
            .predicates
            .iter()
            .find_map(|value| value.strip_prefix("PathExact="))
            .context("dependency admission requires exact path")?;
        let backend: http::Uri = route.uri.parse()?;
        let fixed_backend = matches!(backend.scheme_str(), Some("http" | "https"))
            || (lookup_target(&rule).is_some() && backend.scheme_str() == Some("lb"));
        // 执行目标必须是静态确定的保护路由，候选不能把依赖资格借给其他路由或业务终端。
        ensure!(
            binding.builtin.is_some()
                && expected == Some(rule.id.as_str())
                && steps.next().is_none()
                && resource.proxy == rule.proxy
                && resource.path_prefix == path
                && resource.methods == ["GET"]
                && route.predicates.len() == 2
                && route.predicates.iter().any(|item| item == "Method=GET")
                && super::policy::literal(path)
                && fixed_backend
                && backend.authority().is_some()
                && !route.uri.contains(['$', '{', '}'])
                && route.layer.is_none()
                && route.entry_group.is_none()
                && route.early_data.is_none()
                && route
                    .filters
                    .iter()
                    .all(|filter| filter.split_ascii_whitespace().next() == Some("auth_basic"))
                && plan.steps.iter().all(|step| matches!(
                    step.binding.binding.phase.as_str(),
                    "route_pre_auth"
                        | "route_matched"
                        | "authenticate"
                        | "authorize"
                        | "admit"
                        | "request_headers"
                        | "response_headers"
                        | "complete"
                        | "dependency_admit"
                )),
            "dependency admission requires an approved exact direct HTTP route"
        );
        let id = binding.id.clone();
        if let Some((kind, target)) = lookup_target(&rule) {
            let (actual, grant) = route_lookup(plan, route)?;
            ensure!(
                kind == actual && lookup_matches(target, grant),
                "authentication lookup outside dependency policy"
            );
            plan.digest = digest(&serde_json::to_vec(&(
                &plan.digest,
                &rule,
                grant.timeout_ms,
                &route.uri,
            ))?);
        } else {
            let timeout = approve_opa(&mut rule, route)?;
            plan.digest = digest(&serde_json::to_vec(&(
                &plan.digest,
                &rule,
                timeout,
                &route.uri,
            ))?);
        }
        plan.required.insert(id);
        plan.dependencies = Some(Operation {
            position,
            policy: rule,
        });
        Ok(())
    }

    /// 业务作用: 拒绝独立依赖声明脱离实际派发点。
    ///
    /// 参数说明: 无。
    ///
    /// 返回: 全部声明已挂载时成功。
    pub(in crate::extensions::platform) fn finish(&self) -> Result<()> {
        ensure!(self.0.is_empty(), "dependency policy not attached");
        Ok(())
    }
}

/// 业务作用：核对 OPA 执行端和独立依赖批准，保证失败关闭及本机单飞语义。
/// 参数说明:
/// - `rule`：待规范化的独立依赖许可。
/// - `route`：实际发起 OPA 求值的路由。
///
/// 返回：确认一致时返回路由 OPA 的原始预算，目的不一致或允许匿名放行时拒绝候选。
fn approve_opa(rule: &mut model::DependencyPolicy, route: &RouteCfg) -> Result<u64> {
    let opa = route
        .opa_authorization
        .as_ref()
        .context("required OPA dependency missing")?;
    let uri = rule.uri.as_mut().context("approved OPA origin missing")?;
    let path = rule.path.as_deref().context("approved OPA path missing")?;
    uri.truncate(uri.trim_end_matches('/').len());
    let origin: http::Uri = uri.parse()?;
    ensure!(
        super::policy::literal(path)
            && opa.engine == OpaEngineCfg::External
            && !opa.fail_open
            && !opa.input.include_body
            && opa.cache.as_ref().is_none_or(|cache| !cache.distributed)
            && opa.target.trim_end_matches('/') == uri.as_str()
            && opa.path == path
            && matches!(origin.scheme_str(), Some("http" | "https"))
            && origin
                .authority()
                .is_some_and(|authority| !authority.as_str().contains('@'))
            && origin.path() == "/"
            && origin.query().is_none(),
        "dependency admission requires an exact direct OPA route without fail-open"
    );
    Ok(opa.timeout_ms)
}

/// 业务作用：限定受管读取依赖只能服务同一路由内实际安装的唯一认证入口。
/// 参数说明:
/// - `plan`：已校验的路由执行计划。
/// - `route`：声明依赖和业务目标的路由。
///
/// 返回：唯一认证者持有的查询许可，匿名、多个查询目标或同时要求 OPA 时拒绝候选。
fn route_lookup<'a>(
    plan: &'a Plan,
    route: &RouteCfg,
) -> Result<(LookupKind, &'a model::LookupGrant)> {
    ensure!(
        plan.protection.is_some() && route.opa_authorization.is_none(),
        "authentication lookup requires a protected route with one dependency"
    );
    let mut issuers = plan.steps.iter().filter(|step| {
        step.binding.binding.phase == "authenticate" && step.binding.decision.is_some()
    });
    let entry = issuers
        .next()
        .context("managed lookup authentication missing")?;
    ensure!(
        issuers.next().is_none(),
        "ambiguous authentication dependency"
    );
    let grant = entry
        .binding
        .grant
        .principal
        .as_ref()
        .and_then(|issuer| issuer.lookup.as_ref())
        .context("managed lookup grant missing")?;
    Ok((LookupKind::for_grant(&entry.binding.grant), grant))
}

/// 业务作用：把独立依赖许可和认证查询约束在相同的逻辑资源和修订上。
/// 参数说明:
/// - `target`：部署方独立批准的认证依赖。
/// - `grant`：当前实际认证入口持有的查询许可。
///
/// 返回：别名、资源和修订完全一致时为真。
fn lookup_matches(target: &model::DependencyLookup, grant: &model::LookupGrant) -> bool {
    target.alias == grant.alias
        && target.resource == grant.resource
        && target.revision == grant.revision
}

pub(crate) struct Permit {
    pub header: HeaderPermit,
    pub timeout: Duration,
    pub(super) position: usize,
}

impl Permit {
    /// 业务作用: 确认外部返回的相关结果仍可应用到原请求。
    ///
    /// 参数说明: 无。
    ///
    /// 返回: 原代授权连续时返回真，失权后的回复不能被作为业务放行。
    pub(crate) fn valid(&self) -> bool {
        self.header.lease.validate_active(&self.header.send).is_ok()
    }

    /// 业务作用：在等待认证依赖容量或传输时响应独立依赖权限的撤销。
    /// 参数说明: 无。
    ///
    /// 返回：权限失效时完成，调用方立即取消未完成的读操作。
    pub(super) async fn revoked(&self) {
        if let Some(slot) = self.header.lease.slots[self.position].as_ref() {
            slot.revoked().await;
        }
    }
}

impl Operation {
    /// 业务作用：在真实依赖申请处统一记录裁决，并固定作用域、限额和独立撤权许可。
    /// 参数说明:
    /// - `plan`：原请求持有的编译计划。
    /// - `trace`：该请求的跟踪句柄。
    /// - `open`：为本次依赖操作取得合格租约。
    /// - `facts`：固定的批准目标、实际目标和剩余时限。
    ///
    /// 返回：裁决通过后交出单次依赖许可，失败时阻断实际调用。
    fn issue(
        &self,
        plan: &Arc<Plan>,
        trace: &Trace,
        open: impl FnOnce() -> Result<Arc<Lease>>,
        facts: Input<'_>,
    ) -> Result<Permit> {
        let step = &plan.steps[self.position];
        trace.enter();
        let span = trace.span("binding", Some(self.position), None);
        step.metrics.calls.fetch_add(1, Ordering::Relaxed);
        let result = (|| {
            // 先复验同代权限再运行有限裁决，连接或队列等待后的实际移交另行复验。
            let lease = open()?;
            let mut used = vec![false; plan.steps.len()];
            used[self.position] = true;
            let _gate = lease.validate_active(&used)?;
            let _capacity = lease.slots[self.position]
                .as_ref()
                .context("dependency grant missing")?
                .permit()
                .map_err(|_| anyhow::anyhow!("dependency admission capacity unavailable"))?;
            span.dispatched();
            let timeout = (DEPENDENCY.admit)(facts).context("dependency admission denied")?;
            Ok(Permit {
                header: HeaderPermit {
                    lease: lease.clone(),
                    send: Arc::from(used),
                },
                timeout,
                position: self.position,
            })
        })();
        if result.is_ok() {
            step.metrics.continued.fetch_add(1, Ordering::Relaxed);
            span.finish("continued");
        } else {
            step.metrics.denied.fetch_add(1, Ordering::Relaxed);
            span.finish("denied");
        }
        result
    }

    /// 业务作用：识别由认证查询消费的计划位置，只有实际进入查询时才附加到请求使用集合。
    /// 参数说明: 无。
    ///
    /// 返回：认证读取依赖的位置，OPA 依赖由自己的派发路径管理。
    pub(super) fn lookup_position(&self) -> Option<usize> {
        lookup_target(&self.policy).map(|_| self.position)
    }
}

/// 业务作用：在受管认证真正申请依赖调用时，复验独立批准和实际查询资源。
/// 参数说明:
/// - `plan`：同一请求的编译计划。
/// - `lease`：认证请求正在使用的授权槽位。
/// - `trace`：承载依赖裁决的请求跟踪。
/// - `kind`：将采用的确切依赖传输合同。
/// - `grant`：本次查询使用的认证入口授权。
/// - `remaining`：原认证调用剩余期限。
///
/// 返回：已签发且有界的读取许可，未配置独立阶段时沿用原查询行为。
pub(super) fn admit_lookup(
    plan: &Arc<Plan>,
    lease: &Arc<Lease>,
    trace: &Trace,
    kind: LookupKind,
    grant: &model::LookupGrant,
    remaining: Duration,
) -> Result<Option<Permit>> {
    let Some(op) = &plan.dependencies else {
        return Ok(None);
    };
    let Some((expected, target)) = lookup_target(&op.policy) else {
        return Ok(None);
    };
    op.issue(
        plan,
        trace,
        || Ok(lease.clone()),
        Input {
            approved_uri: &target.resource,
            approved_path: &target.revision,
            actual_uri: &grant.resource,
            actual_path: &grant.revision,
            denied: op.policy.deny || expected != kind || target.alias != grant.alias,
            approved_timeout: Duration::from_millis(op.policy.timeout_ms),
            remaining,
        },
    )
    .map(Some)
}

/// 业务作用：在读取和使用认证结果前复核独立依赖的现役权限。
/// 参数说明:
/// - `permit`：本次查询取得的可选依赖许可。
///
/// 返回：未配置独立准入或原许可仍有效时通过，撤权后的查询与结果全部拒绝。
pub(super) fn validate_lookup_permit(
    permit: Option<&Permit>,
) -> Result<(), super::super::supervision::Fault> {
    if permit.is_none_or(Permit::valid) {
        Ok(())
    } else {
        Err(super::super::supervision::Fault::Unavailable)
    }
}

/// 业务作用：使认证查询和依赖结果的交付等待可响应独立撤权。
/// 参数说明:
/// - `permit`：本次查询取得的独立许可，未启用时由原认证许可负责取消。
///
/// 返回：依赖授权已经失效时完成；未配置独立依赖时保持等待。
pub(super) async fn lookup_revoked(permit: Option<&Permit>) {
    match permit {
        Some(permit) => permit.revoked().await,
        None => std::future::pending().await,
    }
}

/// 业务作用: 在单飞选中实际外呼后、连接准备前核对批准的依赖和时间预算。
///
/// 参数说明:
/// - `plan`：原请求固定的路由插件计划。
/// - `parts`：宿主已经验证的请求方法和诊断记录。
/// - `opa`：真实即将执行的 OPA 配置及固定目的地址。
///
/// 返回: 未配置时走原合同，合法时返回一次发送的受限许可，拒绝在建立客户端前结束。
pub(crate) fn admit(plan: &Arc<Plan>, parts: &Parts, opa: &OpaPolicy) -> Result<Option<Permit>> {
    let Some(op) = &plan.dependencies else {
        return Ok(None);
    };
    if lookup_target(&op.policy).is_some() {
        return Ok(None);
    }
    let trace = parts.extensions.get::<Trace>().cloned().unwrap_or_default();
    op.issue(
        plan,
        &trace,
        || {
            plan.generation
                .acquire_for(plan, &parts.method, Some("dependency_admit"))
                .map(Arc::new)
        },
        Input {
            approved_uri: op
                .policy
                .uri
                .as_deref()
                .context("approved OPA origin missing")?,
            approved_path: op
                .policy
                .path
                .as_deref()
                .context("approved OPA path missing")?,
            actual_uri: &opa.upstream,
            actual_path: &opa.path,
            denied: op.policy.deny,
            approved_timeout: Duration::from_millis(op.policy.timeout_ms),
            remaining: opa.timeout(),
        },
    )
    .map(Some)
}
