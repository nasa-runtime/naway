//! 每次实际申请可信授权依赖前核对目的地址、用途和期限。

use super::{
    super::{model, trace::Trace, Bound, Catalog, HeaderPermit, Plan},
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

    /// 业务作用: 将依赖准入绑定到具有单一用途、尚未创建发送端的外部 OPA 决策路径。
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
        let opa = route
            .opa_authorization
            .as_ref()
            .context("required OPA dependency missing")?;
        rule.uri.truncate(rule.uri.trim_end_matches('/').len());
        let origin: http::Uri = rule.uri.parse()?;
        let backend: http::Uri = route.uri.parse()?;
        // 依赖目标、多节点缓存及原始正文都有不同授权要求。当前预算只约束直接 OPA 求值。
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
                && super::policy::literal(&rule.path)
                && opa.engine == OpaEngineCfg::External
                && !opa.fail_open
                && !opa.input.include_body
                && opa.cache.as_ref().is_none_or(|cache| !cache.distributed)
                && opa.target.trim_end_matches('/') == rule.uri
                && opa.path == rule.path
                && matches!(origin.scheme_str(), Some("http" | "https"))
                && origin
                    .authority()
                    .is_some_and(|authority| !authority.as_str().contains('@'))
                && origin.path() == "/"
                && origin.query().is_none()
                && matches!(backend.scheme_str(), Some("http" | "https"))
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
            "dependency admission requires an exact direct OPA route without fail-open"
        );
        plan.digest = digest(&serde_json::to_vec(&(
            &plan.digest,
            &rule,
            opa.timeout_ms,
            &route.uri,
        ))?);
        plan.required.insert(binding.id.clone());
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

pub(crate) struct Permit {
    pub header: HeaderPermit,
    pub timeout: Duration,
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
    let step = &plan.steps[op.position];
    let trace = parts.extensions.get::<Trace>().cloned().unwrap_or_default();
    trace.enter();
    let span = trace.span("binding", Some(op.position), None);
    step.metrics.calls.fetch_add(1, Ordering::Relaxed);
    let result = (|| {
        // 先复验同代权限再运行有限裁决，连接就绪后由发送端同步复验。
        let lease = Arc::new(plan.generation.acquire_for(
            plan,
            &parts.method,
            Some("dependency_admit"),
        )?);
        let mut used = vec![false; plan.steps.len()];
        used[op.position] = true;
        let _gate = lease.validate_active(&used)?;
        let _capacity = lease.slots[op.position]
            .as_ref()
            .context("dependency grant missing")?
            .permit()
            .map_err(|_| anyhow::anyhow!("dependency admission capacity unavailable"))?;
        span.dispatched();
        let timeout = (DEPENDENCY.admit)(Input {
            approved_uri: &op.policy.uri,
            approved_path: &op.policy.path,
            actual_uri: &opa.upstream,
            actual_path: &opa.path,
            denied: op.policy.deny,
            approved_timeout: Duration::from_millis(op.policy.timeout_ms),
            remaining: opa.timeout(),
        })
        .context("dependency admission denied")?;
        Ok(Some(Permit {
            header: HeaderPermit {
                lease: lease.clone(),
                send: Arc::from(used),
            },
            timeout,
        }))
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
