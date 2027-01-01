//! 解码工作在申请解码器、输入和输出预算之前获得一次隔离许可。

use super::{
    super::{lifecycle::Lease, model, trace::Trace, Bound, Catalog, Plan},
    host_builtin,
};
use crate::{config::model::RouteCfg, control::ownership::OwnershipCatalog};
use anyhow::{ensure, Context, Result};
use http::request::Parts;
use naway_builtin_boundary_policy::BODY_WORK;
use naway_plugin::{
    body_work_admit::{Budget, Decision, Encoding, Input},
    digest, identifier,
};
use std::{
    collections::BTreeMap,
    sync::{atomic::Ordering, Arc},
};

pub(in crate::extensions::platform) struct Rules(BTreeMap<(String, String), model::BodyWorkPolicy>);

pub(in crate::extensions::platform) struct Operation {
    position: usize,
    policy: model::BodyWorkPolicy,
}

pub(crate) struct Permit {
    lease: Arc<Lease>,
    used: Arc<[bool]>,
    pub budget: Budget,
}

pub(crate) enum Rejection {
    Limit,
    Unavailable,
}

impl Rules {
    /// 业务作用: 为已批准的正文工作准备有限的输入、展开及时间预算目录。
    ///
    /// 参数说明:
    /// - `spec`：同一候选声明的受管工作保护策略。
    ///
    /// 返回: 绑定唯一且各资源上界可表示时生成只读索引。
    pub(in crate::extensions::platform) fn new(spec: &model::Extensions) -> Result<Self> {
        ensure!(
            spec.body_work_policies.len() <= 128,
            "too many body work policies"
        );
        let mut entries = BTreeMap::new();
        for rule in &spec.body_work_policies {
            for id in [&rule.id, &rule.proxy, &rule.route, &rule.binding] {
                identifier(id)?;
            }
            ensure!(
                (1..=1 << 30).contains(&rule.max_encoded_bytes)
                    && (1..=1 << 30).contains(&rule.max_decoded_bytes)
                    && (1..=300_000).contains(&rule.timeout_ms)
                    && entries
                        .insert((rule.workspace.clone(), rule.binding.clone()), rule.clone())
                        .is_none(),
                "invalid body work budget or binding"
            );
        }
        Ok(Self(entries))
    }

    /// 业务作用: 按原工作区归属签发固定请求解码许可。
    ///
    /// 参数说明:
    /// - `binding`：部署方启用的本地正文工作入口。
    /// - `catalog`：当前批准的许可目录。
    /// - `ownership`：部署方固定的路由控制权威。
    ///
    /// 返回: 允许同一固定 POST 路由运行指定的解码裁决。
    pub(in crate::extensions::platform) fn builtin(
        &self,
        binding: &model::Binding,
        catalog: &Catalog,
        ownership: &OwnershipCatalog,
    ) -> Result<Bound> {
        let rule = self
            .0
            .get(&(binding.workspace.clone(), binding.id.clone()))
            .context("body work rule missing")?;
        host_builtin::Contract {
            id: BODY_WORK.id,
            api: BODY_WORK.api,
            entry: BODY_WORK.entry,
            implementation: BODY_WORK.implementation,
            proxy: &rule.proxy,
            route: &rule.route,
            methods: &["POST".to_owned()],
            max_in_flight: 64,
        }
        .issue(binding, rule, catalog, ownership)
    }

    /// 业务作用: 证明统一的正文解码安装点能覆盖受保护入口的全部请求表示。
    ///
    /// 参数说明:
    /// - `route`：物化后的固定路由。
    /// - `requirement`：独立于启用引用的正文保护声明。
    /// - `plan`：候选的阶段计划。
    ///
    /// 返回: 批准规则与真实解码器完整关联；解码未启用或可能提前消费正文时拒绝。
    pub(in crate::extensions::platform) fn link(
        &mut self,
        route: &RouteCfg,
        requirement: Option<&model::RouteRequirement>,
        plan: &mut Plan,
    ) -> Result<()> {
        let expected = requirement.and_then(|rule| rule.body_work_policy.as_deref());
        let mut steps = plan
            .steps
            .iter()
            .enumerate()
            .filter(|(_, step)| step.binding.binding.phase == "body_work_admit");
        let Some((position, step)) = steps.next() else {
            ensure!(expected.is_none(), "required body work policy missing");
            return Ok(());
        };
        let binding = &step.binding.binding;
        let policy = self
            .0
            .remove(&(binding.workspace.clone(), binding.id.clone()))
            .context("body work is not independently approved")?;
        let resource = requirement
            .and_then(|rule| rule.resource.as_ref())
            .context("body work resource missing")?;
        let path = route
            .predicates
            .iter()
            .find_map(|value| value.strip_prefix("PathExact="))
            .context("body work route requires an exact path")?;
        let origin: http::Uri = route.uri.parse()?;
        let args = route
            .filters
            .iter()
            .find_map(|filter| filter.strip_prefix("request_decompression "))
            .context("managed body work needs explicit decompression")?;
        // 保留真正的解码器和原资源限制，当前入口无其它能抢先读取原始实体的过滤器。
        ensure!(
            binding.builtin.is_some()
                && expected == Some(policy.id.as_str())
                && steps.next().is_none()
                && resource.proxy == policy.proxy
                && resource.path_prefix == path
                && resource.methods == ["POST"]
                && route.predicates.len() == 2
                && route.predicates.iter().any(|item| item == "Method=POST")
                && super::policy::literal(path)
                && matches!(origin.scheme_str(), Some("http" | "https"))
                && origin
                    .authority()
                    .is_some_and(|authority| !authority.as_str().contains('@'))
                && !route.uri.contains(['$', '{', '}'])
                && route.filters.len() == 1
                && crate::io::request_decompression::parse(args)?.is_some()
                && route.layer.is_none()
                && route.early_data.is_none()
                && route.entry_group.is_none()
                && route.opa_authorization.is_none()
                && plan.steps.iter().all(|step| matches!(
                    step.binding.binding.phase.as_str(),
                    "route_matched"
                        | "request_headers"
                        | "request_body"
                        | "request_body_stream"
                        | "request_trailers"
                        | "response_headers"
                        | "complete"
                        | "body_work_admit"
                )),
            "body work approval requires a single exact HTTP route with request decompression"
        );
        plan.digest = digest(&serde_json::to_vec(&(
            &plan.digest,
            &policy,
            &route.uri,
            args,
        ))?);
        plan.required.insert(binding.id.clone());
        plan.body_work = Some(Operation {
            position,
            policy,
        });
        Ok(())
    }

    /// 业务作用: 防止没有实际解码管线的正文工作批准进入有效目录。
    ///
    /// 参数说明: 无。
    ///
    /// 返回: 所有声明已成功挂载时通过。
    pub(in crate::extensions::platform) fn finish(&self) -> Result<()> {
        ensure!(self.0.is_empty(), "body work policy not attached");
        Ok(())
    }
}

impl Permit {
    /// 业务作用: 防止撤权后继续读取或展开原请求正文。
    ///
    /// 参数说明: 无。
    ///
    /// 返回: 原代许可能够覆盖下一次解码轮询时返回真。
    pub(crate) fn valid(&self) -> bool {
        self.lease.validate_active(&self.used).is_ok()
    }
}

/// 业务作用: 在已识别编码的正文进入解码器之前取得一次许可。
///
/// 参数说明:
/// - `plan`：已命中路由的同代插件计划。
/// - `parts`：宿主完成协议校验的请求头。
/// - `encoding`：原始实体经过宿主验证的单层内容编码。
/// - `length`：原始实体已知长度，未知时依靠累计字节边界。
/// - `host`：全局限制与该路由解码器共有的硬上界。
///
/// 返回: 与原解码政策相交的额度和连续权限。无授权或超限时拒绝构造解码器。
pub(crate) fn admit(
    plan: &Arc<Plan>,
    parts: &Parts,
    encoding: Encoding,
    length: Option<u64>,
    host: Budget,
) -> Result<Option<Permit>, Rejection> {
    let Some(op) = &plan.body_work else {
        return Ok(None);
    };
    let step = &plan.steps[op.position];
    let trace = parts.extensions.get::<Trace>().cloned().unwrap_or_default();
    trace.enter();
    let span = trace.span("binding", Some(op.position), None);
    step.metrics.calls.fetch_add(1, Ordering::Relaxed);
    let result = (|| {
        // 只有有效的原代权限可以申请真实解码资源，失权不会跳过 mandatory 解码。
        let lease = Arc::new(
            plan.generation
                .acquire_for(plan, &parts.method, Some("body_work_admit"))
                .map_err(|_| Rejection::Unavailable)?,
        );
        let mut used = vec![false; plan.steps.len()];
        used[op.position] = true;
        let _gate = lease
            .validate_active(&used)
            .map_err(|_| Rejection::Unavailable)?;
        let _capacity = lease.slots[op.position]
            .as_ref()
            .ok_or(Rejection::Unavailable)?
            .permit()
            .map_err(|_| Rejection::Unavailable)?;
        span.dispatched();
        let rule = &op.policy;
        match (BODY_WORK.admit)(Input {
            encoding,
            declared_bytes: length,
            host,
            allowed: !rule.deny,
            approved: Budget {
                encoded_bytes: rule.max_encoded_bytes,
                decoded_bytes: rule.max_decoded_bytes,
                timeout_ms: rule.timeout_ms,
            },
        }) {
            Decision::Grant(budget) => Ok(Some(Permit {
                budget,
                lease: lease.clone(),
                used: Arc::from(used),
            })),
            Decision::Limit => Err(Rejection::Limit),
            Decision::Deny => Err(Rejection::Unavailable),
        }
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
