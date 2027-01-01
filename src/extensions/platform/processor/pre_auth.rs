//! 路由早期防护只消费已核验的入口事实，在读取正文或调用认证前给出固定动作。

use super::{
    super::{model, trace::Trace, Bound, Catalog, Plan},
    host_builtin,
};
use crate::{
    config::model::{GatewayConfig, RouteCfg},
    control::ownership::OwnershipCatalog,
};
use anyhow::{ensure, Context, Result};
use http::{request::Parts, HeaderValue};
use naway_builtin_boundary_policy::PRE_AUTH;
use naway_plugin::{
    digest, identifier,
    route_pre_auth::{Request, Verdict},
};
use std::{
    collections::BTreeMap,
    sync::{atomic::Ordering, Arc},
};

pub(in crate::extensions::platform) struct Rules(BTreeMap<(String, String), model::PreAuthPolicy>);

pub(in crate::extensions::platform) struct Operation {
    position: usize,
    max_body_bytes: Option<u64>,
    deny: bool,
    challenge: Option<HeaderValue>,
}

pub(crate) enum Rejection {
    Forbidden,
    BodyLimit,
    Challenge(HeaderValue),
    Unavailable,
}

impl Rules {
    /// 业务作用: 冻结部署方批准的静态早期准入规则及挑战身份。
    ///
    /// 参数说明:
    /// - `spec`：同一候选中的早期策略目录。
    ///
    /// 返回: 返回有限策略索引，未知身份、无效方法和重复绑定会拒绝候选。
    pub(in crate::extensions::platform) fn new(spec: &model::Extensions) -> Result<Self> {
        ensure!(
            spec.pre_auth_policies.len() <= 128,
            "too many pre-auth policies"
        );
        let mut policies = BTreeMap::new();
        for policy in &spec.pre_auth_policies {
            for id in [&policy.id, &policy.proxy, &policy.route, &policy.binding] {
                identifier(id)?;
            }
            if let Some(realm) = &policy.challenge_realm {
                identifier(realm)?;
            }
            naway_plugin::unique(&policy.methods, 2)?;
            ensure!(
                !policy.methods.is_empty()
                    && policy
                        .methods
                        .iter()
                        .all(|method| matches!(method.as_str(), "GET" | "POST"))
                    && policy
                        .max_body_bytes
                        .is_none_or(|size| size <= 16 * 1024 * 1024)
                    && (!policy.deny || policy.challenge_realm.is_none())
                    && (policy.challenge_realm.is_none() || policy.methods == ["GET"])
                    && policies
                        .insert(
                            (policy.workspace.clone(), policy.binding.clone()),
                            policy.clone()
                        )
                        .is_none(),
                "invalid pre-auth policy bounds"
            );
        }
        Ok(Self(policies))
    }

    /// 业务作用: 为早于业务认证的固定路由阶段签发许可，挑战只能依赖实际 TLS 边缘身份。
    ///
    /// 参数说明:
    /// - `binding`：部署方启用的固定入口。
    /// - `cfg`：拥有实际 TLS listener 的候选。
    /// - `catalog`：独立撤权目录。
    /// - `ownership`：节点的实际工作区归属。
    ///
    /// 返回: 路由控制权威和证书证据可验证时签发有限阶段绑定。
    pub(in crate::extensions::platform) fn builtin(
        &self,
        binding: &model::Binding,
        cfg: &GatewayConfig,
        catalog: &Catalog,
        ownership: &OwnershipCatalog,
    ) -> Result<Bound> {
        let policy = self
            .0
            .get(&(binding.workspace.clone(), binding.id.clone()))
            .context("pre-auth policy missing")?;
        if policy.challenge_realm.is_some() {
            let proxy = cfg
                .proxies
                .iter()
                .find(|proxy| proxy.id == policy.proxy)
                .context("challenge requires a dedicated TLS proxy")?;
            let auth = proxy
                .tls
                .as_ref()
                .and_then(|tls| tls.client_auth.as_ref())
                .context("challenge requires a verified edge CA")?;
            // 专用入口从自己的证书校验获得证明。客户端自报字段和其它协议不能冒充该边缘。
            ensure!(
                !proxy.plain_enabled && !proxy.http3.enabled && proxy.gateway_listeners.is_empty()
                    && auth.mode == "optional" && !auth.ca_file.is_empty(),
                "challenge requires a dedicated TLS proxy with optional trusted client certificates"
            );
        }
        host_builtin::Contract {
            id: PRE_AUTH.id,
            api: PRE_AUTH.api,
            entry: PRE_AUTH.entry,
            implementation: PRE_AUTH.implementation,
            proxy: &policy.proxy,
            route: &policy.route,
            methods: &policy.methods,
            max_in_flight: 128,
        }
        .issue(binding, policy, catalog, ownership)
    }

    /// 业务作用: 在唯一可达的公开路由上冻结早期防护，确保更晚的处理器无法跳过挑战。
    ///
    /// 参数说明:
    /// - `route`：实际将要进入认证的路由。
    /// - `requirement`：单独控制的保护下限。
    /// - `plan`：候选中实际会执行的阶段。
    ///
    /// 返回: 唯一静态防护匹配全部声明方法时登记操作，父层、歧义路由及冲突挑战被拒绝。
    pub(in crate::extensions::platform) fn link(
        &mut self,
        route: &RouteCfg,
        requirement: Option<&model::RouteRequirement>,
        plan: &mut Plan,
    ) -> Result<()> {
        let expected = requirement.and_then(|rule| rule.pre_auth_policy.as_deref());
        let mut steps = plan
            .steps
            .iter()
            .enumerate()
            .filter(|(_, step)| step.binding.binding.phase == "route_pre_auth");
        let Some((position, step)) = steps.next() else {
            ensure!(expected.is_none(), "required pre-auth policy missing");
            return Ok(());
        };
        let binding = &step.binding.binding;
        let policy = self
            .0
            .remove(&(binding.workspace.clone(), binding.id.clone()))
            .context("pre-auth policy not independently approved")?;
        let resource = requirement
            .and_then(|rule| rule.resource.as_ref())
            .context("pre-auth resource missing")?;
        let path = route
            .predicates
            .iter()
            .find_map(|item| item.strip_prefix("PathExact="))
            .context("pre-auth route requires exact path")?;
        let uri: http::Uri = route.uri.parse()?;
        let methods = route
            .predicates
            .iter()
            .find_map(|item| item.strip_prefix("Method="))
            .context("pre-auth route requires explicit methods")?
            .split(',')
            .map(str::trim);
        ensure!(
            binding.builtin.is_some()
                && steps.next().is_none()
                && expected == Some(policy.id.as_str())
                && resource.proxy == policy.proxy
                && resource.path_prefix == path
                && resource.methods == policy.methods
                && route.predicates.len() == 2
                && methods.eq(policy.methods.iter().map(String::as_str))
                && super::policy::literal(path)
                && matches!(uri.scheme_str(), Some("http" | "https"))
                && uri
                    .authority()
                    .is_some_and(|authority| !authority.as_str().contains('@'))
                && uri.query().is_none()
                && uri.path() == "/"
                && route.layer.is_none()
                && route.entry_group.is_none()
                && route.early_data.is_none()
                && route.cgi.is_none()
                && route.serve.is_none()
                && route.mock_response.is_none()
                && route.agent.is_none()
                && route.llm.is_none()
                && route.ws_frame.is_none()
                && route.grpc_edge.is_none()
                && route.grpc_transcoding.is_none()
                && route.bff_aggregation.is_none()
                && route.forward_proxy.is_none()
                && route.webtransport.is_none()
                && route.dubbo.is_none()
                && route.gateway_redirect.is_none()
                && (policy.challenge_realm.is_none() || route.bot.is_none())
                && route.filters.iter().all(|filter| {
                    matches!(filter.split_ascii_whitespace().next(), Some("auth_basic"))
                })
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
            "pre-auth requires a single exact ordinary route without another challenge owner"
        );
        let challenge = policy
            .challenge_realm
            .as_ref()
            .map(|realm| HeaderValue::from_str(&format!("NawayEdge realm=\"{realm}\"")))
            .transpose()?;
        plan.digest = digest(&serde_json::to_vec(&(&plan.digest, &policy, &route.uri))?);
        plan.required.insert(binding.id.clone());
        plan.pre_auth = Some(Operation {
            position,
            max_body_bytes: policy.max_body_bytes,
            deny: policy.deny,
            challenge,
        });
        Ok(())
    }

    /// 业务作用: 拒绝缺少对应路由的早期保护记录进入活动计划。
    ///
    /// 参数说明: 无。
    ///
    /// 返回: 所有策略已挂载时成功。
    pub(in crate::extensions::platform) fn finish(&self) -> Result<()> {
        ensure!(self.0.is_empty(), "pre-auth policy not attached");
        Ok(())
    }
}

/// 业务作用: 在请求进入认证及正文工作前执行独立早期门禁。
///
/// 参数说明:
/// - `plan`：命中公开入口的同代计划。
/// - `parts`：宿主已完成协议解析的请求头。
/// - `length`：协议解码器提供的精确实体长度或未知。
/// - `verified_edge`：TLS 传输确认的本机验证事实。
///
/// 返回: 未配置或放行时成功。拒绝只返回固定状态和已批准的挑战说明。
pub(crate) fn check(
    plan: &Arc<Plan>,
    parts: &Parts,
    length: Option<u64>,
    verified_edge: bool,
) -> Result<(), Rejection> {
    let Some(op) = &plan.pre_auth else {
        return Ok(());
    };
    let step = &plan.steps[op.position];
    let trace = parts.extensions.get::<Trace>().cloned().unwrap_or_default();
    trace.enter();
    let span = trace.span("binding", Some(op.position), None);
    step.metrics.calls.fetch_add(1, Ordering::Relaxed);
    let result = (|| {
        // 同一代资源可用才允许继续到认证。专用早期槽不能执行后续阶段。
        let lease = plan
            .generation
            .acquire_for(plan, &parts.method, Some("route_pre_auth"))
            .map_err(|_| Rejection::Unavailable)?;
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
        match (PRE_AUTH.decide)(Request {
            length,
            max_body_bytes: op.max_body_bytes,
            deny: op.deny,
            challenge: op.challenge.is_some(),
            verified_edge,
        }) {
            Verdict::Continue => Ok(()),
            Verdict::Deny => Err(Rejection::Forbidden),
            Verdict::BodyLimit => Err(Rejection::BodyLimit),
            Verdict::RequireChallenge => Err(op
                .challenge
                .clone()
                .map_or(Rejection::Unavailable, Rejection::Challenge)),
        }
    })();
    let label = match &result {
        Ok(()) => {
            step.metrics.continued.fetch_add(1, Ordering::Relaxed);
            "continued"
        }
        Err(Rejection::Unavailable) => {
            step.metrics.errors.fetch_add(1, Ordering::Relaxed);
            "unavailable"
        }
        Err(_) => {
            step.metrics.denied.fetch_add(1, Ordering::Relaxed);
            "denied"
        }
    };
    span.finish(label);
    result
}
