//! 响应的每段实体移交在本机按单方向窗口授权。

use super::{
    super::{model, trace::Trace, Bound, Catalog, HeaderPermit, Plan},
    host_builtin,
};
use crate::{config::model::RouteCfg, control::ownership::OwnershipCatalog};
use anyhow::{ensure, Context, Result};
use http::request::Parts;
use naway_builtin_boundary_policy::DELIVERY;
use naway_plugin::{delivery_grant::Delivery, digest, identifier};
use std::{
    collections::BTreeMap,
    sync::{atomic::Ordering, Arc},
    time::Duration,
};

pub(in crate::extensions::platform) struct Rules(BTreeMap<(String, String), model::DeliveryPolicy>);

pub(in crate::extensions::platform) struct Operation {
    position: usize,
    bytes: u64,
    window: u64,
    timeout: Duration,
}

pub(crate) struct Permit {
    header: HeaderPermit,
    trace: Trace,
}

pub(crate) struct Window {
    pub bytes: usize,
    pub timeout: Duration,
}

impl Rules {
    /// 业务作用: 收集部署方对每条固定响应交付路径的独立预算。
    ///
    /// 参数说明:
    /// - `spec`：当前候选中的交付策略。
    ///
    /// 返回: 预算范围和唯一绑定均能证明时返回索引。
    pub(in crate::extensions::platform) fn new(spec: &model::Extensions) -> Result<Self> {
        ensure!(
            spec.delivery_policies.len() <= 128,
            "too many delivery policies"
        );
        let mut rules = BTreeMap::new();
        for rule in &spec.delivery_policies {
            for id in [&rule.id, &rule.proxy, &rule.route, &rule.binding] {
                identifier(id)?;
            }
            ensure!(
                (1..=1 << 30).contains(&rule.max_total_bytes)
                    && (1..=rule.max_total_bytes.min(1 << 20)).contains(&rule.window_bytes)
                    && (10..=60_000).contains(&rule.window_timeout_ms)
                    && rules
                        .insert((rule.workspace.clone(), rule.binding.clone()), rule.clone())
                        .is_none(),
                "invalid delivery budget or binding"
            );
        }
        Ok(Self(rules))
    }

    /// 业务作用: 为固定普通响应的窗口裁决签发本地权限。
    ///
    /// 参数说明:
    /// - `binding`：节点启用的确定入口。
    /// - `catalog`：本候选的原许可和撤权目录。
    /// - `ownership`：当前路由归属权威。
    ///
    /// 返回: 对固定 GET 响应发出阶段许可，目标签发范围外时拒绝。
    pub(in crate::extensions::platform) fn builtin(
        &self,
        binding: &model::Binding,
        catalog: &Catalog,
        ownership: &OwnershipCatalog,
    ) -> Result<Bound> {
        let rule = self
            .0
            .get(&(binding.workspace.clone(), binding.id.clone()))
            .context("delivery policy missing")?;
        host_builtin::Contract {
            id: DELIVERY.id,
            api: DELIVERY.api,
            entry: DELIVERY.entry,
            implementation: DELIVERY.implementation,
            proxy: &rule.proxy,
            route: &rule.route,
            methods: &["GET".to_owned()],
            max_in_flight: 128,
        }
        .issue(binding, rule, catalog, ownership)
    }

    /// 业务作用: 将分段授权约束到实际可计量的最终 HTTP 实体。
    ///
    /// 参数说明:
    /// - `route`：接受该响应保护的固定业务路由。
    /// - `requirement`：独立于绑定启用的交付保护声明。
    /// - `plan`：当前路由的有序阶段。
    ///
    /// 返回: 成功关联唯一规则。不同实体所有者或交付形式不能安装该规则。
    pub(in crate::extensions::platform) fn link(
        &mut self,
        route: &RouteCfg,
        requirement: Option<&model::RouteRequirement>,
        plan: &mut Plan,
    ) -> Result<()> {
        let expected = requirement.and_then(|rule| rule.delivery_policy.as_deref());
        let mut steps = plan
            .steps
            .iter()
            .enumerate()
            .filter(|(_, step)| step.binding.binding.phase == "delivery_grant");
        let Some((position, step)) = steps.next() else {
            ensure!(expected.is_none(), "required delivery grant missing");
            return Ok(());
        };
        let binding = &step.binding.binding;
        let rule = self
            .0
            .remove(&(binding.workspace.clone(), binding.id.clone()))
            .context("delivery not independently approved")?;
        let resource = requirement
            .and_then(|rule| rule.resource.as_ref())
            .context("delivery resource missing")?;
        let path = route
            .predicates
            .iter()
            .find_map(|predicate| predicate.strip_prefix("PathExact="))
            .context("delivery requires an exact request path")?;
        let origin: http::Uri = route.uri.parse()?;
        super::policy::direct_route(route)?;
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
                && route.entry_group.is_none()
                && route.early_data.is_none()
                && matches!(origin.scheme_str(), Some("http" | "https"))
                && origin
                    .authority()
                    .is_some_and(|authority| !authority.as_str().contains('@'))
                && !route.uri.contains(['$', '{', '}'])
                && route
                    .traffic_limit
                    .as_ref()
                    .and_then(|traffic| traffic.quota.as_ref())
                    .is_none_or(|quota| quota.cost_source == "per_request")
                && plan.steps.iter().all(|step| matches!(
                    step.binding.binding.phase.as_str(),
                    "route_matched"
                        | "request_headers"
                        | "response_headers"
                        | "response_body"
                        | "response_trailers"
                        | "complete"
                        | "delivery_grant"
                )),
            "delivery grants require one bounded ordinary response path"
        );
        plan.digest = digest(&serde_json::to_vec(&(&plan.digest, &rule, &route.uri))?);
        plan.required.insert(binding.id.clone());
        plan.delivery = Some(Operation {
            position,
            bytes: rule.max_total_bytes,
            window: rule.window_bytes,
            timeout: Duration::from_millis(rule.window_timeout_ms),
        });
        Ok(())
    }

    /// 业务作用: 阻止未连接协议交付点的预算规则进入有效候选。
    ///
    /// 参数说明: 无。
    ///
    /// 返回: 所有策略均已挂载时成功。
    pub(in crate::extensions::platform) fn finish(&self) -> Result<()> {
        ensure!(self.0.is_empty(), "delivery grant not attached");
        Ok(())
    }
}

impl Permit {
    /// 业务作用: 公开当前方向的累计实体上界，避免把明显超限的成功头提交给客户端。
    ///
    /// 参数说明: 无。
    ///
    /// 返回: 原配置批准的总移交字节数。
    pub(crate) fn max_bytes(&self) -> u64 {
        self.header
            .lease
            .plan
            .delivery
            .as_ref()
            .expect("compiled delivery")
            .bytes
    }

    /// 业务作用: 为两次交付窗口之间等待来源数据保留有限期限。
    ///
    /// 参数说明: 无。
    ///
    /// 返回: 当前方向在等待下一段数据时可使用的最长时间。
    pub(crate) fn window_timeout(&self) -> Duration {
        self.header
            .lease
            .plan
            .delivery
            .as_ref()
            .expect("compiled delivery")
            .timeout
    }

    /// 业务作用: 在读取下一帧之前复验原会话许可，避免失权后继续为该响应拉取源数据。
    ///
    /// 参数说明: 无。
    ///
    /// 返回: 活动代和交付权限均仍有效时为真。
    pub(crate) fn valid(&self) -> bool {
        self.header.lease.validate_active(&self.header.send).is_ok()
    }

    /// 业务作用: 就当前方向消费位置申请一个新窗口，限制后续真正移交的字节。
    ///
    /// 参数说明:
    /// - `delivered`：传输已经接收的实体字节数。
    /// - `planned`：当前待发送帧尚未移交的字节。
    ///
    /// 返回: 本机批准的最小窗口和寿命；无权限或额度耗尽时停止当前响应。
    pub(crate) fn window(&self, delivered: u64, planned: usize) -> Option<Window> {
        let op = self
            .header
            .lease
            .plan
            .delivery
            .as_ref()
            .expect("compiled delivery");
        let step = &self.header.lease.plan.steps[op.position];
        let span = self.trace.span("binding", Some(op.position), None);
        step.metrics.calls.fetch_add(1, Ordering::Relaxed);
        let amount = {
            let gate = self.header.lease.validate_active(&self.header.send);
            let capacity = self.header.lease.slots[op.position]
                .as_ref()
                .and_then(|slot| slot.permit().ok());
            if gate.is_ok() && capacity.is_some() {
                span.dispatched();
                (DELIVERY.grant)(Delivery {
                    delivered_bytes: delivered,
                    remaining_bytes: op.bytes.saturating_sub(delivered),
                    planned_bytes: planned as u64,
                    max_window_bytes: op.window,
                })
                .and_then(|bytes| usize::try_from(bytes).ok())
            } else {
                None
            }
        };
        if let Some(bytes) = amount {
            step.metrics.continued.fetch_add(1, Ordering::Relaxed);
            span.finish("continued");
            Some(Window {
                bytes,
                timeout: op.timeout,
            })
        } else {
            step.metrics.denied.fetch_add(1, Ordering::Relaxed);
            span.finish("denied");
            None
        }
    }

    /// 业务作用: 保证窗口切片在真正交给客户端驱动时仍有原授权。
    ///
    /// 参数说明:
    /// - `deliver`：在同一同步边界移交有限的一段数据。
    ///
    /// 返回: 失权时返回空，已经移交的字节仍按原事实计数。
    pub(crate) fn commit<T>(&self, deliver: impl FnOnce() -> T) -> Option<T> {
        let _gate = self.header.lease.validate_active(&self.header.send).ok()?;
        Some(deliver())
    }
}

/// 业务作用: 捕获最终表示交付所需的同一路由保护。
///
/// 参数说明:
/// - `plan`：确定响应来源的原请求计划。
/// - `parts`：本次请求的冻结方法和诊断信息。
///
/// 返回: 已启用分段约束时取得连续授权，未绑定时沿用原交付路径。
pub(crate) fn prepare(plan: &Arc<Plan>, parts: &Parts) -> Result<Option<Permit>> {
    let Some(op) = &plan.delivery else {
        return Ok(None);
    };
    let lease = Arc::new(plan.generation.acquire_for(
        plan,
        &parts.method,
        Some("delivery_grant"),
    )?);
    let mut used = vec![false; plan.steps.len()];
    used[op.position] = true;
    drop(lease.validate_active(&used)?);
    let trace = parts.extensions.get::<Trace>().cloned().unwrap_or_default();
    trace.enter();
    Ok(Some(Permit {
        header: HeaderPermit {
            lease,
            send: Arc::from(used),
        },
        trace,
    }))
}
