//! 活动会话使用原握手授权和单调期限进行独立复验。

use super::{
    super::{lifecycle::Lease, model, trace::Trace, Bound, Catalog, Plan},
    host_builtin,
};
use crate::{config::model::RouteCfg, control::ownership::OwnershipCatalog};
use anyhow::{ensure, Context, Result};
use naway_builtin_boundary_policy::SESSION;
use naway_plugin::{digest, identifier, session_revalidate::Session};
use std::{
    collections::BTreeMap,
    sync::{atomic::Ordering, Arc},
    time::Duration,
};
use tokio::time::Instant;

pub(in crate::extensions::platform) struct Rules(BTreeMap<(String, String), model::SessionPolicy>);

pub(in crate::extensions::platform) struct Operation {
    pub(in crate::extensions::platform) position: usize,
    interval: Duration,
    max_age: Duration,
}

impl Rules {
    /// 业务作用: 收集由部署方批准的本地会话复验范围和时限。
    ///
    /// 参数说明:
    /// - `spec`：当前配置候选中的独立会话策略。
    ///
    /// 返回: 每个绑定只有一份有界策略时成功。
    pub(in crate::extensions::platform) fn new(spec: &model::Extensions) -> Result<Self> {
        ensure!(
            spec.session_policies.len() <= 128,
            "too many session policies"
        );
        let mut policies = BTreeMap::new();
        for policy in &spec.session_policies {
            for id in [&policy.id, &policy.proxy, &policy.route, &policy.binding] {
                identifier(id)?;
            }
            ensure!(
                (50..=60_000).contains(&policy.interval_ms)
                    && (policy.interval_ms..=86_400_000).contains(&policy.max_age_ms)
                    && policies
                        .insert(
                            (policy.workspace.clone(), policy.binding.clone()),
                            policy.clone()
                        )
                        .is_none(),
                "invalid session policy deadline or binding"
            );
        }
        Ok(Self(policies))
    }

    /// 业务作用: 为工作区内固定 WebSocket 会话的复验签发本地资格。
    ///
    /// 参数说明:
    /// - `binding`：节点声明的复验阶段及权限约束。
    /// - `catalog`：原配置候选使用的撤权目录。
    /// - `ownership`：路由所归属的工作区。
    ///
    /// 返回: 入口在当前工作区、方法范围内时得到受限绑定。
    pub(in crate::extensions::platform) fn builtin(
        &self,
        binding: &model::Binding,
        catalog: &Catalog,
        ownership: &OwnershipCatalog,
    ) -> Result<Bound> {
        let policy = self
            .0
            .get(&(binding.workspace.clone(), binding.id.clone()))
            .context("session policy missing")?;
        host_builtin::Contract {
            id: SESSION.id,
            api: SESSION.api,
            entry: SESSION.entry,
            implementation: SESSION.implementation,
            proxy: &policy.proxy,
            route: &policy.route,
            methods: &["GET".to_owned()],
            max_in_flight: 128,
        }
        .issue(binding, policy, catalog, ownership)
    }

    /// 业务作用: 将会话复验附加到能够冻结握手与消息边界的单个普通 WebSocket 路由。
    ///
    /// 参数说明:
    /// - `route`：本代实际承接协议的路由。
    /// - `requirement`：缺少绑定也必须继续生效的独立要求。
    /// - `plan`：网关的有序执行计划。
    ///
    /// 返回: 具备固定协议和唯一复验策略时准备成功，缺少受管会话边界时拒绝。
    pub(in crate::extensions::platform) fn link(
        &mut self,
        route: &RouteCfg,
        requirement: Option<&model::RouteRequirement>,
        plan: &mut Plan,
    ) -> Result<()> {
        let expected = requirement.and_then(|rule| rule.session_policy.as_deref());
        let mut steps = plan
            .steps
            .iter()
            .enumerate()
            .filter(|(_, step)| step.binding.binding.phase == "session_revalidate");
        let Some((position, step)) = steps.next() else {
            ensure!(expected.is_none(), "required session revalidation missing");
            return Ok(());
        };
        let binding = &step.binding.binding;
        let policy = self
            .0
            .remove(&(binding.workspace.clone(), binding.id.clone()))
            .context("session revalidation lacks an independent policy")?;
        let resource = requirement
            .and_then(|rule| rule.resource.as_ref())
            .context("session resource missing")?;
        let path = route
            .predicates
            .iter()
            .find_map(|value| value.strip_prefix("PathExact="))
            .context("session route requires an exact path")?;
        let origin: http::Uri = route.uri.parse()?;
        // 握手必须来自唯一的已批准子协议，才能让空闲定时器和消息入口共同使用同一份权限。
        ensure!(
            binding.builtin.is_some()
                && expected == Some(policy.id.as_str())
                && steps.next().is_none()
                && resource.proxy == policy.proxy
                && resource.path_prefix == path
                && resource.methods == ["GET"]
                && route.predicates.len() == 2
                && route.predicates.iter().any(|item| item == "Method=GET")
                && super::policy::literal(path)
                && matches!(origin.scheme_str(), Some("http" | "https"))
                && origin
                    .authority()
                    .is_some_and(|authority| !authority.as_str().contains('@'))
                && origin.query().is_none()
                && origin.path() == "/"
                && route.ws_frame.is_some()
                && route.filters.is_empty()
                && route.layer.is_none()
                && route.entry_group.is_none()
                && route.early_data.is_none()
                && route.grpc_transcoding.is_none()
                && route.upstream_credentials.is_empty()
                && plan.websocket()
                && plan.steps.iter().all(|step| matches!(
                    step.binding.binding.phase.as_str(),
                    "route_matched"
                        | "ws_upgrade"
                        | "ws_message_in"
                        | "ws_message_out"
                        | "ws_close"
                        | "complete"
                        | "on_error"
                        | "session_revalidate"
                )),
            "session revalidation requires a fixed WebSocket route with a negotiated subprotocol"
        );
        plan.digest = digest(&serde_json::to_vec(&(&plan.digest, &policy, &route.uri))?);
        plan.required.insert(binding.id.clone());
        plan.session_revalidation = Some(Operation {
            position,
            interval: Duration::from_millis(policy.interval_ms),
            max_age: Duration::from_millis(policy.max_age_ms),
        });
        Ok(())
    }

    /// 业务作用: 阻止未挂载的会话策略被发布为有效保护。
    ///
    /// 参数说明: 无。
    ///
    /// 返回: 所有批准策略已关联受管会话时成功。
    pub(in crate::extensions::platform) fn finish(&self) -> Result<()> {
        ensure!(self.0.is_empty(), "session policy not attached");
        Ok(())
    }
}

pub(in crate::extensions::platform) struct Check {
    lease: Arc<Lease>,
    used: Arc<[bool]>,
    trace: Trace,
    started: Instant,
}

impl Check {
    /// 业务作用: 从两端升级完成时起启动独立会话生命周期。
    ///
    /// 参数说明:
    /// - `lease`：原握手授权。
    /// - `used`：握手和消息必须持有的步骤许可。
    /// - `trace`：同一会话的宿主诊断上下文。
    ///
    /// 返回: 挂载会话复验时创建原代检查上下文。
    pub(in crate::extensions::platform) fn start(
        lease: &Arc<Lease>,
        used: &[bool],
        trace: &Trace,
    ) -> Option<Self> {
        lease.plan.session_revalidation.as_ref()?;
        Some(Self {
            lease: lease.clone(),
            used: Arc::from(used),
            trace: trace.clone(),
            started: Instant::now(),
        })
    }

    /// 业务作用: 在消息处理及交付边界核验寿命及已冻结的业务权限。
    ///
    /// 参数说明: 无。
    ///
    /// 返回: 仍在原会话的授权周期内且未失权时允许当前消息继续。
    pub(in crate::extensions::platform) fn valid(&self) -> bool {
        let operation = self
            .lease
            .plan
            .session_revalidation
            .as_ref()
            .expect("compiled session check");
        self.started.elapsed() < operation.max_age
            && self.lease.validate_session(&self.used).is_ok()
    }

    /// 业务作用: 空闲期也按固定周期执行一次复验；同一会话保持单飞且不可延长绝对期限。
    ///
    /// 参数说明: 无。
    ///
    /// 返回: 原权限不可用或寿命到期时完成，宿主据此取消双向转发并关闭会话。
    pub(in crate::extensions::platform) async fn closed(&self) {
        let op = self
            .lease
            .plan
            .session_revalidation
            .as_ref()
            .expect("compiled session check");
        let end = self.started + op.max_age;
        let mut due = self.started + op.interval;
        let step = &self.lease.plan.steps[op.position];
        loop {
            tokio::time::sleep_until(due.min(end)).await;
            let span = self.trace.span("binding", Some(op.position), None);
            step.metrics.calls.fetch_add(1, Ordering::Relaxed);
            span.dispatched();
            let elapsed = self.started.elapsed();
            let next = {
                // 拒绝使用旧许可批准新的会话周期。复验发生在原会话持有的授权提交门内。
                let gate = self.lease.validate_session(&self.used);
                let capacity = self.lease.slots[op.position]
                    .as_ref()
                    .and_then(|slot| slot.permit().ok());
                (SESSION.revalidate)(Session {
                    active_grant: gate.is_ok() && capacity.is_some(),
                    elapsed,
                    interval: op.interval,
                    max_age: op.max_age,
                })
                .filter(|next| !next.is_zero() && *next <= op.interval)
            };
            if let Some(delay) = next {
                step.metrics.continued.fetch_add(1, Ordering::Relaxed);
                span.finish("continued");
                due = Instant::now() + delay;
            } else {
                step.metrics.denied.fetch_add(1, Ordering::Relaxed);
                span.finish("denied");
                return;
            }
        }
    }
}
