//! 在有界本地接收方集合冻结后、首次入队之前核对扇出放大预算。

use super::{
    super::{model, trace::Trace, Bound, Catalog, EdgePermit, HeaderPermit, Plan},
    host_builtin,
};
use crate::{
    config::model::{GatewayConfig, GrpcEdgeActionCfg, RouteCfg},
    control::ownership::OwnershipCatalog,
};
use anyhow::{ensure, Context, Result};
use http::request::Parts;
use naway_builtin_boundary_policy::FANOUT;
use naway_plugin::{
    digest,
    fanout_admit::{Batch, Limit},
    identifier,
};
use std::{
    collections::BTreeMap,
    sync::{atomic::Ordering, Arc},
};

pub(in crate::extensions::platform) struct Rules(BTreeMap<(String, String), model::FanoutPolicy>);

pub(in crate::extensions::platform) struct Operation {
    position: usize,
    limit: Limit,
}

pub(crate) struct Permit {
    header: HeaderPermit,
    trace: Trace,
}

impl Rules {
    /// 业务作用: 编译本地群发策略的受众、唯一载荷和总交付字节上限。
    ///
    /// 参数说明:
    /// - `spec`：部署方独立持有的扇出权限目录。
    ///
    /// 返回: 有限预算和绑定身份全部有效时得到策略索引。
    pub(in crate::extensions::platform) fn new(spec: &model::Extensions) -> Result<Self> {
        ensure!(
            spec.fanout_policies.len() <= 128,
            "too many fanout policies"
        );
        let mut rules = BTreeMap::new();
        for rule in &spec.fanout_policies {
            for id in [&rule.id, &rule.proxy, &rule.route, &rule.binding] {
                identifier(id)?;
            }
            ensure!(
                (1..=4096).contains(&rule.max_members)
                    && (5..=16 * 1024 * 1024).contains(&rule.max_payload_bytes)
                    && (5..=1 << 30).contains(&rule.max_delivery_bytes)
                    && rules
                        .insert((rule.workspace.clone(), rule.binding.clone()), rule.clone())
                        .is_none(),
                "invalid fanout budget or binding"
            );
        }
        Ok(Self(rules))
    }

    /// 业务作用: 给本地受管发布入口签发独立预算裁决权限。
    ///
    /// 参数说明:
    /// - `binding`：节点部署方启用的本地扇出入口。
    /// - `cfg`：候选中实际配置的发布和传输拓扑。
    /// - `catalog`：当前权限及撤权目录。
    /// - `ownership`：工作区归属权威。
    ///
    /// 返回: 支持本地 Edge 扇出且没有集群中继时签发固定入口权限。
    pub(in crate::extensions::platform) fn builtin(
        &self,
        binding: &model::Binding,
        cfg: &GatewayConfig,
        catalog: &Catalog,
        ownership: &OwnershipCatalog,
    ) -> Result<Bound> {
        ensure!(
            cfg.grpc_edge_cluster.as_ref().is_none_or(
                |cluster| cluster.mode == crate::config::model::GrpcEdgeClusterModeCfg::None
            ),
            "managed fanout requires local Edge delivery"
        );
        let rule = self
            .0
            .get(&(binding.workspace.clone(), binding.id.clone()))
            .context("fanout policy missing")?;
        host_builtin::Contract {
            id: FANOUT.id,
            api: FANOUT.api,
            entry: FANOUT.entry,
            implementation: FANOUT.implementation,
            proxy: &rule.proxy,
            route: &rule.route,
            methods: &["POST".to_owned()],
            max_in_flight: 128,
        }
        .issue(binding, rule, catalog, ownership)
    }

    /// 业务作用: 确认单次本地发布具有独立业务授权和可审阅的扇出预算。
    ///
    /// 参数说明:
    /// - `route`：实际会接收 Edge Publish 或 Push 的配置。
    /// - `requirement`：独立保留的保护要求。
    /// - `plan`：该入口的真实阶段合同。
    ///
    /// 返回: 精确的 unary 发布路由与其已授权目标一致时登记一次扇出裁决。
    pub(in crate::extensions::platform) fn link(
        &mut self,
        route: &RouteCfg,
        requirement: Option<&model::RouteRequirement>,
        plan: &mut Plan,
    ) -> Result<()> {
        let expected = requirement.and_then(|rule| rule.fanout_policy.as_deref());
        let mut steps = plan
            .steps
            .iter()
            .enumerate()
            .filter(|(_, step)| step.binding.binding.phase == "fanout_admit");
        let Some((position, step)) = steps.next() else {
            ensure!(expected.is_none(), "required fanout admission missing");
            return Ok(());
        };
        let binding = &step.binding.binding;
        let rule = self
            .0
            .remove(&(binding.workspace.clone(), binding.id.clone()))
            .context("fanout policy not independently approved")?;
        let resource = requirement
            .and_then(|rule| rule.resource.as_ref())
            .context("fanout resource missing")?;
        let edge = route
            .grpc_edge
            .as_ref()
            .filter(|cfg| cfg.enabled)
            .context("fanout needs Edge routing")?;
        let path = route
            .predicates
            .iter()
            .find_map(|predicate| predicate.strip_prefix("PathExact="))
            .context("fanout route needs an exact RPC path")?;
        let approved = match edge.allowed_actions.as_slice() {
            [GrpcEdgeActionCfg::Publish] => ("edge_publish", edge.methods.publish.as_deref()),
            [GrpcEdgeActionCfg::Push] => ("edge_push", edge.methods.push.as_deref()),
            _ => anyhow::bail!("fanout needs one local write action"),
        };
        // 扇出只能在已有租户和组或用户的业务许可之后收紧，不允许让旧中继从其它入口补发。
        ensure!(
            binding.builtin.is_some()
                && steps.next().is_none()
                && expected == Some(rule.id.as_str())
                && resource.proxy == rule.proxy
                && resource.path_prefix == path
                && resource.methods == ["POST"]
                && route.predicates.len() == 2
                && route.predicates.iter().any(|item| item == "Method=POST")
                && approved.1 == Some(path)
                && edge.methods.publish_stream.is_none()
                && plan
                    .steps
                    .iter()
                    .any(|step| step.binding.binding.phase == approved.0),
            "fanout requires an authorized exact local Edge publishing action"
        );
        plan.digest = digest(&serde_json::to_vec(&(
            &plan.digest,
            &rule,
            approved.0,
            path,
        ))?);
        plan.required.insert(binding.id.clone());
        plan.fanout = Some(Operation {
            position,
            limit: Limit {
                members: rule.max_members,
                payload_bytes: rule.max_payload_bytes,
                delivery_bytes: rule.max_delivery_bytes,
            },
        });
        Ok(())
    }

    /// 业务作用: 拒绝发布没有真实本地分发入口的扇出策略。
    ///
    /// 参数说明: 无。
    ///
    /// 返回: 全部策略已挂载时成功。
    pub(in crate::extensions::platform) fn finish(&self) -> Result<()> {
        ensure!(self.0.is_empty(), "fanout policy not attached");
        Ok(())
    }
}

impl Permit {
    /// 业务作用: 在有界枚举时允许多取一个引用，以便精确区分等于上限与超限。
    ///
    /// 参数说明: 无。
    ///
    /// 返回: 枚举采样的最大长度，实际放行仍由扇出预算决定。
    pub(crate) fn scan_limit(&self) -> usize {
        self.header
            .lease
            .plan
            .fanout
            .as_ref()
            .expect("compiled fanout")
            .limit
            .members
            + 1
    }

    /// 业务作用: 核对单个无副作用快照的全部放大成本，拒绝时不进入任何应用层队列。
    ///
    /// 参数说明:
    /// - `members`：当前冻结的本地接收方引用数。
    /// - `payload_bytes`：本批次唯一帧实际占用的字节。
    ///
    /// 返回: 当前权限和全部容量对本批次均有效时允许分配工作。
    pub(crate) fn authorize(&self, members: usize, payload_bytes: usize) -> bool {
        let op = self
            .header
            .lease
            .plan
            .fanout
            .as_ref()
            .expect("compiled fanout");
        let step = &self.header.lease.plan.steps[op.position];
        let span = self.trace.span("binding", Some(op.position), None);
        step.metrics.calls.fetch_add(1, Ordering::Relaxed);
        let allow = {
            let gate = self.header.lease.validate_active(&self.header.send);
            let capacity = self.header.lease.slots[op.position]
                .as_ref()
                .and_then(|slot| slot.permit().ok());
            if gate.is_ok() && capacity.is_some() {
                span.dispatched();
                (FANOUT.admit)(Batch {
                    members,
                    payload_bytes,
                    limit: op.limit,
                })
            } else {
                false
            }
        };
        if allow {
            step.metrics.continued.fetch_add(1, Ordering::Relaxed);
            span.finish("continued");
        } else {
            step.metrics.denied.fetch_add(1, Ordering::Relaxed);
            span.finish("denied");
        }
        allow
    }

    /// 业务作用: 每次入队同步复核连续授权，使已取消的批次无法继续扩大已入队集合。
    ///
    /// 参数说明:
    /// - `enqueue`：单个真实接收方的本地提交。
    ///
    /// 返回: 权限有效时返回该接收方的入队结果，失权时停止该次提交。
    pub(crate) fn enqueue<T>(&self, enqueue: impl FnOnce() -> T) -> Option<T> {
        let _gate = self.header.lease.validate_active(&self.header.send).ok()?;
        Some(enqueue())
    }
}

/// 业务作用: 为实际本地扇出准备同代权限，首轮预算仍待接收方集合冻结。
///
/// 参数说明:
/// - `plan`：已授权发布请求所属的固定路由计划。
/// - `parts`：宿主冻结的请求头和诊断上下文。
/// - `authorized`：已经成功核对本次发布范围的原始业务授权。
///
/// 返回: 受管路由取得唯一的授权引用；缺失的必要权限使发布停止。
pub(crate) fn prepare(
    plan: &Arc<Plan>,
    parts: &Parts,
    authorized: Option<&EdgePermit>,
) -> Result<Option<Permit>> {
    let Some(op) = &plan.fanout else {
        return Ok(None);
    };
    // 与业务准入共用原请求许可，任一阶段撤权都停止新入队。
    let (lease, mut used) = authorized
        .context("authorized local edge scope missing")?
        .fanout_permissions();
    ensure!(Arc::ptr_eq(&lease.plan, plan), "fanout scope changed");
    used[op.position] = true;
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
