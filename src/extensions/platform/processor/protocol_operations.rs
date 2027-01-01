//! 已解析 MQTT 操作在发布本地协议状态及网络发送前复核业务许可。

use super::{
    super::{lifecycle::Lease, model, trace::Trace, Bound, Catalog, HeaderPermit, Step},
    host_builtin,
};
use crate::{
    config::model::{StreamListenerCfg, StreamProtocolCfg},
    control::ownership::OwnershipCatalog,
};
use anyhow::{ensure, Context, Result};
use naway_builtin_boundary_policy::PROTOCOL;
use naway_plugin::{identifier, protocol_operation_admit::Subscribe};
use serde_json::json;
use std::{
    collections::BTreeMap,
    sync::{atomic::Ordering, Arc},
};

pub(in crate::extensions::platform) struct Rules(
    BTreeMap<(String, String), model::ProtocolOperationPolicy>,
);

impl Rules {
    /// 业务作用: 收集部署方对具体 MQTT 监听器持有的独立订阅操作约束。
    ///
    /// 参数说明:
    /// - `spec`：与监听器同代发布的策略目录。
    ///
    /// 返回: 全部监听器和绑定身份唯一且批量有界时返回配置索引。
    pub(in crate::extensions::platform) fn new(spec: &model::Extensions) -> Result<Self> {
        ensure!(
            spec.protocol_operation_policies.len() <= 128,
            "too many protocol operation policies"
        );
        let mut rules = BTreeMap::new();
        for rule in &spec.protocol_operation_policies {
            for id in [&rule.id, &rule.listener, &rule.binding] {
                identifier(id)?;
            }
            ensure!(
                (1..=128).contains(&rule.max_filters)
                    && rules
                        .insert((rule.workspace.clone(), rule.binding.clone()), rule.clone())
                        .is_none(),
                "invalid MQTT subscribe budget or binding"
            );
        }
        Ok(Self(rules))
    }

    /// 业务作用: 按真实监听器的工作区归属签发固定 MQTT 操作授权。
    ///
    /// 参数说明:
    /// - `binding`：节点启用的内置操作入口。
    /// - `catalog`：保存候选权限和紧急撤销信息的目录。
    /// - `ownership`：部署方批准的监听器归属。
    ///
    /// 返回: 签发限定于目标监听器的连续 TCP 会话权限。
    pub(in crate::extensions::platform) fn builtin(
        &self,
        binding: &model::Binding,
        catalog: &Catalog,
        ownership: &OwnershipCatalog,
    ) -> Result<Bound> {
        let rule = self
            .0
            .get(&(binding.workspace.clone(), binding.id.clone()))
            .context("protocol operation policy missing")?;
        let mut bound = host_builtin::Contract {
            id: PROTOCOL.id,
            api: PROTOCOL.api,
            entry: PROTOCOL.entry,
            implementation: PROTOCOL.implementation,
            proxy: "stream",
            route: &rule.listener,
            methods: &["TCP".to_owned()],
            max_in_flight: 128,
        }
        .issue_listener(binding, rule, catalog, ownership)?;
        bound.config = json!({"max_filters":rule.max_filters});
        Ok(bound)
    }

    /// 业务作用: 将独立 MQTT 策略与真实解码监听器绑定，拒绝透明转发替代受管协议路径。
    ///
    /// 参数说明:
    /// - `listener`：实际配置的流监听器和协议选择。
    /// - `steps`：已解析到该监听器的阶段。
    ///
    /// 返回: 已启用的唯一操作成为强制权限。失去引用或切换为其它协议时阻止候选发布。
    pub(in crate::extensions::platform) fn link(
        &mut self,
        listener: &StreamListenerCfg,
        steps: &mut [Step],
    ) -> Result<()> {
        let mut operations = steps
            .iter_mut()
            .filter(|step| step.binding.binding.phase == "protocol_operation_admit");
        let Some(step) = operations.next() else {
            return Ok(());
        };
        let binding = &step.binding.binding;
        let rule = self
            .0
            .remove(&(binding.workspace.clone(), binding.id.clone()))
            .context("protocol operation policy not independently declared")?;
        // 宿主原 MQTT ACL、方向及帧状态始终先于插件。不能用相同阶段批准透传 TCP 或 Kafka。
        ensure!(
            binding.builtin.is_some()
                && operations.next().is_none()
                && listener.protocol == StreamProtocolCfg::Tcp
                && listener.mqtt.enabled
                && !listener.kafka.enabled
                && !listener.reject_all
                && !listener.upstream.is_empty()
                && listener.routes.is_empty()
                && rule.listener == listener.id
                && rule.max_filters <= listener.mqtt.max_subscriptions,
            "protocol operation admission requires one governed MQTT listener"
        );
        step.explicit_requirement = true;
        step.can_require = true;
        Ok(())
    }

    /// 业务作用: 独立策略即使遭遇禁用或移除引用也不能被静默解除。
    ///
    /// 参数说明: 无。
    ///
    /// 返回: 所有策略均附着到真实 MQTT 数据路径时成功。
    pub(in crate::extensions::platform) fn finish(&self) -> Result<()> {
        ensure!(self.0.is_empty(), "protocol operation policy not attached");
        Ok(())
    }
}

/// 一份只在原 MQTT 会话内有效的订阅操作权限。
pub struct MqttOperationPermit {
    header: HeaderPermit,
    trace: Trace,
    position: usize,
    maximum: usize,
}

impl MqttOperationPermit {
    /// 业务作用: 捕获通过 TCP 准入的原 MQTT 会话授权，保持监听器和代际绑定。
    ///
    /// 参数说明:
    /// - `lease`：原监听器的宿主会话租约。
    /// - `current`：连接阶段已经使用的授权。
    /// - `trace`：连接诊断的归属。
    ///
    /// 返回: 启用了 MQTT 操作保护时返回可供协议状态机复验的权威。
    pub(in crate::extensions::platform) fn capture(
        lease: &Arc<Lease>,
        current: &[bool],
        trace: &Trace,
    ) -> Option<Self> {
        let (position, step) = lease
            .plan
            .steps
            .iter()
            .enumerate()
            .find(|(_, step)| step.binding.binding.phase == "protocol_operation_admit")?;
        let mut used = current.to_vec();
        used[position] = true;
        Some(Self {
            header: HeaderPermit {
                lease: lease.clone(),
                send: Arc::from(used),
            },
            position,
            trace: trace.clone(),
            maximum: step.binding.config["max_filters"]
                .as_u64()
                .expect("compiled MQTT limit") as usize,
        })
    }

    /// 业务作用: 重传只复验原操作所属的会话许可，不再次形成订阅裁决。
    ///
    /// 参数说明: 无。
    ///
    /// 返回: 原授权及活动策略均有效时允许继续该动作。
    pub(crate) fn valid(&self) -> bool {
        self.header.lease.validate_active(&self.header.send).is_ok()
    }

    /// 业务作用: 在真实发送或 broker 确认时稳定原会话权限。
    ///
    /// 参数说明:
    /// - `submit`：在同步门内推进一次写入或订阅状态。
    ///
    /// 返回: 只有同代授权有效时才执行当前动作。
    pub(crate) fn commit<T>(&self, submit: impl FnOnce() -> T) -> Option<T> {
        let _gate = self.header.lease.validate_active(&self.header.send).ok()?;
        Some(submit())
    }

    /// 业务作用: 在保留 packet-id 或等待 broker 确认之前批准完整合法的订阅批次。
    ///
    /// 参数说明:
    /// - `filters`：已经逐个通过 MQTT ACL 和结构检查的过滤器数。
    /// - `accept`：在当前同步门内预留尚未转发的订阅资源。
    ///
    /// 返回: 原授权和批量上限都具备时允许状态机提交，拒绝时不产生 SUBSCRIBE。
    pub(crate) fn subscribe(&self, filters: usize, accept: impl FnOnce()) -> bool {
        let step = &self.header.lease.plan.steps[self.position];
        let span = self.trace.span("binding", Some(self.position), None);
        step.metrics.calls.fetch_add(1, Ordering::Relaxed);
        let allowed = {
            let gate = self.header.lease.validate_active(&self.header.send);
            let capacity = self.header.lease.slots[self.position]
                .as_ref()
                .and_then(|slot| slot.permit().ok());
            if gate.is_ok() && capacity.is_some() {
                span.dispatched();
                let allowed = (PROTOCOL.subscribe)(Subscribe {
                    filters,
                    maximum: self.maximum,
                });
                if allowed {
                    accept();
                }
                allowed
            } else {
                false
            }
        };
        if allowed {
            step.metrics.continued.fetch_add(1, Ordering::Relaxed);
            span.finish("continued");
        } else {
            step.metrics.denied.fetch_add(1, Ordering::Relaxed);
            span.finish("denied");
        }
        allowed
    }
}
