//! 认证依赖借用具名目录的健康证据，连接、容量和请求另由账户资源管理。

use super::RegistryDispatchPermit;
use crate::upstream::{LbPolicy, ServiceSource, UpstreamInstance};
use crate::{config::GatewaySnapshot, proxy::GatewayProxy};
use std::sync::Arc;

pub(crate) struct Endpoint {
    node: Arc<UpstreamInstance>,
    permit: RegistryDispatchPermit,
}

impl GatewayProxy {
    /// 业务作用：在账户资源批准的来源中取得一份独立端点证据，沿用该来源的健康筛选。
    /// 参数说明:
    /// - `snapshot`：认证请求固定的目录与健康策略代际。
    /// - `service`：独立批准的账户逻辑服务名。
    /// - `source`：账户资源锁定的来源别名。
    /// - `ordinal`：账户资源自己的轮询序号。
    ///
    /// 返回：同一来源合格层中的一份提交凭据，空集、来源变化或超出候选边界时返回空。
    pub(crate) fn account_endpoint(
        &self,
        snapshot: &GatewaySnapshot,
        service: &str,
        source: &str,
        ordinal: u64,
    ) -> Option<Endpoint> {
        let policy = snapshot.upstreams.service_snapshot(service)?;
        // 账户资源只能借用显式批准的具名来源，无法借业务默认路径或静态端点补位。
        if policy.source != ServiceSource::Registry
            || !matches!(policy.lb_policy, LbPolicy::First | LbPolicy::RoundRobin)
        {
            return None;
        }
        let nodes = self
            .business_candidates(snapshot, service, Some(source), true, &[])
            .ok()?;
        let node = snapshot.upstreams.select_instance_from_source(
            service,
            Some(source),
            Default::default(),
            |key| {
                nodes
                    .iter()
                    .all(|node| node.health_key.as_ref() != key && node.uri.as_ref() != key)
            },
            |_| 0,
            || ordinal,
        )?;
        // 目录可能刚刚更新。相同地址重新加入时仍要重新采集全部获准条件。
        if !nodes.iter().any(|prior| Arc::ptr_eq(prior, &node)) {
            return None;
        }
        let endpoint = snapshot
            .upstreams
            .registry_endpoint_permit(service, Some(source), &node)?;
        let health = policy
            .active_health
            .as_ref()
            .map(|check| (Arc::from(service), check.identity(policy.protocol)));
        Some(Endpoint {
            node,
            permit: RegistryDispatchPermit {
                endpoint,
                health,
            },
        })
    }
}

impl Endpoint {
    /// 业务作用：允许账户传输核对已选端点的物理地址，地址仅在宿主内使用。
    /// 参数说明: 无。
    ///
    /// 返回：目录内受保护的地址，调用方需验证协议和地址格式。
    pub(crate) fn origin(&self) -> &str {
        &self.node.uri
    }

    /// 业务作用：在同步边界核对来源与主动探测，使目录撤权与真实协议提交有一致顺序。
    /// 参数说明:
    /// - `proxy`：维持原健康策略的节点运行态。
    /// - `action`：校验原认证授权后执行的短时同步操作。
    ///
    /// 返回：有资格时操作的结果，失效时不调用操作。
    pub(crate) fn with_current<T>(
        &self,
        proxy: &GatewayProxy,
        action: impl FnOnce() -> T,
    ) -> Option<T> {
        // 门只覆盖同步复验和提交。TLS 建连、发送结果及读取正文不得持有目录或健康锁。
        let _source = self.permit.endpoint.submission()?;
        let _health = match self.permit.health.as_ref() {
            Some((service, policy)) => Some(proxy.active_health.submission(
                service,
                *policy,
                &self.node.health_key,
                &self.node.uri,
            )?),
            None => None,
        };
        Some(action())
    }
}
