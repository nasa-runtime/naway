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
        Endpoint::issue(snapshot, service, source, node, policy)
    }

    /// 业务作用：提供获准账户来源的整层候选，超出当前授权的有界集合时关闭候选投影。
    /// 参数说明:
    /// - `snapshot`：与认证入口同代的目录。
    /// - `service`：部署方独立批准的账户服务。
    /// - `source`：当前账户资源独立绑定的具名来源。
    /// - `limit`：入口被批准查看的最多候选数量。
    ///
    /// 返回：每一端点都携带原来源提交资格，证据不一致、空集或超额时拒绝请求。
    pub(crate) fn account_candidates(
        &self,
        snapshot: &GatewaySnapshot,
        service: &str,
        source: &str,
        limit: usize,
    ) -> Option<Vec<Endpoint>> {
        let policy = snapshot.upstreams.service_snapshot(service)?;
        let nodes = self
            .business_candidates(snapshot, service, Some(source), true, &[])
            .ok()?;
        // 拒绝不完整的候选层，防止同一授权因排序或截断变化而投影不同范围。
        if policy.source != ServiceSource::Registry || nodes.is_empty() || nodes.len() > limit {
            return None;
        }
        nodes
            .into_iter()
            .map(|node| Endpoint::issue(snapshot, service, source, node, policy))
            .collect()
    }
}

impl Endpoint {
    /// 业务作用：将账户候选锁定到的端点与实际提交时复验使用的健康和来源事实关联。
    /// 参数说明:
    /// - `snapshot`：当前请求冻结的服务目录。
    /// - `service`：本次账户查询独立批准的逻辑服务。
    /// - `source`：实际获取候选的来源别名。
    /// - `node`：通过本次候选层筛选的端点。
    /// - `policy`：同一服务与配置代际的健康策略。
    ///
    /// 返回：仍受来源观察承认的端点提交条件，不使用其它来源填补失效证据。
    fn issue(
        snapshot: &GatewaySnapshot,
        service: &str,
        source: &str,
        node: Arc<UpstreamInstance>,
        policy: &crate::upstream::ServiceSnapshot,
    ) -> Option<Self> {
        let endpoint = snapshot
            .upstreams
            .registry_endpoint_permit(service, Some(source), &node)?;
        let health = policy
            .active_health
            .as_ref()
            .map(|check| (Arc::from(service), check.identity(policy.protocol)));
        Some(Self {
            node,
            permit: RegistryDispatchPermit {
                endpoint,
                health,
            },
        })
    }

    /// 业务作用：只从宿主认可的拓扑属性获取账户节点提示，避免暴露其它发现元数据。
    /// 参数说明:
    /// - `attribute`：已获准投影的拓扑键。
    ///
    /// 返回：有限且可公开给处理器的属性；缺席、超长或其它键返回空。
    pub(crate) fn attribute(&self, attribute: &str) -> Option<&str> {
        let value = match attribute {
            "region" => self.node.region.as_deref(),
            "zone" => self.node.zone.as_deref(),
            "subzone" => self.node.subzone.as_deref(),
            _ => None,
        }?;
        (value.len() <= 64
            && !value.is_empty()
            && value.bytes().all(|byte| byte.is_ascii_graphic()))
        .then_some(value)
    }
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
