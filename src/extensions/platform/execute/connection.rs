//! 监听器租约只活到本条物理连接释放。结束观察各用单独授权，不影响传输结算。
use super::{Call, Plan, Trace};
use crate::config::GatewaySnapshot;
use anyhow::{ensure, Result};
use futures::{stream::FuturesUnordered, StreamExt};
use http::{HeaderMap, Method};
use serde_json::{json, Value};
use std::sync::Arc;
use tokio::sync::Semaphore;

static OBSERVERS: Semaphore = Semaphore::const_new(64);

/// 绑定已通过宿主准入的连接。未写入终态就释放的任务按取消结算。
pub struct ConnectionHooks {
    call: Box<Call>,
    observers: Vec<(&'static str, Call)>,
    protocol: &'static str,
    ipv6: bool,
    outcome: parking_lot::Mutex<Option<(u16, u64, u64)>>,
}

impl ConnectionHooks {
    /// 业务作用: 将通过 TCP 准入的原租约交给该会话的 MQTT 订阅状态机。
    ///
    /// 参数说明: 无。
    ///
    /// 返回: 已挂载操作批准的监听器可获得原会话授权，普通会话继续沿用原协议治理。
    #[cfg(all(feature = "plugin-processor", feature = "mqtt-governance"))]
    pub fn mqtt_operation(&self) -> Option<super::super::MqttOperationPermit> {
        super::super::MqttOperationPermit::capture(
            &self.call.lease,
            &self.call.used,
            &self.call.trace,
        )
    }

    /// 按监听器在当前快照固定决策和结束租约。未启用插件时不创建运行对象。
    pub fn tcp(
        snapshot: &GatewaySnapshot,
        listener: &str,
        ipv6: bool,
        id: &str,
    ) -> Result<Option<Self>> {
        Self::bind(
            snapshot.plugins.listeners.get(listener),
            snapshot.version,
            "TCP",
            ipv6,
            id,
        )
    }

    /// 按代理和实际传输过滤入口。未绑定协议不参与准入或结算。
    pub fn downstream(
        snapshot: &GatewaySnapshot,
        proxy: &str,
        protocol: &'static str,
        peer: std::net::IpAddr,
        banned: impl FnOnce() -> bool,
    ) -> Result<Option<Self>> {
        let Some(plan) = snapshot
            .plugins
            .connections
            .get(proxy)
            .filter(|p| p.steps.iter().any(|s| s.binding.methods.contains(protocol)))
        else {
            return Ok(None);
        };
        ensure!(
            !banned() && snapshot.ip_policy.is_allowed(peer),
            "downstream source rejected"
        );
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        let id = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Self::bind(
            Some(plan),
            snapshot.version,
            protocol,
            peer.is_ipv6(),
            &format!("connection-{id:016x}"),
        )
    }

    /// 只允许从客户端和监听器都支持的协议中收窄 ALPN，绝不替换证书验证策略。
    pub async fn hello(
        &mut self,
        sni: Option<&str>,
        candidates: &[&str],
    ) -> Result<Option<String>> {
        self.decide(
            "tls_client_hello",
            json!({"sni":sni,"candidates":candidates}),
        )
        .await
    }

    /// 校验已协商的握手事实，证书内容和密钥均不进入投影。
    pub async fn established(
        &mut self,
        sni: Option<&str>,
        alpn: Option<&str>,
        verified: bool,
    ) -> Result<()> {
        self.decide(
            "tls_established",
            json!({"sni":sni,"alpn":alpn,"client_verified":verified}),
        )
        .await
        .map(|_| ())
    }

    /// 根据入口类型选择专属计划，禁止使用请求路由或其它协议的绑定。
    fn bind(
        plan: Option<&Arc<Plan>>,
        version: u64,
        protocol: &'static str,
        ipv6: bool,
        id: &str,
    ) -> Result<Option<Self>> {
        let Some(plan) = plan.filter(|p| !p.steps.is_empty()) else {
            return Ok(None);
        };
        let method = Method::from_bytes(protocol.as_bytes())?;
        let create =
            |lease| Call::with_lease(plan, method.clone(), id, version, lease, Trace::default());
        let call = Box::new(create(plan.generation.acquire(plan, &method)?));
        let mut observers = Vec::new();
        for phase in ["stream_close", "connection_close"] {
            if plan.steps.iter().any(|step| {
                step.binding.binding.phase == phase && step.binding.methods.contains(protocol)
            }) {
                if let Ok(lease) = plan.generation.acquire_for(plan, &method, Some(phase)) {
                    observers.push((phase, create(lease)));
                }
            }
        }
        Ok(Some(Self {
            call,
            observers,
            protocol,
            ipv6,
            outcome: Default::default(),
        }))
    }

    /// 监听连接级决策授权，关闭观察失效不能中止业务。
    pub fn revoked(&self) -> impl std::future::Future<Output = ()> + Send + 'static {
        let lease = self.call.lease.clone();
        async move {
            let mut waiting = FuturesUnordered::new();
            for slot in lease.slots.iter().flatten() {
                waiting.push(slot.revoked());
            }
            if waiting.next().await.is_none() {
                std::future::pending::<()>().await;
            }
        }
    }

    /// 只向当前阶段投递宿主构造的元数据，任何失败均停止后续业务。
    async fn decide(&mut self, phase: &str, mut data: Value) -> Result<Option<String>> {
        data["protocol"] = json!(self.protocol);
        data["ipv6"] = json!(self.ipv6);
        let result = self.call.event(phase, data).await;
        if let Err(error) = &result {
            self.finish(
                if error.is::<super::RequestRejected>() {
                    403
                } else {
                    503
                },
                0,
                0,
            );
        }
        result
    }

    /// 在可信来源和宿主连接预算检查后执行一次。
    pub async fn open(&mut self) -> Result<()> {
        self.decide("connection_open", json!({})).await.map(|_| ())
    }

    /// 仅传递已解析的名称或显式授权的定长前缀，返回连接内分类标签。
    pub async fn preread(&mut self, sni: Option<&str>, prefix: &[u8]) -> Result<Option<String>> {
        ensure!(prefix.len() <= 1024, "oversized TCP prefix");
        let mut data = json!({"sni":sni});
        if !prefix.is_empty() {
            data["prefix_base64"] = json!(base64::Engine::encode(
                &base64::engine::general_purpose::STANDARD,
                prefix
            ));
        }
        self.decide("stream_preread", data).await
    }

    /// 候选仅是宿主命中路由内的序号，不能指定服务地址或改变 TLS 策略。
    pub async fn route(
        &mut self,
        route: &str,
        label: Option<&str>,
        count: usize,
    ) -> Result<Option<usize>> {
        if !self
            .call
            .plan
            .steps
            .iter()
            .any(|s| s.binding.binding.phase == "stream_route")
        {
            return Ok(None);
        }
        ensure!(count <= 64, "excessive TCP candidates");
        let candidates: Vec<_> = (0..count.max(1)).map(|n| format!("u{n}")).collect();
        let selected = self
            .decide(
                "stream_route",
                json!({"route":route,"label":label,"candidates":candidates}),
            )
            .await?;
        Ok(selected.and_then(|choice| candidates.iter().position(|value| value == &choice)))
    }

    /// 从宿主唯一结算路径保存状态和已确认的双向字节。
    pub fn finish(&self, status: u16, sent: u64, received: u64) {
        self.outcome.lock().get_or_insert((status, sent, received));
    }
}

impl Call {
    /// 单阶段选择只在本次调用内有效。输出经宿主复验后才能使用。
    pub(crate) async fn event(&mut self, phase: &str, mut data: Value) -> Result<Option<String>> {
        // 未提供的可选字段在 Lua 中必须是 nil，JSON null 在 Lua 里是真值。
        if let Some(fields) = data.as_object_mut() {
            fields.retain(|_, v| !v.is_null());
        }
        data["phase"] = json!(phase);
        self.event = Some(data);
        self.choice = None;
        let result = self.phase(phase, None, &mut HeaderMap::new()).await;
        self.event = None;
        result?;
        drop(self.lease.validate(&self.used)?);
        Ok(self.choice.take())
    }
}

impl Drop for ConnectionHooks {
    /// 在释放时按序投递，单项观察失败不跳过下一项，不为慢消费者排无限队列。
    fn drop(&mut self) {
        if self.observers.is_empty() {
            return;
        }
        let (Ok(handle), Ok(permit)) = (
            tokio::runtime::Handle::try_current(),
            OBSERVERS.try_acquire(),
        ) else {
            return;
        };
        let (status, sent, received) = self.outcome.get_mut().unwrap_or_default();
        let reason = match status {
            0 | 499 => "cancelled",
            200..=299 => "normal",
            408 | 504 => "timeout",
            401 | 403 | 429 => "rejected",
            _ => "failed",
        };
        let data = json!({"protocol":self.protocol,"reason":reason,"ipv6":self.ipv6,"sent":sent,"received":received});
        let observers = std::mem::take(&mut self.observers);
        handle.spawn(async move {
            let _permit = permit;
            for (phase, mut call) in observers {
                let _ = call.event(phase, data.clone()).await;
            }
        });
    }
}
