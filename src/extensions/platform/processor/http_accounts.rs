//! 在宿主批准的固定 HTTPS 服务上读取一次认证记录。

use super::{
    super::{lifecycle::Granted, model, supervision::Fault},
    dependencies::{lookup_revoked, validate_lookup_permit, Permit},
    http_transport,
    identity_lookup::Record,
    Decision, Step,
};
use anyhow::{ensure, Result};
use http::HeaderValue;
use naway_plugin::identifier;
use naway_processor::v1;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    net::SocketAddr,
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, Instant},
};
use tokio::sync::Semaphore;

/// 业务作用：从独立入口许可识别受管 HTTPS 账户查询。
/// 参数说明:
/// - `grant`：该入口经过清单校验的实际许可。
///
/// 返回：入口明确批准固定服务调用时为真，Redis 和原凭据模式不满足该条件。
pub(super) fn selected(grant: &model::Grant) -> bool {
    grant
        .capabilities
        .iter()
        .any(|capability| capability == "service.call")
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Resource {
    id: String,
    revision: String,
    issuer: String,
    audience: String,
    kind: String,
    address: SocketAddr,
    server_name: String,
    path: String,
    ca_pem: String,
    connections: usize,
    max_bytes: usize,
    timeout_ms: u64,
}

impl Resource {
    /// 业务作用：在本机部署阶段验证账户服务身份、固定 HTTP 路径及资源边界。
    /// 参数说明: 无。
    ///
    /// 返回：目标可以按独立 TLS 信任根和限定预算访问时通过，否则拒绝候选。
    pub(super) fn validate(&self) -> Result<()> {
        for id in [
            &self.id,
            &self.revision,
            &self.issuer,
            &self.audience,
            &self.kind,
        ] {
            identifier(id)?;
        }
        ensure!(
            self.address.port() != 0
                && !self.address.ip().is_unspecified()
                && !self.address.ip().is_multicast()
                && super::policy::literal(&self.path)
                && self.path.len() <= 256
                && !self.ca_pem.is_empty()
                && self.ca_pem.len() <= 32768
                && self
                    .ca_pem
                    .trim()
                    .starts_with("-----BEGIN CERTIFICATE-----")
                && self.ca_pem.trim().ends_with("-----END CERTIFICATE-----")
                && !self.ca_pem.contains("PRIVATE KEY")
                && (1..=16).contains(&self.connections)
                && (1..=65_536).contains(&self.max_bytes)
                && (1..=5_000).contains(&self.timeout_ms),
            "invalid managed HTTPS account resource"
        );
        http_transport::endpoint(&self.server_name, self.address, &self.path)?;
        let roots = reqwest::Certificate::from_pem_bundle(self.ca_pem.as_bytes())?;
        ensure!(!roots.is_empty(), "account resource trust root missing");
        Ok(())
    }

    /// 业务作用：证明安装授权和入口主体合同最终绑定到确切的 HTTPS 账户资源。
    /// 参数说明:
    /// - `grant`：认证入口的读许可。
    /// - `issuer`：认证入口限制的主体发行者和类别。
    /// - `audience`：入口在当前配置中实际使用的受众。
    ///
    /// 返回：身份、修订、受众与预算都匹配时为真。
    pub(super) fn accepts(
        &self,
        grant: &model::LookupGrant,
        issuer: &model::Issuance,
        audience: Option<&str>,
    ) -> bool {
        self.id == grant.resource
            && self.revision == grant.revision
            && self.issuer == issuer.issuer
            && Some(self.audience.as_str()) == audience
            && issuer.kinds.first() == Some(&self.kind)
            && grant.resume.is_none()
            && grant.max_bytes <= self.max_bytes
            && grant.timeout_ms <= self.timeout_ms
    }
}

pub(super) struct Prepared {
    resource: Resource,
    endpoint: reqwest::Url,
    client: reqwest::Client,
    capacity: Semaphore,
    sent: AtomicU64,
}

pub(super) struct Call<'a> {
    pub(super) slot: &'a Granted,
    pub(super) step: &'a Step,
    pub(super) entry: &'a Decision,
    pub(super) started: Instant,
    pub(super) deadline: Instant,
    pub(super) dependency: Option<&'a Permit>,
}

#[derive(Serialize)]
struct AccountRequest<'a> {
    call_ref: &'a str,
    audience: &'a str,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AccountReply {
    call_ref: String,
    ttl_ms: u64,
    record: Record,
}

impl Prepared {
    /// 业务作用：将已验证的账户服务锁定为固定地址的独立 TLS 客户端。
    /// 参数说明:
    /// - `resource`：与认证许可核对一致的本机服务配置。
    ///
    /// 返回：可进行有界读操作的客户端。准备不发送凭据也不联系账户服务。
    pub(super) fn prepare(resource: &Resource) -> Result<Self> {
        let endpoint =
            http_transport::endpoint(&resource.server_name, resource.address, &resource.path)?;
        Ok(Self {
            resource: resource.clone(),
            client: http_transport::client(
                &endpoint,
                resource.address,
                &resource.ca_pem,
                resource.connections,
            )?,
            endpoint,
            capacity: Semaphore::new(resource.connections),
            sent: AtomicU64::new(0),
        })
    }

    /// 业务作用：交付受限的账户查询配置身份及投递计数。
    /// 参数说明: 无。
    ///
    /// 返回：允许公开至管理面的逻辑资源与计数。
    pub(super) fn describe(&self) -> Value {
        json!({
            "feature": "http.lookup.v1",
            "resource": self.resource.id,
            "revision": self.resource.revision,
            "sent": self.sent.load(Ordering::Relaxed),
            "in_flight": self.resource.connections - self.capacity.available_permits(),
        })
    }

    /// 业务作用：将凭据仅交给已批准的固定账户服务，并将合法结果投影给认证处理器。
    /// 参数说明:
    /// - `call`：本次认证的原有请求、额度及独立依赖许可。
    /// - `token`：本次请求已核验格式的凭据。
    ///
    /// 返回：批准范围内的记录视图或明确未命中。拒绝、失权、超时和无效回复停止认证。
    pub(super) async fn read(
        &self,
        call: Call<'_>,
        token: Vec<u8>,
    ) -> Result<v1::LookupInput, Fault> {
        let issuer = call
            .step
            .binding
            .grant
            .principal
            .as_ref()
            .ok_or(Fault::Unavailable)?;
        let grant = issuer.lookup.as_ref().ok_or(Fault::Unavailable)?;
        let deadline = call
            .deadline
            .min(call.started + Duration::from_millis(grant.timeout_ms));
        let deadline = call.dependency.map_or(deadline, |permit| {
            deadline.min(Instant::now() + permit.timeout)
        });
        call.validate(deadline)?;
        let _capacity = self.capacity.try_acquire().map_err(|_| Fault::Capacity)?;
        let mut nonce = [0u8; 16];
        getrandom::getrandom(&mut nonce).map_err(|_| Fault::Unavailable)?;
        let call_ref = format!("{:032x}", u128::from_be_bytes(nonce));
        let mut raw = b"Bearer ".to_vec();
        raw.extend(token);
        let mut authorization = HeaderValue::from_bytes(&raw).map_err(|_| Fault::InvalidReply)?;
        authorization.set_sensitive(true);
        let body = serde_json::to_vec(&AccountRequest {
            call_ref: &call_ref,
            audience: &self.resource.audience,
        })
        .map_err(|_| Fault::Unavailable)?;
        // 只有绑定完成且仍有效的账户资源可以取得原始凭据，连接和响应等待都受原请求撤权约束。
        call.validate(deadline)?;
        let result = tokio::select! {
            biased;
            _ = call.slot.revoked() => return Err(Fault::Unavailable),
            _ = lookup_revoked(call.dependency) => return Err(Fault::Unavailable),
            result = tokio::time::timeout_at(
                deadline.into(),
                self.fetch(authorization, body, grant.max_bytes)
            ) => result.map_err(|_| Fault::Timeout)??,
        };
        call.validate(deadline)?;
        let result = if let Some(reply) = result {
            let ttl = reply.ttl_ms.min(issuer.max_age_ms);
            if reply.call_ref != call_ref || ttl == 0 {
                return Err(Fault::InvalidReply);
            }
            if call.started.elapsed() >= Duration::from_millis(ttl) {
                return Err(Fault::Timeout);
            }
            let hit = reply
                .record
                .project(
                    call.entry,
                    &self.resource.issuer,
                    &self.resource.audience,
                    &self.resource.kind,
                    ttl,
                )
                .map_err(|_| Fault::InvalidReply)?;
            v1::lookup_input::Result::Hit(hit)
        } else {
            v1::lookup_input::Result::Miss(v1::Empty {})
        };
        Ok(v1::LookupInput {
            alias: grant.alias.clone(),
            result: Some(result),
        })
    }

    /// 业务作用：执行实际受管 HTTPS 查询，只将确切不存在的凭据映射为未命中。
    /// 参数说明:
    /// - `authorization`：本次查询获准发送的认证头。
    /// - `body`：包含请求关联和受众的最小请求。
    /// - `limit`：原始响应正文上限。
    ///
    /// 返回：获得合法类型的账户记录，服务返回缺少有效会话时交付未命中，其余状态拒绝。
    async fn fetch(
        &self,
        authorization: HeaderValue,
        body: Vec<u8>,
        limit: usize,
    ) -> Result<Option<AccountReply>, Fault> {
        self.sent.fetch_add(1, Ordering::Relaxed);
        let response = self
            .client
            .post(self.endpoint.clone())
            .header(http::header::AUTHORIZATION, authorization)
            .header(http::header::CONTENT_TYPE, "application/json")
            .header(http::header::ACCEPT, "application/json")
            .body(body)
            .send()
            .await
            .map_err(http_transport::transport_fault)?;
        match response.status() {
            http::StatusCode::UNAUTHORIZED => Ok(None),
            http::StatusCode::OK => {
                let bytes = http_transport::read_json(response, limit).await?;
                let raw =
                    crate::extensions::json::decode(&bytes).map_err(|_| Fault::InvalidReply)?;
                let reply = serde_json::from_value(raw).map_err(|_| Fault::InvalidReply)?;
                Ok(Some(reply))
            }
            _ => Err(Fault::InvalidReply),
        }
    }
}

impl Call<'_> {
    /// 业务作用：在账户服务移交前后复验原认证与独立依赖权限。
    /// 参数说明:
    /// - `deadline`：本次依赖操作的最早截止时刻。
    ///
    /// 返回：请求未超时且仍持有完整授权时通过。
    fn validate(&self, deadline: Instant) -> Result<(), Fault> {
        if Instant::now() >= deadline {
            return Err(Fault::Timeout);
        }
        if !self.slot.valid() {
            return Err(Fault::Unavailable);
        }
        validate_lookup_permit(self.dependency)
    }
}
