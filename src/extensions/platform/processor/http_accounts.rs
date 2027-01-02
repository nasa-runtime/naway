//! 认证入口可预读，或在原处理器流上提出一次读取。宿主将凭据交给独立批准的账户服务。

mod registry;

use super::{
    super::{model, supervision::Fault},
    dependencies::lookup_revoked,
    http_transport,
    identity_lookup::{Call, Record},
    HTTPS_LOOKUP, HTTPS_LOOKUP_RESUME,
};
use anyhow::{ensure, Context, Result};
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
    #[serde(
        default,
        deserialize_with = "super::super::model::present",
        skip_serializing_if = "Option::is_none"
    )]
    address: Option<SocketAddr>,
    #[serde(
        default,
        deserialize_with = "super::super::model::present",
        skip_serializing_if = "Option::is_none"
    )]
    registry: Option<registry::Target>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    registry_sources: Vec<registry::Target>,
    server_name: String,
    path: String,
    ca_pem: String,
    connections: usize,
    max_bytes: usize,
    timeout_ms: u64,
    #[serde(default)]
    allow_resume: bool,
    #[serde(default)]
    allow_choose: bool,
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
            self.address.is_some() != self.registry.is_some()
                && (!self.allow_choose || (self.registry.is_some() && self.allow_resume))
                && self.address.is_none_or(|address| {
                    address.port() != 0
                        && !address.ip().is_unspecified()
                        && !address.ip().is_multicast()
                })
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
        // 此处仅校验名称和路径。具名来源的实际物理地址由绑定后的运行目录提供。
        let address = self
            .address
            .unwrap_or(SocketAddr::from(([127, 0, 0, 1], 443)));
        http_transport::endpoint(&self.server_name, address, &self.path)?;
        crate::tls::root_store_from_ca_bytes(self.ca_pem.as_bytes(), "HTTPS account CA")?;
        if let Some(primary) = &self.registry {
            let mut aliases = std::collections::BTreeSet::new();
            ensure!(
                self.registry_sources.len() <= 7
                    && (self.registry_sources.is_empty() || self.allow_choose),
                "invalid HTTPS account source scope"
            );
            for target in self.registry.iter().chain(&self.registry_sources) {
                target.validate()?;
                // 所有源都必须描述同一个账户服务，且每个别名有唯一的实际注册绑定。
                ensure!(
                    target.service == primary.service && aliases.insert(target.source.as_str()),
                    "ambiguous HTTPS account registry source"
                );
            }
        } else {
            ensure!(
                self.registry_sources.is_empty(),
                "HTTPS account registry sources require a default"
            );
        }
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
            && (grant.resume.is_none() || self.allow_resume)
            && grant.choose.as_ref().is_none_or(|scope| {
                self.allow_choose
                    && scope.sources.iter().all(|alias| {
                        self.registry
                            .iter()
                            .chain(&self.registry_sources)
                            .any(|target| target.source == *alias)
                    })
            })
            && grant.max_bytes <= self.max_bytes
            && grant.timeout_ms <= self.timeout_ms
    }
}

/// 业务作用：禁止账户来源声明借用同名的任意上游绑定，在候选接流前核验精确归属。
/// 参数说明:
/// - `catalog`：同代已安装且路由上启用的入口。
/// - `upstreams`：候选中可参加注册发现的逻辑服务表。
///
/// 返回：每个实际认证资源的具名来源均按部署绑定时通过。
pub(in crate::extensions::platform) fn validate_targets(
    catalog: &super::Catalog,
    upstreams: &crate::config::model::UpstreamsCfg,
) -> Result<()> {
    for route in &catalog.routes {
        for step in &route.plan.steps {
            if !selected(&step.binding.grant) {
                continue;
            }
            let resource = step
                .binding
                .decision
                .as_ref()
                .context("HTTPS decision missing")?
                .deployment()?
                .http_lookup
                .as_ref()
                .context("HTTPS resource missing")?;
            for target in resource.registry.iter().chain(&resource.registry_sources) {
                target.validate_scope(upstreams)?;
            }
        }
    }
    Ok(())
}

enum Transport {
    Fixed {
        endpoint: reqwest::Url,
        client: reqwest::Client,
    },
    Registry(Box<registry::Client>),
}

pub(super) struct Prepared {
    resource: Resource,
    transport: Transport,
    capacity: Semaphore,
    sent: AtomicU64,
    resume: bool,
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
    /// 业务作用：从部署方批准的账户来源取得本次可投影候选，不申请连接容量。
    /// 参数说明:
    /// - `origin`：原认证所在节点和同代发现快照。
    /// - `source`：明确选择的同一资源来源，省略时使用部署默认。
    /// - `limit`：该入口独立获准的候选投影上限。
    ///
    /// 返回：当前能够提供完整证据的候选层。来源无新鲜候选或投影超额时返回空集合。
    pub(super) fn candidates(
        &self,
        origin: super::identity_lookup::Origin<'_>,
        source: Option<&str>,
        limit: usize,
    ) -> Result<Vec<crate::proxy::AccountEndpoint>, Fault> {
        let Transport::Registry(client) = &self.transport else {
            return Err(Fault::Unavailable);
        };
        client.candidates(origin.runtime, source, limit)
    }

    /// 业务作用：只投影当前进入健康层且原入口授权允许的账户来源别名。
    /// 参数说明:
    /// - `origin`：原请求固定的目录和健康权威。
    /// - `scope`：入口允许观察的来源别名。
    ///
    /// 返回：实际可用的同源观察；目录失联或没有可用账户节点时不回显该来源。
    pub(super) fn sources<'a>(
        &self,
        origin: super::identity_lookup::Origin<'_>,
        scope: &'a [String],
    ) -> Result<Vec<&'a str>, Fault> {
        let Transport::Registry(client) = &self.transport else {
            return Err(Fault::Unavailable);
        };
        scope
            .iter()
            .filter_map(|alias| match client.source_ready(origin.runtime, alias) {
                Ok(true) => Some(Ok(alias.as_str())),
                Ok(false) => None,
                Err(fault) => Some(Err(fault)),
            })
            .collect()
    }
    /// 业务作用：将已验证的账户服务锁定为独立 TLS 客户端及唯一寻址合同。
    /// 参数说明:
    /// - `resource`：与认证许可核对一致的本机服务配置。
    /// - `resume`：当前绑定是否已经协商使用按需查询流。
    ///
    /// 返回：可进行有界读操作的客户端。准备不发送凭据也不联系账户服务。
    pub(super) fn prepare(resource: &Resource, resume: bool) -> Result<Self> {
        let transport = if let Some(target) = &resource.registry {
            Transport::Registry(Box::new(registry::Client::prepare(resource, target)?))
        } else {
            let address = resource.address.context("HTTPS account address missing")?;
            let endpoint =
                http_transport::endpoint(&resource.server_name, address, &resource.path)?;
            let client =
                http_transport::client(&endpoint, address, &resource.ca_pem, resource.connections)?;
            Transport::Fixed {
                endpoint,
                client,
            }
        };
        Ok(Self {
            resource: resource.clone(),
            transport,
            capacity: Semaphore::new(resource.connections),
            sent: AtomicU64::new(0),
            resume,
        })
    }

    /// 业务作用：交付受限的账户查询配置身份及投递计数。
    /// 参数说明: 无。
    ///
    /// 返回：允许公开至管理面的逻辑资源与计数。
    pub(super) fn describe(&self) -> Value {
        let mut report = json!({
            "feature": if self.resume { HTTPS_LOOKUP_RESUME } else { HTTPS_LOOKUP },
            "resource": self.resource.id,
            "revision": self.resource.revision,
            "sent": self.sent.load(Ordering::Relaxed),
            "in_flight": self.resource.connections - self.capacity.available_permits(),
        });
        if let Some(target) = &self.resource.registry {
            report["service"] = json!(target.service);
            report["source"] = json!(target.source);
        }
        report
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
                self.fetch(&call, deadline, authorization, body, grant.max_bytes)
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
    /// - `call`：原认证请求持有的许可和已发布目录。
    /// - `deadline`：实际提交和读取的最早截止时刻。
    /// - `authorization`：本次查询获准发送的认证头。
    /// - `body`：包含请求关联和受众的最小请求。
    /// - `limit`：原始响应正文上限。
    ///
    /// 返回：获得合法类型的账户记录，服务返回缺少有效会话时交付未命中，其余状态拒绝。
    async fn fetch(
        &self,
        call: &Call<'_>,
        deadline: Instant,
        authorization: HeaderValue,
        body: Vec<u8>,
        limit: usize,
    ) -> Result<Option<AccountReply>, Fault> {
        let bytes = match &self.transport {
            Transport::Registry(client) => {
                client
                    .read(
                        call,
                        deadline,
                        registry::Payload {
                            authorization,
                            body,
                            limit,
                            sent: &self.sent,
                        },
                    )
                    .await?
            }
            Transport::Fixed {
                endpoint,
                client,
            } => {
                self.sent.fetch_add(1, Ordering::Relaxed);
                let response = client
                    .post(endpoint.clone())
                    .header(http::header::AUTHORIZATION, authorization)
                    .header(http::header::CONTENT_TYPE, "application/json")
                    .header(http::header::ACCEPT, "application/json")
                    .body(body)
                    .send()
                    .await
                    .map_err(http_transport::transport_fault)?;
                match response.status() {
                    http::StatusCode::UNAUTHORIZED => None,
                    http::StatusCode::OK => Some(http_transport::read_json(response, limit).await?),
                    _ => return Err(Fault::InvalidReply),
                }
            }
        };
        bytes
            .map(|bytes| {
                let raw =
                    crate::extensions::json::decode(&bytes).map_err(|_| Fault::InvalidReply)?;
                serde_json::from_value(raw).map_err(|_| Fault::InvalidReply)
            })
            .transpose()
    }
}
