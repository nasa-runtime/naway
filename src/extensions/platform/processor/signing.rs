//! 业务签名的密钥、接收方和签名原文均由网关持有。处理器只能选择本次预留允许的模板。

use super::{Decision, Grant};
use anyhow::{ensure, Context, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use hmac::{Hmac, Mac};
use http::{header, request::Parts, HeaderName, HeaderValue, Uri};
use naway_plugin::{digest, identifier, unique};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use zeroize::Zeroizing;

pub(super) const SIGNATURE: &str = "x-naway-signature";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Template {
    pub(super) id: String,
    service: String,
    key_id: String,
    key_digest: String,
    methods: Vec<String>,
    paths: Vec<String>,
    targets: Vec<Target>,
    valid_for_ms: u64,
    #[serde(skip)]
    key: Option<Zeroizing<Vec<u8>>>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Target {
    id: String,
    origin: String,
}

/// 当前实际副本的可选模板及接收方。一个绑定只能为本次预留选择一个模板。
pub(super) struct Choices<'a> {
    pub(super) target: &'a str,
    pub(super) templates: Vec<&'a Template>,
}

pub(super) struct Facts<'a> {
    pub(super) parts: &'a mut Parts,
    pub(super) target: &'a str,
    pub(super) subject: &'a (HeaderName, HeaderValue),
    pub(super) request: &'a str,
    pub(super) attempt: &'a str,
    pub(super) expires: Instant,
}

impl Template {
    /// 业务作用：只从部署目录下固定前缀的单个文件装入独立业务密钥，禁止处理器指定文件或复用其它用途的材料。
    ///
    /// 参数说明:
    /// - `directory`：节点部署方管理的配置根。
    ///
    /// 返回：密钥标识合法时给出受限路径，目录分隔符和非标识字符导致候选失败。
    pub(super) fn path(&self, directory: &Path) -> Result<PathBuf> {
        identifier(&self.key_id)?;
        Ok(directory.join(format!("naway-signing-{}.key", self.key_id)))
    }

    /// 业务作用：在加载部署锁时验证目标、用途与密钥摘要，数据面不再读取文件或解析密钥。
    ///
    /// 参数说明:
    /// - `directory`：部署方提供的密钥目录。
    ///
    /// 返回：允许的只读请求与 32 字节专用密钥准备成功，重复目标、非固定地址或密钥不匹配则拒绝候选。
    fn prepare(&mut self, directory: &Path) -> Result<()> {
        identifier(&self.id)?;
        unique(&self.methods, 2)?;
        unique(&self.paths, 64)?;
        ensure!(
            !self.service.is_empty()
                && self.service.len() <= 256
                && !self.methods.is_empty()
                && self
                    .methods
                    .iter()
                    .all(|method| matches!(method.as_str(), "GET" | "HEAD"))
                && !self.paths.is_empty()
                && self
                    .paths
                    .iter()
                    .all(|path| path.len() <= 2048 && super::policy::literal(path))
                && (1..=64).contains(&self.targets.len())
                && (10..=5000).contains(&self.valid_for_ms),
            "invalid signing template scope"
        );
        let mut names = BTreeSet::new();
        let mut origins = BTreeSet::new();
        for target in &self.targets {
            identifier(&target.id)?;
            let uri = target.origin.parse::<Uri>()?;
            let authority = uri.authority().context("missing signing target")?;
            ensure!(
                matches!(uri.scheme_str(), Some("http" | "https"))
                    && !authority.as_str().contains('@')
                    && authority.as_str().len() <= 256
                    && target.origin
                        == format!("{}://{}", uri.scheme_str().unwrap_or_default(), authority)
                    && origins.insert(&target.origin)
                    && names.insert(&target.id),
                "invalid or ambiguous signing target"
            );
        }
        let path = self.path(directory)?;
        // 轮换必须连同模板里的摘要一起生效，未核实的新材料不能以旧密钥标识签发。
        ensure!(
            path.symlink_metadata()?.is_file(),
            "signing key must be a regular file"
        );
        let key = Zeroizing::new(crate::io::bounded_io::read_file(&path, 32, "signing key")?);
        ensure!(
            key.len() == 32 && digest(&key) == self.key_digest,
            "signing key mismatch"
        );
        self.key = Some(key);
        Ok(())
    }

    /// 业务作用：对最终方法、地址、原样查询和已确认主体生成独立请求认证码，只覆盖批准的无实体业务请求。
    ///
    /// 参数说明:
    /// - `facts`：本次预留的目标、实际发送头和关联号，均由宿主生成或冻结。
    ///
    /// 返回：签名头已封存时给出单调失效时刻，缺少身份或密钥时不发布签名。
    pub(super) fn seal(&self, facts: Facts<'_>) -> Result<Instant> {
        let issued = Instant::now();
        let timestamp = SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis();
        // 业务接收方也应看到收窄后的寿命，不能在主体或本次发送的有效期之后继续接受该签名。
        let valid_for_ms = self
            .valid_for_ms
            .min(facts.expires.saturating_duration_since(issued).as_millis() as u64);
        ensure!(valid_for_ms > 0, "signature lifetime exhausted");
        let uri = &facts.parts.uri;
        let authority = uri
            .authority()
            .context("missing signature authority")?
            .as_str();
        let (name, value) = facts.subject;
        // 只能签署宿主刚写入的唯一身份，重复值不能留给不同的业务框架自行选择。
        ensure!(
            facts
                .parts
                .headers
                .get_all(name)
                .iter()
                .eq(std::iter::once(value)),
            "unconfirmed subject for signature"
        );
        let payload = serde_json::to_vec(&(
            "naway.http.signature/v1",
            &self.id,
            &self.key_id,
            &self.service,
            facts.target,
            facts.parts.method.as_str(),
            uri.scheme_str().context("missing signature scheme")?,
            authority,
            uri.path_and_query()
                .context("missing signature path")?
                .as_str(),
            name.as_str(),
            value.to_str()?,
            facts.request,
            facts.attempt,
            timestamp,
            valid_for_ms,
        ))?;
        let key = self.key.as_ref().context("signing key unavailable")?;
        let mut mac =
            Hmac::<Sha256>::new_from_slice(key).context("cannot initialize request signing")?;
        mac.update(&payload);
        let code = URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes());
        let mut signature = HeaderValue::from_str(&format!(
            "Naway-HMAC-SHA256 {}:{}:{}:{}:{}:{}:{}:{}",
            self.id,
            self.key_id,
            facts.target,
            facts.request,
            facts.attempt,
            timestamp,
            valid_for_ms,
            code
        ))?;
        signature.set_sensitive(true);
        facts.parts.headers.try_insert(SIGNATURE, signature)?;
        Ok(issued + Duration::from_millis(valid_for_ms))
    }
}
/// 业务作用：锁定同一部署内的模板集合和实例别名，使处理器收到的每个目标引用都指向唯一接收方。
///
/// 参数说明:
/// - `templates`：部署记录中的业务签名模板。
/// - `directory`：本节点固定部署目录。
///
/// 返回：全部模板可用时冻结其密钥，重复标识或目标歧义终止整代发布。
pub(super) fn prepare(templates: &mut [Template], directory: &Path) -> Result<()> {
    ensure!(templates.len() <= 16, "too many signing templates");
    let mut ids = BTreeSet::new();
    let mut names = std::collections::BTreeMap::new();
    let mut origins = std::collections::BTreeMap::new();
    for template in templates {
        template.prepare(directory)?;
        ensure!(ids.insert(&template.id), "duplicate signing template");
        for target in &template.targets {
            ensure!(
                names
                    .insert(&target.id, &target.origin)
                    .is_none_or(|v| v == &target.origin)
                    && origins
                        .insert(&target.origin, &target.id)
                        .is_none_or(|v| v == &target.id),
                "signing target reference conflict"
            );
        }
    }
    Ok(())
}

impl Decision {
    /// 业务作用：逐个核实入口的签名授权与对应部署模板，限定服务、最终路径和允许的方法。
    ///
    /// 参数说明:
    /// - `grant`：同一工作区内单个入口的独立授权。
    /// - `service`：路由固定的业务服务名或 authority。
    /// - `path`：路由已证明唯一的精确路径。
    ///
    /// 返回：模板完整覆盖本次调用范围时成功，缺少部署证据或用途不符则拒绝配置。
    pub(super) fn check_templates(&self, grant: &Grant, service: &str, path: &str) -> Result<()> {
        for id in &grant.signing_templates {
            let template = self
                .deployment()?
                .signing_templates
                .iter()
                .find(|item| &item.id == id)
                .context("signing template is not deployed")?;
            ensure!(
                template.service == service
                    && template.paths.iter().any(|value| value == path)
                    && grant
                        .scope
                        .methods
                        .iter()
                        .all(|method| template.methods.contains(method)),
                "signing template does not cover the protected service, path and methods"
            );
        }
        Ok(())
    }

    /// 业务作用：从网关的真实预留计算可供本次选择的模板，拒绝目标漂移或身份头不完整的请求。
    ///
    /// 参数说明:
    /// - `grant`：本入口允许的模板标识。
    /// - `base`：实际拨号实例的固定 origin。
    /// - `parts`：即将发出的最终请求头和路径。
    ///
    /// 返回：接收方别名与本次可用模板，无法证明接收方一致时在调用处理器前失败。
    pub(super) fn choices(&self, grant: &Grant, base: &str, parts: &Parts) -> Result<Choices<'_>> {
        let scheme = parts.uri.scheme_str().context("missing final scheme")?;
        let authority = parts.uri.authority().context("missing final authority")?;
        let origin = format!("{scheme}://{authority}");
        // HTTP/1 的 Host 和 HTTP/2 的 :authority 都必须指向同一受管实例，不接受保留客户端域名。
        ensure!(
            (base == origin || base.strip_suffix('/') == Some(&origin))
                && parts
                    .headers
                    .get_all(header::HOST)
                    .iter()
                    .map(|v| v.as_bytes())
                    .eq(std::iter::once(authority.as_str().as_bytes()))
                && !parts.headers.contains_key(header::TRANSFER_ENCODING)
                && !parts.headers.contains_key(header::TRAILER)
                && parts
                    .headers
                    .get_all(header::CONTENT_LENGTH)
                    .iter()
                    .all(|value| value == "0"),
            "invalid request representation for signing"
        );
        let mut templates = Vec::new();
        let mut target_ref = None;
        for template in &self.deployment()?.signing_templates {
            if !grant.signing_templates.contains(&template.id)
                || !template
                    .methods
                    .iter()
                    .any(|method| method == parts.method.as_str())
                || !template.paths.iter().any(|path| path == parts.uri.path())
            {
                continue;
            }
            if let Some(target) = template
                .targets
                .iter()
                .find(|target| target.origin == origin)
            {
                target_ref = Some(target.id.as_str());
                templates.push(template);
            }
        }
        Ok(Choices {
            target: target_ref.context("no signing template for reserved target")?,
            templates,
        })
    }
}
/// 业务作用：在发布前核对受保护 HTTP 的选址权和签名目标，包括仅在备用层出现的静态签名目标。
///
/// 参数说明:
/// - `catalog`：已验证的全部路由与唯一签名入口。
/// - `upstreams`：同一候选的业务服务与协议配置。
///
/// 返回：节点候选与签名目标均有相应批准、且能在受管 HTTP 交付时复验则成功，否则拒绝该代。
pub(in crate::extensions::platform) fn validate_targets(
    catalog: &super::Catalog,
    upstreams: &crate::config::model::UpstreamsCfg,
) -> Result<()> {
    for route in &catalog.routes {
        let Some(policy) = route.plan.protection.as_ref() else {
            continue;
        };
        if policy.destination.starts_with("lb://") {
            if let Some(service) = upstreams.services.get(&policy.service) {
                // 受保护副本必须经过可撤销的协议交付点。无法证明是否已发送的透明重发不具备该条件。
                ensure!(
                    matches!(
                        service.protocol.as_deref().unwrap_or("auto"),
                        "auto" | "h1" | "http1" | "http/1.1" | "h2" | "http2" | "h2c"
                    ) && service
                        .tls
                        .as_ref()
                        .is_none_or(|tls| !tls.insecure_skip_verify),
                    "protected requests require a managed HTTP transport with peer verification"
                );
            }
        }
        if route.plan.selects_upstream() || route.plan.decides_retry() {
            let service = upstreams
                .services
                .get(&policy.service)
                .context("selection service missing")?;
            let selector = route
                .plan
                .steps
                .iter()
                .find(|step| step.binding.contract.select_upstream);
            let source_only = selector.is_some_and(|step| step.binding.contract.source_only);
            let allows_balance = |policy: &str| {
                matches!(policy, "round_robin" | "first")
                    || source_only
                        && crate::upstream::LbPolicy::parse(policy).is_ok_and(|policy| {
                            matches!(
                                policy,
                                crate::upstream::LbPolicy::LeastConn
                                    | crate::upstream::LbPolicy::WeightedLeastRequest
                            )
                        })
            };
            let source_approval =
                selector.and_then(|step| step.binding.grant.registry_source.as_ref());
            let source_choices = selector.map_or(&[][..], |step| {
                step.binding.grant.registry_sources.as_slice()
            });
            let matches_target = |approved: &crate::config::model::RegistryServiceRef| {
                service.sources.iter().any(|target| {
                    target.resolved_alias() == approved.resolved_alias()
                        && target.qualifier == approved.qualifier
                        && target.service == approved.service
                })
            };
            // 动态来源必须单独批准对应映射，普通节点权限不能因配置切换而扩张。
            let scoped = if service.source.as_deref() == Some("registry") {
                let sources_proven = if let Some(approved) = source_approval {
                    let default = service.default_source.as_deref().or_else(|| {
                        let [target] = service.sources.as_slice() else {
                            return None;
                        };
                        Some(target.resolved_alias())
                    });
                    default == Some(approved.resolved_alias()) && matches_target(approved)
                } else {
                    // 仅选源时由宿主在本源使用被动反馈。带外订阅仍只使用宿主默认来源。
                    service.sources.len() > 1
                        && !source_choices.is_empty()
                        && source_choices.iter().all(matches_target)
                        && service
                            .load_feedback
                            .as_ref()
                            .is_none_or(|feedback| source_only && feedback.out_of_band.is_none())
                };
                !route.plan.decides_retry()
                    && policy.requirement.signing.is_none()
                    && service.instances.is_empty()
                    && sources_proven
            } else {
                source_approval.is_none()
                    && source_choices.is_empty()
                    && matches!(service.source.as_deref(), None | Some("static"))
                    && (1..=32).contains(&service.instances.len())
            };
            ensure!(
                scoped
                    && !service.registry_service_import
                    && service.registry_service.is_none()
                    && service.nacos_service.is_none()
                    && service.upstream_credentials.is_empty()
                    && service.session_affinity.is_none()
                    && service.hash_on.is_none()
                    && service.lb.as_deref().is_none_or(allows_balance)
                    && service.lb_policy.as_deref().is_none_or(allows_balance),
                "selection requires a bounded approved source without competing affinity or hash routing"
            );
        }
        let Some(signing) = &policy.requirement.signing else {
            continue;
        };
        let decision = route
            .plan
            .steps
            .iter()
            .find(|step| step.binding.binding.id == signing.binding)
            .and_then(|step| step.binding.decision.as_ref())
            .context("mandatory signing step missing")?;
        let deployment = decision.deployment()?;
        let approved = |uri: &str| {
            let origin = uri.strip_suffix('/').unwrap_or(uri);
            deployment.signing_templates.iter().any(|template| {
                signing.templates.contains(&template.id)
                    && template
                        .targets
                        .iter()
                        .any(|target| target.origin == origin)
            })
        };
        if policy.destination.starts_with("lb://") {
            let service = upstreams
                .services
                .get(&policy.service)
                .context("unknown signing destination")?;
            // 无独立实例目录授权时不能为动态发现、转发凭据或协议内不受控重发开放签名。
            ensure!(
                !service.instances.is_empty()
                    && service
                        .source
                        .as_deref()
                        .is_none_or(|source| source == "static")
                    && !service.registry_service_import
                    && service.registry_service.is_none()
                    && service.nacos_service.is_none()
                    && service.upstream_credentials.is_empty()
                    && service
                        .instances
                        .iter()
                        .all(|instance| approved(&instance.uri)),
                "service contains an unapproved signing destination or transport"
            );
        } else {
            ensure!(
                approved(&policy.destination),
                "direct signing destination not approved"
            );
        }
    }
    Ok(())
}
