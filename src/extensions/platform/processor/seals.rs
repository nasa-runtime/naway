//! 只签封已冻结的 HTTP 业务表示。原始密钥留在部署方批准的本机权威中。

use super::super::{
    compile, lifecycle::Lease, model, storage::Files, trace::Trace, Bound, Catalog, Plan,
    BUILTIN_RESPONSE_SEAL,
};
use crate::{
    config::model::{GatewayConfig, RouteCfg},
    control::ownership::OwnershipCatalog,
    io::resp::{full_body, BoxBody},
};
use anyhow::{ensure, Context, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use bytes::{Bytes, BytesMut};
use ed25519_dalek::{Signer, SigningKey};
use http::{header, HeaderMap, HeaderName, HeaderValue, Method, Response, StatusCode};
use http_body_util::BodyExt;
use hyper::body::Body;
use naway_plugin::{
    digest, identifier, public_key,
    response_seal::{View, DIGEST_HEADER, SEAL_HEADER},
};
use serde_json::json;
use std::{
    collections::BTreeMap,
    path::Path,
    sync::{atomic::Ordering, Arc, OnceLock},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use zeroize::Zeroizing;

struct Template {
    spec: model::ResponseSeal,
    key: SigningKey,
}

pub(in crate::extensions::platform) struct Rules {
    bindings: BTreeMap<(String, String), Arc<Template>>,
}

pub(in crate::extensions::platform) struct Operation {
    position: usize,
    template: Arc<Template>,
}

impl Rules {
    /// 业务作用: 从部署方控制的私有目录准备已钉住公钥的响应签名模板。
    ///
    /// 参数说明:
    /// - `spec`：同代候选的启用绑定及模板声明。
    /// - `root`：节点配置的固定根目录。
    ///
    /// 返回: 全部模板与密钥验证通过时得到只读目录，缺少份额、身份或密钥时拒绝候选。
    pub(in crate::extensions::platform) fn new(
        spec: &model::Extensions,
        root: &Path,
    ) -> Result<Self> {
        let mut bindings = BTreeMap::new();
        if spec.response_seals.is_empty() {
            return Ok(Self {
                bindings,
            });
        }
        ensure!(
            spec.response_seals.len() <= 128,
            "too many response seal templates"
        );
        let files = Files::response_seal_keys(root)?;
        for template in &spec.response_seals {
            for id in [
                &template.id,
                &template.proxy,
                &template.route,
                &template.binding,
                &template.key_id,
                &template.audience,
            ] {
                identifier(id)?;
            }
            ensure!(
                (1..=1_048_576).contains(&template.max_body_bytes)
                    && (1..=32).contains(&template.max_in_flight)
                    && (100..=60_000).contains(&template.valid_for_ms),
                "invalid response seal limits"
            );
            let expected = public_key(&template.public_key)?;
            let file = format!("{}.key", template.key_id);
            let secret = Zeroizing::new(
                files
                    .read(&file, 32)?
                    .context("response seal key missing")?,
            );
            let seed: &[u8; 32] = secret
                .as_slice()
                .try_into()
                .context("invalid response signing key length")?;
            let key = SigningKey::from_bytes(seed);
            // 响应签封只能使用部署方批准的验签身份，避免轮换时意外使用另一份私钥。
            ensure!(
                key.verifying_key() == expected,
                "response seal public key mismatch"
            );
            ensure!(
                bindings
                    .insert(
                        (template.workspace.clone(), template.binding.clone()),
                        Arc::new(Template {
                            spec: template.clone(),
                            key
                        })
                    )
                    .is_none(),
                "duplicate response seal binding"
            );
        }
        Ok(Self {
            bindings,
        })
    }

    /// 业务作用: 把发行版选择器及已验证模板关联到当前路由所有者。
    ///
    /// 参数说明:
    /// - `binding`：节点声明的固定签封入口。
    /// - `cfg`：本候选实际的代理及路由。
    /// - `catalog`：用于签发本机权限的候选目录。
    /// - `ownership`：工作区及路由归属权威。
    ///
    /// 返回: 创建普通固定路由的本地签封绑定。范围、来源或强制性不符时拒绝。
    pub(in crate::extensions::platform) fn builtin(
        &self,
        binding: &model::Binding,
        cfg: &GatewayConfig,
        catalog: &Catalog,
        ownership: &OwnershipCatalog,
    ) -> Result<Bound> {
        let template = &self
            .bindings
            .get(&(binding.workspace.clone(), binding.id.clone()))
            .context("response seal template missing")?
            .spec;
        let source = binding
            .builtin
            .as_ref()
            .context("response seal builtin missing")?;
        let descriptor = &BUILTIN_RESPONSE_SEAL;
        ensure!(
            source.id == descriptor.id
                && source.api == descriptor.api
                && binding.entry == descriptor.entry
                && binding.installation.is_empty()
                && binding.grant.is_empty()
                && binding.config == json!({})
                && binding.inputs.is_empty()
                && binding.order == 0
                && binding.when.is_none()
                && binding.failure_mode == model::FailureMode::Closed
                && (1..=5000).contains(&binding.timeout_ms)
                && compile::owner(ownership, &template.proxy, &template.route)?
                    == binding.workspace,
            "invalid builtin response seal"
        );
        let routes = if cfg.proxies.is_empty() && template.proxy == "default" {
            &cfg.routes
        } else {
            &cfg.proxies
                .iter()
                .find(|p| p.id == template.proxy)
                .context("response seal proxy absent")?
                .routes
        };
        let route = routes
            .iter()
            .find(|r| r.id == template.route)
            .context("response seal route absent")?;
        let methods = methods(route)?;
        ensure!(
            binding.methods.is_empty() || binding.methods == methods,
            "response seal method mismatch"
        );
        let artifact = digest(descriptor.implementation);
        let grant = Arc::new(model::Grant {
            id: format!("@builtin.{}", binding.id),
            workspace: binding.workspace.clone(),
            artifact: artifact.clone(),
            phase: binding.phase.clone(),
            entry: binding.entry.clone(),
            scope: model::Scope {
                proxy: template.proxy.clone(),
                routes: vec![template.route.clone()],
                methods: methods.clone(),
            },
            limits: model::Limits {
                timeout_ms: binding.timeout_ms,
                max_in_flight: template.max_in_flight,
                max_input_bytes: template.max_body_bytes,
                max_output_bytes: 512,
                ..Default::default()
            },
            ..Default::default()
        });
        let access = catalog.control.issue(
            grant.clone(),
            "naway",
            ownership.binding(&binding.workspace).map(|v| v.owner),
        )?;
        let identity = digest(&serde_json::to_vec(&(binding, &*grant, template))?);
        Ok(Bound {
            binding: binding.clone(),
            grant,
            access,
            slot: OnceLock::new(),
            plugin: source.id.clone(),
            artifact,
            methods: methods.into_iter().collect(),
            when: None,
            config: json!({}),
            contract: Default::default(),
            decision: None,
            remote_headers: None,
            rate: None,
            claim: false,
            response_seal: true,
            input_contracts: Default::default(),
            output_contracts: Default::default(),
            warn_on_err: binding.warn_on_err.unwrap_or_default(),
            revoked: false,
            identity,
        })
    }

    /// 业务作用: 使独立的签封要求只能在宿主能冻结最终表示的普通路由上生效。
    ///
    /// 参数说明:
    /// - `route`：实际路由的目标及请求匹配定义。
    /// - `requirement`：与 Code 制品独立的响应保护要求。
    /// - `plan`：已冻结阶段顺序的候选执行计划。
    ///
    /// 返回: 同一同代路由唯一选择器与模板全覆盖时附加签封操作，否则拒绝。
    pub(in crate::extensions::platform) fn link(
        &mut self,
        route: &RouteCfg,
        requirement: Option<&model::RouteRequirement>,
        plan: &mut Plan,
    ) -> Result<()> {
        let expected = requirement.and_then(|r| r.response_seal.as_ref());
        let mut steps = plan
            .steps
            .iter()
            .enumerate()
            .filter(|(_, step)| step.binding.response_seal);
        let Some((position, step)) = steps.next() else {
            ensure!(expected.is_none(), "required response seal missing");
            return Ok(());
        };
        let template = self
            .bindings
            .remove(&(
                step.binding.binding.workspace.clone(),
                step.binding.binding.id.clone(),
            ))
            .context("unapproved response seal binding")?;
        super::policy::direct_route(route)?;
        let uri = route.uri.parse::<http::Uri>()?;
        // 首批覆盖可完整冻结的普通前台表示。缓存共享、协议切换和后续实体改写需要独立合同。
        ensure!(
            expected == Some(&template.spec.id)
                && steps.next().is_none()
                && matches!(uri.scheme_str(), Some("http" | "https"))
                && uri.authority().is_some_and(|a| !a.as_str().contains('@'))
                && uri.query().is_none()
                && matches!(uri.path(), "" | "/")
                && route.predicates.len() == 2
                && route.predicates.iter().any(|p| p
                    .strip_prefix("PathExact=")
                    .is_some_and(super::policy::literal))
                && route.early_data.is_none()
                && route.entry_group.is_none()
                && plan.steps.iter().all(|step| matches!(
                    step.binding.binding.phase.as_str(),
                    "route_matched"
                        | "authenticate"
                        | "authorize"
                        | "admit"
                        | "request_headers"
                        | "response_headers"
                        | "response_body"
                        | "on_error"
                        | "complete"
                        | "seal_response"
                )),
            "response seal requires an exact ordinary HTTP route with a complete representation"
        );
        plan.digest = digest(&serde_json::to_vec(&(&plan.digest, &template.spec))?);
        plan.required.insert(template.spec.binding.clone());
        plan.response_seal = Some(Operation {
            position,
            template,
        });
        Ok(())
    }

    /// 业务作用: 防止孤立签封模板被当作已生效的交付保护。
    ///
    /// 参数说明: 无。
    ///
    /// 返回: 每份模板都绑定到明确路线时通过，否则阻止发布。
    pub(in crate::extensions::platform) fn finish(&self) -> Result<()> {
        ensure!(
            self.bindings.is_empty(),
            "response seal template not attached"
        );
        Ok(())
    }
}

impl Operation {
    /// 业务作用: 提供本机管理目录所需的非敏感签封信息。
    ///
    /// 参数说明: 无。
    ///
    /// 返回: 路由批准的模板、公钥身份、受众和实体上限，不包含签名密钥。
    pub(in crate::extensions::platform) fn describe(&self) -> serde_json::Value {
        let spec = &self.template.spec;
        json!({"template":spec.id,"key_id":spec.key_id,"public_key":spec.public_key,"audience":spec.audience,"max_body_bytes":spec.max_body_bytes})
    }
}

/// 业务作用: 限制可预先冻结且能以普通 HTTP 实体完整交付的方法。
///
/// 参数说明:
/// - `route`：候选签封目标。
///
/// 返回: 返回已明确批准的 GET 或 POST，方法缺失、重复或其它方法使候选失败。
fn methods(route: &RouteCfg) -> Result<Vec<String>> {
    let mut sets = route
        .predicates
        .iter()
        .filter_map(|p| p.strip_prefix("Method="));
    let methods = sets
        .next()
        .context("response seal requires explicit methods")?
        .split(',')
        .map(|m| m.trim().to_owned())
        .collect::<Vec<_>>();
    naway_plugin::unique(&methods, 2)?;
    ensure!(
        sets.next().is_none()
            && !methods.is_empty()
            && methods.iter().all(|m| matches!(m.as_str(), "GET" | "POST")),
        "invalid response seal methods"
    );
    Ok(methods)
}

pub(crate) struct Permit {
    lease: Arc<Lease>,
    used: Arc<[bool]>,
    trace: Trace,
}

impl Permit {
    /// 业务作用: 保存到最终交付点还需复核的原请求许可集合。
    ///
    /// 参数说明:
    /// - `lease`：原请求已经签发的同代许可。
    /// - `used`：完成请求与响应插件后的实际步骤。
    /// - `trace`：同一请求的诊断上下文。
    ///
    /// 返回: 有签封要求时返回原许可的只读持有者，否则为空。
    pub(in crate::extensions::platform) fn capture(
        lease: &Arc<Lease>,
        used: &[bool],
        trace: &Trace,
    ) -> Option<Self> {
        lease.plan.response_seal.as_ref()?;
        Some(Self {
            lease: lease.clone(),
            used: Arc::from(used),
            trace: trace.clone(),
        })
    }

    /// 业务作用: 在响应确定之后运行固定选择策略，使用真实交付的字节签发一次。
    ///
    /// 参数说明:
    /// - `response`：可交付但尚未发送的最终响应。
    /// - `method`：与本次真实请求一致的方法。
    /// - `target`：路由命中时冻结的原路径及查询。
    ///
    /// 返回: 成功时输出带签封字段的同一表示。失权、读取或签封失败均停止该表示交付。
    pub(crate) async fn seal(
        self,
        response: Response<BoxBody>,
        method: &Method,
        target: &str,
    ) -> Result<Response<BoxBody>> {
        let operation = self
            .lease
            .plan
            .response_seal
            .as_ref()
            .context("response seal operation unavailable")?;
        let step = &self.lease.plan.steps[operation.position];
        let template = &operation.template;
        let slot = self.lease.slots[operation.position]
            .as_ref()
            .context("response seal grant missing")?;
        let mut used = self.used.to_vec();
        used[operation.position] = true;
        let _capacity = {
            // 完整表示的异步读取之前确认权限与并发上限；读门不会占用到下一次 poll。
            let _gate = self.lease.validate(&used)?;
            slot.permit()
                .map_err(|_| anyhow::anyhow!("response seal capacity unavailable"))?
        };
        let span = self.trace.span("binding", Some(operation.position), None);
        let timeout = Duration::from_millis(step.binding.binding.timeout_ms);
        step.metrics.calls.fetch_add(1, Ordering::Relaxed);
        span.dispatched();
        let sealed = async {
            let (mut parts, entity) = tokio::select! {
                biased;
                _ = slot.revoked() => anyhow::bail!("response seal revoked"),
                result = tokio::time::timeout(timeout, freeze(response, template.spec.max_body_bytes)) => result.context("response seal deadline")??,
            };
            let _gate = self.lease.validate(&used)?;
            ensure!(
                (BUILTIN_RESPONSE_SEAL.select)(parts.status.as_u16(), &template.spec.id)
                    == Some(template.spec.id.as_str()),
                "response seal template unavailable"
            );
            // 写入受保护字段与权限复核处于同一个提交边界，旧授权无法对已冻结表示签发。
            issue(template, &mut parts, &entity, method, target)?;
            Ok(Response::from_parts(parts, full_body(entity)))
        }.await;
        match sealed {
            Ok(response) => {
                step.metrics.continued.fetch_add(1, Ordering::Relaxed);
                span.finish("continued");
                Ok(response)
            }
            Err(error) => {
                step.metrics.errors.fetch_add(1, Ordering::Relaxed);
                step.metrics
                    .faults
                    .record(super::super::supervision::Fault::Unavailable);
                span.finish("unavailable");
                Err(error)
            }
        }
    }
}

/// 业务作用: 删除来源自报的签封字段，只承认本机确实生成的签名。
///
/// 参数说明:
/// - `headers`：从原上游或本地错误路径取得的头部。
///
/// 返回: 删除未签发的保留字段，其余响应头保持原业务语义。
pub(crate) fn strip(headers: &mut HeaderMap) {
    headers.remove(SEAL_HEADER);
    headers.remove(DIGEST_HEADER);
}

/// 业务作用: 在完整发送前读取受控实体，拒绝首批合同之外的表示。
///
/// 参数说明:
/// - `response`：已完成业务改写、仍可阻止交付的响应。
/// - `limit`：该模板批准的最大输出字节数。
///
/// 返回: 真正完整的身份编码实体与头部。未知长度、部分内容和流式尾部使签封失败。
async fn freeze(
    response: Response<BoxBody>,
    limit: usize,
) -> Result<(http::response::Parts, Bytes)> {
    let (parts, mut body) = response.into_parts();
    let declared = single(&parts.headers, header::CONTENT_LENGTH)?
        .map(str::parse::<u64>)
        .transpose()?;
    let bound = body.size_hint().upper().or(declared);
    ensure!(
        parts.status != StatusCode::PARTIAL_CONTENT
            && !parts.headers.contains_key(header::CONTENT_RANGE)
            && !parts.headers.contains_key(header::TRAILER)
            && !parts.headers.contains_key(header::CONTENT_ENCODING)
            && !parts
                .headers
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .is_some_and(|v| {
                    let kind = v
                        .split(';')
                        .next()
                        .unwrap_or_default()
                        .trim()
                        .to_ascii_lowercase();
                    kind == "text/event-stream" || kind.starts_with("application/grpc")
                })
            && bound.is_some_and(|size| size <= limit as u64),
        "response representation cannot be sealed"
    );
    let mut bytes = BytesMut::new();
    while let Some(frame) = body.frame().await {
        let data = frame
            .map_err(|_| anyhow::anyhow!("response seal body read failed"))?
            .into_data()
            .map_err(|_| anyhow::anyhow!("response seal trailers unsupported"))?;
        ensure!(
            data.len() <= limit.saturating_sub(bytes.len()),
            "response seal body limit"
        );
        bytes.extend_from_slice(&data);
    }
    ensure!(
        declared.is_none_or(|length| length == bytes.len() as u64)
            && (!(matches!(
                parts.status,
                StatusCode::NO_CONTENT | StatusCode::RESET_CONTENT
            )) || bytes.is_empty()),
        "response seal representation length mismatch"
    );
    Ok((parts, bytes.freeze()))
}

/// 业务作用: 获取单值的应用表示字段，避免不同客户端对同一签名读取不同语义。
///
/// 参数说明:
/// - `headers`：最终交付的头部。
/// - `name`：签名协议定义的被覆盖字段。
///
/// 返回: 零或一个有效文本值。重复或不可编码时停止签发。
fn single(headers: &HeaderMap, name: HeaderName) -> Result<Option<&str>> {
    let mut values = headers.get_all(name).iter();
    let first = values.next().map(HeaderValue::to_str).transpose()?;
    ensure!(values.next().is_none(), "ambiguous response seal header");
    Ok(first)
}

/// 业务作用: 把最终实体、明确的被覆盖头部和请求目标绑定到批准的独立签名身份。
///
/// 参数说明:
/// - `template`：当前路由批准的签封配置。
/// - `parts`：即将发送的最终响应头。
/// - `entity`：完整的实际交付字节。
/// - `method`：经过校验的方法。
/// - `target`：经过校验的路径与查询。
///
/// 返回: 同时生成摘要和 Ed25519 签名字段。签名失败时不交付该实体。
fn issue(
    template: &Template,
    parts: &mut http::response::Parts,
    entity: &Bytes,
    method: &Method,
    target: &str,
) -> Result<()> {
    let issued_at_ms = u64::try_from(SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis())?;
    let body_digest = digest(entity);
    let spec = &template.spec;
    let payload = View {
        template: &spec.id,
        key_id: &spec.key_id,
        audience: &spec.audience,
        scope: [&spec.workspace, &spec.proxy, &spec.route],
        method: method.as_str(),
        target,
        status: parts.status.as_u16(),
        content_type: single(&parts.headers, header::CONTENT_TYPE)?,
        content_language: single(&parts.headers, header::CONTENT_LANGUAGE)?,
        body_digest: &body_digest,
        issued_at_ms,
        valid_for_ms: spec.valid_for_ms,
    }
    .canonical()?;
    let signature = URL_SAFE_NO_PAD.encode(template.key.sign(&payload).to_bytes());
    let header_value = HeaderValue::from_str(&format!(
        "Naway-Ed25519 {}:{}:{}:{}:{}",
        spec.id, spec.key_id, issued_at_ms, spec.valid_for_ms, signature,
    ))?;
    parts.headers.insert(SEAL_HEADER, header_value);
    parts
        .headers
        .insert(DIGEST_HEADER, HeaderValue::from_str(&body_digest)?);
    parts
        .headers
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    parts.headers.remove(header::TRANSFER_ENCODING);
    if parts.status != StatusCode::NO_CONTENT {
        parts
            .headers
            .insert(header::CONTENT_LENGTH, HeaderValue::from(entity.len()));
    } else {
        parts.headers.remove(header::CONTENT_LENGTH);
    }
    Ok(())
}
