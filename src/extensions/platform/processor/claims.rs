//! 业务键、请求等价指纹和实际发送资格分别核验，持久登记早于任何传输提交。

use super::super::{
    compile, lifecycle::Lease, model, storage::Files, trace::Trace, Bound, Catalog, Plan,
    BUILTIN_CLAIM,
};
use crate::{
    config::model::{GatewayConfig, RouteCfg},
    control::ownership::OwnershipCatalog,
    io::resp::BoxBody,
};
use anyhow::{ensure, Context, Result};
use bytes::{Bytes, BytesMut};
use http::{header, request::Parts, HeaderValue};
use http_body_util::BodyExt;
use naway_plugin::{digest, identifier};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicU8, Ordering},
        Arc, OnceLock,
    },
    time::{Duration, Instant},
};

const STORAGE_WAIT: Duration = Duration::from_millis(100);
static WRITER: Mutex<()> = Mutex::new(());

#[derive(Clone)]
struct Store {
    root: PathBuf,
    authority: String,
    identity: (u64, u64),
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    lease: String,
    fingerprint: String,
}

pub(in crate::extensions::platform) struct Rules {
    store: Option<Arc<Store>>,
    domains: BTreeMap<(String, String), model::OperationDomain>,
}

pub(in crate::extensions::platform) struct Operation {
    pub(in crate::extensions::platform) position: usize,
    pub(in crate::extensions::platform) id: String,
    namespace: String,
    origin: String,
    store: Arc<Store>,
    max_body_bytes: usize,
    max_records: usize,
}

#[derive(Clone, Copy, Debug)]
pub(crate) enum Rejected {
    BadKey,
    BadBody,
    TooLarge,
    InProgress,
    Conflict,
    Unavailable,
}

impl Store {
    /// 业务作用: 确认请求仍使用部署时批准的持久权威目录与身份。
    ///
    /// 参数说明:
    /// - `write`：申请写入或取消资格时取得操作系统的独占锁。
    ///
    /// 返回: 有效的状态句柄。目录被移动、丢失或身份不明时停止业务受理。
    fn open(&self, write: bool) -> Result<Files> {
        let files = Files::operation_claims(&self.root, write)?;
        ensure!(
            files.claim_directory_identity()? == self.identity
                && files.read("authority", 128)?.is_some_and(|value| {
                    std::str::from_utf8(&value)
                        .is_ok_and(|value| value.trim_end_matches('\n') == self.authority)
                }),
            "operation claim authority changed"
        );
        Ok(files)
    }

    /// 业务作用: 将原业务键、指纹和持有者作为不可覆盖的单次记录同步写入。
    ///
    /// 参数说明:
    /// - `self_arc`：同一配置代已验证的持久权威。
    /// - `namespace`：受信工作区与路由的稳定状态前缀。
    /// - `key`：主体、原操作类型和获准客户端业务键的摘要。
    /// - `fingerprint`：先冻结表示后计算的不可逆请求摘要。
    /// - `capacity`：部署方限制的最大持久记录数。
    ///
    /// 返回: 持久提交成功时返回唯一守卫，同键在途、异文或存储不可确认时拒绝。
    fn reserve(
        self_arc: Arc<Self>,
        namespace: String,
        key: String,
        fingerprint: String,
        capacity: usize,
    ) -> Result<Permit, Rejected> {
        let _writer = WRITER
            .try_lock_for(STORAGE_WAIT)
            .ok_or(Rejected::Unavailable)?;
        let files = self_arc.open(true).map_err(|_| Rejected::Unavailable)?;
        let name = format!("{namespace}{key}.json");
        if let Some(bytes) = files.read(&name, 512).map_err(|_| Rejected::Unavailable)? {
            let record: Record =
                serde_json::from_slice(&bytes).map_err(|_| Rejected::Unavailable)?;
            return Err(if record.fingerprint == fingerprint {
                Rejected::InProgress
            } else {
                Rejected::Conflict
            });
        }
        files
            .check_operation_capacity(&namespace, capacity)
            .map_err(|_| Rejected::Unavailable)?;
        let mut random = [0; 16];
        getrandom::getrandom(&mut random).map_err(|_| Rejected::Unavailable)?;
        let lease = format!("{:032x}", u128::from_be_bytes(random));
        let record = Record {
            lease: lease.clone(),
            fingerprint,
        };
        let bytes = serde_json::to_vec(&record).map_err(|_| Rejected::Unavailable)?;
        // 只在记录与目录项均持久后签发传输资格。提交失败可能已经留下安全记录，不能再发送。
        files
            .stage("operation.pending", &bytes)
            .map_err(|_| Rejected::Unavailable)?;
        files
            .publish("operation.pending", &name)
            .map_err(|_| Rejected::Unavailable)?;
        let _ = files.discard("operation.pending");
        Ok(Permit {
            store: self_arc,
            name,
            lease,
            receipt: Receipt(Arc::new(AtomicU8::new(0))),
        })
    }

    /// 业务作用: 在发送已被原守卫阻断后核实原持有者并取消登记。
    ///
    /// 参数说明:
    /// - `name`：宿主为原业务键生成的状态文件名。
    /// - `lease`：取消者持有的原始随机身份。
    ///
    /// 返回: 原记录同步删除后解除占用。异常、变更或证据不足时保留记录。
    fn cancel(&self, name: &str, lease: &str) -> Result<()> {
        let _writer = WRITER
            .try_lock_for(STORAGE_WAIT)
            .context("operation claim authority busy")?;
        let files = self.open(true)?;
        let Some(bytes) = files.read(name, 512)? else {
            return Ok(());
        };
        let record: Record = serde_json::from_slice(&bytes)?;
        ensure!(record.lease == lease, "operation claim lease changed");
        files.cancel_operation_claim(name)
    }
}

impl Rules {
    /// 业务作用: 在候选准备时冻结防重域及其唯一的本机账本身份。
    ///
    /// 参数说明:
    /// - `spec`：当前候选的受管域声明。
    /// - `root`：本节点实际配置根。
    ///
    /// 返回: 已验证域、声明上限及权威目录。预览只读取，缺失或不匹配时拒绝。
    pub(in crate::extensions::platform) fn new(
        spec: &model::Extensions,
        root: &Path,
    ) -> Result<Self> {
        ensure!(
            spec.operation_domains.len() <= 256,
            "too many operation domains"
        );
        let mut domains = BTreeMap::new();
        let Some(first) = spec.operation_domains.first() else {
            return Ok(Self {
                store: None,
                domains,
            });
        };
        let files = Files::operation_claims(root, false)?;
        let store = Store {
            root: root.to_owned(),
            authority: first.authority.clone(),
            identity: files.claim_directory_identity()?,
        };
        store.open(false)?;
        for policy in &spec.operation_domains {
            for id in [
                &policy.id,
                &policy.proxy,
                &policy.route,
                &policy.binding,
                &policy.authority,
            ] {
                identifier(id)?;
            }
            ensure!(
                policy.authority == store.authority
                    && (1..=1_048_576).contains(&policy.max_body_bytes)
                    && (1..=32).contains(&policy.max_in_flight)
                    && (1..=16_384).contains(&policy.max_records)
                    && domains
                        .insert(
                            (policy.workspace.clone(), policy.binding.clone()),
                            policy.clone()
                        )
                        .is_none(),
                "invalid or duplicate operation domain"
            );
        }
        Ok(Self {
            store: Some(Arc::new(store)),
            domains,
        })
    }

    /// 业务作用: 为已批准工作区与固定业务目标登记独立的防重选择入口。
    ///
    /// 参数说明:
    /// - `binding`：命中候选规则的绑定与本机算法坐标。
    /// - `cfg`：包含已物化路由的当前候选。
    /// - `catalog`：将要签发本地入口许可的候选目录。
    /// - `ownership`：候选使用的工作区所有权权威。
    ///
    /// 返回: 返回可准备的路由级本地入口，未批准身份、方法或参数时拒绝。
    pub(in crate::extensions::platform) fn builtin(
        &self,
        binding: &model::Binding,
        cfg: &GatewayConfig,
        catalog: &Catalog,
        ownership: &OwnershipCatalog,
    ) -> Result<Bound> {
        let domain = self
            .domains
            .get(&(binding.workspace.clone(), binding.id.clone()))
            .context("operation claim domain missing")?;
        let source = binding
            .builtin
            .as_ref()
            .context("operation builtin missing")?;
        let descriptor = &BUILTIN_CLAIM;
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
                && compile::owner(ownership, &domain.proxy, &domain.route)? == domain.workspace,
            "invalid builtin operation binding"
        );
        let routes = if cfg.proxies.is_empty() && domain.proxy == "default" {
            &cfg.routes
        } else {
            &cfg.proxies
                .iter()
                .find(|proxy| proxy.id == domain.proxy)
                .context("operation proxy missing")?
                .routes
        };
        let route = routes
            .iter()
            .find(|route| route.id == domain.route)
            .context("operation route missing")?;
        let methods = methods(route)?;
        ensure!(
            binding.methods.is_empty() || binding.methods == methods,
            "operation method mismatch"
        );
        let artifact = digest(descriptor.implementation);
        let grant = Arc::new(model::Grant {
            id: format!("@builtin.{}", binding.id),
            workspace: binding.workspace.clone(),
            artifact: artifact.clone(),
            phase: binding.phase.clone(),
            entry: binding.entry.clone(),
            scope: model::Scope {
                proxy: domain.proxy.clone(),
                methods: methods.clone(),
                routes: vec![domain.route.clone()],
            },
            limits: model::Limits {
                timeout_ms: binding.timeout_ms,
                max_in_flight: domain.max_in_flight,
                max_input_bytes: domain.max_body_bytes,
                max_output_bytes: 128,
                ..Default::default()
            },
            ..Default::default()
        });
        let access = catalog.control.issue(
            grant.clone(),
            "naway",
            ownership
                .binding(&binding.workspace)
                .map(|value| value.owner),
        )?;
        let identity = digest(&serde_json::to_vec(&(binding, &*grant, domain))?);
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
            claim: true,
            response_seal: false,
            input_contracts: Default::default(),
            output_contracts: Default::default(),
            warn_on_err: binding.warn_on_err.unwrap_or_default(),
            revoked: false,
            identity,
        })
    }

    /// 业务作用: 使预先批准的防重域只能接管当前授权路由的单次存储和发送。
    ///
    /// 参数说明:
    /// - `route`：实际路由及其固定后端形态。
    /// - `requirement`：独立保护白名单及主体权威。
    /// - `plan`：候选的有序执行计划。
    ///
    /// 返回: 完整绑定在满足保护之后附加操作，缺少归属或无法冻结表示时拒绝候选。
    pub(in crate::extensions::platform) fn link(
        &mut self,
        route: &RouteCfg,
        requirement: Option<&model::RouteRequirement>,
        plan: &mut Plan,
    ) -> Result<()> {
        let expected = requirement.and_then(|r| r.operation_claim.as_ref());
        let mut entries = plan
            .steps
            .iter()
            .enumerate()
            .filter(|(_, step)| step.binding.claim);
        let Some((position, step)) = entries.next() else {
            ensure!(expected.is_none(), "required operation claim missing");
            return Ok(());
        };
        let domain = self
            .domains
            .remove(&(
                step.binding.binding.workspace.clone(),
                step.binding.binding.id.clone(),
            ))
            .context("missing operation domain")?;
        super::policy::direct_route(route)?;
        let uri = route.uri.parse::<http::Uri>()?;
        // 只接受已认证主体的普通单次写入。缓存、本地终端、重试和前后置改派均无本合同。
        ensure!(
            expected == Some(&domain.id)
                && plan.protection.is_some()
                && requirement
                    .and_then(|rule| rule.upstream_identity.as_ref())
                    .is_some_and(|identity| !identity.forward_bearer)
                && entries.next().is_none()
                && matches!(uri.scheme_str(), Some("http" | "https"))
                && uri.authority().is_some_and(|a| !a.as_str().contains('@'))
                && uri.query().is_none()
                && matches!(uri.path(), "" | "/")
                && !route.preserve_host
                && route.entry_group.is_none()
                && route.early_data.is_none()
                && route.predicates.len() == 2
                && route.predicates.iter().any(|p| p
                    .strip_prefix("PathExact=")
                    .is_some_and(super::policy::literal))
                && plan.steps.iter().all(|step| matches!(
                    step.binding.binding.phase.as_str(),
                    "authenticate"
                        | "authorize"
                        | "admit"
                        | "route_matched"
                        | "request_headers"
                        | "request_body"
                        | "response_headers"
                        | "on_error"
                        | "complete"
                        | "rate_limit"
                        | "queue_schedule"
                        | "concurrency_acquire"
                        | "operation_claim"
                )),
            "operation claim requires an authenticated single-origin write route"
        );
        let store = self
            .store
            .as_ref()
            .context("operation store missing")?
            .clone();
        let scope = digest(&serde_json::to_vec(&(
            &domain.workspace,
            &domain.proxy,
            &domain.route,
        ))?);
        let namespace = format!("claim-{}-", super::super::distribution::hex(&scope)?);
        plan.digest = digest(&serde_json::to_vec(&(&plan.digest, &domain))?);
        plan.required.insert(domain.binding);
        plan.claim = Some(Operation {
            position,
            id: domain.id,
            namespace,
            origin: route.uri.clone(),
            store,
            max_body_bytes: domain.max_body_bytes,
            max_records: domain.max_records,
        });
        Ok(())
    }

    /// 业务作用: 防止孤立声明被误判为已实现防重。
    ///
    /// 参数说明: 无。
    ///
    /// 返回: 每条域都由已认证的目标使用时通过，否则阻止发布。
    pub(in crate::extensions::platform) fn finish(&self) -> Result<()> {
        ensure!(
            self.domains.is_empty(),
            "operation domain not attached to a route"
        );
        Ok(())
    }
}

/// 业务作用: 保证兼容热发布继续查同一路由既有业务键，避免以切换空权威解除保护。
///
/// 参数说明:
/// - `active`：仍处理旧请求的当前目录。
/// - `next`：即将使用的候选目录。
///
/// 返回: 共同路由使用相同持久权威与主体归属时通过。变更需要独立迁移证据。
pub(in crate::extensions::platform) fn validate_handoff(
    active: &Catalog,
    next: &Catalog,
) -> Result<()> {
    for route in next
        .routes
        .iter()
        .filter(|route| route.plan.claim.is_some())
    {
        let Some(previous) = active.routes.iter().find(|candidate| {
            candidate.workspace == route.workspace
                && candidate.proxy == route.proxy
                && candidate.route == route.route
        }) else {
            continue;
        };
        let (Some(old), Some(new)) = (&previous.plan.claim, &route.plan.claim) else {
            continue;
        };
        let subject = |plan: &Plan| {
            plan.protection
                .as_ref()
                .and_then(|protection| protection.requirement.authentication.as_ref())
                .map(|auth| (&auth.issuer, &auth.kind, &auth.audience))
                .map(|(issuer, kind, audience)| (issuer.clone(), kind.clone(), audience.clone()))
        };
        ensure!(
            old.store.identity == new.store.identity
                && old.store.authority == new.store.authority
                && old.namespace == new.namespace
                && subject(&previous.plan) == subject(&route.plan),
            "operation claim continuity cannot be transferred"
        );
    }
    Ok(())
}

/// 业务作用: 确认防重阶段只覆盖显式选择的业务写入方法。
///
/// 参数说明:
/// - `route`：待绑定域的真实路由。
///
/// 返回: 返回唯一的 POST、PUT、PATCH 或 DELETE 方法集合，否则拒绝。
fn methods(route: &RouteCfg) -> Result<Vec<String>> {
    let mut all = route
        .predicates
        .iter()
        .filter_map(|p| p.strip_prefix("Method="));
    let methods = all
        .next()
        .context("operation claim requires explicit method")?
        .split(',')
        .map(|m| m.trim().to_owned())
        .collect::<Vec<_>>();
    naway_plugin::unique(&methods, 4)?;
    ensure!(
        all.next().is_none()
            && !methods.is_empty()
            && methods
                .iter()
                .all(|m| matches!(m.as_str(), "POST" | "PUT" | "PATCH" | "DELETE")),
        "invalid operation method"
    );
    Ok(methods)
}

/// 原请求在发送边界出示的唯一移交凭据。
#[derive(Clone)]
pub(crate) struct Receipt(Arc<AtomicU8>);

impl Receipt {
    /// 业务作用: 在授权门内核销真实发送资格，拒绝迟到、并行及已取消副本。
    ///
    /// 参数说明: 无。
    ///
    /// 返回: 第一次移交且原请求未取消时为真。
    pub(crate) fn submit(&self) -> bool {
        self.0
            .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }
}

pub(crate) type ClaimResult = Result<Option<Permit>, Rejected>;

pub(crate) struct Permit {
    store: Arc<Store>,
    name: String,
    lease: String,
    receipt: Receipt,
}

impl Drop for Permit {
    /// 业务作用: 只在能撤下唯一发送权时补偿此前已持久登记的原请求。
    ///
    /// 参数说明: 无。
    ///
    /// 返回: 未移交请求尝试取消；已提交或无法完成清理时保守保留事实。
    fn drop(&mut self) {
        // 原请求先失去发送权，之后才能删除能阻止同键重入的持久记录。
        if self
            .receipt
            .0
            .compare_exchange(0, 2, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return;
        }
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            let (store, name, lease) = (self.store.clone(), self.name.clone(), self.lease.clone());
            runtime.spawn_blocking(move || {
                if store.cancel(&name, &lease).is_err() {
                    tracing::warn!("unsubmitted operation claim kept for reconciliation");
                }
            });
        }
    }
}

/// 业务作用: 按持久域隔离本次业务键，并为已冻结的最终表示计算冲突指纹。
///
/// 参数说明:
/// - `op`：已冻结工作区、路由及静态上游的计划。
/// - `parts`：请求后续实际交付的原始头部视图。
/// - `bytes`：在发送前完整收齐且批准的最终实体。
///
/// 返回: 依赖确定编码的固定长度摘要。同一业务头与实体重复提交保持相同指纹。
fn fingerprint(op: &Operation, parts: &Parts, bytes: &Bytes) -> Result<String> {
    let mut headers = parts
        .headers
        .keys()
        .filter(|name| {
            // 主体、固定目标和网关传播字段各自有权威，入口连接变化不改变业务表示。
            !matches!(
                name.as_str(),
                "authorization"
                    | "host"
                    | "connection"
                    | "keep-alive"
                    | "proxy-connection"
                    | "proxy-authorization"
                    | "proxy-authenticate"
                    | "te"
                    | "transfer-encoding"
                    | "upgrade"
            ) && !crate::observability::telemetry::is_propagation_field(name)
        })
        .map(|name| {
            let values = parts
                .headers
                .get_all(name)
                .iter()
                .map(HeaderValue::as_bytes)
                .collect::<Vec<_>>();
            (name, values)
        })
        .collect::<Vec<_>>();
    headers.sort_by_key(|(name, _)| name.as_str());
    let head = serde_json::to_vec(&(
        &op.origin,
        parts.method.as_str(),
        parts.uri.path_and_query().map(|target| target.as_str()),
        headers
            .iter()
            .map(|(name, values)| (name.as_str(), values))
            .collect::<Vec<_>>(),
    ))?;
    let mut hasher = Sha256::new();
    hasher.update((head.len() as u64).to_be_bytes());
    hasher.update(head);
    hasher.update(bytes);
    Ok(format!("{:x}", hasher.finalize()))
}

/// 业务作用: 冻结普通请求实体，先于防重登记拒绝超限或无法确认的帧。
///
/// 参数说明:
/// - `body`：准备转发的整个请求实体。
/// - `limit`：部署方批准的单个写入请求字节上限。
///
/// 返回: 返回完整字节；尾部、超限或未能读取到结束帧时拒绝进入权威账本。
async fn freeze(body: Option<BoxBody>, limit: usize) -> Result<Bytes, Rejected> {
    let Some(mut body) = body else {
        return Ok(Bytes::new());
    };
    let mut entity = BytesMut::new();
    while let Some(frame) = body.frame().await {
        let data = frame
            .map_err(|_| Rejected::BadBody)?
            .into_data()
            .map_err(|_| Rejected::BadBody)?;
        if data.len() > limit.saturating_sub(entity.len()) {
            return Err(Rejected::TooLarge);
        }
        entity.extend_from_slice(&data);
    }
    Ok(entity.freeze())
}

/// 业务作用: 认证和请求检查完成后，冻结整个请求，再提交本机防重权威。
///
/// 参数说明:
/// - `lease`：绑定身份许可和配置代的原请求租约。
/// - `used`：本次请求此前已实际使用的授权掩码。
/// - `parts`：最终头部和经认证的上游身份。
/// - `body`：待冻结的最终实体。
/// - `trace`：当前请求的独立追踪事实。
/// - `deadline`：宿主冻结的本次请求受理期限。
///
/// 返回: 返回可提交至同一目标的唯一凭据。重复、异文和未知权威均不得回源。
pub(in crate::extensions::platform) async fn claim(
    lease: &Lease,
    used: &mut [bool],
    parts: &mut Parts,
    body: &mut Option<BoxBody>,
    trace: &Trace,
    deadline: Instant,
) -> Result<Option<Permit>, Rejected> {
    let Some(op) = &lease.plan.claim else {
        return Ok(None);
    };
    let step = &lease.plan.steps[op.position];
    let identity = parts
        .extensions
        .get::<super::SendGuard>()
        .ok_or(Rejected::Unavailable)?;
    let principal = identity.operation_subject().to_owned();
    let deadline = deadline
        .min(identity.expires)
        .min(Instant::now() + Duration::from_millis(step.binding.binding.timeout_ms));
    let mut values = parts.headers.get_all("idempotency-key").iter();
    let raw = values
        .next()
        .and_then(|value| value.to_str().ok())
        .ok_or(Rejected::BadKey)?;
    if values.next().is_some() || !naway_plugin::operation_claim::valid_key(raw) {
        return Err(Rejected::BadKey);
    }
    let key = (BUILTIN_CLAIM.select)(raw).ok_or(Rejected::BadKey)?;
    let key_digest = digest(
        &serde_json::to_vec(&(principal, parts.method.as_str(), key))
            .map_err(|_| Rejected::Unavailable)?,
    );
    let key = super::super::distribution::hex(&key_digest)
        .map_err(|_| Rejected::Unavailable)?
        .to_owned();
    if parts.headers.contains_key(header::TRAILER)
        || parts.headers.contains_key(header::CONTENT_ENCODING)
    {
        return Err(Rejected::BadBody);
    }
    used[op.position] = true;
    let span = trace.span("binding", Some(op.position), None);
    let slot = lease.slots[op.position]
        .as_ref()
        .ok_or(Rejected::Unavailable)?;
    let _permit = {
        // 授权先行并限制同时冻结的实体数。异步读取期间不持有发布锁。
        let _gate = lease
            .validate_submission(used)
            .map_err(|_| Rejected::Unavailable)?;
        slot.permit().map_err(|_| Rejected::Unavailable)?
    };
    span.dispatched();
    step.metrics.calls.fetch_add(1, Ordering::Relaxed);
    let result = async {
        let bytes = freeze(body.take(), op.max_body_bytes).await?;
        parts.headers.remove(header::TRANSFER_ENCODING);
        parts
            .headers
            .insert(header::CONTENT_LENGTH, HeaderValue::from(bytes.len()));
        let fingerprint = fingerprint(op, parts, &bytes).map_err(|_| Rejected::Unavailable)?;
        let (store, namespace, capacity) = (op.store.clone(), op.namespace.clone(), op.max_records);
        let permit = tokio::task::spawn_blocking(move || {
            Store::reserve(store, namespace, key, fingerprint, capacity)
        })
        .await
        .map_err(|_| Rejected::Unavailable)??;
        // 持久化完成后还须复验原授权，新代或失权请求只能通过守卫取消未发送占位。
        let _gate = lease
            .validate_submission(used)
            .map_err(|_| Rejected::Unavailable)?;
        if Instant::now() >= deadline {
            return Err(Rejected::Unavailable);
        }
        parts.extensions.insert(permit.receipt.clone());
        *body = Some(crate::io::resp::full_body(bytes));
        Ok(permit)
    };
    let result = tokio::select! {
        biased;
        _ = slot.revoked() => Err(Rejected::Unavailable),
        outcome = tokio::time::timeout_at(deadline.into(), result) => outcome.unwrap_or(Err(Rejected::Unavailable)),
    };
    match result {
        Ok(permit) => {
            step.metrics.continued.fetch_add(1, Ordering::Relaxed);
            span.finish("continued");
            Ok(Some(permit))
        }
        Err(error) => {
            step.metrics.denied.fetch_add(1, Ordering::Relaxed);
            span.finish(if matches!(error, Rejected::Unavailable) {
                "unavailable"
            } else {
                "denied"
            });
            Err(error)
        }
    }
}
