//! 每次请求建立独立的可信主体，裁决只消费声明的字段。服务端错误文本不进入日志或响应。

mod attempt;
mod resume;
use super::super::{
    lifecycle::{Granted, Lease},
    supervision::Fault,
    trace::{Span, Trace},
};
use super::{
    dependencies::LookupKind,
    identity_lookup::{Call, Origin, Runtime},
    Client, Decision, Plan, Protection, Remote, Step,
};
pub(crate) use attempt::{Attempt, Attempts};
use http::{request::Parts, HeaderMap, HeaderName, HeaderValue, StatusCode};
use naway_plugin::{
    empty_object,
    headers::{Event, Reply},
    schema,
};
use naway_processor::{
    decode,
    v1::{self, invoke_reply::Result as Verdict, invoke_request::Input},
};
use prost::Message;
use serde_json::Value;
use std::{
    collections::BTreeMap,
    sync::{atomic::Ordering, Arc},
    time::{Duration, Instant},
};

const FAILED: StatusCode = StatusCode::SERVICE_UNAVAILABLE;
const DIAGNOSTIC_BUDGET: usize = 8192;

struct Principal {
    subject: HeaderValue,
    data: Value,
    expires: Instant,
}

/// 仅携带上游发送需要的最小事实，不把整个业务主体或客户端凭据放入转发副本。
#[derive(Clone)]
pub(crate) struct SendGuard {
    pub(in crate::extensions::platform) attempt_hooks: Option<super::super::execute::AttemptHooks>,
    trace: Trace,
    lease: Arc<Lease>,
    used: Arc<[bool]>,
    pub(super) expires: Instant,
    principal: Arc<str>,
    subject: Option<(HeaderName, HeaderValue)>,
    exports: Option<Arc<HeaderMap>>,
    signer: Option<Arc<attempt::Signer>>,
    attempts: Arc<Attempts>,
}

impl SendGuard {
    /// 业务作用: 为写入防重提供已认证主体的稳定归属。
    ///
    /// 参数说明: 无。
    ///
    /// 返回: 来自发行者、工作区和真实主体的不可逆摘要。
    pub(super) fn operation_subject(&self) -> &str {
        &self.principal
    }

    /// 业务作用: 确认真实发送仍由取得同一持久操作凭据的请求发起。
    ///
    /// 参数说明:
    /// - `plan`：实际目标当前使用的不可变计划。
    ///
    /// 返回: 身份许可与本次防重步骤都属于当前计划时为真。
    pub(crate) fn covers_claim(&self, plan: &Arc<Plan>) -> bool {
        self.lease.covers_claim(plan, &self.used)
    }

    /// 业务作用: 确认身份受保护的发送许可也覆盖独立速率计量。
    ///
    /// 参数说明:
    /// - `plan`：实际发送所属的路由计划。
    ///
    /// 返回: 身份许可已合并该计划全部计量步骤时返回真。
    pub(crate) fn covers_rates(&self, plan: &Arc<Plan>) -> bool {
        self.lease.covers_rates(plan, &self.used)
    }

    /// 业务作用: 向业务代理提供已批准的来源范围和同一次选址的总截止点。
    ///
    /// 参数说明: 无。
    ///
    /// 返回: 两阶段入口的来源范围、可能已选的来源和总截止点。单阶段入口沿用原调用合同。
    pub(crate) fn source_scope(&self) -> Option<super::super::execute::SourceScope<'_>> {
        self.attempt_hooks.as_ref()?.source_scope(self.expires)
    }

    /// 业务作用: 用受保护的主体许可运行本次来源选择，并复验返回的来源仍归本请求使用。
    ///
    /// 参数说明:
    /// - `ordinal`：包含重试在内的业务尝试序号。
    /// - `aliases`：宿主交付的本次合格来源别名集合。
    ///
    /// 返回: 授权前后有效时获得本次来源句柄。失权或未知句柄时禁止后续选点。
    pub(crate) async fn select_source(
        &self,
        ordinal: usize,
        aliases: &[&str],
    ) -> anyhow::Result<naway_plugin::headers::SourceChoice> {
        anyhow::ensure!(
            self.principal_key().is_some(),
            "selection authority unavailable"
        );
        let hooks = self
            .attempt_hooks
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("selection hooks missing"))?;
        let selected = hooks.choose_source(ordinal, aliases).await?;
        anyhow::ensure!(
            self.principal_key().is_some(),
            "selection authority expired"
        );
        Ok(selected)
    }

    /// 业务作用: 以受保护的本次业务身份发起选址，不向插件交付主体或实例地址。
    ///
    /// 参数说明:
    /// - `ordinal`：包含重试在内的业务尝试序号。
    /// - `nodes`：当前获准的单源候选实例。
    /// - `source`：两阶段入口先行确定的来源句柄，宿主默认来源沿用隐式绑定。
    ///
    /// 返回: 仅在选址前后身份和完整许可仍有效时给出实例，否则停止发送。
    pub(crate) async fn select_upstream(
        &self,
        ordinal: usize,
        nodes: &[Arc<crate::upstream::UpstreamInstance>],
        source: Option<&naway_plugin::headers::SourceChoice>,
    ) -> anyhow::Result<Arc<crate::upstream::UpstreamInstance>> {
        // 退避和执行器排队都可能跨越身份期限，两侧分别复核。
        anyhow::ensure!(
            self.principal_key().is_some(),
            "selection authority unavailable"
        );
        let hooks = self
            .attempt_hooks
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("selection hooks missing"))?;
        let node = hooks.choose(ordinal, nodes, source).await?;
        anyhow::ensure!(
            self.principal_key().is_some(),
            "selection authority expired"
        );
        Ok(node)
    }

    /// 业务作用: 将选址或复核失败投递为未发送结果，不虚构预留、提交或应答事实。
    ///
    /// 参数说明:
    /// - `ordinal`：当前请求的业务尝试序号。
    ///
    /// 返回: 有独立观察许可时投递一次结果，观察失败仍保持原本的发送阻断。
    pub(crate) async fn selection_failed(&self, ordinal: usize) {
        let Some(hooks) = self
            .attempt_hooks
            .as_ref()
            .filter(|hooks| hooks.has_results())
        else {
            return;
        };
        if let Ok(attempt) = u32::try_from(ordinal) {
            let result = naway_plugin::headers::AttemptResultView {
                retry: None,
                attempt,
                outcome: naway_plugin::headers::AttemptOutcome::NotSent,
                status: None,
                cancelled: false,
            };
            hooks.observe(result, None).await;
        }
    }

    /// 仅在宿主已经判定可重试后进入。等待和执行同享身份及转发总期限，失权保留原结果。
    pub(crate) async fn retry_within(
        &mut self,
        mut facts: naway_plugin::headers::AttemptResultView,
        trace: Option<u32>,
        host_delay: u64,
        deadline: Option<Instant>,
    ) -> Option<()> {
        use naway_plugin::headers::{AttemptOutcome, RetryView};
        if matches!(facts.outcome, AttemptOutcome::Uncertain) || facts.cancelled {
            return None;
        }
        self.principal_key()?;
        let end = deadline.map_or(self.expires, |d| d.min(self.expires));
        let remaining_ms =
            u64::try_from(end.saturating_duration_since(Instant::now()).as_millis()).ok()?;
        if host_delay >= remaining_ms {
            return None;
        }
        facts.retry = Some(RetryView {
            remaining_ms,
            has_alternative: true,
        });
        let hooks = self.attempt_hooks.as_mut()?;
        let (delay, index) = tokio::time::timeout_at(end.into(), hooks.retry(facts, trace))
            .await
            .ok()??;
        *Arc::make_mut(&mut self.used).get_mut(index)? = true;
        let slot = self.lease.slots.get(index)?.as_ref()?;
        self.principal_key()?;
        let delay = Duration::from_millis(host_delay.max(delay));
        if delay >= end.saturating_duration_since(Instant::now()) {
            return None;
        }
        if !delay.is_zero() {
            tokio::select! {
                biased;
                _=slot.revoked()=>return None,
                _=tokio::time::sleep(delay)=>{}
            }
        }
        self.principal_key()?;
        (Instant::now() < end).then_some(())
    }

    /// 业务作用：将一般请求阶段实际消费的授权纳入稍后每次发送的复验范围。
    ///
    /// 参数说明:
    /// - `used`：本次请求已参与处理的固定计划位置。
    ///
    /// 返回：替换请求副本所携的已用授权集合，后续丧失任一许可都会阻断发送。
    pub(in crate::extensions::platform) fn include_headers(&mut self, used: &[bool]) {
        self.used = self.lease.send_permissions(used);
    }

    /// 仅在整个请求头阶段成功后接管派生字段，保存到逐次回源许可，不经过普通头处理链。
    pub(in crate::extensions::platform) fn take_exports(
        &mut self,
        policy: &Protection,
        headers: &mut HeaderMap,
    ) -> Result<(), StatusCode> {
        if policy.exports.is_empty() {
            return Ok(());
        }
        let _gate = self.lease.validate(&self.used).map_err(|_| FAILED)?;
        if Instant::now() >= self.expires {
            return Err(FAILED);
        }
        let mut exports = HeaderMap::new();
        for name in &policy.exports {
            let mut value = headers.remove(name).ok_or(FAILED)?;
            value.set_sensitive(true);
            exports
                .try_insert(name.clone(), value)
                .map_err(|_| FAILED)?;
        }
        self.exports = Some(Arc::new(exports));
        Ok(())
    }

    /// 业务作用：向共享账本借出已授权主体的稳定指纹，忽略所有来自头表的身份字段。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：授权与期限仍有效时提供隔离指纹，失权后不允许新建计数状态。
    pub(crate) fn principal_key(&self) -> Option<&str> {
        // 流控前可能存在其它异步等待，不能复用已撤销或过期的主体。
        let _gate = self.lease.validate(&self.used).ok()?;
        (Instant::now() < self.expires).then_some(&self.principal)
    }

    /// 业务作用：每次真实发往业务节点前重验身份与授权，最后覆盖受保护头。
    ///
    /// 参数说明:
    /// - `headers`：已经完成本次尝试所有一般字段变换的头表。
    ///
    /// 返回：仍具备发送资格时移除原始凭据并写入可信主体，超期或撤权时终止本次发送。
    pub(crate) fn apply(&self, headers: &mut HeaderMap) -> anyhow::Result<()> {
        // 重试可能晚于最初的认证结果，失权后的请求不得再使用已冻结的身份头。
        let _gate = self.lease.validate(&self.used)?;
        anyhow::ensure!(
            Instant::now() < self.expires,
            "processor identity expired before send"
        );
        headers.remove(http::header::AUTHORIZATION);
        headers.remove(super::signing::SIGNATURE);
        if let Some(exports) = &self.exports {
            for (name, value) in exports.iter() {
                headers.try_insert(name.clone(), value.clone())?;
            }
        }
        if let Some((name, value)) = &self.subject {
            headers.try_insert(name.clone(), value.clone())?;
        }
        Ok(())
    }
}

struct Invocation<'a> {
    started: Instant,
    event: &'a Span,
    lookup_admission: Option<LookupAdmission<'a>>,
}

struct LookupAdmission<'a> {
    plan: &'a Arc<Plan>,
    lease: &'a Arc<Lease>,
    trace: &'a Trace,
    used: &'a std::sync::atomic::AtomicBool,
    origin: Origin<'a>,
}

impl Invocation<'_> {
    /// 业务作用：为这一次实际选中的认证查询申请独立依赖许可，记录请求使用的权限。
    /// 参数说明:
    /// - `kind`：本次读取采用的受管传输。
    /// - `grant`：认证入口即将使用的精确查询授权。
    /// - `deadline`：原认证请求的绝对截止时刻。
    ///
    /// 返回：配置覆盖本次实际查询时返回经裁决的许可，拒绝或失权时停止访问。
    fn admit_lookup(
        &self,
        kind: super::dependencies::LookupKind,
        grant: &super::super::model::LookupGrant,
        deadline: Instant,
    ) -> Result<Option<Arc<super::dependencies::Permit>>, Fault> {
        let Some(admission) = &self.lookup_admission else {
            return Ok(None);
        };
        let permit = super::dependencies::admit_lookup(
            admission.plan,
            admission.lease,
            admission.trace,
            kind,
            grant,
            deadline.saturating_duration_since(Instant::now()),
        )
        .map_err(|_| Fault::Unavailable)?;
        if permit.is_some() {
            // 只有成功取得实际依赖许可才将它纳入后续的请求权限复验。
            admission.used.store(true, Ordering::Relaxed);
        }
        Ok(permit.map(Arc::new))
    }
}

struct Request<'a> {
    policy: &'a Protection,
    method: &'a str,
    path: &'a str,
    request_id: &'a str,
    generation: u64,
    deadline: Option<Instant>,
}

impl Request<'_> {
    /// 业务作用：按当前入口声明重新创建目标视图，匹配路径永远不含查询参数。
    ///
    /// 参数说明:
    /// - `step`：已证明不超出授权范围的当前入口。
    /// - `entry`：本次获准使用的目标字段清单。
    ///
    /// 返回：仅填入获准的目标信息，未声明字段保留协议默认值。
    fn target(&self, step: &Step, entry: &Decision) -> v1::Target {
        let mut target = v1::Target::default();
        for name in &entry.hook.reads.target {
            match name.as_str() {
                "workspace" => target.workspace = step.binding.binding.workspace.clone(),
                "proxy" => target.proxy = self.policy.proxy.clone(),
                "route" => target.route = self.policy.route.clone(),
                "service" => target.service = self.policy.service.clone(),
                "method" => target.method = self.method.to_owned(),
                "matched_path" => target.matched_path = self.path.to_owned(),
                _ => {}
            }
        }
        target
    }
}

/// 业务作用：在读单个 Bearer 前处理缺失、重复、空值与格式冲突，不把原始 Authorization 交给后续插件。
///
/// 参数说明:
/// - `headers`：本次请求的原始业务头。
///
/// 返回：单份有效格式的令牌字节，其余均无远程调用资格并返回认证挑战。
fn bearer(headers: &mut HeaderMap) -> Result<Vec<u8>, StatusCode> {
    let invalid = StatusCode::UNAUTHORIZED;
    if headers.get_all(http::header::AUTHORIZATION).iter().count() != 1 {
        return Err(invalid);
    }
    let value = headers.remove(http::header::AUTHORIZATION).ok_or(invalid)?;
    let (scheme, token) = value
        .to_str()
        .map_err(|_| invalid)?
        .split_once(' ')
        .ok_or(invalid)?;
    let token = token.trim_start_matches(' ');
    let core = token.trim_end_matches('=');
    if !scheme.eq_ignore_ascii_case("bearer")
        || core.is_empty()
        || token.len() > 8192
        || !core.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'~' | b'+' | b'/' | b'-')
        })
    {
        return Err(invalid);
    }
    Ok(token.as_bytes().to_vec())
}

pub(super) fn valid_subject(value: &str) -> bool {
    (1..=256).contains(&value.len())
        && value.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b':' | b'@' | b'~')
        })
}

impl Principal {
    /// 业务作用：依据宿主固定的认证要求验证候选身份，调用耗时也计入可使用期限。
    ///
    /// 参数说明:
    /// - `policy`：实际路由独立持有的主体与授权要求。
    /// - `step`：唯一发行者的签名合同和批准上限。
    /// - `entry`：当前校验使用的主体 JSON 合同。
    /// - `proposal`：已通过调用关联核对的候选主体。
    /// - `started`：宿主发起认证调用的单调时刻。
    ///
    /// 返回：可信主体及保守有效期，字段缺失、重复、越权或过期时不得发行。
    fn accept(
        policy: &Protection,
        step: &Step,
        entry: &Decision,
        proposal: v1::PrincipalProposal,
        started: Instant,
    ) -> anyhow::Result<Self> {
        use anyhow::{ensure, Context};
        let auth = policy
            .requirement
            .authentication
            .as_ref()
            .context("missing authentication")?;
        let grant = step
            .binding
            .grant
            .principal
            .as_ref()
            .context("missing issuer")?;
        ensure!(
            proposal.kind == auth.kind && valid_subject(&proposal.subject),
            "invalid principal"
        );
        ensure!(
            (1..=86400000).contains(&proposal.valid_for_ms),
            "invalid identity lifetime"
        );
        let expires = started + Duration::from_millis(grant.max_age_ms.min(proposal.valid_for_ms));
        let definition = entry
            .hook
            .proposes
            .as_ref()
            .context("missing principal contract")?;
        let data = crate::extensions::json::decode(&proposal.principal_json)?;
        schema::validate(&definition.schema, &data, false)?;
        // 不能先忽略多余字段再声称整个候选合法，收到的业务对象必须恰好落在已签名的可发行集合中。
        ensure!(
            definition.data.project(&data)? == data && Instant::now() < expires,
            "expired or unapproved principal"
        );
        Ok(Self {
            subject: HeaderValue::from_str(&proposal.subject)?,
            data,
            expires,
        })
    }

    /// 业务作用：只将后续入口获准的主体 JSON 交给授权处理器，不开放主体元数据。
    ///
    /// 参数说明:
    /// - `entry`：本次消费者自己的签名读取范围。
    ///
    /// 返回：显式的已认证分支，无业务读取资格时仍提供空对象，过期或投影失败时拒绝。
    fn view(&self, entry: &Decision) -> anyhow::Result<v1::IdentityView> {
        anyhow::ensure!(Instant::now() < self.expires, "expired plugin principal");
        let data = entry
            .hook
            .reads
            .principal
            .as_ref()
            .map(|read| read.project(&self.data))
            .transpose()?
            .unwrap_or_else(empty_object);
        Ok(v1::IdentityView {
            identity: Some(v1::identity_view::Identity::Principal(
                v1::VerifiedPrincipalView {
                    principal_json: serde_json::to_vec(&data)?,
                    ..Default::default()
                },
            )),
        })
    }
}

/// 业务作用：在进入普通请求插件前完成全部必需裁决，身份只对本请求及其获准重试有效。
///
/// 参数说明:
/// - `plan`：已固定路由和授权的计划。
/// - `lease`：本请求换代前已经持有的运行时。
/// - `used`：当前请求实际依赖的授权位置。
/// - `parts`：请求的头部和业务转发上下文。
/// - `request_id`：宿主产生的关联标识。
/// - `runtime`：请求的同代目录、节点健康权威及共享计数连接。
///
/// 返回：全部裁决通过才登记发送门禁，缺失或无效凭据返回 401，无权限返回 403，其余失败返回 503。
pub(in crate::extensions::platform) async fn authorize(
    plan: &Arc<Plan>,
    lease: &Arc<Lease>,
    used: &mut [bool],
    parts: &mut Parts,
    request_id: &str,
    runtime: Runtime<'_>,
) -> Result<Option<(Value, Instant)>, StatusCode> {
    let generation = runtime.snapshot.version;
    let limiter = runtime.limiter;
    let policy = plan.protection.as_ref().ok_or(FAILED)?;
    if generation == 0
        || request_id.is_empty()
        || parts.method == http::Method::CONNECT
        || parts.headers.contains_key(http::header::UPGRADE)
        || parts
            .headers
            .get(http::header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .is_some_and(|value| value.to_ascii_lowercase().starts_with("application/grpc"))
    {
        return Err(FAILED);
    }
    for name in &policy.exports {
        parts.headers.remove(name);
    }
    if let Some(name) = &policy.header {
        // 下游自报身份不能作为后续头部投影的来源。仅在实际业务发送时才写入已验证的值。
        parts.headers.remove(name);
    }
    let mut ctx = Request {
        policy,
        method: parts.method.as_str(),
        path: parts.uri.path(),
        request_id,
        generation,
        deadline: None,
    };
    let trace = parts.extensions.get::<Trace>().cloned().unwrap_or_default();
    let mut principal: Option<Principal> = None;
    let mut pricing = None;
    let mut signer = None;
    for (position, step) in plan.steps.iter().enumerate() {
        let Some(entry) = &step.binding.decision else {
            continue;
        };
        let shared_lookup = step.binding.grant.principal_lookup.is_some();
        used[position] = true;
        let Some(slot) = lease.slots[position].as_ref() else {
            trace
                .span("binding", Some(position), None)
                .finish("unavailable");
            step.metrics.denied.fetch_add(1, Ordering::Relaxed);
            return Err(FAILED);
        };
        let log_context = super::super::diagnostics::Context {
            request: request_id,
            generation,
            position,
            attempt: None,
        };
        let event = if entry.hook.phase == "sign_attempt" {
            // 逐次签名只在实际预留目标后记录，投影准备不计作调用。
            Span::default()
        } else {
            trace.span("binding", Some(position), None)
        };
        let input = {
            // 验证全部先前使用的授权，已撤销的发行者不能继续为下一个入口提供身份数据。
            let _gate = if shared_lookup {
                lease.validate_active(used)
            } else {
                lease.validate(used)
            }
            .map_err(|_| FAILED)?;
            if entry.hook.phase == "sign_attempt" {
                // 此处只冻结目标入口的最小主体投影。必须等到每次选址和最后一次头处理完成后再发起签名裁决。
                let identity = principal
                    .as_ref()
                    .ok_or(FAILED)?
                    .view(entry)
                    .map_err(|_| FAILED)?;
                signer = Some(Arc::new(attempt::Signer {
                    plan: plan.clone(),
                    position,
                    identity,
                    request: request_id.to_owned(),
                    generation,
                    path: ctx.path.to_owned(),
                }));
                continue;
            }
            match entry.hook.phase.as_str() {
                "authenticate" => {
                    let bytes = bearer(&mut parts.headers).inspect_err(|_| {
                        event.finish("credential_unavailable");
                        step.metrics.denied.fetch_add(1, Ordering::Relaxed);
                    })?;
                    Input::Authenticate(v1::AuthenticateInput {
                        credential: Some(v1::authenticate_input::Credential::Bearer(bytes)),
                    })
                }
                "authorize" => {
                    let identity = principal
                        .as_ref()
                        .ok_or(FAILED)?
                        .view(entry)
                        .map_err(|_| FAILED)?;
                    Input::Authorize(v1::AuthorizeInput {
                        identity: Some(identity),
                        resource: vec![],
                    })
                }
                "admit" => {
                    let grant = step.binding.grant.admission.as_ref().ok_or(FAILED)?;
                    let identity = principal
                        .as_ref()
                        .ok_or(FAILED)?
                        .view(entry)
                        .map_err(|_| FAILED)?;
                    Input::Admit(v1::AdmitInput {
                        identity: Some(identity),
                        permitted_policy_ids: vec![grant.policy.clone()],
                    })
                }
                _ => return Err(FAILED),
            }
        };
        // 账户事实只能沿用发行者的原到期时刻。授权读取不会延长事实有效期或触发新的查询。
        ctx.deadline = if shared_lookup {
            Some(principal.as_ref().ok_or(FAILED)?.expires)
        } else {
            None
        };
        let started = Instant::now();
        let lookup_used = std::sync::atomic::AtomicBool::new(false);
        #[cfg(feature = "admin-grpc")]
        let trial = step.metrics.recent.start();
        let response = ctx
            .call(
                step,
                slot,
                entry,
                position,
                input,
                Invocation {
                    started,
                    event: &event,
                    lookup_admission: Some(LookupAdmission {
                        plan,
                        lease,
                        trace: &trace,
                        used: &lookup_used,
                        origin: Origin {
                            runtime,
                            lease,
                            used,
                        },
                    }),
                },
            )
            .await;
        if lookup_used.load(Ordering::Relaxed) {
            let position = plan
                .dependencies
                .as_ref()
                .and_then(super::dependencies::Operation::lookup_position)
                .ok_or(FAILED)?;
            used[position] = true;
        }
        let gate = if shared_lookup {
            lease.validate_active(used)
        } else {
            lease.validate(used)
        };
        let _gate = gate.map_err(|_| {
            event.finish("revoked");
            FAILED
        })?;
        let (verdict, logs) = response.map_err(|fault| {
            event.finish(fault.name());
            step.processor_fault(fault, log_context)
        })?;
        step.diagnostics(&logs, log_context);
        match (entry.hook.phase.as_str(), verdict) {
            ("authenticate", Verdict::Principal(proposal)) => {
                let accepted = Principal::accept(policy, step, entry, proposal, started)
                    .map_err(|_| step.processor_fault(Fault::InvalidReply, log_context))?;
                if let Some(check) = &policy.requirement.authorization {
                    let values = accepted
                        .data
                        .pointer(&check.path)
                        .and_then(Value::as_array)
                        .ok_or_else(|| step.processor_fault(Fault::InvalidReply, log_context))?;
                    if !check
                        .contains_all
                        .iter()
                        .all(|item| values.iter().any(|value| value.as_str() == Some(item)))
                    {
                        step.metrics.denied.fetch_add(1, Ordering::Relaxed);
                        #[cfg(feature = "admin-grpc")]
                        trial.deny();
                        event.finish("required_claim_denied");
                        return Err(StatusCode::FORBIDDEN);
                    }
                }
                principal = Some(accepted);
            }
            // 凭据缺失已在本机判定。远端收到令牌后再声明缺失属于协议冲突，不得变成登录挑战。
            ("authenticate", Verdict::Invalid(_)) => {
                event.finish("invalid");
                step.metrics.denied.fetch_add(1, Ordering::Relaxed);
                #[cfg(feature = "admin-grpc")]
                trial.deny();
                return Err(StatusCode::UNAUTHORIZED);
            }
            ("authorize", Verdict::Allow(_)) => {}
            ("admit", Verdict::Admission(proposal)) => {
                let grant = step.binding.grant.admission.as_ref().ok_or(FAILED)?;
                let quota = policy.requirement.quota.as_ref().ok_or(FAILED)?;
                // 收齐合法成本前不产生扣减。更严上限只作用于本次比较，不能改变分桶身份。
                if proposal.policy_id != grant.policy
                    || !(grant.min_cost..=grant.max_cost).contains(&proposal.cost)
                    || proposal
                        .tighter_limit
                        .is_some_and(|value| value == 0 || value > quota.limit)
                {
                    event.finish("invalid_reply");
                    return Err(step.processor_fault(Fault::InvalidReply, log_context));
                }
                pricing = Some(proposal);
            }
            ("authorize" | "admit", Verdict::Deny(denial))
                if entry.hook.reason_codes.contains(&denial.reason_code) =>
            {
                event.finish("denied");
                step.metrics.denied.fetch_add(1, Ordering::Relaxed);
                #[cfg(feature = "admin-grpc")]
                trial.deny();
                return Err(StatusCode::FORBIDDEN);
            }
            (_, Verdict::Failure(failure)) => {
                let fault = match failure.code() {
                    v1::failure::Code::Unavailable => Fault::Unavailable,
                    v1::failure::Code::Capacity => Fault::Capacity,
                    _ => Fault::InvalidReply,
                };
                event.finish(fault.name());
                return Err(step.processor_fault(fault, log_context));
            }
            _ => {
                event.finish("invalid_reply");
                return Err(step.processor_fault(Fault::InvalidReply, log_context));
            }
        }
        event.finish("allowed");
        #[cfg(feature = "admin-grpc")]
        trial.pass();
        step.metrics.continued.fetch_add(1, Ordering::Relaxed);
    }
    let principal = principal.ok_or(FAILED)?;
    if signer.is_some() != policy.requirement.signing.is_some() {
        // 缺少强制步骤时不能先扣减或生成无签名发送许可。
        return Err(FAILED);
    }
    let key = super::quota::principal_key(policy, &principal.subject).map_err(|_| FAILED)?;
    if let Some(quota) = policy.requirement.quota.as_ref() {
        // 认证授权链全部成功后按本次逻辑请求计量。共享后端超时不能回退到本地新桶或重新提交。
        let charge = super::quota::Charge {
            policy,
            quota,
            principal: &key,
            pricing,
            request_id,
            expires: principal.expires,
            budget: parts
                .extensions
                .get::<crate::control::ownership::state::Budget>(),
            limiter,
        };
        let event = trace.span("quota", None, None);
        event.dispatched();
        policy
            .usage
            .charge(lease, used, charge)
            .await
            .inspect_err(|status| {
                event.finish(if *status == StatusCode::TOO_MANY_REQUESTS {
                    "exhausted"
                } else {
                    "unavailable"
                });
            })?;
        event.finish("admitted");
    }
    // 所有授权器都已经作出肯定裁决，且原始发行期限仍然有效，才能为后续业务尝试生成发送许可。
    let _gate = lease.validate(used).map_err(|_| FAILED)?;
    if Instant::now() >= principal.expires {
        return Err(FAILED);
    }
    parts.extensions.insert(SendGuard {
        attempt_hooks: None,
        trace,
        lease: lease.clone(),
        used: Arc::from(&*used),
        expires: principal.expires,
        principal: Arc::from(key),
        exports: None,
        subject: policy.header.clone().map(|name| (name, principal.subject)),
        signer,
        attempts: policy.attempts.clone(),
    });
    Ok((!policy.exports.is_empty()).then_some((principal.data, principal.expires)))
}

impl Request<'_> {
    /// 业务作用：在单次授权额度和截止时间内执行阶段裁决，撤权优先于同时到达的回包。
    ///
    /// 参数说明:
    /// - `step`：执行合同和调用计数。
    /// - `slot`：当前请求已取得的同代裁决执行槽。
    /// - `entry`：本次入口的最小字段清单。
    /// - `position`：请求内唯一的计划位置。
    /// - `input`：唯一阶段输入。
    /// - `invocation`：单次裁决预算起点和实际投递观察位置。
    ///
    /// 返回：收到唯一且关联一致的裁决和独立诊断才成功，失权、超时和协议故障不允许重放。
    async fn call(
        &self,
        step: &Step,
        slot: &Granted,
        entry: &Decision,
        position: usize,
        input: Input,
        invocation: Invocation<'_>,
    ) -> Result<(Verdict, Reply), Fault> {
        let client = slot
            .channels
            .processor
            .load_full()
            .ok_or(Fault::Unavailable)?;
        let binding = &step.binding;
        let budget = invocation.started + Duration::from_millis(binding.binding.timeout_ms);
        let deadline = self.deadline.map_or(budget, |limit| limit.min(budget));
        let receives_account =
            entry.hook.phase == "authenticate" && entry.hook.reads.lookup.is_some();
        let (input, lookup, deadline, dependency) = if receives_account {
            use v1::authenticate_input::Credential;
            let Input::Authenticate(v1::AuthenticateInput {
                credential: Some(Credential::Bearer(bytes)),
            }) = input
            else {
                return Err(Fault::Unavailable);
            };
            #[cfg(not(feature = "native-plugins"))]
            let Client::Remote(remote) = client.as_ref();
            #[cfg(feature = "native-plugins")]
            let remote = match client.as_ref() {
                Client::Remote(remote) => remote,
                // 身份查询要求远端握手已锁定部署代际；原生入口无法证明具备本次查询权限。
                Client::Native(_) => return Err(Fault::Unavailable),
            };
            let grant = binding
                .grant
                .principal
                .as_ref()
                .and_then(|issuer| issuer.lookup.as_ref())
                .ok_or(Fault::Unavailable)?;
            let kind = LookupKind::for_grant(&binding.grant);
            if grant.resume.is_some() {
                return Box::pin(self.resume(
                    resume::Exchange {
                        step,
                        slot,
                        entry,
                        remote,
                        invocation,
                        deadline,
                        kind,
                    },
                    bytes,
                ))
                .await;
            }
            // HTTP 与 Redis 的依赖许可各自绑定实际传输。失败时不交出凭据，也不替换资源。
            let dependency = invocation.admit_lookup(kind, grant, deadline)?;
            let lookup = remote
                .read_lookup(
                    kind,
                    Call {
                        slot,
                        step,
                        entry,
                        started: invocation.started,
                        deadline,
                        dependency: dependency.as_deref(),
                        origin: invocation
                            .lookup_admission
                            .as_ref()
                            .map(|entry| entry.origin),
                        chosen: None,
                        source: None,
                    },
                    bytes,
                )
                .await?;
            let deadline = match &lookup.result {
                Some(v1::lookup_input::Result::Hit(hit)) => {
                    deadline.min(invocation.started + Duration::from_millis(hit.ttl_ms))
                }
                Some(v1::lookup_input::Result::Miss(_)) => deadline,
                None => return Err(Fault::InvalidReply),
            };
            let input = Input::Authenticate(v1::AuthenticateInput {
                credential: Some(Credential::Lookup(lookup.clone())),
            });
            (input, Some(lookup), deadline, dependency)
        } else {
            (input, None, deadline, None)
        };
        let _permit = slot.permit()?;
        let mut call_id = format!("{}-{}-{}", self.generation, self.request_id, position);
        if let Input::SignAttempt(sign) = &input {
            // 同一请求的不同发送尝试不得互相认领签名选择结果。
            call_id.push('-');
            call_id.push_str(&sign.attempt_id);
        }
        let mut request = v1::InvokeRequest {
            call_id: call_id.clone(),
            request_id: self.request_id.to_owned(),
            generation: self.generation,
            binding: binding.binding.id.clone(),
            plugin: binding.plugin.clone(),
            entry: binding.binding.entry.clone(),
            target: Some(self.target(step, entry)),
            config_json: serde_json::to_vec(&binding.config).map_err(|_| Fault::Unavailable)?,
            input: Some(input),
            remaining_ms: 0,
        };
        request.remaining_ms = deadline
            .saturating_duration_since(Instant::now())
            .as_millis() as u32;
        if request.remaining_ms == 0 {
            return Err(Fault::Timeout);
        }
        let limit = match client.as_ref() {
            Client::Remote(remote) => remote.input,
            #[cfg(feature = "native-plugins")]
            Client::Native(pool) => pool.input(),
        };
        if !entry.https && request.encoded_len() > limit {
            return Err(Fault::Capacity);
        }
        super::dependencies::validate_lookup_permit(dependency.as_deref())?;
        // 传输层按整毫秒计时，有可能比宿主的精确期限更早以取消结束。用实际发送的预算判定，
        // 不依赖对端错误文本，也不把期限内的主动断流误报成超时。
        let transmitted = Duration::from_millis(u64::from(request.remaining_ms));
        let deadline = deadline.min(Instant::now() + transmitted);
        let lookup_revoked = super::dependencies::lookup_revoked(dependency.as_deref());
        let prior = if let Some(source) = &binding.grant.principal_lookup {
            let context = invocation
                .lookup_admission
                .as_ref()
                .ok_or(Fault::Unavailable)?;
            let origin = context.origin;
            // 授权调用发出前重新核对原发行者及其依赖。此处只读取当前请求已验过的主体。
            let _gate = origin
                .lease
                .validate_active(origin.used)
                .map_err(|_| Fault::Unavailable)?;
            let position = context
                .plan
                .steps
                .iter()
                .position(|step| step.binding.binding.id == source.binding)
                .ok_or(Fault::Unavailable)?;
            if origin.used.get(position) != Some(&true) {
                // 找到同名入口不能证明它已在本次请求生产过账户事实。
                return Err(Fault::Unavailable);
            }
            let producer = origin.lease.slots[position]
                .as_ref()
                .ok_or(Fault::Unavailable)?;
            let dependency = context
                .plan
                .dependencies
                .as_ref()
                .and_then(super::dependencies::Operation::lookup_position)
                .filter(|position| origin.used.get(*position) == Some(&true))
                .and_then(|position| origin.lease.slots[position].as_ref());
            Some((producer, dependency))
        } else {
            None
        };
        let shared_revoked = async {
            if let Some((producer, dependency)) = prior {
                let dependency_revoked = async {
                    if let Some(dependency) = dependency {
                        dependency.revoked().await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                };
                tokio::select! {
                    _ = producer.revoked() => {},
                    _ = dependency_revoked => {},
                }
            } else {
                std::future::pending::<()>().await;
            }
        };
        let result = tokio::select! {
            biased;
            _ = slot.revoked() => return Err(Fault::Unavailable),
            _ = lookup_revoked => return Err(Fault::Unavailable),
            _ = shared_revoked => return Err(Fault::Unavailable),
            result = tokio::time::timeout_at(deadline.into(),client.invoke(step, request, invocation.event)) => result.map_err(|_|Fault::Timeout)?,
        };
        if Instant::now() >= deadline {
            return Err(Fault::Timeout);
        }
        let (reply, logs) = result?;
        super::dependencies::validate_lookup_permit(dependency.as_deref())?;
        // 处理器只能完成当前调用，不能以旧代、其他入口或其他重试的答复占用当前提交点。
        if reply.call_id != call_id || reply.generation != self.generation {
            return Err(Fault::InvalidReply);
        }
        let verdict = reply.result.ok_or(Fault::InvalidReply)?;
        let verdict = match (lookup, verdict) {
            (Some(input), Verdict::Principal(mut proposal)) => {
                super::identity_lookup::constrain(&input, &mut proposal)
                    .map_err(|_| Fault::InvalidReply)?;
                Verdict::Principal(proposal)
            }
            (_, verdict) => verdict,
        };
        Ok((verdict, logs))
    }
}

impl Client {
    /// 业务作用：按当前安装的唯一执行方式发送一次裁决，诊断超限不得使完整的拒绝失效。
    ///
    /// 参数说明:
    /// - `step`：本路由上的执行计划和计数归属。
    /// - `request`：已核验预算的最小输入。
    /// - `event`：实际向执行器投递时更新的调用轨迹。
    ///
    /// 返回：独立的裁决和受限诊断，底层调用失败不更换执行器。
    async fn invoke(
        &self,
        step: &Step,
        request: v1::InvokeRequest,
        event: &Span,
    ) -> Result<(v1::InvokeReply, Reply), Fault> {
        match self {
            Self::Remote(remote) => remote.invoke(step, request, event).await,
            #[cfg(feature = "native-plugins")]
            Self::Native(pool) => {
                event.dispatched();
                let (reply, batch) = pool
                    .invoke(request, &step.metrics.calls, &step.enabled_templates())
                    .await?;
                let logs = if let Some(batch) = batch {
                    diagnostics(&batch)
                } else {
                    let mut discarded = diagnostics(&[]);
                    discarded.dropped_events = 1;
                    discarded
                };
                Ok((reply, logs))
            }
        }
    }
}

/// 业务作用: 把远程失败归类为宿主可审计的执行故障。
///
/// 参数说明:
/// - `status`：远端传输或 gRPC 返回的状态。
///
/// 返回: 返回固定故障类别，用于停止该次受保护操作并记录原因。
pub(super) fn transport_fault(status: tonic::Status) -> Fault {
    match status.code() {
        tonic::Code::DataLoss | tonic::Code::OutOfRange => Fault::InvalidReply,
        tonic::Code::DeadlineExceeded => Fault::Timeout,
        tonic::Code::ResourceExhausted => Fault::Capacity,
        _ => Fault::Transport,
    }
}

impl Remote {
    /// 业务作用：按已协商的方法完成单次裁决，诊断通道失败时不重复调用基础方法。
    ///
    /// 参数说明:
    /// - `step`：提供允许的诊断模板和调用计数的步骤。
    /// - `request`：已完成关联和预算校验的单次输入。
    /// - `event`：只有定稿输入获得发送资格后才登记投递。
    ///
    /// 返回：严格解码的裁决以及相互独立的事件列表，不转发远端错误文本。
    async fn invoke(
        &self,
        step: &Step,
        request: v1::InvokeRequest,
        event: &Span,
    ) -> Result<(v1::InvokeReply, Reply), Fault> {
        use super::remote::Member;
        // 单次授权只移交一个成员，未知结果不能交给其他副本重做。
        let client = match self.member() {
            Member::Grpc(client) => client,
            Member::HttpDecision(client) => {
                let body = super::http_decisions::encode(&request)?;
                // HTTP 按实际 JSON 字节计量，不能拿较小的 Protobuf 估值充当发送许可。
                if body.len() > self.input {
                    return Err(Fault::Capacity);
                }
                event.dispatched();
                step.metrics.calls.fetch_add(1, Ordering::Relaxed);
                let verdict = client
                    .invoke(body, request.remaining_ms, self.output)
                    .await?;
                return Ok((verdict, diagnostics(&[])));
            }
            Member::HttpHeaders(_) => return Err(Fault::Unavailable),
        };
        event.dispatched();
        step.metrics.calls.fetch_add(1, Ordering::Relaxed);
        if !self.diagnostics {
            let verdict = client
                .invoke(request, self.input, self.output)
                .await
                .map_err(transport_fault)?;
            return Ok((verdict, diagnostics(&[])));
        }
        let envelope = v1::DiagnosticInvocation {
            request: Some(request),
            enabled_templates: step.enabled_templates(),
            max_events: 8,
            max_batch_bytes: DIAGNOSTIC_BUDGET as u32,
        };
        let response = client
            .diagnose(
                envelope,
                self.input + 16384,
                self.output + DIAGNOSTIC_BUDGET * 2,
            )
            .await
            .map_err(transport_fault)?;
        if response.verdict.len() > self.output {
            return Err(Fault::InvalidReply);
        }
        let verdict = decode(&response.verdict).map_err(|_| Fault::InvalidReply)?;
        Ok((verdict, diagnostics(&response.batch)))
    }
}

/// 业务作用：只接收可定位且序号正确的诊断项，诊断越界或不完整不能更改业务裁决。
///
/// 参数说明:
/// - `bytes`：外层信封已经完整接收的可选诊断批次。
///
/// 返回：有界事件与丢弃数，模板、字段类型与值域在写日志之前继续复核。
fn diagnostics(bytes: &[u8]) -> Reply {
    let mut logs = Reply {
        action: Default::default(),
        events: Vec::new(),
        dropped_events: 0,
    };
    if bytes.is_empty() {
        return logs;
    }
    let batch = (bytes.len() <= DIAGNOSTIC_BUDGET)
        .then(|| decode::<v1::DiagnosticBatch>(bytes).ok())
        .flatten();
    let Some(batch) = batch.filter(|batch| batch.events.len() <= 8) else {
        logs.dropped_events = 1;
        return logs;
    };
    for (index, raw) in batch.events.into_iter().enumerate() {
        let Some(event) = decode::<v1::DiagnosticEvent>(&raw)
            .ok()
            .filter(|evt| evt.sequence as usize == index + 1)
        else {
            logs.dropped_events += 1;
            continue;
        };
        let mut fields = BTreeMap::new();
        let valid = event.arguments.into_iter().all(|arg| {
            let value = match arg.value {
                Some(v1::diagnostic_argument::Value::Symbol(value)) => Value::String(value),
                Some(v1::diagnostic_argument::Value::Count(value)) => Value::from(value),
                None => return false,
            };
            fields.insert(arg.name, value).is_none()
        });
        if valid {
            logs.events.push(Event {
                template: event.template_id,
                fields,
            });
        } else {
            logs.dropped_events += 1;
        }
    }
    logs
}

impl Step {
    /// 业务作用：将处理器的失败归入确定的本地观察类别，不从断流或超时推测对端崩溃。
    ///
    /// 参数说明:
    /// - `fault`：本次调用的唯一故障类别。
    /// - `context`：宿主分配的请求和步骤归属。
    ///
    /// 返回：累加计数，按开关限频输出固定字段，并终止受保护业务。
    pub(super) fn processor_fault(
        &self,
        fault: Fault,
        context: super::super::diagnostics::Context<'_>,
    ) -> StatusCode {
        self.metrics.errors.fetch_add(1, Ordering::Relaxed);
        self.metrics.faults.record(fault);
        self.runtime(fault, context);
        FAILED
    }
}
