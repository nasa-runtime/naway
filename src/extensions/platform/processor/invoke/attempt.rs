//! 发送许可只属于一个请求副本。取消时依据最后一个可证明的提交位置归类，不能推断远端执行结果。

use super::super::signing::Facts;
use super::{v1, Fault, Input, Ordering, Parts, Plan, Request, SendGuard, Verdict};
use anyhow::{ensure, Context, Result};
use futures::{stream::FuturesUnordered, StreamExt};
use naway_plugin::headers::{AttemptOutcome, AttemptResultView};
use std::sync::{atomic::AtomicU64, Arc};
use std::time::Instant;

pub(super) struct Signer {
    pub(super) plan: Arc<Plan>,
    pub(super) position: usize,
    pub(super) identity: v1::IdentityView,
    pub(super) request: String,
    pub(super) generation: u64,
    pub(super) path: String,
}

#[derive(Default)]
pub(crate) struct Attempts {
    reserved: AtomicU64,
    signed: AtomicU64,
    queued: AtomicU64,
    submitted: AtomicU64,
    responses: AtomicU64,
    not_sent: AtomicU64,
    uncertain: AtomicU64,
}

impl Attempts {
    /// 业务作用：把本机交付过程和可证明的终态分开展示，不把传输接收等同于业务执行成功。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：当前计划的预留、签名、排队、交付及终态累计次数，不输出可重用的签名或主体数据。
    pub(in crate::extensions::platform) fn describe(&self) -> serde_json::Value {
        serde_json::json!({
            "reserved":self.reserved.load(Ordering::Relaxed),
            "signed":self.signed.load(Ordering::Relaxed),
            "queued":self.queued.load(Ordering::Relaxed),
            "submitted":self.submitted.load(Ordering::Relaxed),
            "responses":self.responses.load(Ordering::Relaxed),
            "not_sent":self.not_sent.load(Ordering::Relaxed),
            "uncertain":self.uncertain.load(Ordering::Relaxed),
        })
    }
}

#[derive(PartialEq, Eq)]
enum Stage {
    Reserved,
    Queued,
    Submitted,
    Response,
}

pub(crate) struct Attempt {
    event: super::Span,
    guard: SendGuard,
    stage: Stage,
    ordinal: usize,
    status: Option<u16>,
    notified: bool,
}

impl Drop for Attempt {
    /// 业务作用：将返回、错误与取消统一收尾，已提交但无响应时保留可能发生业务副作用的事实。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：对本次尝试只追加一项终态计数，归还持有的授权引用。
    fn drop(&mut self) {
        let counts = &self.guard.attempts;
        let (outcome, label) = match self.stage {
            Stage::Reserved | Stage::Queued => (&counts.not_sent, "not_sent"),
            Stage::Submitted => (&counts.uncertain, "uncertain"),
            Stage::Response => (&counts.responses, "responded"),
        };
        self.event.finish(label);
        outcome.fetch_add(1, Ordering::Relaxed);
        if !self.notified {
            if let Some((hooks, result)) = self.result(true) {
                hooks.cancelled(result, self.event.attempt());
            }
        }
    }
}

impl Attempt {
    /// 业务作用：给本次实例预留建立单独的发送证明，重试不继承前一次的提交或签名。
    ///
    /// 参数说明:
    /// - `guard`：由同一逻辑请求认证和准入阶段产生的权威。
    /// - `ordinal`：宿主分配的逐次业务编号，从 1 开始。
    ///
    /// 返回：处于准备状态的独立尝试，尚未授权协议层接收请求。
    pub(crate) fn new(guard: SendGuard, ordinal: usize) -> Self {
        guard.attempts.reserved.fetch_add(1, Ordering::Relaxed);
        Self {
            event: guard.trace.span("attempt", None, None),
            guard,
            stage: Stage::Reserved,
            ordinal,
            status: None,
            notified: false,
        }
    }

    /// 业务作用: 判断当前尝试是否需要运行独立的普通字段策略。
    /// 参数说明: 无。
    /// 返回: 未绑定逐次入口时跳过额外异步调度。
    pub(crate) fn has_before_headers(&self) -> bool {
        self.guard
            .attempt_hooks
            .as_ref()
            .is_some_and(|hooks| hooks.has_headers())
    }

    /// 业务作用: 只在调用许可和剩余预算内处理本次独立头部，记录稍后提交必须重新核对的全部授权。
    ///
    /// 参数说明:
    /// - `headers`：尚未写入受管身份和签名的实际业务副本。
    /// - `deadline`：这个实例预留的有效截止点。
    ///
    /// 返回: 完成普通字段变更并固定许可。超期或失权时不签名、不发送。
    pub(crate) async fn before_headers(
        &mut self,
        headers: &mut http::HeaderMap,
        deadline: Option<Instant>,
    ) -> Result<()> {
        ensure!(self.stage == Stage::Reserved, "attempt already prepared");
        let Some(hooks) = self.guard.attempt_hooks.clone() else {
            return Ok(());
        };
        if let Some(limit) = deadline {
            self.guard.expires = self.guard.expires.min(limit);
        }
        // 失权优先于就绪结果。新入口一旦交付结果，还须纳入签名和同步发送的复验。
        let used = tokio::select! {
            biased;
            _ = self.closed() => anyhow::bail!("attempt authority lost"),
            result = hooks.write(self.ordinal, self.event.attempt(), headers) => result?,
        };
        self.guard.include_headers(&used);
        Ok(())
    }

    /// 业务作用：在最后的普通头变换后覆盖身份，按预留实例逐次请求模板选择并封存签名。
    ///
    /// 参数说明:
    /// - `parts`：已移除不可信用量头并完成跟踪注入的实际业务副本。
    /// - `base`：实例预留持有的业务目标。
    /// - `empty`：上传流能够证明没有实体或尾部。
    /// - `deadline`：请求已有的业务发送期限。
    ///
    /// 返回：有效准备进入协议等待，所有拒绝与超期均无权交付业务请求。
    pub(crate) async fn prepare(
        &mut self,
        parts: &mut Parts,
        base: &str,
        empty: bool,
        deadline: Option<Instant>,
    ) -> Result<()> {
        ensure!(self.stage == Stage::Reserved, "attempt already prepared");
        if let Some(limit) = deadline {
            self.guard.expires = self.guard.expires.min(limit);
        }
        self.guard.apply(&mut parts.headers)?;
        if let Some(signer) = &self.guard.signer {
            // 模板只覆盖无正文请求。不能把尚未读取或未绑定的正文交由业务方按已验签数据处理。
            ensure!(
                empty && signer.path == parts.uri.path(),
                "unapproved signed representation"
            );
            // 等待裁决期间签发者也可能失权。撤权优先于同时到达的选择，不为已经失效的请求继续占用远端槽。
            let until = tokio::select! {
                biased;
                _ = self.closed() => anyhow::bail!("signing authority lost"),
                result = signer.sign(&self.guard, parts, base, self.event.attempt()) => result?,
            };
            self.guard.expires = self.guard.expires.min(until);
            self.guard.attempts.signed.fetch_add(1, Ordering::Relaxed);
        }
        self.guard.attempts.queued.fetch_add(1, Ordering::Relaxed);
        self.stage = Stage::Queued;
        Ok(())
    }

    /// 业务作用：在签名选择、建连和握手期间同时监听依赖的授权与截止时间，及时取消失权等待。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：任一已使用的授权失效或剩余期限耗尽时结束，调用方须撤下尚未交给协议的副本。
    pub(crate) async fn closed(&self) {
        let mut events = FuturesUnordered::new();
        for (slot, used) in self.guard.lease.slots.iter().zip(self.guard.used.iter()) {
            if *used {
                let Some(slot) = slot else {
                    // 缺失已使用的授权槽时无法再证明允许发送。
                    return;
                };
                events.push(slot.revoked());
            }
        }
        tokio::select! {
            _ = tokio::time::sleep_until(self.guard.expires.into()) => {}
            _ = events.next() => {}
        }
    }

    /// 业务作用：在连接就绪后将同步协议入队与撤权提交互斥，等待网络响应期间不持有发布锁。
    ///
    /// 参数说明:
    /// - `target_valid`：复核本次预留仍可使用原传输身份。
    /// - `dispatch`：立即向当前连接交付唯一副本并返回响应等待句柄。
    ///
    /// 返回：交付成功时取得等待句柄。已撤权、超期或重复使用时禁止调用协议入口。
    pub(crate) fn commit<T>(
        &mut self,
        target_valid: impl FnOnce() -> bool,
        dispatch: impl FnOnce() -> T,
    ) -> Result<T> {
        // 建连、协商和排队都可能跨过授权截止点，只有完成同步提交才能计一次业务交付。
        let _gate = self.guard.lease.validate_submission(&self.guard.used)?;
        ensure!(
            self.stage == Stage::Queued && target_valid() && Instant::now() < self.guard.expires,
            "attempt authorization expired"
        );
        let result = dispatch();
        self.event.dispatched();
        self.stage = Stage::Submitted;
        self.guard
            .attempts
            .submitted
            .fetch_add(1, Ordering::Relaxed);
        Ok(result)
    }

    /// 业务作用：只有传输返回完整响应头才能结束结果未知状态，响应码不影响交付事实。
    ///
    /// 参数说明:
    /// - `status`：真实协议响应头的状态，不影响已经确认的交付。
    ///
    /// 返回：已交付的尝试转为收到响应，最终计数由统一收尾负责。
    pub(crate) fn responded(&mut self, status: http::StatusCode) {
        if self.stage == Stage::Submitted {
            self.stage = Stage::Response;
            self.status = Some(status.as_u16());
        }
    }

    /// 业务作用: 将当前可证明的交付过程冻结成一个结果，与业务执行成功独立。
    ///
    /// 参数说明:
    /// - `cancelled`：调用方是否因丢弃操作而进入收尾。
    ///
    /// 返回: 路由启用观察入口时返回固定结果和绑定上下文。
    fn result(
        &self,
        cancelled: bool,
    ) -> Option<(
        super::super::super::execute::AttemptHooks,
        AttemptResultView,
    )> {
        let hooks = self
            .guard
            .attempt_hooks
            .as_ref()
            .filter(|hooks| hooks.has_results())?;
        Some((hooks.clone(), self.facts(cancelled)?))
    }

    /// 61 使用传输层实际结果，不能从错误类型猜测是否已经交付。
    pub(crate) fn retry_facts(&self) -> Option<(AttemptResultView, Option<u32>)> {
        Some((self.facts(false)?, self.event.attempt()))
    }

    fn facts(&self, cancelled: bool) -> Option<AttemptResultView> {
        let attempt = u32::try_from(self.ordinal).ok()?;
        let outcome = match self.stage {
            Stage::Reserved | Stage::Queued => AttemptOutcome::NotSent,
            Stage::Submitted => AttemptOutcome::Uncertain,
            Stage::Response => AttemptOutcome::Responded,
        };
        Some(AttemptResultView {
            retry: None,
            attempt,
            outcome,
            status: self.status,
            cancelled,
        })
    }

    /// 业务作用: 判断当前请求是否已取得逐次结果的观察资格。
    /// 参数说明: 无。
    /// 返回: 存在观察租约才安排异步回调。
    pub(crate) fn has_result(&self) -> bool {
        self.guard
            .attempt_hooks
            .as_ref()
            .is_some_and(|hooks| hooks.has_results())
    }

    /// 业务作用: 协议等待结束后投递一次结果，建议只能停止后续重试。
    /// 参数说明: 无。
    /// 返回: 取得合法停止建议时为真。没有观察者时直接保留原重试判断。
    pub(crate) async fn notify_result(&mut self) -> bool {
        self.notified = true;
        let Some((hooks, result)) = self.result(false) else {
            return false;
        };
        // 在调用前认领结果，取消观察任务时析构路径不能重复通知。
        hooks.observe(result, self.event.attempt()).await
    }
}
impl Signer {
    /// 业务作用：只把本次可选模板、目标别名与已批准投影交给处理器，回复后由宿主重新验权并完成签发。
    ///
    /// 参数说明:
    /// - `guard`：冻结的身份、截止点和授予本次请求的运行租约。
    /// - `parts`：该次业务副本的最终请求数据。
    /// - `base`：发送方已持有的独立实例预留。
    /// - `ordinal`：本次上游投递在观察记录中的顺序，无观察时为空。
    ///
    /// 返回：唯一有效模板已签发时给出失效时间，错误、拒绝、迟到或未知模板均不能产生发送许可。
    async fn sign(
        &self,
        guard: &SendGuard,
        parts: &mut Parts,
        base: &str,
        ordinal: Option<u32>,
    ) -> Result<Instant> {
        let log_context = super::super::super::diagnostics::Context {
            request: &self.request,
            generation: self.generation,
            position: self.position,
            attempt: ordinal,
        };
        let event = guard.trace.span("binding", Some(self.position), ordinal);
        let started = Instant::now();
        let policy = self
            .plan
            .protection
            .as_ref()
            .context("missing signature policy")?;
        let step = &self.plan.steps[self.position];
        let entry = step
            .binding
            .decision
            .as_ref()
            .context("missing signing step")?;
        let slot = guard.lease.slots[self.position]
            .as_ref()
            .context("signing step unavailable")?;
        let choices = entry.choices(&step.binding.grant, base, parts)?;
        event.selected(choices.target);
        let mut nonce = [0u8; 16];
        getrandom::getrandom(&mut nonce)
            .map_err(|_| anyhow::anyhow!("signature attempt identity unavailable"))?;
        let attempt = u128::from_be_bytes(nonce);
        let attempt = format!("{attempt:032x}");
        let input = {
            // 签名选择权与发行者都必须仍可使用，远端不能以历史身份查询当前用户属性。
            let _gate = guard.lease.validate(&guard.used)?;
            ensure!(Instant::now() < guard.expires, "expired signing request");
            Input::SignAttempt(v1::SignAttemptInput {
                identity: Some(self.identity.clone()),
                attempt_id: attempt.clone(),
                target_ref: choices.target.to_owned(),
                permitted_template_ids: choices
                    .templates
                    .iter()
                    .map(|item| item.id.clone())
                    .collect(),
                facts: Vec::new(),
            })
        };
        let ctx = Request {
            policy,
            method: parts.method.as_str(),
            path: &self.path,
            request_id: &self.request,
            generation: self.generation,
            deadline: Some(guard.expires),
        };
        // 每次实际发送的签名独立计入观察，不能在冻结主体投影时提前算作成功。
        #[cfg(feature = "admin-grpc")]
        let trial = step.metrics.recent.start();
        let reply = ctx
            .call(
                step,
                slot,
                entry,
                self.position,
                input,
                super::Invocation {
                    started,
                    event: &event,
                    #[cfg(feature = "redis-runtime")]
                    lookup_admission: None,
                },
            )
            .await;
        // 已经交出读视图并不意味着稍后仍能签发，撤权与过期优先于完成的裁决。
        let _gate = guard.lease.validate(&guard.used)?;
        ensure!(Instant::now() < guard.expires, "expired signing result");
        let (result, logs) = reply.map_err(|fault| {
            event.finish(fault.name());
            step.processor_fault(fault, log_context);
            anyhow::anyhow!("signature decision failed")
        })?;
        step.diagnostics(&logs, log_context);
        let template = match result {
            Verdict::SignPlan(plan) => choices
                .templates
                .iter()
                .find(|item| item.id == plan.template_id),
            Verdict::Deny(reason) if entry.hook.reason_codes.contains(&reason.reason_code) => {
                event.finish("denied");
                step.metrics.denied.fetch_add(1, Ordering::Relaxed);
                #[cfg(feature = "admin-grpc")]
                trial.deny();
                anyhow::bail!("signature denied");
            }
            Verdict::Failure(failure) => {
                event.finish("processor_failure");
                step.processor_fault(
                    match failure.code() {
                        v1::failure::Code::Unavailable => Fault::Unavailable,
                        v1::failure::Code::Capacity => Fault::Capacity,
                        _ => Fault::InvalidReply,
                    },
                    log_context,
                );
                anyhow::bail!("signature processor failure");
            }
            _ => None,
        };
        let Some(template) = template else {
            event.finish("invalid_reply");
            step.processor_fault(Fault::InvalidReply, log_context);
            anyhow::bail!("unapproved signature selection");
        };
        let expires = template.seal(Facts {
            parts,
            target: choices.target,
            subject: guard.subject.as_ref().context("missing signing subject")?,
            request: &self.request,
            attempt: &attempt,
            expires: guard.expires,
        })?;
        event.finish("signed");
        #[cfg(feature = "admin-grpc")]
        trial.pass();
        step.metrics.continued.fetch_add(1, Ordering::Relaxed);
        Ok(expires)
    }
}
