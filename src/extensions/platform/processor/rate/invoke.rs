//! 一个逻辑请求只进入一次。冲突重算沿用操作号，每次外呼另取关联号。
use super::super::Client;
use super::{ledger::Decision, Binding, Operation};
use crate::extensions::platform::{
    diagnostics, lifecycle::Lease, supervision::Fault, trace::Trace, SendGuard,
};
use crate::runtime::sentinel::queue::{self, local::QueueKey, Policy, Rejected};
use crate::runtime::state::LocalConnLease;
use http::{request::Parts, StatusCode};
#[cfg(feature = "rate-ledger-pgsql")]
use std::sync::Arc;
use std::{
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, Instant},
};

/// 业务作用: 分配当前进程内不可复用的计量或传输关联序号。
///
/// 参数说明: 无。
///
/// 返回: 返回新序号；序号耗尽时拒绝新操作。
fn serial() -> Result<u64, Fault> {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    NEXT.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_add(1))
        .map_err(|_| Fault::Capacity)
}
/// 业务作用: 为远程请求生成由宿主校验的唯一关联标识。
///
/// 参数说明: 无。
///
/// 返回: 返回该进程中的新关联号，序号耗尽时失败。
pub(super) fn next_id() -> anyhow::Result<String> {
    Ok(format!(
        "rate-{}",
        serial().map_err(|_| anyhow::anyhow!("rate id exhausted"))?
    ))
}
#[derive(Clone)]
pub(crate) struct Rejection {
    retry_at: Option<Instant>,
    queue: bool,
}

impl Rejection {
    /// 业务作用: 区分调度拒绝和已作速率计量的超限响应。
    /// 参数说明: 无。
    /// 返回: 调度拒绝时为真，用于宿主选择对应的错误类别。
    pub(crate) fn is_queue(&self) -> bool {
        self.queue
    }

    /// 业务作用: 在真正交付拒绝时计算提示的剩余等待。
    ///
    /// 参数说明: 无。
    ///
    /// 返回: 仍有效时向上取整为秒，缺失或过期时省略。
    pub(crate) fn retry_seconds(&self) -> Option<u64> {
        let left = self.retry_at?.checked_duration_since(Instant::now())?;
        (!left.is_zero()).then(|| left.as_secs() + u64::from(left.subsec_nanos() > 0))
    }
}

/// 业务作用: 依照编译顺序完成本次逻辑请求的速率计量。
///
/// 参数说明:
/// - `lease`：用于计算、提交和后续发送的同代租约。
/// - `used`：已经参与本次请求的授权集合。
/// - `parts`：承接拒绝事实和既有发送许可的请求元数据。
/// - `request_id`：宿主诊断使用的请求关联号。
/// - `generation`：该请求命中的配置版本。
///
/// 返回: 全部策略提交允许后继续请求；首个限流或故障停止后续策略，并保留前序账本事实。
pub(in crate::extensions::platform) async fn admit(
    lease: &Lease,
    used: &mut [bool],
    parts: &mut Parts,
    request_id: &str,
    generation: u64,
) -> Result<(), StatusCode> {
    let trace = parts.extensions.get::<Trace>().cloned().unwrap_or_default();
    let expires = parts.extensions.get::<SendGuard>().map(|g| g.expires);
    for op in &lease.plan.rates {
        let position = op.position;
        let step = &lease.plan.steps[position];
        if matches!(&step.binding.rate, Some(Binding::Concurrency(_))) {
            continue;
        }
        let ctx = diagnostics::Context {
            request: request_id,
            generation,
            position,
            attempt: None,
        };
        used[position] = true;
        let span = trace.span("binding", Some(position), None);
        span.dispatched();
        let queued = matches!(&step.binding.rate, Some(Binding::Queue(_)));
        let decision = match &step.binding.rate {
            Some(Binding::Queue(policy)) => op.schedule(lease, used, parts, *policy, expires).await,
            _ => op.decide(lease, used, parts, generation, expires).await,
        };
        match decision {
            Ok(Decision::Allow) => {
                step.metrics.continued.fetch_add(1, Ordering::Relaxed);
                span.finish("continued");
            }
            Ok(Decision::Limited(retry_at)) => {
                step.metrics.denied.fetch_add(1, Ordering::Relaxed);
                span.finish("denied");
                parts.extensions.insert(Rejection {
                    retry_at,
                    queue: queued,
                });
                return Err(StatusCode::TOO_MANY_REQUESTS);
            }
            Err(fault) => {
                span.finish(fault.name());
                return Err(step.processor_fault(fault, ctx));
            }
        }
    }
    Ok(())
}

/// 业务作用: 请求侧检查通过后取得全部独立的本机并发许可。
///
/// 参数说明:
/// - `lease`：绑定在实际路由计划上的同代许可。
/// - `used`：前序阶段已使用的权限，取得并发时须一并复核。
/// - `parts`：本次发送关联及可信身份期限。
/// - `deadline`：宿主从请求入口冻结的最迟受理时刻。
///
/// 返回: 返回只能由原响应持有的守卫。首个失败使尚未移交的许可全部释放。
pub(in crate::extensions::platform) fn acquire_concurrency(
    lease: &Lease,
    used: &mut [bool],
    parts: &Parts,
    mut deadline: Instant,
) -> Result<Vec<LocalConnLease>, StatusCode> {
    let trace = parts.extensions.get::<Trace>().cloned().unwrap_or_default();
    if let Some(identity) = parts.extensions.get::<SendGuard>() {
        deadline = deadline.min(identity.expires);
    }
    let mut holds = Vec::new();
    for op in &lease.plan.rates {
        let position = op.position;
        let step = &lease.plan.steps[position];
        let Some(Binding::Concurrency(limit)) = &step.binding.rate else {
            continue;
        };
        used[position] = true;
        let span = trace.span("binding", Some(position), None);
        span.dispatched();
        step.metrics.calls.fetch_add(1, Ordering::Relaxed);
        let obtained = (|| {
            // 只有当前授权可占用槽位。同步门在进入协议传输前释放，并由真实发送再次校验。
            let _gate = lease
                .validate(used)
                .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
            if Instant::now() >= deadline {
                return Err(StatusCode::SERVICE_UNAVAILABLE);
            }
            let id = next_id().map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
            let authority = lease.book.concurrency.get_or_init(Default::default);
            Ok(authority.hold(&op.key, id, *limit))
        })();
        match obtained {
            Ok(Some(hold)) => {
                holds.push(hold);
                step.metrics.continued.fetch_add(1, Ordering::Relaxed);
                span.finish("continued");
            }
            Ok(None) => {
                // 前序守卫仍归当前函数所有，后项饱和会一并撤下尚未移交的占用。
                step.metrics.denied.fetch_add(1, Ordering::Relaxed);
                span.finish("denied");
                return Err(StatusCode::TOO_MANY_REQUESTS);
            }
            Err(status) => {
                step.metrics.errors.fetch_add(1, Ordering::Relaxed);
                step.metrics.faults.record(Fault::Unavailable);
                span.finish("unavailable");
                return Err(status);
            }
        }
    }
    Ok(holds)
}

impl Operation {
    /// 业务作用: 在已授权的本地队列中为原请求预约时序并实际领取。
    ///
    /// 参数说明:
    /// - `lease`：实际路由的同代执行许可。
    /// - `used`：本次请求已参与的前序授权。
    /// - `parts`：带原始请求期限、实体上界及宿主资源归属的元数据。
    /// - `policy`：已批准的本地匀速调度参数。
    /// - `expires`：前序保护赋予的最晚使用时刻。
    ///
    /// 返回: 实际领取后允许继续。排队满、无法保留实体或等待到期返回拒绝，失权和状态故障终止请求。
    async fn schedule(
        &self,
        lease: &Lease,
        used: &[bool],
        parts: &Parts,
        policy: Policy,
        expires: Option<Instant>,
    ) -> Result<Decision, Fault> {
        let step = &lease.plan.steps[self.position];
        let slot = lease.slots[self.position]
            .as_ref()
            .ok_or(Fault::Unavailable)?;
        let mut context = *parts
            .extensions
            .get::<queue::Context>()
            .ok_or(Fault::Unavailable)?;
        let now = Instant::now();
        context.deadline = context
            .deadline
            .min(now + Duration::from_millis(step.binding.binding.timeout_ms));
        if let Some(expires) = expires {
            context.deadline = context.deadline.min(expires);
        }
        let key = QueueKey {
            key: &self.key,
            scope: &self.key,
            max_active_keys: 1,
            active_keys_fail_open: false,
            state_budget: parts.extensions.get(),
        };
        step.metrics.calls.fetch_add(1, Ordering::Relaxed);
        let queue = lease.book.queues.get_or_init(Default::default);
        let admit = queue.admit_guarded(key, policy, context, || {
            lease.validate(used).map_err(|_| Rejected::Retired)
        });
        // 唤醒旧请求只用于释放原预约。取得许可的同步门还要校验全部前序授权。
        let result = tokio::select! {
            biased;
            _ = slot.revoked() => return Err(Fault::Unavailable),
            result = admit => result,
        };
        match result {
            Ok(()) => Ok(Decision::Allow),
            Err(Rejected::Capacity | Rejected::Deadline | Rejected::UnknownBody) => {
                Ok(Decision::Limited(None))
            }
            Err(
                Rejected::Clock
                | Rejected::StateCapacity
                | Rejected::Unavailable
                | Rejected::Retired,
            ) => Err(Fault::Unavailable),
        }
    }

    /// 业务作用: 在同一受理期限内对一个命中策略执行条件计算和提交。
    ///
    /// 参数说明:
    /// - `lease`：控制执行和账本访问的同代许可。
    /// - `used`：当前必须联合复验的授权集合。
    /// - `parts`：保存强制认证链已经签发的主体许可。
    /// - `generation`：投递给计算服务的配置版本。
    /// - `expires`：前序身份等保护赋予的请求级截止。
    ///
    /// 返回: 返回已提交裁决。只在证实原提案未写入且请求仍可受理时按原操作限次重算。
    async fn decide(
        &self,
        lease: &Lease,
        used: &[bool],
        parts: &mut Parts,
        generation: u64,
        expires: Option<Instant>,
    ) -> Result<Decision, Fault> {
        let step = &lease.plan.steps[self.position];
        let bound = &step.binding;
        let slot = lease.slots[self.position]
            .as_ref()
            .ok_or(Fault::Unavailable)?;
        let budget = Instant::now() + Duration::from_millis(bound.binding.timeout_ms);
        let deadline = expires.map_or(budget, |d| d.min(budget));
        let _permit = slot.permit()?;
        #[cfg(feature = "rate-ledger-pgsql")]
        if let Some(backend) = &self.postgres {
            return self
                .decide_postgres(lease, used, parts, generation, deadline, backend)
                .await;
        }
        // 主体维度只从已经通过认证授权的发送许可中取得，读取头部不能获得分桶资格。
        let dimension = if self.rule.key == "principal" {
            Some(
                parts
                    .extensions
                    .get::<SendGuard>()
                    .and_then(SendGuard::principal_key)
                    .ok_or(Fault::Unavailable)?
                    .to_owned(),
            )
        } else {
            None
        };
        let operation = {
            // 预留会建立或更换桶的合同，须在现役授权门内完成，避免退役请求占用新代容量。
            let _gate = lease.validate(used).map_err(|_| Fault::Unavailable)?;
            lease.book.rates.begin(self, dimension, serial()?)?
        };
        for _ in 0..=self.rule.state.max_conflict_retries {
            let snap = {
                let _gate = lease.validate(used).map_err(|_| Fault::Unavailable)?;
                operation.snapshot()?
            };
            let proposal = calculate(step, slot, generation, &snap, deadline).await?;
            // 计算等待期间原授权可能退役。即使账本允许重算，也必须先复验当前请求的前序许可。
            let _gate = lease.validate(used).map_err(|_| Fault::Unavailable)?;
            if let Some(verdict) = operation.commit(&snap, proposal, deadline)? {
                return Ok(verdict);
            }
        }
        Err(Fault::Capacity)
    }
    /// 业务作用：共享账本独立分配原操作，计算与持久提交消耗同一个请求预算。
    /// 参数说明:
    /// - `lease`：命中路由的当前执行许可。
    /// - `used`：提交前需要共同复验的步骤。
    /// - `parts`：保存原允许回执的实际请求。
    /// - `generation`：投递给纯计算服务的配置代。
    /// - `deadline`：原操作不可延长的单调截止。
    /// - `backend`：本计量域冻结的 PostgreSQL 权威。
    ///
    /// 返回：持久确认的裁决。已允许时把原回执交给同一请求的传输层。
    #[cfg(feature = "rate-ledger-pgsql")]
    async fn decide_postgres(
        &self,
        lease: &Lease,
        used: &[bool],
        parts: &mut Parts,
        generation: u64,
        deadline: Instant,
        backend: &Arc<super::cluster::Backend>,
    ) -> Result<Decision, Fault> {
        let step = &lease.plan.steps[self.position];
        let slot = lease.slots[self.position]
            .as_ref()
            .ok_or(Fault::Unavailable)?;
        let validate = || {
            lease
                .validate(used)
                .map(drop)
                .map_err(|_| Fault::Unavailable)
        };
        let run = async {
            // 分配原号之前复核宿主许可。登记未知时请求立即收口，不会重新提交。
            validate()?;
            let ticket = backend.reserve(deadline).await?;
            for _ in 0..=self.rule.state.max_conflict_retries {
                validate()?;
                let snap = ticket.snapshot().await?;
                validate()?;
                let proposal = calculate(step, slot, generation, &snap, deadline).await?;
                validate()?;
                match ticket.commit(&snap, proposal, validate).await? {
                    super::cluster::Commit::Recompute => continue,
                    super::cluster::Commit::Recorded(decision) => {
                        // 事务异步确认后仍须核对原授权，只有持久允许能进入发送流程。
                        validate()?;
                        if matches!(decision, Decision::Allow) {
                            parts.extensions.insert(ticket.into_permit());
                        }
                        return Ok(decision);
                    }
                }
            }
            Err(Fault::Capacity)
        };
        tokio::select! {
            biased;
            _ = slot.revoked() => Err(Fault::Unavailable),
            outcome = tokio::time::timeout_at(deadline.into(), run) => outcome.map_err(|_| Fault::Timeout)?,
        }
    }
}

/// 业务作用：用当前宿主采样调用同一纯计算执行器。输入保持独立于账本实现。
/// 参数说明:
/// - `step`：本次计算使用的编译绑定。
/// - `slot`：原请求独占的执行凭据。
/// - `generation`：远端计算消息携带的配置代。
/// - `snap`：账本权威确认的本次状态与时间。
/// - `deadline`：该请求所有调用和重算的共同截止。
///
/// 返回：经过执行器边界检查的提案，超时、失权或执行故障时停止。
async fn calculate(
    step: &crate::extensions::platform::Step,
    slot: &crate::extensions::platform::lifecycle::Granted,
    generation: u64,
    snap: &super::ledger::Snapshot,
    deadline: Instant,
) -> Result<naway_plugin::rate::Proposal, Fault> {
    let bound = &step.binding;
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(Fault::Timeout);
    }
    step.metrics.calls.fetch_add(1, Ordering::Relaxed);
    let proposal = match bound.rate.as_ref().ok_or(Fault::Unavailable)? {
        Binding::Builtin(policy) => std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            policy.propose(snap.now_ms, snap.value.as_deref())
        }))
        .map_err(|_| {
            bound.access.block();
            Fault::Unavailable
        })?
        .map_err(|_| Fault::InvalidReply)?,
        Binding::Queue(_)
        | Binding::Concurrency(_)
        | Binding::Circuit(_)
        | Binding::Fallback(_) => {
            return Err(Fault::Unavailable);
        }
        Binding::Remote(provider) => {
            let client = slot
                .channels
                .processor
                .load_full()
                .ok_or(Fault::Unavailable)?;
            #[cfg(not(feature = "native-plugins"))]
            let Client::Remote(remote) = client.as_ref();
            #[cfg(feature = "native-plugins")]
            let remote = match client.as_ref() {
                Client::Remote(remote) => remote,
                Client::Native(_) => return Err(Fault::Unavailable),
            };
            let job = provider.propose(
                remote,
                &bound.binding.entry,
                generation,
                snap,
                remaining.as_millis().max(1) as u32,
            );
            tokio::select! {
                biased;
                _=slot.revoked()=>return Err(Fault::Unavailable),
                result=tokio::time::timeout_at(deadline.into(),job)=>result.map_err(|_|Fault::Timeout)??,
            }
        }
    };
    Ok(proposal)
}
