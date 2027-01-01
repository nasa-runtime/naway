//! 一个逻辑请求只进入一次。冲突重算沿用操作号，每次外呼另取关联号。
use super::super::Client;
use super::{ledger::Decision, Binding, Operation};
use crate::extensions::platform::{
    diagnostics, lifecycle::Lease, supervision::Fault, trace::Trace, SendGuard,
};
use http::{request::Parts, StatusCode};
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
pub(crate) struct Rejection(Option<Instant>);

impl Rejection {
    /// 业务作用: 在真正交付拒绝时计算提示的剩余等待。
    ///
    /// 参数说明: 无。
    ///
    /// 返回: 仍有效时向上取整为秒，缺失或过期时省略。
    pub(crate) fn retry_seconds(&self) -> Option<u64> {
        let left = self.0?.checked_duration_since(Instant::now())?;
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
        let ctx = diagnostics::Context {
            request: request_id,
            generation,
            position,
            attempt: None,
        };
        used[position] = true;
        let span = trace.span("binding", Some(position), None);
        span.dispatched();
        match op.decide(lease, used, generation, expires).await {
            Ok(Decision::Allow) => {
                step.metrics.continued.fetch_add(1, Ordering::Relaxed);
                span.finish("continued");
            }
            Ok(Decision::Limited(retry_at)) => {
                step.metrics.denied.fetch_add(1, Ordering::Relaxed);
                span.finish("denied");
                parts.extensions.insert(Rejection(retry_at));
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

impl Operation {
    /// 业务作用: 在同一受理期限内对一个命中策略执行条件计算和提交。
    ///
    /// 参数说明:
    /// - `lease`：控制执行和账本访问的同代许可。
    /// - `used`：当前必须联合复验的授权集合。
    /// - `generation`：投递给计算服务的配置版本。
    /// - `expires`：前序身份等保护赋予的请求级截止。
    ///
    /// 返回: 返回已提交裁决。只在证实版本冲突且未写入时限次重算，失权、超时或容量不足时停止。
    async fn decide(
        &self,
        lease: &Lease,
        used: &[bool],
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
        let operation = {
            // 预留会建立或更换桶的合同，须在现役授权门内完成，避免退役请求占用新代容量。
            let _gate = lease.validate(used).map_err(|_| Fault::Unavailable)?;
            lease.book.rates.begin(self, serial()?)?
        };
        for _ in 0..=self.rule.state.max_conflict_retries {
            let snap = {
                let _gate = lease.validate(used).map_err(|_| Fault::Unavailable)?;
                operation.snapshot()?
            };
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(Fault::Timeout);
            }
            step.metrics.calls.fetch_add(1, Ordering::Relaxed);
            let proposal = match bound.rate.as_ref().ok_or(Fault::Unavailable)? {
                Binding::Builtin(policy) => {
                    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        policy.propose(snap.now_ms, snap.value.as_deref())
                    }))
                    .map_err(|_| {
                        bound.access.block();
                        Fault::Unavailable
                    })?
                    .map_err(|_| Fault::InvalidReply)?
                }
                Binding::Remote(provider) => {
                    let client = slot
                        .channels
                        .processor
                        .load_full()
                        .ok_or(Fault::Unavailable)?;
                    #[cfg(not(feature = "native-plugins"))]
                    let Client::Grpc(remote) = client.as_ref();
                    #[cfg(feature = "native-plugins")]
                    let remote = match client.as_ref() {
                        Client::Grpc(remote) => remote,
                        Client::Native(_) => return Err(Fault::Unavailable),
                    };
                    let job = provider.propose(
                        remote,
                        &bound.binding.entry,
                        generation,
                        &snap,
                        remaining.as_millis().max(1) as u32,
                    );
                    tokio::select! {
                        biased;
                        _=slot.revoked()=>return Err(Fault::Unavailable),
                        result=tokio::time::timeout_at(deadline.into(),job)=>result.map_err(|_|Fault::Timeout)??,
                    }
                }
            };
            let _gate = lease.validate(used).map_err(|_| Fault::Unavailable)?;
            if let Some(verdict) = operation.commit(&snap, proposal, deadline)? {
                return Ok(verdict);
            }
        }
        Err(Fault::Capacity)
    }
}
