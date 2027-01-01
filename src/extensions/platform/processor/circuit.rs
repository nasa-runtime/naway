//! 熔断器的样本、实际发送标记和排他许可由本机宿主保管。

use super::super::{lifecycle::Lease, model, supervision::Fault, trace::Trace, SendGuard};
use crate::config::model::ManagedCircuit;
use anyhow::{ensure, Result};
use http::{request::Parts, StatusCode};
use naway_plugin::circuit::{Outcome, Policy};
use parking_lot::Mutex;
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, VecDeque},
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, OnceLock,
    },
    time::{Duration, Instant},
};

/// 业务作用: 为候选的申请和记录入口准备同一内置策略。
/// 参数说明:
/// - `binding`：候选声明的角色、入口与范围。
/// - `source`：请求启用的发行来源。
/// - `config`：两入口共同使用的有效参数。
/// - `rule`：关联的熔断规则及状态合同。
/// - `domain`：部署方批准的本机容量域。
///
/// 返回: 成功时返回准备的纯计算策略和合同；来源、角色或容量不符时拒绝。
pub(super) fn prepare(
    binding: &model::Binding,
    source: &model::Builtin,
    config: &Value,
    rule: &ManagedCircuit,
    domain: &model::RateDomain,
) -> Result<(super::rate::Binding, Value, &'static [u8], &'static str)> {
    let d = &super::super::BUILTIN_CIRCUIT;
    let entry = if binding.phase == "circuit_acquire" {
        d.acquire
    } else {
        d.record
    };
    ensure!(
        source.id == d.id
            && source.api == d.api
            && binding.entry == entry
            && rule.state.max_state_bytes <= domain.max_state_bytes
            && domain.max_pending < samples(rule.state.max_state_bytes),
        "invalid circuit entry or storage bounds"
    );
    let schema = (d.schema)();
    naway_plugin::schema::check(&schema)?;
    naway_plugin::schema::validate(&schema, config, false)?;
    let policy = (d.prepare)(config)?;
    let capacity = samples(rule.state.max_state_bytes) as u64;
    ensure!(
        policy.window_ms() <= rule.state.idle_ttl_ms
            && config["min_requests"]
                .as_u64()
                .is_some_and(|n| n <= capacity)
            && config["failure_threshold"]
                .as_u64()
                .is_none_or(|n| n <= capacity),
        "circuit sample or retention bounds"
    );
    Ok((
        super::rate::Binding::Circuit(policy),
        schema,
        d.implementation,
        "circuit.samples.v1",
    ))
}

/// 业务作用: 给统计、结算证据和宿主索引预留内存，避免把整份预算用于样本。
/// 参数说明:
/// - `bytes`：策略专用的状态字节数。
///
/// 返回: 扣除元数据后最多能容纳的样本和许可数。
pub(super) fn samples(bytes: usize) -> usize {
    bytes.saturating_sub(256) / 64
}

pub(in crate::extensions::platform) struct Operation {
    pub(in crate::extensions::platform) acquire: usize,
    pub(in crate::extensions::platform) record: usize,
    pub(super) fallback: Option<super::fallback::Operation>,
    pub(super) policy: String,
    pub(super) domain: String,
    pub(super) key: String,
    pub(super) contract: String,
    pub(super) max_samples: usize,
    pub(super) max_pending: usize,
}

#[derive(Default, Debug)]
pub(super) struct Book(Mutex<BTreeMap<String, State>>);

#[derive(Debug)]
struct State {
    epoch: Arc<()>,
    contract: String,
    pending: usize,
    samples: VecDeque<(Instant, bool)>,
    negative: usize,
    mode: Mode,
    unresolved: Vec<Evidence>,
}

#[derive(Debug)]
enum Mode {
    Closed,
    Open(Instant),
    HalfOpen,
}

#[derive(Debug)]
struct Evidence {
    id: u64,
    outcome: Option<Outcome>,
}

impl State {
    /// 业务作用: 回收已经离开统计范围的样本。
    /// 参数说明:
    /// - `now`：本机单调时钟。
    ///
    /// 返回: 同时扣除过期负样本，保持统计与真实窗口一致。
    fn expire(&mut self, now: Instant) {
        while self
            .samples
            .front()
            .is_some_and(|(expiry, _)| *expiry <= now)
        {
            if let Some((_, negative)) = self.samples.pop_front() {
                self.negative -= usize::from(negative);
            }
        }
    }

    /// 业务作用: 判断状态是否还承担原协议的保护或结算责任。
    /// 参数说明: 无。
    /// 返回: 无在途、无未决、无有效样本且正常接流时为真。
    fn empty(&self) -> bool {
        self.pending == 0
            && self.samples.is_empty()
            && self.unresolved.is_empty()
            && matches!(self.mode, Mode::Closed)
    }

    /// 业务作用: 启动新的保护周期，使旧周期结算只能归还自己的持有。
    /// 参数说明:
    /// - `mode`：新周期的初始保护状态。
    ///
    /// 返回: 旧统计清空，旧许可无法改变该周期的健康判定。
    fn transition(&mut self, mode: Mode) {
        self.mode = mode;
        self.epoch = Arc::new(());
        self.samples.clear();
        self.negative = 0;
    }
}

impl Book {
    /// 业务作用: 复核候选是否能承接当前熔断周期。
    /// 参数说明:
    /// - `op`：候选规则的稳定身份与合同。
    ///
    /// 返回: 仍承担保护或结算责任的状态必须使用同一合同。
    pub(super) fn compatible(&self, op: &Operation) -> bool {
        let mut states = self.0.lock();
        let Some(state) = states.get_mut(&op.key) else {
            return true;
        };
        state.expire(Instant::now());
        state.contract == op.contract || state.empty()
    }

    /// 业务作用: 在受管请求发送前占用单个结算槽，冷却后至多授予一次试探。
    /// 参数说明:
    /// - `op`：生效路由的熔断合同。
    /// - `now`：持有发布门时读取的本机时钟。
    ///
    /// 返回: 成功时返回结算身份；仍在保护期或没有安全结算容量时拒绝。
    fn reserve(&self, op: &Operation, now: Instant) -> Result<(Arc<()>, u64), Rejected> {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let mut states = self.0.lock();
        if !states.contains_key(&op.key) {
            if states.len() >= 1024 {
                states.retain(|_, state| {
                    state.expire(now);
                    !state.empty()
                });
            }
            if states.len() >= 1024 {
                return Err(Rejected::Unavailable);
            }
        }
        let state = states.entry(op.key.clone()).or_insert_with(|| State {
            epoch: Arc::new(()),
            contract: op.contract.clone(),
            pending: 0,
            samples: VecDeque::new(),
            negative: 0,
            mode: Mode::Closed,
            unresolved: Vec::new(),
        });
        state.expire(now);
        // 发布预检后仍可能产生旧代许可；再次比较状态合同才允许接流。
        if state.contract != op.contract {
            if !state.empty() {
                return Err(Rejected::Unavailable);
            }
            state.contract.clone_from(&op.contract);
        }
        // 未决事实属于结算故障。它不能取得只授予正常开路的响应替代资格。
        if !state.unresolved.is_empty() {
            return Err(Rejected::Unavailable);
        }
        if matches!(state.mode, Mode::HalfOpen)
            || matches!(state.mode, Mode::Open(until) if now < until)
        {
            return Err(Rejected::Open);
        }
        if state.pending >= op.max_pending || state.pending + state.samples.len() >= op.max_samples
        {
            return Err(Rejected::Unavailable);
        }
        let id = NEXT
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |id| id.checked_add(1))
            .map_err(|_| Rejected::Unavailable)?;
        if matches!(state.mode, Mode::Open(_)) {
            // 在进入半开前认领唯一探测权。其它请求在纯计算前即停止发送。
            state.mode = Mode::HalfOpen;
        }
        state.pending += 1;
        Ok((state.epoch.clone(), id))
    }

    /// 业务作用: 为本机管理员投影保护态与待核对的上游证据。
    /// 参数说明:
    /// - `op`：当前展示的独立策略。
    ///
    /// 返回: 请求无关的阶段、活动数及证据状态，不包含请求标识、头部或实体。
    pub(super) fn describe(&self, op: &Operation) -> Value {
        let states = self.0.lock();
        let state = states.get(&op.key);
        let mode = state.map_or("closed", |state| {
            if !state.unresolved.is_empty() {
                return "unresolved";
            }
            match state.mode {
                Mode::Closed => "closed",
                Mode::Open(_) => "open",
                Mode::HalfOpen => "half_open",
            }
        });
        let unresolved = state
            .into_iter()
            .flat_map(|state| &state.unresolved)
            .map(|item| {
                json!({
                    "permit": item.id,
                    "status": item.outcome.map(|fact| fact.status),
                    "elapsed_ms": item.outcome.map(|fact| fact.elapsed.as_millis().min(u128::from(u64::MAX)) as u64),
                })
            })
            .collect::<Vec<_>>();
        json!({"policy":op.policy,"domain":op.domain,"mode":mode,
            "pending":state.map_or(0, |state| state.pending),"unresolved":unresolved})
    }
}

/// 只携带由协议发送端写入的事实，不能派发或归还许可。
#[derive(Clone, Default)]
pub(crate) struct Receipt(Arc<Delivery>);

#[derive(Default)]
struct Delivery {
    sent: OnceLock<Instant>,
    outcome: OnceLock<Outcome>,
}

impl Receipt {
    /// 业务作用: 在真实发送门内确认本次许可首次移交给就绪协议端。
    /// 参数说明: 无。
    /// 返回: 首次移交为真，重复交付被拒绝。
    pub(crate) fn submit(&self) -> bool {
        self.0.sent.set(Instant::now()).is_ok()
    }

    /// 业务作用: 冻结未经响应插件、缓存或错误页改写的上游状态。
    /// 参数说明:
    /// - `status`：协议发送端收到的响应头状态。
    ///
    /// 返回: 首次事实保留至原请求完成或被取消。
    pub(crate) fn responded(&self, status: StatusCode) {
        if let Some(sent) = self.0.sent.get() {
            let _ = self.0.outcome.set(Outcome {
                status: status.as_u16(),
                elapsed: sent.elapsed(),
            });
        }
    }
}

#[derive(Debug)]
pub(crate) enum Rejected {
    Open,
    Unavailable,
}

pub(crate) struct Permit {
    lease: Arc<Lease>,
    epoch: Arc<()>,
    id: u64,
    receipt: Receipt,
    trace: Trace,
    settled: bool,
}

impl Permit {
    /// 业务作用: 结算普通回源的最终事实，并将已提交结果交给后续受限响应阶段。
    ///
    /// 参数说明: 无。
    ///
    /// 返回: 当前保护周期成功写入的实际事实。取消、未知或失权时没有可供降级的样本。
    pub(crate) fn finish(mut self) -> Option<Outcome> {
        self.settle_once()
    }

    /// 业务作用: 让正常结算和取消归还共用一次宿主操作。
    ///
    /// 参数说明: 无。
    ///
    /// 返回: 本周期已成功结算的真实结果。失权或提交后未知时保留证据并阻断新准入。
    fn settle_once(&mut self) -> Option<Outcome> {
        if std::mem::replace(&mut self.settled, true) {
            return None;
        }
        let op = self.lease.plan.circuit.as_ref()?;
        let step = &self.lease.plan.steps[op.record];
        let authorized = self.lease.validate_circuit_record(op.record);
        let mut states = self.lease.book.circuits.0.lock();
        let state = states.get_mut(&op.key)?;
        state.pending -= 1;
        let current = Arc::ptr_eq(&self.epoch, &state.epoch);
        let span = self.trace.span("binding", Some(op.record), None);
        span.dispatched();
        step.metrics.calls.fetch_add(1, Ordering::Relaxed);
        let now = Instant::now();
        if self.receipt.0.sent.get().is_none() {
            // 从未达到发送门的请求没有上游样本，只释放排他权供下次试探。
            if current && matches!(state.mode, Mode::HalfOpen) {
                state.mode = Mode::Open(now);
            }
            span.finish("cancelled");
            return None;
        }
        let outcome = self.receipt.0.outcome.get().copied();
        if authorized
            .as_ref()
            .ok()
            .and(outcome)
            .and_then(|outcome| {
                if !current {
                    // 旧周期的确定结果只归还自己的许可，不改变当前探测或统计。
                    return Some(());
                }
                let Some(super::rate::Binding::Circuit(policy)) = &step.binding.rate else {
                    return None;
                };
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    settle(state, policy.as_ref(), outcome, now);
                }))
                .ok()
            })
            .is_none()
        {
            // 已移交但失权、计算失败或结果未知时，保留事实并封闭本策略。
            state.unresolved.push(Evidence {
                id: self.id,
                outcome,
            });
            step.metrics.errors.fetch_add(1, Ordering::Relaxed);
            step.metrics.faults.record(Fault::Unavailable);
            span.finish("unavailable");
            return None;
        }
        step.metrics.continued.fetch_add(1, Ordering::Relaxed);
        span.finish("continued");
        outcome.filter(|_| current)
    }
}

impl Drop for Permit {
    /// 业务作用: 通常交付提前退出时仍核对并归还原许可，防止遗留独占探测。
    ///
    /// 参数说明: 无。
    ///
    /// 返回: 未处理的许可进入统一结算，已处理的许可不会重复占用或释放状态。
    fn drop(&mut self) {
        self.settle_once();
    }
}

/// 业务作用: 在同一保护周期内提交确定的最终上游样本。
/// 参数说明:
/// - `state`：持有原许可的状态记录。
/// - `policy`：原结算绑定准备好的纯计算算法。
/// - `outcome`：实际发送产生的最终头部事实。
/// - `now`：结算时的本机单调时间。
///
/// 返回: 更新滚动窗口或原子迁移保护态，无法确定的事实由调用者保留待核对。
fn settle(state: &mut State, policy: &dyn Policy, outcome: Outcome, now: Instant) {
    let reopen = || Mode::Open(now + Duration::from_millis(policy.cooldown_ms()));
    if matches!(state.mode, Mode::HalfOpen) {
        // 只有同代排他探测确认为健康时才清空窗口并恢复业务接流。
        let mode = if policy.probe_succeeded(outcome) {
            Mode::Closed
        } else {
            reopen()
        };
        state.transition(mode);
    } else if matches!(state.mode, Mode::Closed) {
        state.expire(now);
        let negative = policy.negative(outcome);
        let total_negative = state.negative + usize::from(negative);
        if policy.trip(state.samples.len() + 1, total_negative) {
            // 进入冷却时原子切换周期，防止并行旧请求覆盖当前保护。
            state.transition(reopen());
        } else {
            let expiry = now + Duration::from_millis(policy.window_ms());
            state.samples.push_back((expiry, negative));
            state.negative = total_negative;
        }
    }
}

/// 业务作用: 将本机熔断许可与原请求的实时授权和真实发送收据绑定。
/// 参数说明:
/// - `lease`：同代路由租约。
/// - `used`：包括既有请求侧许可在内的掩码。
/// - `parts`：携带当前请求的可信时间约束及跟踪信息。
/// - `deadline`：网关允许本请求继续取得资源的最后时刻。
///
/// 返回: 成功时返回原请求独占的守卫；明确开路或授权、容量故障时停止回源。
pub(in crate::extensions::platform) fn acquire(
    lease: &Arc<Lease>,
    used: &mut [bool],
    parts: &mut Parts,
    deadline: Instant,
) -> Result<Option<Permit>, Rejected> {
    let Some(op) = &lease.plan.circuit else {
        return Ok(None);
    };
    used[op.acquire] = true;
    used[op.record] = true;
    let trace = parts.extensions.get::<Trace>().cloned().unwrap_or_default();
    let step = &lease.plan.steps[op.acquire];
    let span = trace.span("binding", Some(op.acquire), None);
    span.dispatched();
    step.metrics.calls.fetch_add(1, Ordering::Relaxed);
    let reserved = (|| {
        // 签发和撤权使用同一个同步门。后续真正发送还必须兑现同一对许可。
        let _gate = lease
            .validate_submission(used)
            .map_err(|_| Rejected::Unavailable)?;
        let now = Instant::now();
        if deadline <= now
            || parts
                .extensions
                .get::<SendGuard>()
                .is_some_and(|p| p.expires <= now)
        {
            return Err(Rejected::Unavailable);
        }
        lease.book.circuits.reserve(op, now)
    })();
    let (epoch, id) = match reserved {
        Ok(reservation) => {
            step.metrics.continued.fetch_add(1, Ordering::Relaxed);
            span.finish("continued");
            reservation
        }
        Err(Rejected::Open) => {
            step.metrics.denied.fetch_add(1, Ordering::Relaxed);
            span.finish("denied");
            return Err(Rejected::Open);
        }
        Err(status) => {
            step.metrics.errors.fetch_add(1, Ordering::Relaxed);
            step.metrics.faults.record(Fault::Unavailable);
            span.finish("unavailable");
            return Err(status);
        }
    };
    let receipt = Receipt::default();
    parts.extensions.insert(receipt.clone());
    Ok(Some(Permit {
        lease: lease.clone(),
        epoch,
        id,
        receipt,
        trace,
        settled: false,
    }))
}
