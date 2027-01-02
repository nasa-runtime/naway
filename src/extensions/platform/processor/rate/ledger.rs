//! 进程内权威。重载承接同一账本，计算期间不持锁，提交只接受同一版本的快照。
use super::Operation;
use crate::extensions::platform::supervision::Fault;
use naway_plugin::rate::{Proposal, Verdict};
use parking_lot::Mutex;
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
    time::{Duration, Instant},
};

// 预留回执、容器扩容和索引空间。账本不保留配置、原始请求或已消耗的状态内容。
pub(super) const RECEIPT_BYTES: usize = 128;
const MAX_BUCKETS: usize = 4096;
const MAX_RECEIPTS: usize = 4 * 1024 * 1024;

#[derive(Default, Debug)]
pub(in crate::extensions::platform::processor) struct Ledger {
    inner: Mutex<Accounts>,
}
#[derive(Default, Debug)]
struct Accounts {
    buckets: BTreeMap<String, Bucket>,
    sequence: u64,
    receipts: usize,
}
#[derive(Default, Debug)]
struct Bucket {
    contract: String,
    version: u64,
    state: Option<(Instant, Arc<[u8]>)>,
    pending: usize,
    receipts: BTreeMap<u64, Decision>,
    expiry: BTreeSet<(Instant, u64)>,
}
#[derive(Clone, Copy, Debug)]
pub(super) enum Decision {
    Allow,
    Limited(Option<Instant>),
}

pub(super) struct Pending<'a> {
    ledger: &'a Ledger,
    op: &'a Operation,
    id: u64,
}
pub(super) struct Snapshot {
    version: u64,
    captured: Instant,
    pub(super) now_ms: u64,
    pub(super) value: Option<Arc<[u8]>>,
}
/// 业务作用: 从进程单调时间生成算法可比较的采样值。
///
/// 参数说明:
/// - `t`：账本采样使用的单调时刻。
///
/// 返回: 返回相对本进程起点的毫秒数。
fn millis(t: Instant) -> u64 {
    static START: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
    t.saturating_duration_since(*START.get_or_init(|| t))
        .as_millis() as u64
}
impl Bucket {
    /// 业务作用: 回收已越过各自期限的状态和回执。
    ///
    /// 参数说明:
    /// - `now`：权威使用的单调时刻。
    ///
    /// 返回: 返回实际回收的回执数量，用于同步扣除全局占用。
    fn reclaim(&mut self, now: Instant) -> usize {
        let before = self.receipts.len();
        // 热更新可缩短新回执的有效期，所以按实际截止回收，避免旧回执占住后续已到期的槽位。
        while let Some(&(expires, id)) = self.expiry.first() {
            if expires > now {
                break;
            }
            self.expiry.pop_first();
            self.receipts.remove(&id);
        }
        if self
            .state
            .as_ref()
            .is_some_and(|(expiry, _)| *expiry <= now)
        {
            self.state = None;
        }
        before - self.receipts.len()
    }
}
impl Accounts {
    /// 业务作用: 在增加账本占用前按各自期限回收已失效记录。
    ///
    /// 参数说明:
    /// - `now`：统一用于本轮检查的单调时刻。
    ///
    /// 返回: 同步更新总占用，仍有状态、回执或在途操作的桶继续保留。
    fn reclaim_all(&mut self, now: Instant) {
        self.buckets.retain(|_, b| {
            self.receipts -= b.reclaim(now);
            b.pending != 0 || b.state.is_some() || !b.receipts.is_empty()
        });
    }
}
impl Ledger {
    // 预检只读旧代。发布期间仍可能出现新的操作，begin 也要在同一把锁下再检查。
    /// 业务作用: 在准备候选时只读比较新合同与已存在的状态。
    ///
    /// 参数说明:
    /// - `op`：候选要承接的速率操作。
    ///
    /// 返回: 合同兼容或没有活跃状态和在途受理时返回真。
    pub(in crate::extensions::platform::processor) fn compatible(&self, op: &Operation) -> bool {
        let accounts = self.inner.lock();
        accounts.buckets.get(&op.key).is_none_or(|b| {
            b.contract == op.contract
                || (b.pending == 0
                    && b.state
                        .as_ref()
                        .is_none_or(|(until, _)| *until <= Instant::now()))
        })
    }

    /// 业务作用: 预留原操作的在途位，并按合同选择或建立唯一计量桶。
    ///
    /// 参数说明:
    /// - `op`：已复核授权及计量域的本次操作。
    /// - `id`：宿主在本进程内分配的不可复用操作号。
    ///
    /// 返回: 返回持有预留的操作句柄。活跃状态不兼容或容量不足时拒绝。
    pub(super) fn begin<'a>(&'a self, op: &'a Operation, id: u64) -> Result<Pending<'a>, Fault> {
        let mut accounts = self.inner.lock();
        let now = Instant::now();
        if !accounts.buckets.contains_key(&op.key) {
            accounts.reclaim_all(now);
            if accounts.buckets.len() >= MAX_BUCKETS {
                return Err(Fault::Capacity);
            }
        }
        let b = accounts.buckets.entry(op.key.clone()).or_default();
        let expired = b.reclaim(now);
        if b.contract != op.contract {
            if b.pending != 0 || b.state.is_some() {
                accounts.receipts -= expired;
                return Err(Fault::Unavailable);
            }
            b.contract = op.contract.clone();
        }
        if b.pending >= op.domain.max_pending {
            accounts.receipts -= expired;
            return Err(Fault::Capacity);
        }
        b.pending += 1;
        accounts.receipts -= expired;
        Ok(Pending {
            ledger: self,
            op,
            id,
        })
    }
}
impl Pending<'_> {
    /// 业务作用: 在持锁时固定回执所在桶的版本、权威时间和可见状态。
    ///
    /// 参数说明: 无。
    ///
    /// 返回: 返回供本次纯计算使用的状态副本。无法定位预留桶时终止操作。
    pub(super) fn snapshot(&self) -> Result<Snapshot, Fault> {
        let mut accounts = self.ledger.inner.lock();
        let b = accounts
            .buckets
            .get_mut(&self.op.key)
            .ok_or(Fault::Unavailable)?;
        let captured = Instant::now();
        let expired = b.reclaim(captured);
        let snapshot = Snapshot {
            version: b.version,
            captured,
            now_ms: millis(captured),
            value: b.state.as_ref().map(|(_, v)| v.clone()),
        };
        accounts.receipts -= expired;
        Ok(snapshot)
    }

    /// 业务作用: 在有效租约和原子账本边界内一并保存状态与裁决回执。
    ///
    /// 参数说明:
    /// - `snap`：本次计算所基于的原始版本和采样时间。
    /// - `p`：经过关联检查的状态与裁决提案。
    /// - `deadline`：本次操作不可延长的受理截止。
    ///
    /// 返回: 成功或去重时返回裁决。仅在原操作尚可受理且已确认提案不会写入时返回空。
    pub(super) fn commit(
        &self,
        snap: &Snapshot,
        p: Proposal,
        deadline: Instant,
    ) -> Result<Option<Decision>, Fault> {
        let op = self.op;
        if p.state.is_empty()
            || p.state.len() > op.rule.state.max_state_bytes
            || matches!(p.verdict,Verdict::Limited{retry_ms:Some(ms)} if ms==0 || ms>op.domain.max_retry_ms)
            || p.valid_before_ms.is_some_and(|end| end <= snap.now_ms)
        {
            return Err(Fault::InvalidReply);
        }
        let mut accounts = self.ledger.inner.lock();
        if accounts.receipts >= MAX_RECEIPTS {
            accounts.reclaim_all(Instant::now());
        }
        let now = Instant::now();
        let Accounts {
            buckets,
            sequence,
            receipts,
        } = &mut *accounts;
        let b = buckets.get_mut(&op.key).ok_or(Fault::Unavailable)?;
        *receipts -= b.reclaim(now);
        let now = Instant::now();
        // 原操作的受理期限到达后，已有回执也不能恢复本次请求的交付资格。
        if now >= deadline {
            return Err(Fault::Timeout);
        }
        if let Some(verdict) = b.receipts.get(&self.id) {
            return Ok(Some(*verdict));
        }
        // 在同一账本锁内确认提案未提交。时间或版本失效只允许由原操作重新读取并计算。
        if b.version != snap.version
            || b.state.is_some() != snap.value.is_some()
            || now.duration_since(snap.captured)
                >= Duration::from_millis(op.domain.max_snapshot_age_ms)
            || p.valid_before_ms.is_some_and(|end| millis(now) >= end)
        {
            return Ok(None);
        }
        if b.receipts.len() >= op.domain.max_receipts || *receipts >= MAX_RECEIPTS {
            return Err(Fault::Capacity);
        }
        // 回执固定采样时刻起算的重试期限，查询或投递都不能延长它。
        let decision = match p.verdict {
            Verdict::Allow => Decision::Allow,
            Verdict::Limited {
                retry_ms,
            } => Decision::Limited(
                retry_ms
                    .map(|ms| {
                        snap.captured
                            .checked_add(Duration::from_millis(ms.into()))
                            .ok_or(Fault::InvalidReply)
                    })
                    .transpose()?,
            ),
        };
        *sequence = sequence.checked_add(1).ok_or(Fault::Capacity)?;
        b.version = *sequence;
        b.state = Some((
            now + Duration::from_millis(op.rule.state.idle_ttl_ms),
            p.state.into(),
        ));
        b.receipts.insert(self.id, decision);
        b.expiry.insert((
            now + Duration::from_millis(op.domain.receipt_ttl_ms),
            self.id,
        ));
        *receipts += 1;
        Ok(Some(decision))
    }
}
impl Drop for Pending<'_> {
    /// 业务作用: 在正常结束、取消或超时时归还本次操作的在途预留。
    ///
    /// 参数说明: 无。
    ///
    /// 返回: 只减少该桶的占用，已提交状态和回执保留到各自期限。
    fn drop(&mut self) {
        if let Some(b) = self.ledger.inner.lock().buckets.get_mut(&self.op.key) {
            b.pending -= 1;
        }
    }
}
