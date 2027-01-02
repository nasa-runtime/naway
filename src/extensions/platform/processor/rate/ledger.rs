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
pub(super) const MAX_BUCKETS: usize = 4096;
const MAX_RECEIPTS: usize = 4 * 1024 * 1024;

#[derive(Default, Debug)]
pub(in crate::extensions::platform::processor) struct Ledger {
    inner: Mutex<Accounts>,
}
#[derive(Default, Debug)]
struct Accounts {
    policies: BTreeMap<String, Policy>,
    buckets: usize,
    sequence: u64,
    receipts: usize,
}
#[derive(Default, Debug)]
struct Policy {
    contract: String,
    buckets: BTreeMap<Option<String>, Bucket>,
    pending: usize,
    receipts: usize,
}
#[derive(Default, Debug)]
struct Bucket {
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
    dimension: Option<String>,
    id: u64,
}
pub(super) struct Snapshot {
    pub(super) version: u64,
    pub(super) captured: Instant,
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
    /// 业务作用：区分仍占用状态额度的主体和只保留历史回执的主体。
    /// 参数说明:
    /// - `now`：账本的当前单调时刻。
    ///
    /// 返回：仍有计算中操作或有效算法状态时为真。
    fn active(&self, now: Instant) -> bool {
        self.pending != 0 || self.state.as_ref().is_some_and(|(until, _)| *until > now)
    }

    /// 业务作用：辨别能否安全回收当前维度，防止用容量压力驱逐仍在记账的主体。
    /// 参数说明:
    /// - `now`：账本的当前单调时刻。
    ///
    /// 返回：仍有在途、有效状态或未过期回执时为真。
    fn occupied(&self, now: Instant) -> bool {
        self.active(now) || self.expiry.last().is_some_and(|(until, _)| *until > now)
    }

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
impl Policy {
    /// 业务作用：在同一规则中按实际状态占用计数，历史回执继续使用自己的额度。
    /// 参数说明:
    /// - `now`：检查所有维度时使用的同一单调时刻。
    ///
    /// 返回：仍保存有效状态或保有在途操作的维度数。
    fn active_keys(&self, now: Instant) -> usize {
        self.buckets
            .values()
            .filter(|bucket| bucket.active(now))
            .count()
    }

    /// 业务作用：在同一策略中清理已证明空闲的维度，同步调整回执和桶的占用。
    /// 参数说明:
    /// - `now`：同一轮回收使用的账本时间。
    ///
    /// 返回：收回的维度数和回执数，供节点总量同步更新。
    fn reclaim(&mut self, now: Instant) -> (usize, usize) {
        let previous_buckets = self.buckets.len();
        let previous_receipts = self.receipts;
        self.buckets.retain(|_, bucket| {
            self.receipts -= bucket.reclaim(now);
            bucket.occupied(now)
        });
        (
            previous_buckets - self.buckets.len(),
            previous_receipts - self.receipts,
        )
    }

    /// 业务作用：校验整组已有状态能否交给候选计量合同，防止多维切换时默默重开桶。
    /// 参数说明:
    /// - `op`：需要承接该策略的候选操作。
    /// - `now`：当前统一的账本采样时刻。
    ///
    /// 返回：活跃维度仍在容量内且合同能够承接时为真。
    fn compatible(&self, op: &Operation, now: Instant) -> bool {
        (self.buckets.len() <= op.rule.state.max_active_keys
            || self.active_keys(now) <= op.rule.state.max_active_keys)
            && (self.contract == op.contract
                || (self.pending == 0
                    && self.buckets.values().all(|bucket| {
                        bucket.state.as_ref().is_none_or(|(until, _)| *until <= now)
                    })))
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
        self.policies.retain(|_, policy| {
            let (buckets, receipts) = policy.reclaim(now);
            self.buckets -= buckets;
            self.receipts -= receipts;
            !policy.buckets.is_empty()
        });
    }

    /// 业务作用：优先回收本策略的已失效记录，避免检查新主体时扫描无关工作区。
    /// 参数说明:
    /// - `key`：宿主冻结的计量策略键。
    /// - `now`：当前账本采样时刻。
    ///
    /// 返回：同步更新本策略及节点占用。策略尚未使用时没有副作用。
    fn reclaim_policy(&mut self, key: &str, now: Instant) {
        if let Some(policy) = self.policies.get_mut(key) {
            let (buckets, receipts) = policy.reclaim(now);
            self.buckets -= buckets;
            self.receipts -= receipts;
        }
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
        accounts
            .policies
            .get(&op.key)
            .is_none_or(|policy| policy.compatible(op, Instant::now()))
    }

    /// 业务作用: 预留原操作的在途位，并按合同选择或建立唯一计量桶。
    ///
    /// 参数说明:
    /// - `op`：已复核授权及计量域的本次操作。
    /// - `dimension`：仅由可信主体导出的维度指纹，路由计量不需要主体维度。
    /// - `id`：宿主在本进程内分配的不可复用操作号。
    ///
    /// 返回: 返回持有预留的操作句柄。活跃状态不兼容或容量不足时拒绝。
    pub(super) fn begin<'a>(
        &'a self,
        op: &'a Operation,
        dimension: Option<String>,
        id: u64,
    ) -> Result<Pending<'a>, Fault> {
        let mut accounts = self.inner.lock();
        let now = Instant::now();
        if accounts.buckets >= MAX_BUCKETS
            && accounts
                .policies
                .get(&op.key)
                .is_none_or(|policy| !policy.buckets.contains_key(&dimension))
        {
            accounts.reclaim_all(now);
        }
        if accounts.policies.get(&op.key).is_some_and(|policy| {
            policy.contract != op.contract
                || (policy.buckets.len() >= op.rule.state.max_active_keys
                    && !policy.buckets.contains_key(&dimension))
        }) {
            accounts.reclaim_policy(&op.key, now);
        }
        let Accounts {
            policies,
            buckets,
            ..
        } = &mut *accounts;
        if *buckets >= MAX_BUCKETS
            && policies
                .get(&op.key)
                .is_none_or(|policy| !policy.buckets.contains_key(&dimension))
        {
            return Err(Fault::Capacity);
        }
        let policy = policies.entry(op.key.clone()).or_default();
        // 重新核对已有状态及在途额度，避免候选检查后晚到的旧请求改变维度交接前提。
        if !policy.compatible(op, now) {
            return Err(Fault::Unavailable);
        }
        if policy.pending >= op.domain.max_pending {
            return Err(Fault::Capacity);
        }
        let active = policy
            .buckets
            .get(&dimension)
            .is_some_and(|b| b.active(now));
        // 只有即将新增的活跃维度需要再占一个状态位置。已有回执仍保留到原有效期。
        if !active
            && policy.buckets.len() >= op.rule.state.max_active_keys
            && policy.active_keys(now) >= op.rule.state.max_active_keys
        {
            return Err(Fault::Capacity);
        }
        if !policy.buckets.contains_key(&dimension) {
            *buckets += 1;
        }
        policy.buckets.entry(dimension.clone()).or_default().pending += 1;
        if policy.contract != op.contract {
            policy.contract.clone_from(&op.contract);
        }
        policy.pending += 1;
        Ok(Pending {
            ledger: self,
            op,
            dimension,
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
        let policy = accounts
            .policies
            .get_mut(&self.op.key)
            .ok_or(Fault::Unavailable)?;
        let b = policy
            .buckets
            .get_mut(&self.dimension)
            .ok_or(Fault::Unavailable)?;
        let captured = Instant::now();
        let expired = b.reclaim(captured);
        let snapshot = Snapshot {
            version: b.version,
            captured,
            now_ms: millis(captured),
            value: b.state.as_ref().map(|(_, v)| v.clone()),
        };
        policy.receipts -= expired;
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
        let now = Instant::now();
        if accounts.receipts >= MAX_RECEIPTS {
            accounts.reclaim_all(now);
        } else if accounts
            .policies
            .get(&op.key)
            .is_some_and(|policy| policy.receipts >= op.domain.max_receipts)
        {
            // 同一策略的旧回执共同占用域容量，清理后才可拒绝仍未获得容量的新提案。
            accounts.reclaim_policy(&op.key, now);
        }
        let Accounts {
            policies,
            sequence,
            receipts,
            ..
        } = &mut *accounts;
        let policy = policies.get_mut(&op.key).ok_or(Fault::Unavailable)?;
        let b = policy
            .buckets
            .get_mut(&self.dimension)
            .ok_or(Fault::Unavailable)?;
        let expired = b.reclaim(now);
        *receipts -= expired;
        policy.receipts -= expired;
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
        if policy.receipts >= op.domain.max_receipts || *receipts >= MAX_RECEIPTS {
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
        policy.receipts += 1;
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
        if let Some(policy) = self.ledger.inner.lock().policies.get_mut(&self.op.key) {
            if let Some(bucket) = policy.buckets.get_mut(&self.dimension) {
                bucket.pending -= 1;
                policy.pending -= 1;
            }
        }
    }
}
