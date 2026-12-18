//! 运行态责任与原代际共用唯一head，独立fence在释放后仍保留。

use super::*;
use crate::control::journal::runtime::{Fence, Record};
use crate::control::runtime_actions::report::Stage;
use std::sync::Arc;

impl Snapshot {
    /// 业务作用：读取同一提交中的完整运行态责任，不从网络结果或未提交状态槽恢复执行权。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：唯一head选择的原责任；空不证明旧代际从未执行。
    pub(in crate::control::journal) fn runtime(&self) -> Option<&Arc<Record>> {
        self.state.runtime.as_ref()
    }

    /// 业务作用：向运行态受理提供独立持久域的最高水位，不能与配置或材料计数交叉比较。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：同一head承认的水位，首次受理之前为空。
    pub(in crate::control::journal) fn runtime_fence(&self) -> Option<&Fence> {
        self.state.runtime_fence.as_ref()
    }

    /// 业务作用：在配置、材料和离线维护写入之前保护未知运行态责任，不能借其它动作清除原回执。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：没有运行态保留记录时成功；准备、未知和待确认终态均拒绝。
    pub(in crate::control::journal) fn require_no_runtime(&self) -> Result<()> {
        ensure!(
            self.runtime().is_none(),
            "node journal retains runtime authority"
        );
        Ok(())
    }
}

/// 业务作用：以原子head提交首次受理或同一意图的单向推进，未知记录不能被更新的fence覆盖。
///
/// 参数说明：
/// - `root`：唯一owner持有的固定目录能力。
/// - `identity`：永久节点与集群绑定。
/// - `current`：owner当前完整承认的提交。
/// - `next`：已经由真实工作裁定的原运行态事实。
///
/// 返回：正文槽和head均同步后的新提交；其它写者、错执行域、旧水位或状态倒退均拒绝。
pub(in crate::control::journal) fn transition(
    root: &Root,
    identity: &Identity,
    current: &Snapshot,
    next: Record,
) -> Result<Snapshot> {
    ensure!(
        current.local().is_none() && current.action().is_none() && current.material().is_none(),
        "runtime journal cannot overlap a file owner"
    );
    next.validate(identity, current.admission_epoch(), Some(&next.fence))?;
    if let Some(previous) = current.runtime() {
        previous.require_successor(&next)?;
    } else {
        // 释放只清责任而不清最高水位；另一共享存储域及迟到旧owner不能在空槽重获资格。
        ensure!(
            current.runtime_fence().is_none_or(|highest| {
                highest.execution_store == next.fence.execution_store
                    && highest.value < next.fence.value
            }) && matches!(next.report.stage, Stage::Prepared | Stage::Rejected),
            "runtime journal cannot admit this fence or stage"
        );
    }
    let mut state = current.state.clone();
    state.revision = state
        .revision
        .checked_add(1)
        .context("node journal revision exhausted")?;
    state.runtime_fence = Some(next.fence.clone());
    state.runtime = Some(Arc::new(next));
    commit_reserving(root, identity, current, state, 4096)
}

/// 业务作用：在共享决定明确后先关闭原代际，再回收精确运行态责任，迟到执行不得复活。
///
/// 参数说明：
/// - `root`：唯一owner持有的固定目录。
/// - `identity`：原永久节点绑定。
/// - `current`：完整承认的当前head。
/// - `intent`：共享持久决定和当前签名绑定的完整原意图。
/// - `fence`：本次有界租约确认的独立域水位。
/// - `expired`：调用方已证明原绝对期限届满，允许关闭尚未进入副作用的准备或空槽。
///
/// 返回：原代际持久关闭并保留最高水位的新提交；Entered、异意图或证据不足一律保护不释放。
pub(in crate::control::journal) fn release(
    root: &Root,
    identity: &Identity,
    current: &Snapshot,
    intent: &crate::control::runtime_actions::command::Intent,
    fence: Fence,
    expired: bool,
) -> Result<Snapshot> {
    fence.validate()?;
    intent.validate()?;
    ensure!(
        current.local().is_none()
            && current.action().is_none()
            && current.material().is_none()
            && intent.target.node_id == identity.node_id
            && intent.target.baseline.cluster_id == identity.cluster_id
            && intent.target.baseline.store_id == identity.store_id
            && intent.target.baseline.node_admission_epoch == current.admission_epoch().to_string()
            && intent.execution_store == fence.execution_store
            && current.runtime_fence().is_none_or(|highest| {
                highest.execution_store == fence.execution_store && highest.value <= fence.value
            }),
        "runtime journal release binding differs"
    );
    if let Some(retained) = current.runtime() {
        ensure!(
            retained.intent.as_ref() == intent
                && (matches!(retained.report.stage, Stage::Completed | Stage::Rejected)
                    || (expired && retained.report.stage == Stage::Prepared)),
            "runtime journal unknown effect cannot be released"
        );
    } else {
        ensure!(
            expired
                && current
                    .runtime_fence()
                    .is_none_or(|highest| highest.value < fence.value),
            "runtime journal unseen epoch needs expiration and a newer fence"
        );
    }
    let mut state = current.state.clone();
    state.revision = state
        .revision
        .checked_add(1)
        .context("node journal revision exhausted")?;
    state.admission_epoch = state
        .admission_epoch
        .checked_add(1)
        .context("node journal admission epoch exhausted")?;
    state.closed_epoch = current.admission_epoch();
    state.runtime_fence = Some(fence);
    state.runtime = None;
    commit(root, identity, current, state)
}
