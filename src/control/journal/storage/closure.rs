//! 独立处置收据和代际推进共用唯一 head。原工作流未知结果不能转换成普通终态。

use super::{commit, Identity, Root, Snapshot};
use crate::control::actions::{recovery::Evidence, release::Release};
use anyhow::{ensure, Context, Result};

impl Snapshot {
    /// 业务作用：只读返回最近一次封闭的原始收据，下一代际的普通动作不覆盖该事实。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：存在封闭历史时给出已通过 head 校验的原证据，是否属于本次意图由调用方验证。
    pub(in crate::control::journal) fn closure(&self) -> Option<&Evidence> {
        self.state.plugin_closure.as_deref()
    }
}

/// 业务作用：以同一次持久发布退役原动作及反向决定并记录其最后可证效果，拒绝迟到的旧写入。
///
/// 参数说明:
/// - `root`：唯一持有的节点目录。
/// - `identity`：固定节点、集群及存储身份。
/// - `current`：已与磁盘 head 比较的当前代际。
/// - `release`：仅针对本意图的双人审批与新租约。
/// - `evidence`：在文件事务内重新取得并签定关闭事实的本机证据。
///
/// 返回：新 head 完成持久同步后返回。失败时调用方不得释放共享占位或清除正文。
pub(in crate::control::journal) fn commit_recovery(
    root: &Root,
    identity: &Identity,
    current: &Snapshot,
    release: &Release,
    evidence: Evidence,
) -> Result<Snapshot> {
    if current.restoration().is_none() {
        current.require_no_material()?;
    }
    let intent = &release.intent;
    let fence = release.delivery.fence;
    let request = release.recovery().context("missing plugin recovery")?;
    evidence.require_receipt(intent, request, fence)?;
    // 反向决定只允许比原复核多出一次已证明的持久转换，其余变化必须回到复核。
    let decided = current.restoration().is_some_and(|pending| {
        let mut approved = evidence.clone();
        approved.closed = None;
        pending.request == *request && pending.evidence == approved
    });
    ensure!(
        current.local().is_none()
            && (current.revision() == evidence.journal_revision || decided)
            && current.admission_epoch().to_string() == intent.baseline.node_admission_epoch
            && current
                .action()
                .is_none_or(|record| &record.intent == intent)
            && fence > current.highest_fence()
            && evidence
                .closed
                .as_ref()
                .is_some_and(|closed| closed.fence == fence),
        "plugin closure lost target authority"
    );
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
    state.action = None;
    state.plugin_restore = None;
    state.highest_fence = fence;
    state.plugin_closure = Some(Box::new(evidence));
    commit(root, identity, current, state)
}
