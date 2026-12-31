//! 独立补偿保留原工作流记录。只有存储头中已决定的反向计划可以在启动前补齐文件。

use super::{commit, Identity, Root, Snapshot};
use crate::control::{
    actions::{
        recovery::{Baseline, Disposition, Evidence, Request},
        release::Release,
    },
    journal::{
        actions::model::{Record, Stage},
        local::{Direction, Plan},
    },
};
use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::control::journal) struct Pending {
    pub request: Request,
    pub evidence: Evidence,
}

impl Pending {
    /// 业务作用：从原操作的反向材料导出唯一文件方向，禁止再按原正向决定恢复文件。
    ///
    /// 参数说明:
    /// - `action`：未被补偿重写的原工作流证据。
    ///
    /// 返回：指向原持久正文的反向计划，缺少原方向或覆盖权时禁止继续。
    pub(in crate::control::journal) fn plan(&self, action: &Record) -> Result<Plan> {
        let mut plan = action.files.clone().context("original files missing")?;
        ensure!(
            matches!(action.stage, Stage::Forward | Stage::Applied)
                && plan.direction == Direction::Forward
                && action.publication.as_ref().is_none_or(|value| value.owned),
            "plugin compensation lost original direction"
        );
        plan.direction = Direction::Backward;
        plan.validate()?;
        Ok(plan)
    }

    /// 业务作用：读取正式决定批准的原基线，启动与投递确认均不能从磁盘临时补造许可。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：已绑定当前撤权水位的反向执行修订，缺失时停止恢复。
    pub(in crate::control::journal) fn baseline(&self) -> Result<&Baseline> {
        self.evidence
            .baseline
            .as_ref()
            .context("plugin compensation baseline missing")
    }

    /// 业务作用：核实补偿仍绑定唯一原动作与新租约，旧工作流的原收据全程只读。
    ///
    /// 参数说明:
    /// - `action`：已核实身份、原代际和执行效果的动作。
    /// - `fence`：持久存储头当前的最高投递水位。
    /// - `revision`：本次不可逆文件方向的存储修订。
    ///
    /// 返回：原证据、复核承诺、文件方向、依赖和顺序完全吻合时通过，审批到期不撤销持久文件决定。
    pub(super) fn validate(&self, action: &Record, fence: u64, revision: u64) -> Result<()> {
        let proof = &self.evidence;
        let approval = self
            .request
            .close
            .as_ref()
            .context("plugin compensation approval missing")?;
        approval.validate(&self.request.principal)?;
        proof.require_disposition(Disposition::Restore)?;
        let baseline = self.baseline()?;
        let record = Sha256::digest(serde_json::to_vec(&Some(action))?);
        ensure!(
            action.fence < fence
                && proof.journal_revision.checked_add(1) == Some(revision)
                && proof.closed.is_none()
                && proof.record_sha256 == format!("{record:x}")
                && proof.digest(&action.intent)? == approval.evidence_sha256
                && approval.disposition == Disposition::Restore
                && baseline.dependencies == action.baseline_dependencies_sha256
                && self.request.origin == Some(baseline.origin),
            "plugin compensation identity differs"
        );
        self.plan(action)?;
        Ok(())
    }
}

impl Snapshot {
    /// 业务作用：判定当前动作的文件权是否已经转移到双人补偿。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：存在决定时调用方只能走反向恢复，禁止普通工作流推进或释放。
    pub(in crate::control::journal) fn restoration(&self) -> Option<&Pending> {
        self.state.plugin_restore.as_deref()
    }
}

/// 业务作用：在替换任何文件前持久发布反向决定和更高水位，防止并发旧动作重新选择正向。
///
/// 参数说明:
/// - `root`：节点独占的存储目录。
/// - `identity`：固定的节点、集群与存储身份。
/// - `current`：已按原材料及覆盖权核实的存储头。
/// - `release`：受当前双方授权和新投递租约约束的原目标。
/// - `pending`：与本次签名完全相符的复核及本地证据。
///
/// 返回：新方向和租约都持久后才交付新存储头。失败保留原目标，不发布业务或签发结果。
pub(in crate::control::journal) fn decide(
    root: &Root,
    identity: &Identity,
    current: &Snapshot,
    release: &Release,
    pending: Pending,
) -> Result<Snapshot> {
    let action = current.action().context("original action unavailable")?;
    ensure!(
        action.intent == release.intent
            && release.recovery() == Some(&pending.request)
            && current.revision() == pending.evidence.journal_revision
            && current.local().is_none()
            && release.delivery.fence > current.highest_fence(),
        "plugin compensation authority changed"
    );
    let mut state = current.state.clone();
    state.revision = state
        .revision
        .checked_add(1)
        .context("node journal revision exhausted")?;
    state.highest_fence = release.delivery.fence;
    pending.validate(action, state.highest_fence, state.revision)?;
    state.plugin_restore = Some(Box::new(pending));
    commit(root, identity, current, state)
}
