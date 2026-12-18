//! 运行态责任使用原节点head提交，进入副作用后没有回执时保持未知且不重新取得执行权。

mod execution;
pub(crate) use execution::{RuntimeAdmission, RuntimePreparation};

use super::identity::Identity;
use crate::control::runtime_actions::{
    command::{hex, Intent},
    report::{Report, Stage},
};
use anyhow::{ensure, Result};
use serde::{Deserialize, Serialize};
use std::sync::Arc;

/// 不同持久执行域的计数没有顺序关系，最高水位不能随原操作释放而清空。
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(in crate::control::journal) struct Fence {
    pub execution_store: String,
    pub value: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(in crate::control::journal) struct Record {
    pub intent: Arc<Intent>,
    pub fence: Fence,
    pub report: Report,
}

/// 离线状态只公开恢复责任与水位，不输出选择器、规则正文或主体凭据。
#[derive(Serialize)]
pub(in crate::control::journal) struct Status {
    execution_store: String,
    fence: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pending: Option<Pending>,
}

#[derive(Serialize)]
struct Pending {
    operation_id: String,
    intent_sha256: String,
    original_boot_id: String,
    stage: Stage,
    effect_unknown: bool,
}

impl Fence {
    /// 业务作用：向只读维护入口展示原未知效果与永久水位，空槽不掩盖已经使用的执行域。
    ///
    /// 参数说明：
    /// - `record`：同一已验证head中的可选原责任，不从其它槽拼接状态。
    ///
    /// 返回：固定低敏投影；Entered明确为未知，完成或释放不授权维护者重新执行原效果。
    pub(in crate::control::journal) fn status(&self, record: Option<&Record>) -> Status {
        Status {
            execution_store: self.execution_store.clone(),
            fence: self.value.to_string(),
            pending: record.map(|record| Pending {
                operation_id: record.intent.operation_id.clone(),
                intent_sha256: record
                    .report
                    .intent_sha256
                    .iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect(),
                original_boot_id: record.intent.target.boot_id.clone(),
                stage: record.report.stage,
                effect_unknown: record.report.stage == Stage::Entered,
            }),
        }
    }

    /// 业务作用：验证永久执行域及正水位，重建共享表不能借较小计数继承原节点的写权。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：固定执行域和有界正水位均成立时成功，否则拒绝。
    pub(in crate::control::journal) fn validate(&self) -> Result<()> {
        ensure!(
            hex(&self.execution_store, 64) && (1..=i64::MAX as u64).contains(&self.value),
            "invalid runtime journal fence"
        );
        Ok(())
    }
}

impl Record {
    /// 业务作用：把原运行态责任绑定到永久节点、开放代际和独立执行域，损坏事实不能取得恢复权。
    ///
    /// 参数说明：
    /// - `identity`：同一目录的永久节点及集群身份。
    /// - `epoch`：head承认且尚未关闭的受理代际。
    /// - `highest`：同一head中的独立执行域最高水位。
    ///
    /// 返回：原意图、报告、代际及水位全部一致时成功；未见和已关闭报告不允许占用持久动作槽。
    pub(in crate::control::journal) fn validate(
        &self,
        identity: &Identity,
        epoch: u64,
        highest: Option<&Fence>,
    ) -> Result<()> {
        self.fence.validate()?;
        self.report.validate(&self.intent)?;
        ensure!(
            self.intent.target.node_id == identity.node_id
                && self.intent.target.baseline.cluster_id == identity.cluster_id
                && self.intent.target.baseline.store_id == identity.store_id
                && self.intent.target.baseline.node_admission_epoch == epoch.to_string()
                && self.fence.execution_store == self.intent.execution_store
                && highest == Some(&self.fence)
                && matches!(
                    self.report.stage,
                    Stage::Prepared | Stage::Entered | Stage::Completed | Stage::Rejected
                ),
            "runtime journal binding differs"
        );
        Ok(())
    }

    /// 业务作用：只允许原意图的单向推进，未决Entered不能重置为Prepared并再次执行。
    ///
    /// 参数说明：
    /// - `next`：已经完成完整结构校验的候选事实。
    ///
    /// 返回：原身份、冻结连接范围和单调水位保持且阶段合法时成功；终态结果不可改写。
    pub(in crate::control::journal) fn require_successor(&self, next: &Self) -> Result<()> {
        ensure!(
            self.intent == next.intent
                && self.fence.execution_store == next.fence.execution_store
                && self.fence.value <= next.fence.value
                && self.report.cohort_before == next.report.cohort_before,
            "runtime journal original responsibility changed"
        );
        let allowed = self.report == next.report
            || matches!(
                (self.report.stage, next.report.stage),
                (Stage::Prepared, Stage::Entered | Stage::Rejected)
                    | (Stage::Entered, Stage::Completed | Stage::Rejected)
            );
        ensure!(
            allowed,
            "runtime journal stage cannot resume or replace a result"
        );
        Ok(())
    }
}
