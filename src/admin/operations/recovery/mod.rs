//! 原操作的封闭决议只取得停发和逐节点退还资格，不能签发原正向命令。

#[derive(Clone, Copy)]
enum Access {
    Observe,
    Transition,
}

// 读路径在一致性快照中不申请推进锁，提交和复核则逐行锁定同一份原始投影。
macro_rules! projection {
    ($access:expr, $sql:literal $(, $of:literal)?) => {
        match $access {
            crate::admin::operations::recovery::Access::Observe => $sql,
            crate::admin::operations::recovery::Access::Transition => concat!($sql," FOR UPDATE" $(, $of)?),
        }
    };
}

mod records;
mod workflow;
pub(super) use records::reconcile;

use super::{
    execution::frozen::Frozen,
    model::{hex, Error},
    store::DATASOURCE,
    Store,
};
use crate::control::actions::{
    command::Intent,
    recovery::{Approval, Disposition, Evidence, Request},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use workflow::Facts;

pub(super) struct Submission {
    pub disposition: Disposition,
    pub creator: String,
    pub reason_digest: String,
    pub authority_sha256: String,
    pub workflow_sha256: String,
    pub targets: Vec<Evidence>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Review {
    #[serde(default, skip_serializing_if = "Disposition::closure")]
    pub disposition: Disposition,
    cluster_id: String,
    operation_id: String,
    scope: String,
    recovery_id: String,
    pub creator: String,
    reason_digest: String,
    pub authority_sha256: String,
    version: workflow::Version,
    created_at_ms: i64,
    expires_at_ms: i64,
    targets: Vec<Evidence>,
}

#[derive(Clone)]
pub(super) struct Decision {
    pub review: Review,
    pub digest: String,
    pub state: String,
    pub reviewer: Option<String>,
    approved_at_ms: Option<i64>,
}

pub(super) struct Inspection {
    pub workflow_sha256: Option<String>,
    pub proposed: Option<Decision>,
    pub approved: Option<Decision>,
    pub closed: Vec<Option<Evidence>>,
}

impl Review {
    /// 业务作用：绑定恢复主体、原操作状态、每个原目标的独立证据及有效期，复核不能只确认候选正文。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：同一规范编码和独立审阅摘要，过大或不可编码时不保留半份审阅。
    fn encode(&self) -> Result<(Vec<u8>, String), Error> {
        let bytes = serde_json::to_vec(self).map_err(|_| Error::Invalid)?;
        if bytes.len() > 524288 {
            return Err(Error::Capacity);
        }
        let mut digest = Sha256::new();
        digest.update(b"naway.plugin.recovery.review\0");
        digest.update(&bytes);
        Ok((bytes, hex(&digest.finalize())))
    }

    /// 业务作用：逐一核对原投递和处置记录。回执缺失可由节点证明，已经确定的结果不能被后续复核改变。
    ///
    /// 参数说明:
    /// - `frozen`：原意图的全部目标。
    /// - `facts`：同一事务锁定的完整工作流和每个原目标的数据库投影。
    /// - `approved`：已提交批准时允许由本次治理暂停引起的唯一控制版本递增。
    ///
    /// 返回：原执行、步序、文件证据、授权及处置进度完全一致时成功，任一未知节点或事实冲突均保留占位。
    fn check(&self, frozen: &Frozen, facts: &Facts, approved: bool) -> Result<(), Error> {
        let first = frozen.targets.first().ok_or(Error::Unavailable)?;
        let mut expected = self.version.clone();
        if approved && !expected.stopped {
            expected.control = expected.control.checked_add(1).ok_or(Error::Unavailable)?;
            expected.stopped = true;
        }
        if expected != facts.version
            || first.operation_id != self.operation_id
            || first.baseline.cluster_id != self.cluster_id
            || first.scope != self.scope
            || frozen.targets.len() != self.targets.len()
            || self.targets.len() != facts.effects.len()
            || self.targets.len() != facts.closed.len()
        {
            return Err(Error::Conflict);
        }
        for (index, (proof, intent)) in self.targets.iter().zip(&frozen.targets).enumerate() {
            proof.digest(intent).map_err(|_| Error::Unavailable)?;
            // 已确认收据不允许改写用途。补偿还须逐节点绑定原审批真正观察到的撤权顺序。
            if proof
                .closed
                .as_ref()
                .is_some_and(|closed| closed.approval.disposition != self.disposition)
                || (!self.disposition.closure()
                    && proof.baseline.as_ref().map(|value| &value.origin)
                        != frozen.origins.get(index))
                || proof.require_disposition(self.disposition).is_err()
            {
                let reason = if self.disposition.closure() {
                    "blocking_unproven"
                } else {
                    "baseline_unproven"
                };
                return Err(Error::Recovery(reason, Some(index as u16)));
            }
            // 已落库的正向和补偿结果都要与节点相同，缺回执的槽只记录实际已知内容。
            if facts.effects[index]
                .iter()
                .zip(proof.effects)
                .any(|(old, current)| old.is_some() && *old != current)
            {
                return Err(Error::Recovery("effect_mismatch", Some(index as u16)));
            }
            if let Some(closed) = &facts.closed[index] {
                if closed != proof {
                    let mut original = closed.clone();
                    let receipt = original.closed.take().ok_or(Error::Conflict)?;
                    if !approved
                        || original != *proof
                        || receipt.approval.recovery_id != self.recovery_id
                    {
                        return Err(Error::Conflict);
                    }
                }
            }
        }
        Ok(())
    }
}

impl Decision {
    /// 业务作用：提供可复核的固定摘要和期限，原因只交付指纹，不披露故障说明或原配置。
    ///
    /// 参数说明:
    /// - `frozen`：按原审批还原的目标与意图。
    ///
    /// 返回：独立恢复操作的可见状态及按原顺序排列的审阅摘要。
    pub(super) fn summary(&self, frozen: &Frozen) -> Result<serde_json::Value, Error> {
        let review = &self.review;
        let digests = review
            .targets
            .iter()
            .zip(&frozen.targets)
            .map(|(proof, intent)| proof.digest(intent).map_err(|_| Error::Unavailable))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(serde_json::json!({
            "cluster_id":review.cluster_id,
            "operation_id":review.operation_id,
            "recovery_id":review.recovery_id,
            "review_sha256":self.digest,
            "workflow_sha256":review.version.workflow_sha256,
            "evidence_sha256":digests,
            "reason_digest":review.reason_digest,
            "disposition":review.disposition,
            "state":self.state,
            "creator":review.creator,
            "reviewer":self.reviewer,
            "created_at_ms":review.created_at_ms,
            "expires_at_ms":review.expires_at_ms,
            "approved_at_ms":self.approved_at_ms
        }))
    }

    /// 业务作用：为已批准处置生成当前目标唯一可接受的复核声明，原发布人员不参与新权威。
    ///
    /// 参数说明:
    /// - `read`：从原提案构造的项目和环境身份。
    /// - `intent`：本次投递的单个冻结目标。
    ///
    /// 返回：只允许已批准且目标在原集合内的请求。未复核或已撤下的提案没有发送权。
    pub(super) fn request(&self, read: &Request, intent: &Intent) -> Result<Request, Error> {
        let review = &self.review;
        if self.state != "approved"
            || intent.operation_id != review.operation_id
            || intent.scope != review.scope
        {
            return Err(Error::Conflict);
        }
        let evidence = review
            .targets
            .get(intent.target_index as usize)
            .ok_or(Error::Conflict)?;
        Ok(Request {
            principal: review.creator.clone(),
            origin: evidence.baseline.as_ref().map(|baseline| baseline.origin),
            close: Some(Approval {
                disposition: review.disposition,
                recovery_id: review.recovery_id.clone(),
                reviewer: self.reviewer.clone().ok_or(Error::Denied)?,
                review_sha256: self.digest.clone(),
                evidence_sha256: evidence.digest(intent).map_err(|_| Error::Conflict)?,
                approved_at_ms: self.approved_at_ms.ok_or(Error::Denied)? as u64,
                expires_at_ms: review.expires_at_ms as u64,
            }),
            ..read.clone()
        })
    }

    /// 业务作用：限制执行与撤销入口只能引用调用方核对过的原审阅。
    ///
    /// 参数说明:
    /// - `id`：客户端确认的恢复操作。
    /// - `digest`：完整审阅摘要。
    ///
    /// 返回：两项同时且精确匹配才为真。
    pub(super) fn matches(&self, id: &str, digest: &str) -> bool {
        self.review.recovery_id == id && self.digest == digest
    }
}
