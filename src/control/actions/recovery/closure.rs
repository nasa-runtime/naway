//! 封闭只确认原受理代际不会再执行，不改变该代的任何业务效果。

use super::{Disposition, Evidence, Request};
use crate::control::actions::{command::Intent, receipt::Outcome};
use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Approval {
    #[serde(default, skip_serializing_if = "Disposition::closure")]
    pub disposition: Disposition,
    pub recovery_id: String,
    pub review_sha256: String,
    pub reviewer: String,
    pub evidence_sha256: String,
    pub approved_at_ms: u64,
    pub expires_at_ms: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Closed {
    pub intent_sha256: [u8; 32],
    pub epoch: u64,
    pub fence: u64,
    pub creator: String,
    pub approval: Approval,
}

impl Approval {
    /// 业务作用：把独立复核身份、授权期限和单一原目标的证据固定为不可扩大的处置范围。
    ///
    /// 参数说明:
    /// - `creator`：原恢复提案的提交人，禁止自行复核。
    ///
    /// 返回：两位主体不同、摘要规范且有效期有限时成功。实际投递还须检查当前时刻和权限。
    pub(in crate::control) fn validate(&self, creator: &str) -> Result<()> {
        ensure!(
            self.reviewer != creator
                && crate::config::operations::token(creator, 128)
                && crate::config::operations::token(&self.reviewer, 128)
                && self.approved_at_ms > 0
                && self.expires_at_ms > self.approved_at_ms
                && self.expires_at_ms - self.approved_at_ms <= 900_000
                && self.expires_at_ms <= i64::MAX as u64
                && self.recovery_id.len() == 32
                && self.review_sha256.len() == 64
                && self.evidence_sha256.len() == 64
                && [
                    &self.recovery_id,
                    &self.review_sha256,
                    &self.evidence_sha256
                ]
                .into_iter()
                .all(|value| value
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())),
            "invalid plugin closure approval"
        );
        Ok(())
    }
}

impl Evidence {
    /// 业务作用：要求原效果与文件方向明确，补偿只能回到仍获准的原基线，封闭必须证明项目已阻断。
    ///
    /// 参数说明:
    /// - `disposition`：两位操作人员共同复核的唯一处置方向。
    ///
    /// 返回：仅当该方向的原文、依赖、效果和当前运行资格同时可证时通过，未知状态保留占位。
    pub(crate) fn require_disposition(&self, disposition: Disposition) -> Result<()> {
        let [prepare, apply, undo_prepare, undo_apply] = self.effects;
        let succeeded = Some(Outcome::Succeeded);
        // 已经发布的动作必须仍有覆盖权。未提交的方向只保留不确定性，不补造发布证明。
        let consistent = match self.stage.as_str() {
            "vacant" => {
                self.direction.is_none()
                    && !self.published
                    && self.pending == 0
                    && self.effects == [None; 4]
            }
            "prepared" | "invalidated" | "rejected" => {
                self.direction.is_none() && !self.published && apply != succeeded
            }
            "forward" => {
                self.direction.as_deref() == Some("forward")
                    && prepare == succeeded
                    && !self.published
                    && apply != succeeded
            }
            "backward" => {
                self.direction.as_deref() == Some("backward")
                    && prepare == succeeded
                    && (!self.published || self.owned)
                    && undo_apply != succeeded
            }
            "restoring" => {
                self.direction.as_deref() == Some("backward")
                    && prepare == succeeded
                    && (!self.published || self.owned)
            }
            "applied" => {
                self.direction.as_deref() == Some("forward")
                    && self.owned
                    && prepare == succeeded
                    && apply == succeeded
                    && undo_apply != succeeded
            }
            "reverted" => {
                self.direction.as_deref() == Some("backward")
                    && self.owned
                    && undo_apply == succeeded
            }
            "compensated" => {
                self.direction.is_none()
                    && undo_prepare == succeeded
                    && (apply != succeeded || undo_apply == succeeded)
            }
            _ => false,
        };
        let permitted = match disposition {
            Disposition::CloseBlocked => self.grants_blocked,
            Disposition::Restore => self.baseline.is_some() && !self.grants_blocked,
        };
        ensure!(
            permitted && self.documents_match && self.dependencies_match && consistent,
            "plugin target lacks recovery evidence"
        );
        Ok(())
    }

    /// 业务作用：在退还原代际前生成独立关闭收据，保留原收据和未决事实供跨启动核实。
    ///
    /// 参数说明:
    /// - `intent`：唯一允许处置的冻结目标。
    /// - `request`：已复验权限与期限的双人处置。
    /// - `fence`：本次新取得的投递租约水位。
    ///
    /// 返回：证据与复核时完全一致才追加收据，失败不触碰持久代际。
    pub(crate) fn seal(&mut self, intent: &Intent, request: &Request, fence: u64) -> Result<()> {
        let approval = request.close.as_ref().context("missing closure approval")?;
        self.require_disposition(approval.disposition)?;
        ensure!(
            self.closed.is_none() && self.digest(intent)? == approval.evidence_sha256,
            "plugin closure evidence changed"
        );
        self.closed = Some(Closed {
            intent_sha256: intent.fingerprint()?,
            epoch: intent.baseline.node_admission_epoch.parse()?,
            fence,
            creator: request.principal.clone(),
            approval: approval.clone(),
        });
        self.require_receipt(intent, request, fence)
    }

    /// 业务作用：从原关闭收据重建批准前的证据身份，防止下一代动作或另一目标冒领本目标的释放。
    ///
    /// 参数说明:
    /// - `intent`：原提案冻结的目标及受理代际。
    /// - `request`：本次仍有效的授权，续审时必须绑定已经持久的完整关闭事实。
    /// - `fence`：本次取得的原槽租约，不能早于已确认的封闭。
    ///
    /// 返回：原审批重试或明确包含原关闭事实的新复核才可确认。任何场景均不得重新执行原业务。
    pub(crate) fn require_receipt(
        &self,
        intent: &Intent,
        request: &Request,
        fence: u64,
    ) -> Result<()> {
        let approval = request.close.as_ref().context("missing closure approval")?;
        let closed = self.closed.as_ref().context("missing closure receipt")?;
        self.require_disposition(closed.approval.disposition)?;
        closed.approval.validate(&closed.creator)?;
        let mut before = self.clone();
        before.closed = None;
        ensure!(
            closed.approval.disposition == approval.disposition
                && closed.epoch.to_string() == intent.baseline.node_admission_epoch
                && closed.intent_sha256 == intent.fingerprint()?
                && closed.fence > 0
                && closed.fence <= fence
                && before.digest(intent)? == closed.approval.evidence_sha256
                && ((closed.creator == request.principal && &closed.approval == approval)
                    || (closed.approval.recovery_id != approval.recovery_id
                        && self.digest(intent)? == approval.evidence_sha256)),
            "plugin closure receipt differs"
        );
        Ok(())
    }

    /// 业务作用：装载持久状态时核实关闭收据只指向已退役代际，防止损坏记录被下一次复核使用。
    ///
    /// 参数说明:
    /// - `epoch`：已经封闭的最高受理代际。
    /// - `fence`：配置投递的持久最高水位。
    /// - `revision`：本次读取的 head 修订。
    ///
    /// 返回：原证据逐项复算一致且早于当前 head 时成功，不根据过期审批重新授予执行权。
    pub(crate) fn validate_history(&self, epoch: u64, fence: u64, revision: u64) -> Result<()> {
        let closed = self.closed.as_ref().context("missing closure receipt")?;
        self.require_disposition(closed.approval.disposition)?;
        closed.approval.validate(&closed.creator)?;
        let mut before = self.clone();
        before.closed = None;
        ensure!(
            (1..=epoch).contains(&closed.epoch)
                && (1..=fence).contains(&closed.fence)
                && self.journal_revision < revision
                && before.digest_for(&closed.intent_sha256)? == closed.approval.evidence_sha256,
            "plugin closure history differs"
        );
        Ok(())
    }
}
