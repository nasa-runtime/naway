//! 发送记录与节点原回执共同裁决下一步，未知不可逆效果没有再次Execute的分支。

use crate::control::runtime_actions::{
    command::{EffectRole, Intent, Phase},
    input::decimal,
    report::{Report, Stage},
};
use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};

pub(super) const MAX_QUERIES: u8 = 5;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Writer {
    Pending,
    Confirmed,
    Failed,
}

#[derive(Clone, Copy)]
pub(super) struct ContextView {
    pub(super) now_ms: u64,
    pub(super) execute_after_ms: u64,
    pub(super) cancel: bool,
    pub(super) writer: Writer,
    pub(super) release: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Next {
    Send(Phase),
    Wait(u64),
    Dormant,
    Done,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(super) enum TerminalKind {
    Completed,
    Rejected,
    NoExecuteClosed,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct Terminal {
    pub(super) kind: TerminalKind,
    pub(super) report: Report,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct Progress {
    pub(super) prepare_sent_at_ms: Option<u64>,
    pub(super) execute_sent_at_ms: Option<u64>,
    pub(super) cancel_sent_at_ms: Option<u64>,
    pub(super) release_sent_at_ms: Option<u64>,
    pub(super) wire_sequence: u64,
    pub(super) wire_phase: Option<Phase>,
    pub(super) report_sequence: u64,
    pub(super) report_phase: Option<Phase>,
    pub(super) prepare_report: Option<Report>,
    pub(super) last_report: Option<Report>,
    pub(super) terminal: Option<Terminal>,
    pub(super) released: bool,
    pub(super) recovery_only: bool,
    pub(super) queries: u8,
}

impl Progress {
    /// 业务作用：复验原发送标记和完整回执的组合，持久记录损坏不能被调度器当成可重新执行的初态。
    ///
    /// 参数说明：
    /// - `intent`：父操作原位置的完整不可变节点意图。
    ///
    /// 返回：记录与原意图及不可逆发送事实一致时成功；伪完成、序号回退或丢失准备证据拒绝。
    pub(super) fn validate(&self, intent: &Intent) -> Result<()> {
        intent.validate()?;
        ensure!(
            self.wire_sequence <= 4096 && self.queries <= MAX_QUERIES,
            "runtime progress budget differs"
        );
        ensure!(
            (self.wire_sequence == 0) == self.wire_phase.is_none(),
            "runtime wire identity differs"
        );
        if self.wire_sequence == 0 {
            // 发送序号不能被清零后继续沿用旧标记，否则调度器会把原责任当成新的首次请求。
            ensure!(
                self.prepare_sent_at_ms.is_none()
                    && self.execute_sent_at_ms.is_none()
                    && self.cancel_sent_at_ms.is_none()
                    && self.release_sent_at_ms.is_none()
                    && self.prepare_report.is_none()
                    && self.terminal.is_none()
                    && self.queries == 0,
                "runtime initial progress contains prior sends"
            );
        }
        let phase_has_marker = match self.wire_phase {
            None => true,
            Some(Phase::Prepare) => self.prepare_sent_at_ms.is_some(),
            Some(Phase::Execute) => self.execute_sent_at_ms.is_some(),
            Some(Phase::Cancel) => self.cancel_sent_at_ms.is_some(),
            Some(Phase::Release) => self.release_sent_at_ms.is_some(),
            // 显式核实只重置本轮查询预算，原wire序号仍证明历史Query已经发送，不能将它解释为无历史。
            Some(Phase::Query) => self.queries > 0 || self.recovery_only,
        };
        ensure!(phase_has_marker, "runtime wire phase lacks original marker");
        ensure!(
            self.report_sequence <= self.wire_sequence
                && (self.report_sequence == 0) == self.last_report.is_none()
                && self.last_report.is_none() == self.report_phase.is_none(),
            "runtime report sequence differs"
        );
        if self.report_sequence > 0 && self.report_sequence == self.wire_sequence {
            ensure!(
                self.report_phase == self.wire_phase,
                "runtime report phase differs"
            );
        }
        for timestamp in [
            self.prepare_sent_at_ms,
            self.execute_sent_at_ms,
            self.cancel_sent_at_ms,
            self.release_sent_at_ms,
        ]
        .into_iter()
        .flatten()
        {
            ensure!(
                timestamp > 0 && timestamp <= i64::MAX as u64,
                "runtime send time differs"
            );
        }
        if let Some(report) = &self.prepare_report {
            report.validate(intent)?;
            ensure!(
                report.stage == Stage::Prepared && self.prepare_sent_at_ms.is_some(),
                "runtime original preparation differs"
            );
        }
        if self.execute_sent_at_ms.is_some() {
            // 新效果只能在原准备已确认后首次发出，不能把缺证据的记录解释为新的Execute机会。
            ensure!(
                self.prepare_sent_at_ms.is_some() && self.prepare_report.is_some(),
                "runtime execution lacks original preparation"
            );
        }
        if let Some(report) = &self.last_report {
            report.validate(intent)?;
            if matches!(report.stage, Stage::Entered | Stage::Completed) {
                ensure!(
                    self.execute_sent_at_ms.is_some(),
                    "runtime effect lacks durable send marker"
                );
            }
            self.check_cohort(report)?;
            if matches!(report.stage, Stage::Completed | Stage::Rejected) {
                ensure!(
                    self.terminal
                        .as_ref()
                        .is_some_and(|terminal| terminal.report == *report),
                    "runtime stable result was not retained"
                );
            }
        }
        if let Some(terminal) = &self.terminal {
            terminal.report.validate(intent)?;
            ensure!(
                match terminal.kind {
                    TerminalKind::Completed =>
                        terminal.report.stage == Stage::Completed
                            && self.execute_sent_at_ms.is_some(),
                    TerminalKind::Rejected => terminal.report.stage == Stage::Rejected,
                    TerminalKind::NoExecuteClosed =>
                        terminal.report.stage == Stage::Closed && self.execute_sent_at_ms.is_none(),
                },
                "runtime stable terminal differs"
            );
            self.check_cohort(&terminal.report)?;
            ensure!(
                self.last_report.as_ref().is_some_and(
                    |report| report.stage == Stage::Closed || report == &terminal.report
                ),
                "runtime stable outcome regressed"
            );
        }
        if self.release_sent_at_ms.is_some() {
            ensure!(
                self.terminal.is_some(),
                "runtime release lacks stable outcome"
            );
        }
        if self.released {
            ensure!(
                self.terminal.is_some()
                    && self
                        .last_report
                        .as_ref()
                        .is_some_and(|report| report.stage == Stage::Closed),
                "runtime closure lacks stable evidence"
            );
        }
        Ok(())
    }

    /// 业务作用：把当前原记录投影为有限下一步，租约、当前权限和发送前提交仍由调用者独立证明。
    ///
    /// 参数说明：
    /// - `intent`：原不可变节点意图。
    /// - `view`：数据库时刻、原绝对宽限截止、取消选择、原写者结果及关闭阶段。
    ///
    /// 返回：首次发送、只读查询、拒绝屏障、等待或保留未知；任何已发Execute都不会再选择Execute。
    pub(super) fn next(&self, intent: &Intent, view: ContextView) -> Result<Next> {
        self.validate(intent)?;
        ensure!(
            view.now_ms > 0
                && view.now_ms <= i64::MAX as u64
                && view.execute_after_ms >= decimal(&intent.created_at_ms)?
                && view.execute_after_ms < decimal(&intent.deadline_at_ms)?,
            "runtime scheduler time differs"
        );
        if self.released {
            return Ok(Next::Done);
        }
        if self.terminal.is_some() {
            if !view.release {
                return Ok(Self::wait(view.now_ms));
            }
            // Release也要先查询未知的上一次关闭；它只关闭原代际，不重发原业务效果。
            if self.release_sent_at_ms.is_some() && !self.fresh() {
                return Ok(self.query());
            }
            return Ok(Next::Send(Phase::Release));
        }
        let expired = view.now_ms >= decimal(&intent.deadline_at_ms)?
            || intent
                .expires_at_ms
                .as_deref()
                .map(decimal)
                .transpose()?
                .is_some_and(|expiry| view.now_ms >= expiry);
        if self.wire_sequence == 0 {
            if view.now_ms < decimal(&intent.created_at_ms)? && !view.cancel && !self.recovery_only
            {
                return Ok(Next::Wait(decimal(&intent.created_at_ms)?));
            }
            return Ok(Next::Send(
                if view.cancel || expired || self.recovery_only {
                    Phase::Cancel
                } else {
                    Phase::Prepare
                },
            ));
        }
        if !self.fresh() {
            // 缓存的Prepared可能早于实际发送，不能用它推断当前未执行，更不能再发一次原效果。
            return Ok(self.query());
        }
        let report = self
            .last_report
            .as_ref()
            .context("runtime fresh report absent")?;
        match report.stage {
            Stage::Entered => Ok(self.query()),
            Stage::Closed => Ok(Next::Dormant),
            Stage::Completed | Stage::Rejected => {
                anyhow::bail!("runtime stable report was not retained")
            }
            Stage::Unseen => Ok(Next::Send(Phase::Cancel)),
            Stage::Prepared => {
                if self.execute_sent_at_ms.is_some()
                    || self.cancel_sent_at_ms.is_some()
                    || view.cancel
                    || expired
                    || self.recovery_only
                {
                    // 较新Query确认仍未进入时只竞争取消屏障；不能以当前Prepared重放已发送的Execute。
                    return Ok(Next::Send(Phase::Cancel));
                }
                if let EffectRole::SharedObserver {
                    ..
                } = &intent.target.effect
                {
                    match view.writer {
                        Writer::Failed => return Ok(Next::Send(Phase::Cancel)),
                        Writer::Pending => {
                            return Ok(Self::wait(
                                view.now_ms.min(decimal(&intent.deadline_at_ms)?),
                            ))
                        }
                        Writer::Confirmed => {}
                    }
                }
                if view.now_ms < view.execute_after_ms {
                    return Ok(Next::Wait(view.execute_after_ms));
                }
                Ok(Next::Send(Phase::Execute))
            }
        }
    }

    /// 业务作用：在数据库事务内先保存本轮发送事实，只有明确提交后才可签名或接触节点网络。
    ///
    /// 参数说明：
    /// - `intent`：同一原节点意图。
    /// - `view`：在目标锁内复验的实际调度条件。
    /// - `sequence`：父操作当前Outbox事件的严格递增序号。
    /// - `phase`：这次唯一允许发送的阶段。
    ///
    /// 返回：尚未产生网络副作用的新记录；同事件重投、过时决策和再次Execute拒绝。
    pub(super) fn sent(
        &self,
        intent: &Intent,
        view: ContextView,
        sequence: u64,
        phase: Phase,
    ) -> Result<Self> {
        ensure!(
            sequence > self.wire_sequence
                && sequence <= 4096
                && self.next(intent, view)? == Next::Send(phase),
            "runtime send decision differs"
        );
        let mut next = self.clone();
        next.wire_sequence = sequence;
        next.wire_phase = Some(phase);
        match phase {
            Phase::Prepare => {
                next.prepare_sent_at_ms.get_or_insert(view.now_ms);
            }
            Phase::Execute => {
                ensure!(
                    next.execute_sent_at_ms.is_none(),
                    "runtime effect was already sent"
                );
                next.execute_sent_at_ms = Some(view.now_ms);
            }
            Phase::Cancel => {
                next.cancel_sent_at_ms.get_or_insert(view.now_ms);
            }
            Phase::Release => {
                next.release_sent_at_ms.get_or_insert(view.now_ms);
            }
            Phase::Query => {
                next.queries += 1;
            }
        }
        next.validate(intent)?;
        Ok(next)
    }

    /// 业务作用：只接纳本轮实际发送的原回执，首次稳定结果保留原值，后来关闭不能虚构或升级它。
    ///
    /// 参数说明：
    /// - `intent`：原节点意图，检查完整报告身份与业务效果。
    /// - `sequence`：原发送事件序号，迟到旧报告不能覆盖新决定。
    /// - `phase`：真实发送阶段，不能使用报告自报阶段替代。
    /// - `report`：受信会话已验证的完整节点报告。
    ///
    /// 返回：可同事务保存的已知事实；回执串轮、改变原cohort或改写已知效果拒绝，不重放副作用。
    pub(super) fn observed(
        &self,
        intent: &Intent,
        sequence: u64,
        phase: Phase,
        report: Report,
    ) -> Result<Self> {
        self.validate(intent)?;
        report.validate(intent)?;
        ensure!(
            sequence == self.wire_sequence && self.wire_phase == Some(phase),
            "runtime original report delivery differs"
        );
        if let Some(previous) = &self.terminal {
            ensure!(
                report.stage == Stage::Closed || report == previous.report,
                "runtime known result cannot change"
            );
        }
        let mut next = self.clone();
        next.report_sequence = sequence;
        next.report_phase = Some(phase);
        if report.stage == Stage::Prepared {
            if let Some(original) = &next.prepare_report {
                ensure!(original == &report, "runtime original cohort changed");
            } else {
                next.prepare_report = Some(report.clone());
            }
        }
        next.check_cohort(&report)?;
        let kind = match report.stage {
            Stage::Completed => Some(TerminalKind::Completed),
            Stage::Rejected => Some(TerminalKind::Rejected),
            Stage::Closed if next.execute_sent_at_ms.is_none() => {
                Some(TerminalKind::NoExecuteClosed)
            }
            _ => None,
        };
        if next.terminal.is_none() {
            if let Some(kind) = kind {
                // Closed本身没有效果证据；只有PG永久记录证明从未发送Execute，才可判为未执行的已关闭责任。
                next.terminal = Some(Terminal {
                    kind,
                    report: report.clone(),
                });
            }
        }
        next.released = report.stage == Stage::Closed && next.terminal.is_some();
        next.last_report = Some(report);
        next.validate(intent)?;
        Ok(next)
    }

    /// 业务作用：查询预算耗尽后保留未知责任，显式核实时只恢复查询和关闭资格，不恢复原数据面执行。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：保留全部发送事实和原结果、恢复有限查询预算的记录；调用者须先保存独立审计和同一原身份。
    pub(super) fn recheck(&self) -> Self {
        let mut next = self.clone();
        next.recovery_only = true;
        next.queries = 0;
        next
    }

    /// 业务作用：拒绝把另一次连接准备的截止序号混入原结果，迟到关闭不能命中后来连接。
    ///
    /// 参数说明：
    /// - `report`：当前需要保存的原节点报告。
    ///
    /// 返回：涉及原cohort的阶段与已确认准备完全一致时成功，其余阶段不补造cohort。
    fn check_cohort(&self, report: &Report) -> Result<()> {
        if matches!(
            report.stage,
            Stage::Prepared | Stage::Entered | Stage::Completed
        ) {
            if let Some(prepared) = &self.prepare_report {
                ensure!(
                    prepared.cohort_before == report.cohort_before,
                    "runtime original connection cohort differs"
                );
            }
        }
        Ok(())
    }

    /// 业务作用：只有最新一轮原请求的报告可影响下一次写入决定，旧缓存结果不代表当前未进入。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：同序号同阶段且完整报告存在时为真。
    fn fresh(&self) -> bool {
        self.report_sequence > 0
            && self.report_sequence == self.wire_sequence
            && self.report_phase == self.wire_phase
            && self.last_report.is_some()
    }

    /// 业务作用：为未知执行保留有限只读查询机会，预算耗尽后停止自动推进并保留排他责任。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：只读Query或不释放原责任的休眠状态。
    fn query(&self) -> Next {
        if self.queries < MAX_QUERIES {
            Next::Send(Phase::Query)
        } else {
            Next::Dormant
        }
    }

    /// 业务作用：等待原绝对宽限或原写者确认，不创建逐节点sleep任务，也不改变原操作期限。
    ///
    /// 参数说明：
    /// - `now_ms`：当前数据库时刻。
    ///
    /// 返回：下一次有限扫描时刻；时间域耗尽时保持未知，不产生溢出后的立即执行。
    fn wait(now_ms: u64) -> Next {
        now_ms
            .checked_add(1000)
            .filter(|value| *value <= i64::MAX as u64)
            .map_or(Next::Dormant, Next::Wait)
    }
}
