//! 真实工作只从一次完整Entered提交取得执行权，查询和重投只能观察原事实。

use super::{Fence, Record};
use crate::{
    config::GatewaySnapshot,
    control::{
        baseline::NodeBaseline,
        journal::{storage, Journal},
        runtime_actions::{
            command::{Command, Phase},
            input::{decimal, Action, Selector},
            report::{Observation, Reason, Report, Stage},
        },
    },
};
use anyhow::{ensure, Context, Result};
use std::{
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

pub(crate) struct RuntimePreparation<'a> {
    pub command: &'a Command,
    pub active: &'a GatewaySnapshot,
    pub baseline: &'a NodeBaseline,
    pub cohort_before: Option<u64>,
}

/// 只在本次同步提交后创建一次；不实现Clone，原目录owner随真实工作保留到结果记录结束。
pub(crate) struct RuntimeEntry {
    owner: Arc<Journal>,
    record: Arc<Record>,
}

pub(crate) enum RuntimeAdmission {
    Entered(RuntimeEntry),
    Observed(Report),
}

impl Journal {
    /// 业务作用：为已验签并拥有当前读取权的命令回读原事实，代际关闭不冒充业务完成。
    ///
    /// 参数说明：
    /// - `command`：适配器已经验证原会话、签名和当前读取授权的有限命令。
    ///
    /// 返回：同一原意图的当前报告；跨存储、异意图、未来代际或未确认head均拒绝。
    pub(crate) fn read_runtime(&self, command: &Command) -> Result<Report> {
        let retained = self.storage.lock();
        self.verify_expected(retained.as_ref())?;
        let current = retained
            .as_ref()
            .context("runtime journal storage is absent")?;
        self.runtime_report(current, command)
    }

    /// 业务作用：冻结原配置、存储代际和连接范围，为后续有界执行保留不可替换的节点责任。
    ///
    /// 参数说明：
    /// - `input`：当前工作实际读取的快照、永久基线与同一连接表的截止序号。
    /// - `authorize`：真实工作每次提交前复验原会话、精确权限、快照实例及单调期限。
    ///
    /// 返回：完整同步后的Prepared或已有原报告；重投不重新采样连接，不执行任何业务副作用。
    pub(crate) fn prepare_runtime(
        &self,
        input: RuntimePreparation<'_>,
        mut authorize: impl FnMut() -> Result<()>,
    ) -> Result<Report> {
        ensure!(
            input.command.phase == Phase::Prepare,
            "runtime prepare phase differs"
        );
        let mut retained = self.storage.lock();
        self.verify_expected(retained.as_ref())?;
        let current = retained
            .as_ref()
            .context("runtime journal storage is absent")?;
        authorize()?;
        let report = self.runtime_report(current, input.command)?;
        if report.stage != Stage::Unseen {
            return Ok(report);
        }
        let intent = &input.command.intent;
        let actual = NodeBaseline::from_parts(
            self.identity.cluster_id.clone(),
            self.identity.store_id.clone(),
            current.admission_epoch(),
            input
                .active
                .document_identity
                .as_ref()
                .context("runtime active document identity absent")?
                .digest(),
        );
        // 只有真实当前基线可建立首次准备；签名中的目标声明和较新lease都不能替代原配置证明。
        ensure!(
            input.baseline == &actual
                && actual == intent.target.baseline
                && input.active.version == decimal(&intent.target.config_version)?
                && input.active.config_fingerprint
                    == Some(u64::from_str_radix(&intent.target.config_fingerprint, 16)?)
                && unix_millis()? < decimal(&intent.deadline_at_ms)?,
            "runtime original preparation baseline changed"
        );
        let next = Record {
            intent: Arc::new(intent.clone()),
            fence: Fence {
                execution_store: intent.execution_store.clone(),
                value: input.command.delivery.fence,
            },
            report: Report::pending(intent, Stage::Prepared, input.cohort_before)?,
        };
        authorize()?;
        let updated = storage::runtime::transition(&self.root, &self.identity, current, next)?;
        let report = updated
            .runtime()
            .context("runtime preparation was not retained")?
            .report
            .clone();
        *retained = Some(updated);
        Ok(report)
    }

    /// 业务作用：先同步Entered再授予唯一真实执行权，已有Entered或终态重投只返回观察。
    ///
    /// 参数说明：
    /// - `command`：当前有界租约、原boot及不可变意图已经验真的Execute命令。
    /// - `authorize`：持有真实节点容量的工作权，检查当前权限、实例、时钟和原会话。
    ///
    /// 返回：首次进入时提供不可复制的Entry，其余返回原事实；未知记录不得重新获取Entry。
    pub(crate) fn enter_runtime(
        self: &Arc<Self>,
        command: &Command,
        mut authorize: impl FnMut() -> Result<()>,
    ) -> Result<RuntimeAdmission> {
        ensure!(
            command.phase == Phase::Execute,
            "runtime execute phase differs"
        );
        let mut retained = self.storage.lock();
        self.verify_expected(retained.as_ref())?;
        let current = retained
            .as_ref()
            .context("runtime journal storage is absent")?;
        authorize()?;
        let report = self.runtime_report(current, command)?;
        if report.stage != Stage::Prepared {
            ensure!(
                report.stage != Stage::Unseen,
                "runtime execution requires original preparation"
            );
            // 已持久Entered可能在副作用之前或之后失联，任何重新取得执行权的尝试都必须停止。
            return Ok(RuntimeAdmission::Observed(report));
        }
        let now = unix_millis()?;
        let not_before = match &command.intent.action {
            Action::Connections {
                selector:
                    Selector::Stale {
                        grace_ms,
                        ..
                    },
            } => decimal(&command.intent.created_at_ms)?
                .checked_add(decimal(grace_ms)?)
                .context("runtime drain deadline overflow")?,
            _ => decimal(&command.intent.created_at_ms)?,
        };
        ensure!(
            now >= not_before && now < decimal(&command.intent.deadline_at_ms)?,
            "runtime execution is outside original action window"
        );
        let previous = current.runtime().context("runtime preparation is absent")?;
        let mut next = previous.as_ref().clone();
        next.fence.value = command.delivery.fence;
        next.report.stage = Stage::Entered;
        authorize()?;
        let updated = storage::runtime::transition(&self.root, &self.identity, current, next)?;
        let record = updated
            .runtime()
            .context("runtime admission was not retained")?
            .clone();
        *retained = Some(updated);
        if authorize().is_err() {
            // 同步耗尽窗口时尚未发出Entry，因而能够确认没有调用原生效果；只登记拒绝，不新增业务权。
            let current = retained.as_ref().expect("runtime admission retained");
            let mut rejected = record.as_ref().clone();
            rejected.report.stage = Stage::Rejected;
            rejected.report.rejection = Some(Reason::ConditionChanged);
            let updated =
                storage::runtime::transition(&self.root, &self.identity, current, rejected)?;
            let report = updated
                .runtime()
                .expect("runtime rejection retained")
                .report
                .clone();
            *retained = Some(updated);
            return Ok(RuntimeAdmission::Observed(report));
        }
        Ok(RuntimeAdmission::Entered(RuntimeEntry {
            owner: self.clone(),
            record,
        }))
    }

    /// 业务作用：只取消尚未进入副作用的原准备，持久拒绝屏障使迟到Execute不能重新取得执行权。
    ///
    /// 参数说明：
    /// - `command`：当前租约和独立Cancel签名绑定的完整原意图。
    /// - `authorize`：当前真实工作权，复验精确风险权限、实例和原会话期限。
    ///
    /// 返回：尚未受理或Prepared形成持久Rejected；Entered和已有结果只返回原观察，不假定可以撤销。
    pub(crate) fn cancel_runtime(
        &self,
        command: &Command,
        mut authorize: impl FnMut() -> Result<()>,
    ) -> Result<Report> {
        ensure!(
            command.phase == Phase::Cancel,
            "runtime cancel phase differs"
        );
        let mut retained = self.storage.lock();
        self.verify_expected(retained.as_ref())?;
        let current = retained
            .as_ref()
            .context("runtime journal storage is absent")?;
        authorize()?;
        let report = self.runtime_report(current, command)?;
        if !matches!(report.stage, Stage::Unseen | Stage::Prepared) {
            // 已进入副作用的原工作没有自动补偿，取消请求不得覆盖未知或已经确认的实际效果。
            return Ok(report);
        }
        let mut next = Record {
            intent: Arc::new(command.intent.clone()),
            fence: Fence {
                execution_store: command.intent.execution_store.clone(),
                value: command.delivery.fence,
            },
            report,
        };
        next.report.stage = Stage::Rejected;
        next.report.rejection = Some(Reason::Cancelled);
        authorize()?;
        let updated = storage::runtime::transition(&self.root, &self.identity, current, next)?;
        let report = updated
            .runtime()
            .expect("runtime cancellation retained")
            .report
            .clone();
        *retained = Some(updated);
        Ok(report)
    }

    /// 业务作用：收到共享已明确决定后关闭原代际，原未知效果不会因期限已过而自动清除。
    ///
    /// 参数说明：
    /// - `command`：独立Release签名绑定的原意图及当前有界租约。
    /// - `authorize`：当前真实工作权，复验精确风险权限、实例和单调期限。
    ///
    /// 返回：原代际持久关闭报告；Entered、错身份或未到期的未执行准备均拒绝。
    pub(crate) fn release_runtime(
        &self,
        command: &Command,
        mut authorize: impl FnMut() -> Result<()>,
    ) -> Result<Report> {
        ensure!(
            command.phase == Phase::Release,
            "runtime release phase differs"
        );
        let mut retained = self.storage.lock();
        self.verify_expected(retained.as_ref())?;
        let current = retained
            .as_ref()
            .context("runtime journal storage is absent")?;
        authorize()?;
        let report = self.runtime_report(current, command)?;
        if report.stage == Stage::Closed {
            return Ok(report);
        }
        let expired = unix_millis()? >= decimal(&command.intent.deadline_at_ms)?;
        authorize()?;
        let updated = storage::runtime::release(
            &self.root,
            &self.identity,
            current,
            &command.intent,
            Fence {
                execution_store: command.intent.execution_store.clone(),
                value: command.delivery.fence,
            },
            expired,
        )?;
        *retained = Some(updated);
        Report::pending(&command.intent, Stage::Closed, None)
    }

    /// 业务作用：在同一存储锁内复验永久绑定并同步确认head，跨重启的可见字节不能单独充当持久回执。
    ///
    /// 参数说明：
    /// - `current`：owner已经完整复验的原head。
    /// - `command`：已验证传输和权限的同一有限命令。
    ///
    /// 返回：原意图的当前报告；未来代际、异意图、另一文件owner或错误接收boot拒绝。
    fn runtime_report(&self, current: &storage::Snapshot, command: &Command) -> Result<Report> {
        command.message()?;
        let intent = &command.intent;
        let boot = self
            .action_boot
            .get()
            .context("runtime journal boot is not bound")?;
        ensure!(
            intent.target.node_id == self.identity.node_id
                && intent.target.baseline.cluster_id == self.identity.cluster_id
                && intent.target.baseline.store_id == self.identity.store_id
                && command.delivery.receiving_boot_id == *boot,
            "runtime journal command binding differs"
        );
        let epoch = decimal(&intent.target.baseline.node_admission_epoch)?;
        ensure!(
            epoch <= current.admission_epoch(),
            "runtime journal future epoch denied"
        );
        // 新owner只有同步确认原head后才能向共享存储报告，不依赖上次进程曾经成功完成fsync。
        storage::confirm(&self.root, &self.identity, current)?;
        if epoch < current.admission_epoch() {
            return Report::pending(intent, Stage::Closed, None);
        }
        ensure!(
            current.local().is_none() && current.action().is_none() && current.material().is_none(),
            "runtime journal has another file owner"
        );
        if let Some(record) = current.runtime() {
            ensure!(
                record.intent.as_ref() == intent,
                "runtime journal original intent differs"
            );
            return Ok(record.report.clone());
        }
        Report::pending(intent, Stage::Unseen, None)
    }
}

impl RuntimeEntry {
    /// 业务作用：向唯一原生工作借用受理时冻结的连接边界，不从重投或当前注册表重新采样。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：原连接截止，非连接动作为空；Entry创建前已经完成完整报告校验。
    pub(crate) fn cohort_before(&self) -> Option<u64> {
        self.record
            .report
            .cohort_before
            .as_deref()
            .map(|value| decimal(value).expect("validated runtime entry cohort"))
    }

    /// 业务作用：消费唯一真实执行权保存实际观察，失权后的结果记录不再次授予业务副作用资格。
    ///
    /// 参数说明：
    /// - `observation`：本次原生工作实际确认的固定结果，底层错误不允许充当成功证据。
    ///
    /// 返回：完整同步后的不可改写终态；I/O未知或原责任不符时不宣告成功，也不重放原效果。
    pub(crate) fn complete(self, observation: Observation) -> Result<Report> {
        let mut retained = self.owner.storage.lock();
        self.owner.verify_expected(retained.as_ref())?;
        let current = retained
            .as_ref()
            .context("runtime journal storage is absent")?;
        ensure!(
            current
                .runtime()
                .is_some_and(|record| record.as_ref() == self.record.as_ref()),
            "runtime entry no longer owns original admission"
        );
        let mut next = self.record.as_ref().clone();
        next.report.stage = Stage::Completed;
        next.report.observation = Some(observation);
        let updated =
            storage::runtime::transition(&self.owner.root, &self.owner.identity, current, next)?;
        let report = updated
            .runtime()
            .expect("runtime completion retained")
            .report
            .clone();
        *retained = Some(updated);
        Ok(report)
    }
}

/// 业务作用：取得可表达的绝对时刻，错误系统时间不能延长原操作或提前授权副作用。
///
/// 参数说明: 无。
///
/// 返回：正Unix毫秒；epoch之前、溢出或超出持久时间范围时拒绝当前决定。
fn unix_millis() -> Result<u64> {
    let millis = u64::try_from(SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis())?;
    ensure!(
        (1..=i64::MAX as u64).contains(&millis),
        "runtime clock is unavailable"
    );
    Ok(millis)
}
