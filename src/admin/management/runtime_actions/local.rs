//! 同进程运行态目标复用独立签名、共同许可和真实节点工作，不登记伪远端成员。

use super::{admission::Session, inspection, node, Work};
use crate::{
    admin::{management::actions::ActionSession, AdminState},
    config::GatewaySnapshot,
    control::runtime_actions::{
        command::Command,
        inspection::{Command as InspectionCommand, Evidence},
        report::Report,
    },
};
use anyhow::{ensure, Context, Result};
use std::sync::Arc;

pub(in crate::admin) struct Local {
    state: Arc<AdminState>,
    snapshot: Arc<GatewaySnapshot>,
    session: Arc<Session>,
}

pub(in crate::admin) struct Received {
    work: Arc<Work>,
    pub(in crate::admin) report: Report,
}

pub(in crate::admin) struct Inspected {
    work: Arc<inspection::Work>,
    pub(in crate::admin) evidence: Evidence,
}

impl Local {
    /// 业务作用：仅双角色本机取得当前独立运行态会话，查询旧责任不借就绪要求伪造新效果。
    ///
    /// 参数说明：
    /// - `state`：同进程真实控制与数据owner。
    /// - `snapshot`：发行和原主体权限共用的精确活动实例。
    /// - `cluster`：原父操作永久绑定的集群。
    ///
    /// 返回：必须保留到共享确认完成的本机会话；角色、开关、证书或快照失权拒绝。
    pub(in crate::admin) fn new(
        state: Arc<AdminState>,
        snapshot: Arc<GatewaySnapshot>,
        cluster: &str,
    ) -> Result<Self> {
        let session = {
            let _gate = state.management.publication.read();
            ensure!(
                state.mode.full_control_plane() && state.mode.runs_data(),
                "local runtime data role unavailable"
            );
            let plan = state.management.action_plan(&snapshot, cluster)?;
            Session::local(plan)?
        };
        Ok(Self {
            state,
            snapshot,
            session,
        })
    }

    /// 业务作用：向发送证明提供当前真实启动和本轮随机会话，原目标身份保持在原意图中。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：实际进程启动及当前内部会话，不含持久执行域或节点结果。
    pub(in crate::admin) fn address(&self) -> ActionSession {
        ActionSession {
            boot: self.state.monitor.boot_id().to_owned(),
            token: self.session.token,
        }
    }

    /// 业务作用：本机独立验签后运行真实节点动作，共同许可保持到调用者确认共享报告。
    ///
    /// 参数说明：
    /// - `command`：已先明确提交发送标记和原租约的完整阶段命令。
    ///
    /// 返回：原节点完整报告与仍有效的真实工作；失败不能据此推断原效果未发生。
    pub(in crate::admin) async fn execute(&self, command: Command) -> Result<Received> {
        let work = {
            let _gate = self.state.management.publication.read();
            let plan = self
                .state
                .management
                .action_plan(&self.snapshot, &command.intent.target.baseline.cluster_id)?;
            let signer = plan
                .receiver
                .as_ref()
                .and_then(|receiver| receiver.issuer.as_ref())
                .context("local runtime issuer unavailable")?;
            let signature = signer.sign_runtime(&plan.node_id, &command)?;
            Work::accept(&self.state, self.session.clone(), command, &signature)?
        };
        let report = node::process(self.state.clone(), work.clone()).await?;
        Ok(Received {
            work,
            report,
        })
    }

    /// 业务作用：本机条件检查复用真实基线和原生能力读取，不持久受理动作或预先写入共享事实。
    ///
    /// 参数说明：
    /// - `command`：原完整检查与当前独立会话窗口。
    ///
    /// 返回：当前原条件证据及工作owner；共享创建之前仍须再次复验其资格。
    pub(in crate::admin) async fn inspect(&self, command: InspectionCommand) -> Result<Inspected> {
        let work = {
            let _gate = self.state.management.publication.read();
            let plan = self
                .state
                .management
                .action_plan(&self.snapshot, &command.request.target.baseline.cluster_id)?;
            let signer = plan
                .receiver
                .as_ref()
                .and_then(|receiver| receiver.issuer.as_ref())
                .context("local runtime inspection issuer unavailable")?;
            let signature = signer.sign_runtime_inspection(&plan.node_id, &command)?;
            inspection::Work::accept(&self.state, self.session.clone(), command, &signature)?
        };
        let evidence = inspection::inspect(self.state.clone(), work.clone()).await?;
        Ok(Inspected {
            work,
            evidence,
        })
    }
}

impl Drop for Local {
    /// 业务作用：本机调用取消或结束即撤销后续工作权，真实阻塞任务仍持有原许可直到结束。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：本会话不能再新增决定；原持久结果和未知责任均不删除。
    fn drop(&mut self) {
        self.session.revoke();
    }
}

impl Received {
    /// 业务作用：共享提交前后复验真实本机工作，不因省略网络而省略远端ACK具有的授权门。
    ///
    /// 参数说明：
    /// - `state`：同一实际节点owner。
    ///
    /// 返回：原工作当前仍有效才成功；失败不撤销已提交的原效果。
    pub(in crate::admin) fn authorize(&self, state: &AdminState) -> Result<()> {
        self.work.authorize(state)
    }
}

impl Inspected {
    /// 业务作用：创建父操作前复验本机独立检查仍属于原完整实例与期限，不能用旧证据补齐新条件。
    ///
    /// 参数说明：
    /// - `state`：原实际节点owner。
    ///
    /// 返回：检查当前资格仍成立时成功；后续执行仍需自己的发送和节点门。
    pub(in crate::admin) fn authorize(&self, state: &AdminState) -> Result<()> {
        self.work.authorize(state)
    }
}
