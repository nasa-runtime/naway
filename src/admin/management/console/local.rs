//! 接入进程作为明确目标时仍使用同一原生授权与短期收据，不以本机调用绕过节点动作许可。

use super::{
    clock,
    model::{Command, Purpose},
    native::{self, Reply},
    receipts::Admission,
};
use crate::admin::{management::Manager, AdminState};
use anyhow::{ensure, Result};
use std::{sync::Arc, time::Instant};
use zeroize::Zeroizing;

struct Decision<'a> {
    state: &'a AdminState,
    command: &'a Command,
}

impl Drop for Decision<'_> {
    /// 业务作用：本机 HTTP 等待被取消后保留原未知决定，不能通过断连重新开放一次原生副作用。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：仅原执行槽转未知；已完成决定不变。
    fn drop(&mut self) {
        self.state
            .management
            .console
            .receipts
            .lock()
            .abandon(self.command);
    }
}

impl Manager {
    /// 业务作用：让明确选中的本进程与远端节点使用相同身份、许可、原生效果和只读核实合同。
    ///
    /// 参数说明：
    /// - `state`：通过当前 HTTP 认证的接入状态，也是本次实际目标。
    /// - `command`：原请求键绑定的完整用途和不可续期窗口。
    /// - `body`：原文正文，长度及摘要由原生适配器复验。
    ///
    /// 返回：同一原生有界决定；当前失权、容量、取消、缺收据或截止均不重新执行。
    pub(in crate::admin) async fn local_console(
        &self,
        state: Arc<AdminState>,
        command: &Command,
        body: Zeroizing<Vec<u8>>,
    ) -> Result<Arc<Reply>> {
        command.validate()?;
        let now = clock::now_ms()?;
        let expires = super::model::decimal(&command.expires_at_ms)?;
        ensure!(
            super::model::decimal(&command.issued_at_ms)? <= now && now < expires,
            "console original window expired"
        );
        let plan = state
            .snap
            .load_full()
            .admin_management
            .clone()
            .ok_or_else(|| anyhow::anyhow!("console local plan unavailable"))?;
        ensure!(
            command.issuer == plan.node_id && !self.stopping.is_cancelled(),
            "console local issuer differs"
        );
        let signer = plan
            .receiver
            .as_ref()
            .and_then(|receiver| receiver.issuer.as_ref())
            .ok_or_else(|| anyhow::anyhow!("console local issuer unavailable"))?;
        signer.sign_console(&plan.node_id, command)?;
        native::authorize(&state, command, None)?;
        let _node = self.console.node_jobs.clone().try_acquire_owned()?;
        // 本机目标与远端接收任务共用实际动作许可，不能在配置或材料动作期间另开诊断副作用。
        #[cfg(feature = "node-actions")]
        let _action = self.action_permits.clone().try_acquire_owned()?;
        let deadline =
            tokio::time::Instant::now() + std::time::Duration::from_millis(expires - now);
        tokio::time::timeout_at(deadline, async {
            if let Purpose::Resolve {
                original_request,
                ..
            } = &command.purpose
            {
                let (original, reply) = self
                    .console
                    .receipts
                    .lock()
                    .resolve(command, original_request, Instant::now())?
                    .ok_or_else(|| anyhow::anyhow!("console original result remains unknown"))?;
                native::authorize(&state, &original, reply.task.as_deref())?;
                return Ok(reply);
            }
            let admission =
                self.console
                    .receipts
                    .lock()
                    .begin(command, Instant::now(), clock::now_ms()?)?;
            let reply = match admission {
                Admission::Known(reply) => reply,
                Admission::Unknown => anyhow::bail!("console original result remains unknown"),
                Admission::Execute => {
                    // 原决定先占位，后续原生调用或取消失败都不能删除原身份再执行一次。
                    let _decision = Decision {
                        state: &state,
                        command,
                    };
                    let reply = native::execute(state.clone(), command, body).await;
                    // 先结束结果写入临界区，再让退出守卫复核未知态，避免清理时重入同一收据锁。
                    let committed = {
                        let mut receipts = self.console.receipts.lock();
                        receipts.finish(command, reply)
                    };
                    committed?
                        .ok_or_else(|| anyhow::anyhow!("console original result remains unknown"))?
                }
            };
            native::authorize(&state, command, reply.task.as_deref())?;
            Ok(reply)
        })
        .await
        .map_err(|_| anyhow::anyhow!("console original result remains unknown"))?
    }
}
