//! 节点工作绑定独立开关、原会话和精确风险权限，发行签名本身不授予副作用资格。

use crate::{
    admin::{
        management::{actions::window::Window, issuer::Verifier, Plan},
        AdminState,
    },
    config::GatewaySnapshot,
    control::runtime_actions::{
        authorization::{self, Access},
        command::{Command, Phase},
        input::decimal,
    },
};
use anyhow::{ensure, Context, Result};
use std::sync::{atomic::Ordering, Arc};
use tokio::sync::OwnedSemaphorePermit;
use tokio_util::sync::CancellationToken;

pub(in crate::admin::management) struct Session {
    plan: Arc<Plan>,
    issuer: Arc<Verifier>,
    pub(super) token: [u8; 32],
    expires_at: u64,
    revoked: CancellationToken,
    window: parking_lot::Mutex<Option<(String, Arc<Window>)>>,
}

pub(in crate::admin::management) struct Work {
    command: Command,
    active: Arc<GatewaySnapshot>,
    session: Arc<Session>,
    window: Arc<Window>,
    _permit: OwnedSemaphorePermit,
}

impl Session {
    /// 业务作用：为同进程数据目标建立可撤销的独立会话，复用当前计划中已经配对验证的发行公钥。
    ///
    /// 参数说明：
    /// - `plan`：本机真实控制面已验证的精确活动管理计划。
    ///
    /// 返回：只属于当前本机工作的随机会话；独立开关、发行身份或熵源缺席则拒绝。
    #[cfg(feature = "admin-operations-workflow-pgsql")]
    pub(super) fn local(plan: Arc<Plan>) -> Result<Arc<Self>> {
        ensure!(
            plan.runtime_actions_enabled,
            "local runtime actions disabled"
        );
        let receiver = plan
            .receiver
            .as_ref()
            .context("local runtime receiver unavailable")?;
        let issuer = receiver
            .issuer
            .as_ref()
            .context("local runtime issuer unavailable")?;
        let verifier = issuer.local_verifier(&plan.node_id);
        let expires_at = receiver.expires_at;
        let mut token = [0_u8; 32];
        getrandom::getrandom(&mut token).context("local runtime session entropy unavailable")?;
        Ok(Arc::new(Self {
            plan,
            issuer: verifier,
            token,
            expires_at,
            revoked: CancellationToken::new(),
            window: parking_lot::Mutex::new(None),
        }))
    }

    /// 业务作用：核对只读检查的独立证明，不把原生执行签名或自报会话当作检查权威。
    ///
    /// 参数说明：
    /// - `command`：完整检查请求与当前短期投递。
    /// - `signature`：独立用途签名。
    ///
    /// 返回：同一挑战会话中的精确消息摘要；不授予业务副作用资格。
    pub(super) fn verify_inspection(
        &self,
        command: &crate::control::runtime_actions::inspection::Command,
        signature: &str,
    ) -> Result<String> {
        Ok(self
            .issuer
            .verify_runtime_inspection(command, signature, &self.token)?)
    }

    /// 业务作用：同一检查消息复用首次单调窗口，重复投递不能以新的本地计时延长权威。
    ///
    /// 参数说明：
    /// - `command`：同次已经完整验签的检查。
    /// - `message`：独立域中绑定原字段的消息身份。
    ///
    /// 返回：有界窗口；非法或已过期时间拒绝。
    pub(super) fn inspection_window(
        &self,
        command: &crate::control::runtime_actions::inspection::Command,
        message: String,
    ) -> Result<Arc<Window>> {
        let mut retained = self.window.lock();
        if let Some((_, window)) = retained.as_ref().filter(|(key, _)| key == &message) {
            return Ok(window.clone());
        }
        let window = Arc::new(Window::preview(
            decimal(&command.issued_at_ms)?,
            decimal(&command.expires_at_ms)?,
        )?);
        *retained = Some((message, window.clone()));
        Ok(window)
    }

    /// 业务作用：只读检查仍必须属于当前就绪实例和原启动，撤销连接或配置发布立即使旧工作失权。
    ///
    /// 参数说明：
    /// - `state`：真实节点及当前发布 owner。
    /// - `active`：检查受理时冻结的完整快照。
    /// - `command`：已验签的原节点条件。
    ///
    /// 返回：原会话和精确配置仍有效才成功；检查不能替代后续执行的再次授权。
    pub(super) fn authorize_inspection(
        &self,
        state: &AdminState,
        active: &Arc<GatewaySnapshot>,
        command: &crate::control::runtime_actions::inspection::Command,
    ) -> Result<()> {
        let current = state.snap.load_full();
        let target = &command.request.target;
        // 只读条件也不能跨启动或跨发布实例拼装；内容恢复相同不复活旧会话。
        ensure!(
            !state.management.stopping.is_cancelled()
                && state.mode.runs_data()
                && !self.revoked.is_cancelled()
                && super::super::runtime::unix_seconds() < self.expires_at
                && Arc::ptr_eq(&current, active)
                && current
                    .admin_management
                    .as_ref()
                    .is_some_and(|plan| Arc::ptr_eq(plan, &self.plan))
                && self.plan.runtime_actions_enabled
                && self.plan.node_id == target.node_id
                && state.monitor.boot_id() == target.boot_id
                && current.version == decimal(&target.config_version)?
                && current.config_fingerprint
                    == Some(u64::from_str_radix(&target.config_fingerprint, 16)?)
                && current.admin_audit.enabled
                && current.admin_audit.fsync,
            "runtime inspection current authority changed"
        );
        Ok(())
    }

    /// 业务作用：只从已握手的原计划目标建立独立运行态会话，配置动作开关不能隐式开放本领域。
    ///
    /// 参数说明：
    /// - `plan`：同一已发布实例的管理计划。
    /// - `issuer`：真实连接挑战已经验证的发行者。
    /// - `token`：该连接当前成功取得的随机会话。
    ///
    /// 返回：默认关闭且可撤销的会话；未授权目标或非法令牌拒绝，不创建后台任务。
    pub(super) fn new(plan: Arc<Plan>, issuer: Arc<Verifier>, token: &[u8]) -> Result<Arc<Self>> {
        ensure!(plan.runtime_actions_enabled, "runtime actions disabled");
        let expires_at = plan
            .targets
            .iter()
            .find(|target| {
                target
                    .issuer
                    .as_ref()
                    .is_some_and(|candidate| Arc::ptr_eq(candidate, &issuer))
            })
            .context("runtime issuer does not belong to this plan")?
            .expires_at;
        Ok(Arc::new(Self {
            plan,
            issuer,
            token: token
                .try_into()
                .map_err(|_| anyhow::anyhow!("invalid runtime session"))?,
            expires_at,
            revoked: CancellationToken::new(),
            window: parking_lot::Mutex::new(None),
        }))
    }

    /// 业务作用：连接失效即撤销新的运行态决定，任务保留的Arc不能延长原连接权威。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：后续授权门立即拒绝；已经发生的效果仍由原持久记录负责，不自动回滚。
    pub(super) fn revoke(&self) {
        self.revoked.cancel();
    }
}

impl Work {
    /// 业务作用：验签后取得与配置和材料共用的唯一节点动作容量，命令重投不能挤出实际工作。
    ///
    /// 参数说明：
    /// - `state`：当前节点及全进程动作容量。
    /// - `session`：原挑战绑定且未撤销的运行态会话。
    /// - `command`：完整冻结意图与当前短时投递。
    /// - `signature`：绑定全部原意图、阶段、会话和期限的独立域签名。
    ///
    /// 返回：持有实际许可的原工作；验签、容量、当前权限或实例失败时没有持久副作用。
    pub(super) fn accept(
        state: &AdminState,
        session: Arc<Session>,
        command: Command,
        signature: &str,
    ) -> Result<Arc<Self>> {
        let message = session
            .issuer
            .verify_runtime(&command, signature, &session.token)?;
        let permit = state
            .management
            .action_permits
            .clone()
            .try_acquire_owned()
            .map_err(|_| anyhow::anyhow!("runtime action worker is busy"))?;
        let window = {
            let mut retained = session.window.lock();
            if let Some((_, window)) = retained.as_ref().filter(|(key, _)| key == &message) {
                window.clone()
            } else {
                let mut expires_at_ms = decimal(&command.delivery.expires_at_ms)?;
                if matches!(command.phase, Phase::Prepare | Phase::Execute) {
                    if let Some(fact_expires_at_ms) = &command.intent.expires_at_ms {
                        // 原事实的绝对寿命同时限制执行权；换发行者或新投递不能从当前时刻重新获得TTL。
                        expires_at_ms = expires_at_ms.min(decimal(fact_expires_at_ms)?);
                    }
                }
                let window = Arc::new(Window::preview(
                    decimal(&command.delivery.issued_at_ms)?,
                    expires_at_ms,
                )?);
                *retained = Some((message, window.clone()));
                window
            }
        };
        let work = Arc::new(Self {
            command,
            active: state.snap.load_full(),
            session,
            window,
            _permit: permit,
        });
        work.authorize(state)?;
        Ok(work)
    }

    /// 业务作用：在每次持久决定或原生效果前复验当前精确权限，查询与关闭不取得重新执行资格。
    ///
    /// 参数说明：
    /// - `state`：同一真实节点owner及当前已发布快照。
    ///
    /// 返回：原会话、实例、启动、期限和当前主体同时有效才成功；失权后停止新增副作用。
    pub(super) fn authorize(&self, state: &AdminState) -> Result<()> {
        self.window.check()?;
        let current = state.snap.load_full();
        let intent = &self.command.intent;
        // 原实例与原会话都必须存活；A→B→A的内容相同不能复活已经撤销的工作权。
        ensure!(
            !state.management.stopping.is_cancelled()
                && state.mode.runs_data()
                && !self.session.revoked.is_cancelled()
                && super::super::runtime::unix_seconds() < self.session.expires_at
                && Arc::ptr_eq(&current, &self.active)
                && current
                    .admin_management
                    .as_ref()
                    .is_some_and(|plan| Arc::ptr_eq(plan, &self.session.plan))
                && self.session.plan.runtime_actions_enabled
                && self.session.plan.node_id == intent.target.node_id
                && state.monitor.boot_id() == self.command.delivery.receiving_boot_id
                && current.admin_audit.enabled
                && current.admin_audit.fsync,
            "runtime action current authority changed"
        );
        let access = match self.command.phase {
            Phase::Query => Access::Read,
            Phase::Cancel | Phase::Release => Access::Release,
            Phase::Prepare | Phase::Execute => Access::Execute,
        };
        if access == Access::Execute {
            // 只有新增业务效果要求原配置仍就绪；重启后的只读查询仍可观察未知记录，不能冒充恢复执行。
            ensure!(
                state.ready.load(Ordering::Acquire)
                    && current.version == decimal(&intent.target.config_version)?
                    && current.config_fingerprint
                        == Some(u64::from_str_radix(&intent.target.config_fingerprint, 16)?),
                "runtime original configuration changed"
            );
        }
        authorization::check(&current, intent, access)
    }

    /// 业务作用：向持久节点执行体借用同次验签的原命令，后续阶段不能换目标、期限或主体。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：本工作许可绑定的不可变完整命令。
    pub(super) fn command(&self) -> &Command {
        &self.command
    }

    /// 业务作用：让准备与执行使用受理时的原配置实例，实际决定前仍必须复验其当前资格。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：本工作冻结的原活动快照，不从后来目录补齐或刷新原基线。
    pub(super) fn active(&self) -> &GatewaySnapshot {
        &self.active
    }
}
