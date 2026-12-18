//! 独立条件检查只读取实际节点权威，不创建持久动作头或调用原生业务效果。

use super::{admission::Session, wire};
use crate::{
    admin::{
        management::{protocol, reporter::timed_request, RPC_TIMEOUT},
        AdminState,
    },
    config::GatewaySnapshot,
    control::runtime_actions::{
        authorization::{self, Access},
        input::Action,
        inspection::{Command, EffectAuthority, Evidence, Outcome},
    },
};
use anyhow::{ensure, Context, Result};
use std::{
    sync::{atomic::Ordering, Arc},
    time::Duration,
};
use tokio::sync::OwnedSemaphorePermit;

pub(super) struct Work {
    command: Command,
    active: Arc<GatewaySnapshot>,
    session: Arc<Session>,
    window: Arc<super::super::actions::window::Window>,
    _permit: OwnedSemaphorePermit,
}

impl Work {
    /// 业务作用：验签后取得共同节点许可，条件读取不能绕过运行态开关或占用第二条动作执行线。
    ///
    /// 参数说明：
    /// - `state`：真实节点的发布实例和共同动作容量。
    /// - `session`：已验证挑战且未撤销的同一连接。
    /// - `command`：原完整目标、主体与类型化动作。
    /// - `signature`：独立检查用途证明。
    ///
    /// 返回：当前有效的只读工作；无持久写入或业务副作用。
    pub(super) fn accept(
        state: &AdminState,
        session: Arc<Session>,
        command: Command,
        signature: &str,
    ) -> Result<Arc<Self>> {
        let message = session.verify_inspection(&command, signature)?;
        let permit = state
            .management
            .action_permits
            .clone()
            .try_acquire_owned()
            .map_err(|_| anyhow::anyhow!("runtime inspection worker is busy"))?;
        let window = session.inspection_window(&command, message)?;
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

    /// 业务作用：在读取前后同时核对当前读取权和精确风险执行权，读取本身不授予执行资格。
    ///
    /// 参数说明：
    /// - `state`：同一节点的当前发布 owner。
    ///
    /// 返回：原启动、原实例、原配置、当前会话及权限均有效才成功；换代不能复活旧检查。
    pub(super) fn authorize(&self, state: &AdminState) -> Result<()> {
        self.window.check()?;
        self.session
            .authorize_inspection(state, &self.active, &self.command)?;
        ensure!(
            state.ready.load(Ordering::Acquire),
            "runtime inspection node is not ready"
        );
        let request = &self.command.request;
        for access in [Access::Read, Access::Execute] {
            authorization::check_action(
                &self.active,
                &request.principal,
                &request.scope,
                &request.action,
                access,
            )?;
        }
        Ok(())
    }
}

/// 业务作用：在发布锁内确认原基线和实际原生能力，检查不会受理动作、清缓存、写事实或发送关闭信号。
///
/// 参数说明：
/// - `state`：真实节点的永久基线与已发布运行资源。
/// - `work`：持共同许可且已经验签的原只读工作。
///
/// 返回：原完整请求绑定的当前节点权威；能力缺席如实标为未支持，基线变化则拒绝。
pub(super) async fn inspect(state: Arc<AdminState>, work: Arc<Work>) -> Result<Evidence> {
    let _publication =
        tokio::time::timeout(Duration::from_secs(2), state.apply_coordinator.lock_owned())
            .await
            .context("runtime inspection publication unavailable")?;
    work.authorize(&state)?;
    let observation = state
        .config_history
        .node_observation(work.active.clone())
        .await;
    work.authorize(&state)?;
    let request = &work.command.request;
    // 当前基线必须完整且空闲；读取旧目录或不同受理代际不能成为后续创建依据。
    ensure!(
        observation.baseline.as_ref() == Some(&request.target.baseline),
        "runtime inspection original baseline changed"
    );
    let effect = match &request.action {
        Action::Connections {
            ..
        } => Some(EffectAuthority::Local),
        Action::CacheInvalidate {
            ..
        } => {
            super::cache::inspection(
                &state,
                &work.active,
                &request.action,
                &request.target.baseline.cluster_id,
            )
            .await?
        }
        Action::Blacklist {
            ..
        }
        | Action::InterfaceDisable {
            ..
        } => {
            super::facts::inspection(
                &state,
                &work.active,
                &request.action,
                &request.target.baseline.cluster_id,
            )
            .await?
        }
    };
    let outcome = if let Some(effect) = effect {
        Outcome::Available {
            authority_sha256: authorization::authority(&work.active, &request.scope)
                .context("runtime inspection authority unavailable")?,
            effect,
        }
    } else {
        Outcome::Unsupported
    };
    let evidence = Evidence {
        schema: 1,
        request_sha256: request.fingerprint()?,
        outcome,
    };
    evidence.validate(request)?;
    work.authorize(&state)?;
    Ok(evidence)
}

/// 业务作用：将实际只读结果交回原认证连接，ACK只确认条件报告交接，不代表创建或执行动作。
///
/// 参数说明：
/// - `state`：当前真实节点。
/// - `client`：同一挑战会话的管理连接。
/// - `work`：检查全程持有的共同许可。
///
/// 返回：结果身份及当前权限仍成立才成功；超时不会产生业务副作用。
pub(super) async fn execute(
    state: Arc<AdminState>,
    mut client: protocol::node_management_client::NodeManagementClient<nasa::grpc::Channel>,
    work: Arc<Work>,
) -> Result<()> {
    let evidence = inspect(state.clone(), work.clone()).await?;
    work.authorize(&state)?;
    let command = &work.command;
    let offer_id = command.message()?;
    let response = client
        .runtime_inspection_result(timed_request(
            protocol::RuntimeInspectionResultRequest {
                node_id: command.request.target.node_id.clone(),
                boot_id: command.request.target.boot_id.clone(),
                session: command.session.to_vec(),
                offer_id: offer_id.clone(),
                evidence: Some(wire::encode_inspection_evidence(
                    &evidence,
                    &command.request,
                )?),
            },
            tokio::time::Instant::now() + RPC_TIMEOUT,
        )?)
        .await?
        .into_inner();
    ensure!(
        response.accepted_offer_id == offer_id,
        "runtime inspection acknowledgement differs"
    );
    work.authorize(&state)
}
