//! 运行态工作复用已认证管理连接，取消网络等待不能释放仍在执行的节点许可。

use super::{inspection, node, wire, Session, Work};
use crate::admin::{
    management::{issuer::Verifier, protocol, reporter::timed_request, Plan, RPC_TIMEOUT},
    AdminState,
};
use anyhow::{ensure, Context, Result};
use nasa::grpc::Channel as GrpcChannel;
use std::{sync::Arc, time::Duration};
use tokio_util::task::AbortOnDropHandle;

type Client = protocol::node_management_client::NodeManagementClient<GrpcChannel>;

#[derive(Default)]
pub(in crate::admin::management) struct Channel {
    session: Option<Arc<Session>>,
    task: Option<AbortOnDropHandle<()>>,
}

impl Channel {
    /// 业务作用：让只读条件检查复用同一运行态通道和许可，不能与原执行工作并发占用网络预算。
    ///
    /// 参数说明：
    /// - `state`：真实节点及当前独立能力。
    /// - `client`：已经验证发行者的当前管理连接。
    /// - `offer`：原严格检查消息。
    ///
    /// 返回：只读工作已受理或明确拒绝；不创建持久动作或业务副作用。
    pub(in crate::admin::management) fn start_inspection(
        &mut self,
        state: Arc<AdminState>,
        client: Client,
        offer: protocol::RuntimeInspectionOffer,
    ) -> Result<()> {
        ensure!(!self.busy(), "runtime action channel busy");
        let (command, signature) = wire::decode_inspection(offer)?;
        let work = inspection::Work::accept(
            &state,
            self.session
                .clone()
                .context("runtime session unavailable")?,
            command,
            &signature,
        )?;
        self.task = Some(AbortOnDropHandle::new(tokio::spawn(async move {
            let _ = tokio::time::timeout(
                Duration::from_secs(20),
                inspection::execute(state, client, work),
            )
            .await;
        })));
        Ok(())
    }

    /// 业务作用：挑战成功后建立独立运行态会话，关闭开关不能继承配置或材料的执行资格。
    ///
    /// 参数说明：
    /// - `plan`：握手实际采用的完整发布计划。
    /// - `issuer`：该目标已经通过挑战的发行身份。
    /// - `token`：接收端为当前启动签发的会话。
    ///
    /// 返回：安装新会话或保持禁用；旧会话先撤销，非法受信身份拒绝。
    pub(in crate::admin::management) fn open(
        &mut self,
        plan: Arc<Plan>,
        issuer: Option<Arc<Verifier>>,
        token: &[u8],
    ) -> Result<()> {
        self.clear();
        if plan.runtime_actions_enabled {
            self.session = Some(Session::new(
                plan,
                issuer.context("runtime issuer missing")?,
                token,
            )?);
        }
        Ok(())
    }

    /// 业务作用：目标失效时立即撤销执行权，再取消原连接的网络等待。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：新步骤失权，已进入的阻塞工作继续持有实际许可及永久责任。
    pub(in crate::admin::management) fn clear(&mut self) {
        if let Some(session) = self.session.take() {
            session.revoke();
        }
        self.task.take();
    }

    /// 业务作用：为心跳与唯一动作保留两条在途流预算，结束后恢复普通目录传输。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：仍有网络等待时为真；实际节点容量另由工作许可负责。
    pub(in crate::admin::management) fn busy(&mut self) -> bool {
        if self.task.as_ref().is_some_and(|task| task.is_finished()) {
            self.task.take();
        }
        self.task.is_some()
    }

    /// 业务作用：在派发前验证独立签名和当前权限，不能把普通心跳响应当作业务授权。
    ///
    /// 参数说明：
    /// - `state`：真实节点与永久收据的共同 owner。
    /// - `client`：当前目标复用的 mTLS 连接。
    /// - `offer`：完整原意图及有界投递证明。
    ///
    /// 返回：单个工作已受理或明确拒绝；没有排队，也不确认远端共享结果。
    pub(in crate::admin::management) fn start(
        &mut self,
        state: Arc<AdminState>,
        client: Client,
        offer: protocol::RuntimeActionOffer,
    ) -> Result<()> {
        ensure!(!self.busy(), "runtime action channel busy");
        let (command, signature) = wire::decode_offer(offer)?;
        let work = Work::accept(
            &state,
            self.session
                .clone()
                .context("runtime session unavailable")?,
            command,
            &signature,
        )?;
        self.task = Some(AbortOnDropHandle::new(tokio::spawn(async move {
            // 超时只终止等待；唯一 Entered 与实际许可仍由节点执行体保留，不能自动再执行。
            let _ =
                tokio::time::timeout(Duration::from_secs(20), execute(state, client, work)).await;
        })));
        Ok(())
    }
}

impl Drop for Channel {
    /// 业务作用：报告器移除目标时撤销原会话，不能让保留的 Arc 延长失效连接的写权。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：停止网络等待，永久未知效果仍由原操作负责。
    fn drop(&mut self) {
        self.clear();
    }
}

/// 业务作用：执行或查询唯一原收据，收到共享提交确认后才完成本轮网络工作。
///
/// 参数说明：
/// - `state`：当前节点及原持久 owner。
/// - `client`：同一已验证发行者的连接。
/// - `work`：贯穿执行与结果发送的原工作权。
///
/// 返回：ACK 身份和当前授权均成立才成功；失联不倒推已发生效果，也不重新执行。
async fn execute(state: Arc<AdminState>, mut client: Client, work: Arc<Work>) -> Result<()> {
    let offer_id = work.command().message()?;
    let report = node::process(state.clone(), work.clone()).await?;
    work.authorize(&state)?;
    let response = client
        .runtime_action_result(timed_request(
            protocol::RuntimeActionResultRequest {
                node_id: work.command().intent.target.node_id.clone(),
                boot_id: work.command().delivery.receiving_boot_id.clone(),
                session: work.command().delivery.session.to_vec(),
                offer_id: offer_id.clone(),
                report: Some(wire::encode_report(&report, &work.command().intent)?),
            },
            tokio::time::Instant::now() + RPC_TIMEOUT,
        )?)
        .await?
        .into_inner();
    ensure!(
        response.accepted_offer_id == offer_id,
        "runtime result acknowledgement differs"
    );
    work.authorize(&state)
}
