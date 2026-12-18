//! 运行态投递仅桥接原持久操作与当前会话，网络接收不能提前确认共享结果。

use super::{wire, Slot};
use crate::{
    admin::management::{actions::window::Window, protocol, Manager},
    config::GatewaySnapshot,
    control::runtime_actions::{
        command::{Command, Phase},
        input::decimal,
        report::Report,
    },
};
use nasa::grpc::Status;
use std::sync::{Arc, Weak};
use tokio::sync::oneshot;

pub(in crate::admin::management) struct Offer {
    command: Command,
    wire: protocol::RuntimeActionOffer,
    message: String,
    snapshot: Arc<GatewaySnapshot>,
    window: Window,
    reply: parking_lot::Mutex<Option<oneshot::Sender<Received>>>,
}

pub(in crate::admin) struct Ticket {
    manager: Weak<Manager>,
    offer: Arc<Offer>,
    reply: oneshot::Receiver<Received>,
}

pub(in crate::admin) struct Received {
    pub(in crate::admin) report: Report,
    confirmation: oneshot::Sender<()>,
}

impl Manager {
    /// 业务作用：将原共享操作已授予有限租约的运行态命令安装到共同目标槽，不提前确认 Outbox。
    ///
    /// 参数说明：
    /// - `snapshot`：当前租约与权限共同采用的完整活动实例。
    /// - `command`：原意图及当前发行者、会话、fence 和短时投递。
    ///
    /// 返回：唯一等待与清理权；目标缺席、旧计划、独立能力不足或共同容量耗尽时拒绝。
    pub(in crate::admin) fn offer_runtime_action(
        self: &Arc<Self>,
        snapshot: Arc<GatewaySnapshot>,
        command: Command,
    ) -> Result<Ticket, Status> {
        let _gate = self.publication.read();
        let plan = self.action_plan(&snapshot, &command.intent.target.baseline.cluster_id)?;
        let receiver = plan.receiver.as_ref().expect("validated receiver");
        if command.intent.target.node_id == plan.node_id
            || !receiver.nodes.contains_key(&command.intent.target.node_id)
            || !receiver
                .runtime_targets
                .contains(&command.intent.target.node_id)
        {
            return Err(Status::failed_precondition(
                "remote runtime membership unavailable",
            ));
        }
        let message = command
            .message()
            .map_err(|_| Status::invalid_argument("invalid runtime command"))?;
        let window = Window::preview(
            decimal(&command.delivery.issued_at_ms)
                .map_err(|_| Status::invalid_argument("invalid runtime issue time"))?,
            decimal(&command.delivery.expires_at_ms)
                .map_err(|_| Status::invalid_argument("invalid runtime expiry"))?,
        )
        .map_err(|_| Status::deadline_exceeded("runtime delivery window unavailable"))?;
        self.store.lock().runtime_authority(
            &plan,
            &command.intent.target.node_id,
            &command.delivery.receiving_boot_id,
            &command.delivery.session,
            command.phase,
        )?;
        let signature = receiver
            .issuer
            .as_ref()
            .expect("validated issuer")
            .sign_runtime(&plan.node_id, &command)?;
        let wire = wire::encode_offer(command.clone(), signature)?;
        let (sender, reply) = oneshot::channel();
        let offer = Arc::new(Offer {
            command,
            wire,
            message,
            snapshot,
            window,
            reply: parking_lot::Mutex::new(Some(sender)),
        });
        // 配置、材料、运行态与控制台共享固定锁序和128项上限，未知效果期间不能跨领域并行动作。
        let actions = self.action_deliveries.lock();
        let materials = self.material_action_deliveries.lock();
        let mut runtime = self.runtime_action_deliveries.lock();
        let node = &offer.command.intent.target.node_id;
        let (console_count, console_busy) = self.console_occupancy(node);
        if actions.len() + materials.len() + runtime.len() + console_count >= 128
            || console_busy
            || actions.contains_key(node)
            || materials.contains_key(node)
            || runtime.contains_key(node)
        {
            return Err(Status::resource_exhausted(
                "runtime delivery capacity unavailable",
            ));
        }
        runtime.insert(node.clone(), Slot::Action(offer.clone()));
        Ok(Ticket {
            manager: Arc::downgrade(self),
            offer,
            reply,
        })
    }
}

impl Offer {
    /// 业务作用：在心跳和结果交接前重验当前精确会话，内容相同的后来计划不能复活原投递。
    ///
    /// 参数说明：
    /// - `manager`：实际接收监听 owner。
    /// - `node`：证书已绑定的请求节点。
    /// - `boot`：本次实际接收启动。
    /// - `session`：原管理会话。
    /// - `message`：结果声明的精确投递身份；心跳读取时省略。
    ///
    /// 返回：同实例、同会话且原窗口有效才成功；不延长任何租约。
    pub(in crate::admin::management) fn authorize(
        &self,
        manager: &Manager,
        node: &str,
        boot: &str,
        session: &[u8],
        message: Option<&str>,
    ) -> Result<(), Status> {
        self.window
            .check()
            .map_err(|_| Status::deadline_exceeded("runtime delivery expired"))?;
        if manager.stopping.is_cancelled()
            || !Arc::ptr_eq(&manager.snapshots.load_full(), &self.snapshot)
            || node != self.command.intent.target.node_id
            || boot != self.command.delivery.receiving_boot_id
            || !crate::security::auth::constant_time_eq(session, &self.command.delivery.session)
            || message.is_some_and(|value| value != self.message)
        {
            return Err(Status::failed_precondition(
                "runtime delivery authority changed",
            ));
        }
        Ok(())
    }

    /// 业务作用：向已认证心跳提供原类型化消息，不确认业务效果或共享结果。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：已安装原消息的有限副本。
    pub(in crate::admin::management) fn wire(&self) -> protocol::RuntimeActionOffer {
        self.wire.clone()
    }

    /// 业务作用：借用原投递阶段，让接收门区分新增效果和旧回执查询。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：不可变原阶段，不能由结果请求覆盖。
    pub(in crate::admin::management) fn phase(&self) -> Phase {
        self.command.phase
    }

    /// 业务作用：将绑定原意图的完整报告交给唯一持久调用者，ACK 等待其事务确认。
    ///
    /// 参数说明：
    /// - `request`：已通过当前证书、会话和投递门的实际报告。
    ///
    /// 返回：事务确认等待权；非法报告、重复回报或 owner 缺席时拒绝。
    pub(in crate::admin::management) fn receive(
        &self,
        request: &protocol::RuntimeActionResultRequest,
    ) -> Result<oneshot::Receiver<()>, Status> {
        let report = wire::decode_report(
            request
                .report
                .clone()
                .ok_or_else(|| Status::invalid_argument("runtime report absent"))?,
            &self.command.intent,
        )?;
        let (confirmation, receiver) = oneshot::channel();
        self.reply
            .lock()
            .take()
            .ok_or_else(|| Status::already_exists("runtime result awaiting confirmation"))?
            .send(Received {
                report,
                confirmation,
            })
            .map_err(|_| Status::unavailable("runtime delivery owner stopped"))?;
        Ok(receiver)
    }
}

impl Ticket {
    /// 业务作用：共享结果提交前复验原发行计划、当前接收会话和投递窗口。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：原目标仍具当前权威才成功；停止、失联、换代或能力撤销时拒绝确认。
    pub(in crate::admin) fn authorize(&self) -> Result<(), Status> {
        let manager = self
            .manager
            .upgrade()
            .ok_or_else(|| Status::unavailable("runtime owner stopped"))?;
        let _gate = manager.publication.read();
        let command = &self.offer.command;
        let plan = manager.action_plan(
            &self.offer.snapshot,
            &command.intent.target.baseline.cluster_id,
        )?;
        manager.store.lock().runtime_authority(
            &plan,
            &command.intent.target.node_id,
            &command.delivery.receiving_boot_id,
            &command.delivery.session,
            command.phase,
        )?;
        self.offer.authorize(
            &manager,
            &command.intent.target.node_id,
            &command.delivery.receiving_boot_id,
            &command.delivery.session,
            Some(&self.offer.message),
        )
    }

    /// 业务作用：在运行态动作的原签发窗口内等待回报，节点沉默或发行权换代时结束本次投递。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：仍获原会话授权的回报。到期、停止或失权时报告错误，持久操作由原流程继续核实。
    pub(in crate::admin) async fn receive(&mut self) -> Result<Received, Status> {
        let manager = self
            .manager
            .upgrade()
            .ok_or_else(|| Status::unavailable("runtime owner stopped"))?;
        let received = manager
            .wait_for_action_reply(&self.offer.snapshot, &self.offer.window, &mut self.reply)
            .await?;
        // 回报和权限换代可能同时发生，交给持久事务前必须重新确认原会话与签发资格。
        self.authorize()?;
        Ok(received)
    }
}

impl Drop for Ticket {
    /// 业务作用：只回收本 Ticket 安装的精确槽，不能删除后来 owner 的投递。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：原内存槽解除，永久收据与共享操作均不删除。
    fn drop(&mut self) {
        if let Some(manager) = self.manager.upgrade() {
            let node = &self.offer.command.intent.target.node_id;
            let mut slots = manager.runtime_action_deliveries.lock();
            if slots.get(node).is_some_and(
                |current| matches!(current, Slot::Action(offer) if Arc::ptr_eq(offer, &self.offer)),
            ) {
                slots.remove(node);
            }
        }
    }
}

impl Received {
    /// 业务作用：共享结果事务提交后才开放原 RPC 的确认，ACK 丢失不改变已持久结果。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：通知仍等待的原请求，断开的请求不触发重新执行。
    pub(in crate::admin) fn confirm(self) {
        let _ = self.confirmation.send(());
    }
}
