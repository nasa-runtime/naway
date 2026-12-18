//! 条件检查只占用短期共同投递槽，返回证据不会创建持久操作或占据节点文件头。

use super::{wire, Slot};
use crate::{
    admin::management::{actions::window::Window, protocol, Manager},
    config::GatewaySnapshot,
    control::runtime_actions::{
        command::Phase,
        input::decimal,
        inspection::{Command, Evidence},
    },
};
use nasa::grpc::Status;
use std::sync::{Arc, Weak};
use tokio::sync::oneshot;

pub(in crate::admin::management) struct Offer {
    command: Command,
    wire: protocol::RuntimeInspectionOffer,
    message: String,
    snapshot: Arc<GatewaySnapshot>,
    window: Window,
    reply: parking_lot::Mutex<Option<oneshot::Sender<Evidence>>>,
}

pub(in crate::admin) struct Ticket {
    manager: Weak<Manager>,
    offer: Arc<Offer>,
    reply: oneshot::Receiver<Evidence>,
}

impl Manager {
    /// 业务作用：安装原只读检查到共同排他槽，不持久受理动作或生成执行fence。
    ///
    /// 参数说明：
    /// - `snapshot`：当前发行与主体授权共同采用的实例。
    /// - `command`：原完整请求和有限会话投递。
    ///
    /// 返回：唯一等待与清理权；目标、当前会话、用途或共同容量无效时拒绝。
    pub(in crate::admin) fn offer_runtime_inspection(
        self: &Arc<Self>,
        snapshot: Arc<GatewaySnapshot>,
        command: Command,
    ) -> Result<Ticket, Status> {
        let session = self.remote_runtime_inspection_session(&snapshot, &command.request)?;
        if session.token != command.session || session.boot != command.request.target.boot_id {
            return Err(Status::failed_precondition(
                "runtime inspection session changed",
            ));
        }
        let _gate = self.publication.read();
        let plan = self.action_plan(&snapshot, &command.request.target.baseline.cluster_id)?;
        let message = command
            .message()
            .map_err(|_| Status::invalid_argument("invalid runtime inspection"))?;
        let window = Window::preview(
            decimal(&command.issued_at_ms)
                .map_err(|_| Status::invalid_argument("invalid inspection issue time"))?,
            decimal(&command.expires_at_ms)
                .map_err(|_| Status::invalid_argument("invalid inspection expiry"))?,
        )
        .map_err(|_| Status::deadline_exceeded("runtime inspection window unavailable"))?;
        self.store.lock().runtime_authority(
            &plan,
            &command.request.target.node_id,
            &session.boot,
            &session.token,
            Phase::Prepare,
        )?;
        let signature = plan
            .receiver
            .as_ref()
            .expect("validated receiver")
            .issuer
            .as_ref()
            .expect("validated issuer")
            .sign_runtime_inspection(&plan.node_id, &command)?;
        let wire = wire::encode_inspection(command.clone(), signature)?;
        let (sender, reply) = oneshot::channel();
        let offer = Arc::new(Offer {
            command,
            wire,
            message,
            snapshot,
            window,
            reply: parking_lot::Mutex::new(Some(sender)),
        });
        // 配置、材料和运行态共用固定锁序与上限，读取条件不能挤出未知动作的节点责任。
        let actions = self.action_deliveries.lock();
        let materials = self.material_action_deliveries.lock();
        let mut runtime = self.runtime_action_deliveries.lock();
        let node = &offer.command.request.target.node_id;
        let (console_count, console_busy) = self.console_occupancy(node);
        if actions.len() + materials.len() + runtime.len() + console_count >= 128
            || console_busy
            || actions.contains_key(node)
            || materials.contains_key(node)
            || runtime.contains_key(node)
        {
            return Err(Status::resource_exhausted(
                "runtime inspection delivery capacity unavailable",
            ));
        }
        runtime.insert(node.clone(), Slot::Inspection(offer.clone()));
        Ok(Ticket {
            manager: Arc::downgrade(self),
            offer,
            reply,
        })
    }
}

impl Offer {
    /// 业务作用：交接前后核对同一检查窗口、实例、启动及会话，内容恢复不能复活旧投递。
    ///
    /// 参数说明：
    /// - `manager`：实际接收 owner。
    /// - `node`：证书绑定的目标。
    /// - `boot`：当前报告启动。
    /// - `session`：当前实际会话。
    /// - `message`：结果摘要，心跳时省略。
    ///
    /// 返回：原完整投递仍有效才成功；不延长节点新鲜度。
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
            .map_err(|_| Status::deadline_exceeded("runtime inspection expired"))?;
        if manager.stopping.is_cancelled()
            || !Arc::ptr_eq(&manager.snapshots.load_full(), &self.snapshot)
            || node != self.command.request.target.node_id
            || boot != self.command.request.target.boot_id
            || !crate::security::auth::constant_time_eq(session, &self.command.session)
            || message.is_some_and(|value| value != self.message)
        {
            return Err(Status::failed_precondition(
                "runtime inspection authority changed",
            ));
        }
        Ok(())
    }

    /// 业务作用：向原认证心跳提供同一类型化只读消息。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：原有界消息副本，不确认业务效果。
    pub(in crate::admin::management) fn wire(&self) -> protocol::RuntimeInspectionOffer {
        self.wire.clone()
    }

    /// 业务作用：把严格绑定的节点条件交给原唯一等待者，不生成持久动作结果。
    ///
    /// 参数说明：
    /// - `request`：已经通过证书与原投递授权的条件结果。
    ///
    /// 返回：原证据交接成功；重复、畸形或等待者缺席均拒绝。
    pub(in crate::admin::management) fn receive(
        &self,
        request: &protocol::RuntimeInspectionResultRequest,
    ) -> Result<(), Status> {
        let evidence = wire::decode_inspection_evidence(
            request
                .evidence
                .clone()
                .ok_or_else(|| Status::invalid_argument("runtime inspection evidence absent"))?,
            &self.command.request,
        )?;
        self.reply
            .lock()
            .take()
            .ok_or_else(|| Status::already_exists("runtime inspection already reported"))?
            .send(evidence)
            .map_err(|_| Status::unavailable("runtime inspection owner stopped"))
    }
}

impl Ticket {
    /// 业务作用：消费证据前复验原完整基线和会话，过期证据不能直接成为新操作条件。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：当前原条件仍成立才成功；后续执行仍需自己的重新授权。
    pub(in crate::admin) fn authorize(&self) -> Result<(), Status> {
        let manager = self
            .manager
            .upgrade()
            .ok_or_else(|| Status::unavailable("runtime inspection owner stopped"))?;
        let session = manager
            .remote_runtime_inspection_session(&self.offer.snapshot, &self.offer.command.request)?;
        self.offer.authorize(
            &manager,
            &self.offer.command.request.target.node_id,
            &session.boot,
            &session.token,
            Some(&self.offer.message),
        )
    }

    /// 业务作用：等待原节点的实际条件结果，不把消息受理当作可执行证明。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：原请求绑定证据；失联或取消不创建任何动作责任。
    pub(in crate::admin) async fn receive(&mut self) -> Result<Evidence, Status> {
        (&mut self.reply)
            .await
            .map_err(|_| Status::unavailable("runtime inspection evidence unavailable"))
    }
}

impl Drop for Ticket {
    /// 业务作用：只清理本检查持有的精确槽，不能删除后来的执行投递。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：解除原内存等待责任，不改变节点文件状态。
    fn drop(&mut self) {
        if let Some(manager) = self.manager.upgrade() {
            let node = &self.offer.command.request.target.node_id;
            let mut slots = manager.runtime_action_deliveries.lock();
            if slots.get(node).is_some_and(
                |slot| matches!(slot, Slot::Inspection(offer) if Arc::ptr_eq(offer, &self.offer)),
            ) {
                slots.remove(node);
            }
        }
    }
}
