//! 接收端只持有原用途短窗口，正文完整前不交付部分结果，失联不自动重做原生动作。

use super::{
    frame::{Frame, CHUNK},
    model::{self, Command},
    native::Reply,
    wire,
};
use crate::{
    admin::management::{protocol, Manager},
    config::GatewaySnapshot,
};
use nasa::grpc::Status;
use sha2::{Digest, Sha256};
use std::{
    sync::{Arc, Weak},
    time::Duration,
};
use tokio::sync::{oneshot, OwnedSemaphorePermit};
use zeroize::Zeroizing;

pub(in crate::admin::management) struct Offer {
    pub command: Command,
    wire: protocol::ConsoleCommand,
    snapshot: Arc<GatewaySnapshot>,
    deadline: tokio::time::Instant,
    body: Zeroizing<Vec<u8>>,
    receive: parking_lot::Mutex<Receive>,
    reply: parking_lot::Mutex<Option<oneshot::Sender<Reply>>>,
    _permit: OwnedSemaphorePermit,
}

enum Receive {
    Empty,
    Body(Head, Box<Frame>),
    Complete,
    Failed,
}

#[derive(PartialEq, Eq)]
struct Head {
    status: u16,
    etag: Option<String>,
    json: bool,
    bytes: usize,
    digest: [u8; 32],
}

pub(in crate::admin) struct Ticket {
    manager: Weak<Manager>,
    offer: Arc<Offer>,
    reply: oneshot::Receiver<Reply>,
}

impl Manager {
    /// 业务作用：把当前主体已授权的原用途安装到同一节点的排他短期投递槽，不建立持久工作流。
    ///
    /// 参数说明：
    /// - `snapshot`：接入Admin完成授权的原始完整实例。
    /// - `command`：冻结原节点、启动、会话、主体和绝对短窗口的声明。
    /// - `body`：与声明精确绑定的一份原文，不按节点或RPC重新编码。
    ///
    /// 返回：唯一等待和清理权；当前权威、目标、领域、原文或共同容量不符时不安装。
    pub(in crate::admin) fn offer_console(
        self: &Arc<Self>,
        snapshot: Arc<GatewaySnapshot>,
        command: Command,
        body: Zeroizing<Vec<u8>>,
    ) -> Result<Ticket, Status> {
        command
            .validate()
            .map_err(|_| Status::invalid_argument("invalid console request"))?;
        let _gate = self.publication.read();
        if self.stopping.is_cancelled() || !Arc::ptr_eq(&self.snapshots.load_full(), &snapshot) {
            return Err(Status::failed_precondition(
                "console issuer authority changed",
            ));
        }
        let plan = snapshot
            .admin_management
            .as_ref()
            .ok_or_else(|| Status::failed_precondition("console management unavailable"))?;
        let receiver = plan
            .receiver
            .as_ref()
            .ok_or_else(|| Status::failed_precondition("console receiver unavailable"))?;
        let signer = receiver
            .issuer
            .as_ref()
            .ok_or_else(|| Status::failed_precondition("console issuer unavailable"))?;
        let enabled = match command.purpose.family() {
            model::Family::Sources => receiver.sources,
            model::Family::Diagnostics => receiver.diagnostics,
        };
        if !enabled
            || command.cluster != signer.cluster()
            || command.issuer != plan.node_id
            || command.target.node_id == plan.node_id
        {
            return Err(Status::permission_denied("console issuance denied"));
        }
        self.store.lock().console_authority(plan, &command)?;
        if body.len() != command.body_bytes as usize
            || Sha256::digest(body.as_slice())[..] != command.body_sha256
        {
            return Err(Status::invalid_argument("console original body differs"));
        }
        let now_ms =
            super::clock::now_ms().map_err(|_| Status::unavailable("console clock unavailable"))?;
        let issued = model::decimal(&command.issued_at_ms)
            .map_err(|_| Status::invalid_argument("console issue time differs"))?;
        let expires = model::decimal(&command.expires_at_ms)
            .map_err(|_| Status::invalid_argument("console expiry differs"))?;
        if issued > now_ms || expires <= now_ms {
            return Err(Status::deadline_exceeded("console original window expired"));
        }
        let permit = self
            .console
            .requests
            .clone()
            .try_acquire_owned()
            .map_err(|_| Status::resource_exhausted("console request capacity exhausted"))?;
        let signature = signer.sign_console(&plan.node_id, &command)?;
        let wire = wire::encode(&command, signature)?;
        let (sender, reply) = oneshot::channel();
        let offer = Arc::new(Offer {
            command,
            wire,
            snapshot,
            deadline: tokio::time::Instant::now() + Duration::from_millis(expires - now_ms),
            body,
            receive: parking_lot::Mutex::new(Receive::Empty),
            reply: parking_lot::Mutex::new(Some(sender)),
            _permit: permit,
        });
        // 与持久配置、材料和运行态保持同一锁序；任一原节点责任未结束时，不开放另一领域的并行动作。
        #[cfg(all(feature = "node-actions", feature = "admin-operations-workflow-pgsql"))]
        let actions = self.action_deliveries.lock();
        #[cfg(all(feature = "node-actions", feature = "admin-operations-workflow-pgsql"))]
        let materials = self.material_action_deliveries.lock();
        #[cfg(all(feature = "node-actions", feature = "admin-operations-workflow-pgsql"))]
        let runtime = self.runtime_action_deliveries.lock();
        let mut slots = self.console.deliveries.lock();
        let node = &offer.command.target.node_id;
        #[cfg(all(feature = "node-actions", feature = "admin-operations-workflow-pgsql"))]
        if actions.len() + materials.len() + runtime.len() + slots.len() >= 128
            || actions.contains_key(node)
            || materials.contains_key(node)
            || runtime.contains_key(node)
        {
            return Err(Status::resource_exhausted(
                "console common node capacity unavailable",
            ));
        }
        if slots.contains_key(node) {
            return Err(Status::resource_exhausted("console node already busy"));
        }
        slots.insert(node.clone(), offer.clone());
        Ok(Ticket {
            manager: Arc::downgrade(self),
            offer,
            reply,
        })
    }
}

impl Offer {
    /// 业务作用：每片请求与结果复验原发行实例和原节点短窗口，轮询不能续期或拼接另一个会话。
    ///
    /// 参数说明：
    /// - `manager`：当前接收端owner。
    /// - `node`：mTLS已经绑定的实际节点。
    /// - `boot`：当前连接声明的启动身份。
    /// - `session`：该连接实际经过挑战的原令牌。
    /// - `request`：正文或结果携带的原请求身份。
    ///
    /// 返回：原完整投递仍有效时成功；不更新心跳、许可或原绝对期限。
    pub fn authorize(
        &self,
        manager: &Manager,
        node: &str,
        boot: &str,
        session: &[u8],
        request: &str,
    ) -> Result<(), Status> {
        if manager.stopping.is_cancelled()
            || !Arc::ptr_eq(&manager.snapshots.load_full(), &self.snapshot)
            || tokio::time::Instant::now() >= self.deadline
            || node != self.command.target.node_id
            || boot != self.command.target.boot_id
            || request != self.command.request_id
            || !crate::security::auth::constant_time_eq(session, &self.command.session)
        {
            return Err(Status::failed_precondition(
                "console original delivery changed",
            ));
        }
        let plan = self
            .snapshot
            .admin_management
            .as_ref()
            .expect("console admitted plan");
        manager.store.lock().console_authority(plan, &self.command)
    }

    /// 业务作用：只交付原已签名用途，不把节点当前轮询状态写入原声明。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：有限原协议声明副本，正文另行按片读取。
    pub fn wire(&self) -> protocol::ConsoleCommand {
        self.wire.clone()
    }

    /// 业务作用：固定偏移每次最多交付一片原文，目标不能读取越界内容或请求任意本地文件。
    ///
    /// 参数说明：
    /// - `offset`：目标已经连续确认的原正文偏移。
    ///
    /// 返回：同一原请求的有界片段与准确结束标志；越界或空正文额外读取拒绝。
    pub fn data(&self, offset: u32) -> Result<protocol::ConsoleDataResponse, Status> {
        let start = offset as usize;
        if start >= self.body.len() {
            return Err(Status::out_of_range("console body offset differs"));
        }
        let end = (start + CHUNK).min(self.body.len());
        Ok(protocol::ConsoleDataResponse {
            request_id: self.command.request_id.clone(),
            offset,
            data: self.body[start..end].to_vec(),
            eof: end == self.body.len(),
        })
    }

    /// 业务作用：完整、连续且头部不变的结果只交给原等待者一次，任何矛盾使该帧永久失败。
    ///
    /// 参数说明：
    /// - `request`：已通过证书、会话、用途和原投递检查的有界片段。
    ///
    /// 返回：已接收精确偏移；仅完整摘要确认后交付正文，重复或等待者失联不伪造业务确认。
    pub fn result(
        &self,
        mut request: protocol::ConsoleResultRequest,
    ) -> Result<protocol::ConsoleResultResponse, Status> {
        let data = Zeroizing::new(std::mem::take(&mut request.data));
        let mut received = self.receive.lock();
        let prior = std::mem::replace(&mut *received, Receive::Failed);
        let head = Head::decode(&request)?;
        let (original, mut frame) = match prior {
            Receive::Empty if request.offset == 0 => {
                let frame = Frame::new(
                    self.command.request_id.clone(),
                    head.bytes,
                    head.digest,
                    model::MAX_REPLY,
                )
                .map_err(|_| Status::invalid_argument("console result frame differs"))?;
                (head, Box::new(frame))
            }
            Receive::Body(original, frame) if original == head => (original, frame),
            _ => {
                return Err(Status::invalid_argument(
                    "console result head or sequence differs",
                ))
            }
        };
        let complete = if original.bytes == 0 {
            if !request.eof || !data.is_empty() {
                return Err(Status::invalid_argument("console empty result differs"));
            }
            true
        } else {
            frame
                .push(
                    &request.request_id,
                    request.offset as usize,
                    request.eof,
                    &data,
                )
                .map_err(|_| Status::invalid_argument("console result fragment differs"))?
        };
        let offset = frame.offset() as u32;
        if complete {
            let body = frame
                .finish()
                .map_err(|_| Status::invalid_argument("console result digest differs"))?;
            let reply = Reply {
                status: original.status,
                etag: original.etag,
                json: original.json,
                body,
                task: None,
            };
            self.reply
                .lock()
                .take()
                .ok_or_else(|| Status::already_exists("console result already delivered"))?
                .send(reply)
                .map_err(|_| Status::unavailable("console original waiter stopped"))?;
            *received = Receive::Complete;
        } else {
            *received = Receive::Body(original, frame);
        }
        Ok(protocol::ConsoleResultResponse {
            accepted_request_id: self.command.request_id.clone(),
            accepted_offset: offset,
            complete,
        })
    }
}

impl Head {
    /// 业务作用：只接收有限业务状态、ETag和原文摘要，不转发任意上游响应头或位置跳转。
    ///
    /// 参数说明：
    /// - `request`：结果分片重复携带的固定头部。
    ///
    /// 返回：规范有限结果头；非法状态、超限、缺摘要或控制字符立即拒绝。
    fn decode(request: &protocol::ConsoleResultRequest) -> Result<Self, Status> {
        if !(200..=599).contains(&request.status)
            || request.body_bytes as usize > model::MAX_REPLY
            || request.etag.as_ref().is_some_and(|etag| {
                etag.len() > 128 || etag.is_empty() || http::HeaderValue::from_str(etag).is_err()
            })
        {
            return Err(Status::invalid_argument(
                "console result declaration differs",
            ));
        }
        Ok(Self {
            status: request.status as u16,
            etag: request.etag.clone(),
            json: request.json,
            bytes: request.body_bytes as usize,
            digest: request
                .body_sha256
                .as_slice()
                .try_into()
                .map_err(|_| Status::invalid_argument("console result digest differs"))?,
        })
    }
}

impl Ticket {
    /// 业务作用：消费原完整结果前重新复验原投递，旧发行配置或失联节点不能交付旧事实。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：原完整权威仍有效时成功，不代表目标产生新的执行权。
    pub(in crate::admin) fn authorize(&self) -> Result<(), Status> {
        let manager = self
            .manager
            .upgrade()
            .ok_or_else(|| Status::unavailable("console issuer stopped"))?;
        self.offer.authorize(
            &manager,
            &self.offer.command.target.node_id,
            &self.offer.command.target.boot_id,
            &self.offer.command.session,
            &self.offer.command.request_id,
        )
    }

    /// 业务作用：等待完整节点决定直到原唯一期限，超时后只能显式查原请求，不能隐式重新提交用途。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：原完整有界决定；失联、取消或到期保持未知，不延长窗口。
    pub(in crate::admin) async fn receive(&mut self) -> Result<Reply, Status> {
        tokio::time::timeout_at(self.offer.deadline, &mut self.reply)
            .await
            .map_err(|_| Status::deadline_exceeded("console original result unknown"))?
            .map_err(|_| Status::unavailable("console original result unknown"))
    }
}

impl Drop for Ticket {
    /// 业务作用：只释放本请求的精确内存槽，不能删除后来的同节点请求或改变目标诊断状态。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：撤下原等待责任；节点原生结果由自己的短期收据保留，未知动作不会因此重做。
    fn drop(&mut self) {
        if let Some(manager) = self.manager.upgrade() {
            let mut slots = manager.console.deliveries.lock();
            let node = &self.offer.command.target.node_id;
            if slots
                .get(node)
                .is_some_and(|current| Arc::ptr_eq(current, &self.offer))
            {
                slots.remove(node);
            }
        }
    }
}
