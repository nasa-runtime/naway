//! 节点沿已验证发行者的复用连接处理一份固定用途，失去响应后只保留原决定供明确核实。

use super::{
    clock,
    frame::{Frame, CHUNK},
    model::{Command, Purpose},
    native::{self, Reply},
    receipts::Admission,
    wire,
};
use crate::admin::{
    management::{issuer::Verifier, protocol, reporter::timed_request, Plan, RPC_TIMEOUT},
    AdminState,
};
use nasa::grpc::{Channel as GrpcChannel, Status};
use sha2::{Digest, Sha256};
use std::{
    sync::Arc,
    time::{Duration, Instant},
};
use tokio_util::{sync::CancellationToken, task::AbortOnDropHandle};
use zeroize::Zeroizing;

type Client = protocol::node_management_client::NodeManagementClient<GrpcChannel>;

#[derive(Default)]
pub(in crate::admin::management) struct Channel {
    binding: Option<Arc<Binding>>,
    task: Option<AbortOnDropHandle<()>>,
}

struct Binding {
    plan: Arc<Plan>,
    issuer: Arc<Verifier>,
    session: [u8; 32],
    expires_at: u64,
    revoked: CancellationToken,
}

struct Work {
    binding: Arc<Binding>,
    command: Command,
    deadline: tokio::time::Instant,
}

struct DecisionGuard<'a> {
    state: &'a AdminState,
    command: &'a Command,
}

impl Drop for DecisionGuard<'_> {
    /// 业务作用：只归还本次首次执行者被取消的正文预算，不能把未知动作重新开放或覆盖已提交的结果。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：仍在执行的同一决定转未知；完整结果和其它请求保持原样。
    fn drop(&mut self) {
        self.state
            .management
            .console
            .receipts
            .lock()
            .abandon(self.command);
    }
}

impl Channel {
    /// 业务作用：只在发行者挑战成功后绑定原会话，领域关闭时不保留可受理的后台身份。
    ///
    /// 参数说明：
    /// - `plan`：原连接完成握手的同代计划。
    /// - `issuer`：本地明确信任并已经验证的发行者。
    /// - `session`：挑战成功的原随机令牌。
    /// - `expires_at`：本连接实际客户端证书到期时刻。
    ///
    /// 返回：建立唯一会话或保持关闭；缺少明确发行者、令牌不完整时拒绝。
    pub fn open(
        &mut self,
        plan: Arc<Plan>,
        issuer: Option<Arc<Verifier>>,
        session: &[u8],
        expires_at: u64,
    ) -> Result<(), Status> {
        self.clear();
        if plan.sources_enabled || plan.diagnostics_enabled {
            self.binding = Some(Arc::new(Binding {
                plan,
                issuer: issuer
                    .ok_or_else(|| Status::permission_denied("console trusted issuer absent"))?,
                session: session
                    .try_into()
                    .map_err(|_| Status::permission_denied("console session differs"))?,
                expires_at,
                revoked: CancellationToken::new(),
            }));
        }
        Ok(())
    }

    /// 业务作用：先撤销原身份再取消网络等待，后台Arc不能在连接失败后继续产生副作用或交付正文。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：原会话不再受理；已启动只读阻塞构建仍由其原生许可承担清理责任。
    pub fn clear(&mut self) {
        if let Some(binding) = self.binding.take() {
            binding.revoked.cancel();
        }
        self.task.take();
    }

    /// 业务作用：唯一工作句柄跟随实际网络任务结束释放，不保存已结束任务列表。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：尚有原用途工作在途时为真。
    pub fn busy(&mut self) -> bool {
        if self.task.as_ref().is_some_and(|task| task.is_finished()) {
            self.task.take();
        }
        self.task.is_some()
    }

    /// 业务作用：验签和原短窗口确认后取得实际节点许可，一次任务只决定一次原生用途，不排队或自动重放。
    ///
    /// 参数说明：
    /// - `state`：目标节点的实际来源、诊断、权限及有界资源。
    /// - `client`：同一受信管理端点的复用通道。
    /// - `offer`：本次空闲轮询收到的固定签名用途。
    ///
    /// 返回：唯一后台工作开始或明确拒绝；拒绝不释放其它动作正在使用的许可。
    pub fn start(
        &mut self,
        state: Arc<AdminState>,
        mut client: Client,
        offer: protocol::ConsoleCommand,
    ) -> Result<(), Status> {
        if self.busy() {
            return Err(Status::resource_exhausted("console node channel busy"));
        }
        let binding = self
            .binding
            .as_ref()
            .ok_or_else(|| Status::permission_denied("console node consent absent"))?
            .clone();
        let (command, signature) = wire::decode(offer)?;
        binding
            .issuer
            .verify_console(&command, &signature, &binding.session)?;
        let now_ms =
            clock::now_ms().map_err(|_| Status::unavailable("console clock unavailable"))?;
        let issued = super::model::decimal(&command.issued_at_ms)
            .map_err(|_| Status::invalid_argument("console time differs"))?;
        let expires = super::model::decimal(&command.expires_at_ms)
            .map_err(|_| Status::invalid_argument("console time differs"))?;
        if issued > now_ms || expires <= now_ms {
            return Err(Status::deadline_exceeded("console original window expired"));
        }
        let work = Work {
            binding,
            command,
            deadline: tokio::time::Instant::now() + Duration::from_millis(expires - now_ms),
        };
        work.check(&state)?;
        let permit = state
            .management
            .console
            .node_jobs
            .clone()
            .try_acquire_owned()
            .map_err(|_| Status::resource_exhausted("console actual node capacity exhausted"))?;
        // 诊断与来源验证不能在同一节点绕过已有配置、材料或运行态实际执行权。
        #[cfg(feature = "node-actions")]
        let action_permit = state
            .management
            .action_permits
            .clone()
            .try_acquire_owned()
            .map_err(|_| Status::resource_exhausted("console node action already active"))?;
        self.task = Some(AbortOnDropHandle::new(tokio::spawn(async move {
            let _permit = permit;
            #[cfg(feature = "node-actions")]
            let _action_permit = action_permit;
            let _ = tokio::time::timeout_at(work.deadline, async {
                let (original, reply) = decide(&state, &mut client, &work).await?;
                send_result(&state, &mut client, &work, original.as_ref(), reply).await
            })
            .await;
        })));
        Ok(())
    }
}

impl Drop for Channel {
    /// 业务作用：原目标移除或进程停止时同步撤销控制台会话，不留下脱离连接owner的节点工作。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：原声明和等待撤销，实际原生收据只保留到首次单调期限。
    fn drop(&mut self) {
        self.clear();
    }
}

impl Work {
    /// 业务作用：每片等待及副作用前复验原启动、配置、接入权威、证书和单调期限。
    ///
    /// 参数说明：
    /// - `state`：目标进程当前实际状态。
    ///
    /// 返回：原传输权威完整才成功，不延长窗口，也不代替当前主体的原生业务授权。
    fn check(&self, state: &AdminState) -> Result<(), Status> {
        let current = state.snap.load();
        if self.binding.revoked.is_cancelled()
            || state.management.stopping.is_cancelled()
            || tokio::time::Instant::now() >= self.deadline
            || super::super::runtime::unix_seconds() >= self.binding.expires_at
            || !current
                .admin_management
                .as_ref()
                .is_some_and(|plan| Arc::ptr_eq(plan, &self.binding.plan))
            || self.command.target.node_id != self.binding.plan.node_id
            || self.command.target.boot_id != state.monitor.boot_id()
            || self.command.target.config_version != current.version.to_string()
        {
            return Err(Status::failed_precondition(
                "console original node authority changed",
            ));
        }
        Ok(())
    }

    /// 业务作用：将原总期限传播给每次RPC，任何一片都不能重新获得完整操作时间。
    ///
    /// 参数说明：
    /// - `message`：即将发给原端点的固定用途协议消息。
    ///
    /// 返回：同时受单RPC预算和原绝对期限约束的请求；无剩余时间时不发送。
    fn request<T>(&self, message: T) -> Result<nasa::grpc::Request<T>, Status> {
        timed_request(
            message,
            self.deadline.min(tokio::time::Instant::now() + RPC_TIMEOUT),
        )
    }
}

/// 业务作用：只在当前独立授权后取得首次执行槽，原请求重传或明确核实只读取原决定。
///
/// 参数说明：
/// - `state`：实际节点业务状态。
/// - `client`：原管理端点的固定通道。
/// - `work`：已验签的原身份和窗口。
///
/// 返回：原决定及其交付权限依据；低敏拒绝没有业务正文，任何未知不调用原生用途第二次。
async fn decide(
    state: &Arc<AdminState>,
    client: &mut Client,
    work: &Work,
) -> Result<(Option<Command>, Arc<Reply>), Status> {
    work.check(state)?;
    if native::authorize(state, &work.command, None).is_err() {
        return Ok((
            None,
            fixed_reply(403, "console current node authority unavailable"),
        ));
    }
    if let Purpose::Resolve {
        original_request,
        ..
    } = &work.command.purpose
    {
        let original = state
            .management
            .console
            .receipts
            .lock()
            .resolve(&work.command, original_request, Instant::now())
            .map_err(|_| Status::permission_denied("console original receipt authority differs"))?;
        return Ok(match original {
            Some((command, reply))
                if native::authorize(state, &command, reply.task.as_deref()).is_ok() =>
            {
                (Some(command), reply)
            }
            Some(_) => (
                None,
                fixed_reply(403, "console original result authority unavailable"),
            ),
            None => (
                None,
                fixed_reply(404, "console original result remains unknown"),
            ),
        });
    }
    let admission = state
        .management
        .console
        .receipts
        .lock()
        .begin(
            &work.command,
            Instant::now(),
            clock::now_ms().map_err(|_| Status::unavailable("console clock unavailable"))?,
        )
        .map_err(|_| {
            Status::resource_exhausted("console original decision capacity unavailable")
        })?;
    match admission {
        Admission::Known(reply) => return Ok((Some(work.command.clone()), reply)),
        Admission::Unknown => {
            return Ok((
                None,
                fixed_reply(503, "console original decision remains unknown"),
            ))
        }
        Admission::Execute => {}
    }
    // 唯一决定槽已存在；后面的取消、审计失败、传输失联只能留下未知，不能开放第二次原生调用。
    let _decision = DecisionGuard {
        state,
        command: &work.command,
    };
    let mut body = Frame::new(
        work.command.request_id.clone(),
        work.command.body_bytes as usize,
        work.command.body_sha256,
        super::model::MAX_BODY,
    )
    .map_err(|_| Status::invalid_argument("console original body invalid"))?;
    while body.offset() < work.command.body_bytes as usize {
        work.check(state)?;
        let part = client
            .console_data(work.request(protocol::ConsoleDataRequest {
                node_id: work.command.target.node_id.clone(),
                boot_id: work.command.target.boot_id.clone(),
                session: work.command.session.to_vec(),
                request_id: work.command.request_id.clone(),
                offset: body.offset() as u32,
            })?)
            .await?
            .into_inner();
        let bytes = Zeroizing::new(part.data);
        body.push(&part.request_id, part.offset as usize, part.eof, &bytes)
            .map_err(|_| Status::invalid_argument("console original body fragment invalid"))?;
    }
    let body = body
        .finish()
        .map_err(|_| Status::invalid_argument("console original body digest invalid"))?;
    work.check(state)?;
    let result = native::execute(state.clone(), &work.command, body).await;
    let reply = state
        .management
        .console
        .receipts
        .lock()
        .finish(&work.command, result)
        .map_err(|_| Status::failed_precondition("console original decision differs"))?;
    Ok(match reply {
        Some(reply) => (Some(work.command.clone()), reply),
        None => (
            None,
            fixed_reply(503, "console original decision remains unknown"),
        ),
    })
}

/// 业务作用：每片样本和来源原文交付前复验原用途当前权限及任务原TTL，确认丢失后不自动重传。
///
/// 参数说明：
/// - `state`：当前目标节点的真实权限与任务。
/// - `client`：原受信端点的固定客户端。
/// - `work`：本次传输的原短窗口。
/// - `original`：实际产生正文的原命令；固定低敏拒绝为空。
/// - `reply`：同一原决定的共享有界原文字节。
///
/// 返回：全部片段及精确ACK一致时成功；失联或撤权立即停止，不再次申请、审批、停止或下载。
async fn send_result(
    state: &AdminState,
    client: &mut Client,
    work: &Work,
    original: Option<&Command>,
    reply: Arc<Reply>,
) -> Result<(), Status> {
    let digest = Sha256::digest(reply.body.as_slice()).to_vec();
    let mut offset = 0usize;
    loop {
        work.check(state)?;
        if let Some(original) = original {
            native::authorize(state, original, reply.task.as_deref()).map_err(|_| {
                Status::permission_denied("console original result authority withdrawn")
            })?;
        }
        let end = (offset + CHUNK).min(reply.body.len());
        let eof = end == reply.body.len();
        let ack = client
            .console_result(work.request(protocol::ConsoleResultRequest {
                node_id: work.command.target.node_id.clone(),
                boot_id: work.command.target.boot_id.clone(),
                session: work.command.session.to_vec(),
                request_id: work.command.request_id.clone(),
                status: reply.status as u32,
                etag: reply.etag.clone(),
                json: reply.json,
                body_bytes: reply.body.len() as u32,
                body_sha256: digest.clone(),
                offset: offset as u32,
                data: reply.body[offset..end].to_vec(),
                eof,
            })?)
            .await?
            .into_inner();
        if ack.accepted_request_id != work.command.request_id
            || ack.accepted_offset != end as u32
            || ack.complete != eof
        {
            return Err(Status::data_loss(
                "console original result acknowledgement differs",
            ));
        }
        if eof {
            return Ok(());
        }
        offset = end;
    }
}

/// 业务作用：未知或当前拒绝只交付固定低敏状态，不在未授权响应中反射候选、样本或原始错误。
///
/// 参数说明：
/// - `status`：固定HTTP业务状态。
/// - `message`：产品内固定错误说明，不接收远端错误原文。
///
/// 返回：有界私有JSON决定，不关联可下载的原任务正文。
fn fixed_reply(status: u16, message: &'static str) -> Arc<Reply> {
    Arc::new(Reply {
        status,
        etag: None,
        json: true,
        body: Zeroizing::new(
            serde_json::to_vec(&serde_json::json!({
                "ok": false,
                "error": message
            }))
            .expect("fixed console result"),
        ),
        task: None,
    })
}
