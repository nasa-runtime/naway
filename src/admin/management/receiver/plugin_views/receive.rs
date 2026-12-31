//! 只接收当前等待中的清单。收齐、验长、校验目录和再次鉴权之前不发布任何一页。

use super::{super::Service, Content, Entry, Manager, Pending, TracePage, View};
use crate::admin::management::{
    plugins::{CHUNK, MAX_BYTES},
    protocol::{
        PluginInventoryAck, PluginInventoryFrame as Frame, PluginInventoryOutcome as Outcome,
    },
};
use crate::extensions::platform::Directory;
use nasa::grpc::{PeerIdentity, Request, Response, Status, Streaming};
use sha2::{Digest, Sha256};
use std::{sync::Arc, time::Instant};
use tokio::sync::Semaphore;

static CAPACITY: Semaphore = Semaphore::const_new(24);
static OBSERVATIONS: Semaphore = Semaphore::const_new(8);
static TRACES: Semaphore = Semaphore::const_new(8);
static CANDIDATES: Semaphore = Semaphore::const_new(128);

impl Entry {
    /// 业务作用：把进入接收槽的分帧结果限制在原请求、原会话和仍处于等待的签发范围中。
    ///
    /// 参数说明:
    /// - `frame`：来流首帧，管理身份已经过当前成员证书匹配。
    ///
    /// 返回：当前等待记录。会话、原观察或签发状态已发生变化时拒绝接收。
    fn requested(&mut self, frame: &Frame) -> Result<&Pending, Status> {
        self.prune_plugins(Instant::now());
        self.reads
            .pending
            .as_ref()
            .filter(|pending| {
                pending.issued.is_some()
                    && pending.ticket.request_id.as_slice() == frame.request_id
                    && crate::security::auth::constant_time_eq(&self.session, &frame.session)
            })
            .ok_or_else(|| Status::failed_precondition("plugin query retired"))
    }
}

impl Service {
    /// 业务作用：在流开始和发布结果时分别核验成员资格，不跨网络等待持有接收端权威。
    ///
    /// 参数说明:
    /// - `manager`：接收端活动管理状态。
    /// - `peer`：传输层核实的节点证书身份。
    /// - `frame`：申请交付的原始头部。
    /// - `apply`：通过当前身份和待处理记录检查后执行的同步动作。
    ///
    /// 返回：当前请求上的读取或交付结果。未知成员、撤权或重复提交均拒绝。
    fn with_inventory_request<T>(
        &self,
        manager: &Manager,
        peer: Option<&PeerIdentity>,
        frame: &Frame,
        apply: impl FnOnce(&mut Entry) -> T,
    ) -> Result<T, Status> {
        let _gate = manager.publication.read();
        let plan = self.authorize(manager, &frame.node_id, peer)?;
        if !plan
            .receiver
            .as_ref()
            .is_some_and(|receiver| receiver.plugins)
        {
            return Err(Status::permission_denied("plugin inventory disabled"));
        }
        let mut store = manager.store.lock();
        store.reconcile(&plan);
        let entry = store
            .entries
            .get_mut(&frame.node_id)
            .ok_or_else(|| Status::failed_precondition("plugin session missing"))?;
        entry.requested(frame)?;
        Ok(apply(entry))
    }

    /// 业务作用：接收有界明细并在完整性确认后一次性交给原 HTTP 读取者。
    ///
    /// 参数说明:
    /// - `request`：同一已认证管理连接上节点主动回传的限长连续帧。
    ///
    /// 返回：完整处理后确认原查询。断流、超量或节点身份变化不会产生可读部分清单。
    pub(in crate::admin::management::receiver) async fn receive_inventory(
        &self,
        request: Request<Streaming<Frame>>,
    ) -> Result<Response<PluginInventoryAck>, Status> {
        let manager = self
            .manager
            .upgrade()
            .ok_or_else(|| Status::unavailable("receiver stopped"))?;
        let identity = request.extensions().get::<PeerIdentity>().cloned();
        let mut stream = request.into_inner();
        let mut first = stream.message().await?.ok_or_else(invalid)?;
        let (workspace, seconds, trace) =
            self.with_inventory_request(&manager, identity.as_ref(), &first, |entry| {
                let reader = &entry
                    .reads
                    .pending
                    .as_ref()
                    .expect("checked query")
                    .ticket
                    .reader;
                (
                    reader.workspace.clone(),
                    reader.rollout_window_seconds,
                    reader.trace.clone(),
                )
            })?;
        // 分批观察只在汇总期间占用内存，短暂排队避免大批次同时返回时耗尽普通清单的分页预算。
        let candidates = trace
            .as_ref()
            .is_some_and(|query| query.selection.candidates_only);
        let memory = if candidates {
            CANDIDATES.try_acquire().ok()
        } else if trace.is_some() {
            TRACES.try_acquire().ok()
        } else if seconds == 0 {
            CAPACITY.try_acquire().ok()
        } else {
            tokio::time::timeout(
                std::time::Duration::from_millis(400),
                OBSERVATIONS.acquire(),
            )
            .await
            .ok()
            .and_then(Result::ok)
        }
        .ok_or_else(|| Status::resource_exhausted("plugin view capacity"))?;
        let outcome = Outcome::try_from(first.outcome).map_err(|_| invalid())?;
        let total = first.total_bytes as usize;
        if total > MAX_BYTES
            || candidates && total > CHUNK
            || first.data_sha256.len() != 32
            || first.offset != 0
            || first.data.len() != total.min(CHUNK)
            || (outcome == Outcome::Complete) != (total != 0)
        {
            return Err(invalid());
        }
        let mut bytes = std::mem::take(&mut first.data);
        while let Some(frame) = stream.message().await? {
            // 不允许重复帧、空填充或跨流拼接。帧数由完整大小和固定段长共同限制。
            if frame.node_id != first.node_id
                || frame.session != first.session
                || frame.request_id != first.request_id
                || frame.outcome != first.outcome
                || frame.total_bytes != first.total_bytes
                || frame.data_sha256 != first.data_sha256
                || bytes.len() >= total
                || frame.offset as usize != bytes.len()
                || frame.data.len() != (total - bytes.len()).min(CHUNK)
            {
                return Err(invalid());
            }
            bytes.extend_from_slice(&frame.data);
        }
        // 必须确认上传完整结束，不能依据最后一段的长度推断不存在后续错误。
        if bytes.len() != total || Sha256::digest(&bytes)[..] != first.data_sha256 {
            return Err(invalid());
        }
        let digest = naway_plugin::digest(&bytes);
        let result = match outcome {
            Outcome::Complete if trace.is_some() => {
                // 接收端按原选择器复核响应形状与完整项目身份，不能接受同一节点返回的其它范围。
                let request = trace.as_ref().ok_or_else(invalid)?;
                let page = TracePage::decode(&bytes, request).ok_or_else(invalid)?;
                Ok(Content::Traces(page))
            }
            Outcome::Complete => {
                let directory: Directory = serde_json::from_slice(&bytes).map_err(|_| invalid())?;
                directory.validate(&workspace).map_err(|_| invalid())?;
                Ok(Content::Inventory(directory))
            }
            Outcome::Changed => Err("observation_changed"),
            Outcome::Capacity => Err("inventory_over_budget"),
            Outcome::Denied => Err("node_denied"),
            Outcome::Unspecified => return Err(invalid()),
        };
        // 权限与原会话最后一次吻合后才发布；成员热更新或撤权造成的证据变化使整个候选作废。
        self.with_inventory_request(&manager, identity.as_ref(), &first, |entry| {
            let pending = entry.reads.pending.take().expect("checked query");
            let (acquired, sequence, observed_at_ms) = pending.issued.expect("issued query");
            let reply = result.map(|content| {
                let view = Arc::new(View {
                    ticket: pending.ticket,
                    acquired,
                    sequence,
                    observed_at_ms,
                    digest,
                    content,
                    _memory: memory,
                });
                if trace.is_some() {
                    // 只有这次 HTTP 读取持有数据。长驻记录仅用于撤回已过期或换代的观察。
                    entry.reads.traces.push(Arc::downgrade(&view));
                } else if seconds == 0 {
                    // 每个成员只保留少量完整视图，淘汰后原游标只能重新取证。
                    if entry.reads.complete.len() >= 3 {
                        entry.reads.complete.remove(0);
                    }
                    entry.reads.complete.push(view.clone());
                } else {
                    entry.reads.rollout =
                        Some((view.ticket.pin.clone(), acquired, view.ticket.request_id));
                }
                view
            });
            let _ = pending.result.send(reply);
        })?;
        Ok(Response::new(PluginInventoryAck {
            request_id: first.request_id,
        }))
    }
}

/// 业务作用：统一拒绝格式、长度和内容不一致的清单，避免在管理错误中回显内部字段。
///
/// 参数说明: 无。
///
/// 返回：不携带实际节点内容的 gRPC 参数错误。
fn invalid() -> Status {
    Status::invalid_argument("invalid plugin inventory")
}
