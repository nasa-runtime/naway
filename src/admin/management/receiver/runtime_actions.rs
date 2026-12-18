//! 运行态接收复验独立能力与原投递身份，只在共享提交确认后返回 ACK。

use super::{protocol, Service, Store};
use crate::{
    admin::management::{
        actions::ActionSession,
        runtime_actions::{Offer, Slot},
        Manager, Plan, FRESHNESS,
    },
    config::GatewaySnapshot,
    control::runtime_actions::{
        command::{Intent, Phase},
        inspection::Request as InspectionRequest,
    },
};
use nasa::grpc::{PeerIdentity, Request, Response, Status};
use std::{sync::Arc, time::Instant};

impl Manager {
    /// 业务作用：只从独立运行态成员中取得与原完整基线一致的当前检查会话。
    ///
    /// 参数说明：
    /// - `snapshot`：当前发行计划与授权共用的完整实例。
    /// - `request`：原主体、动作及完整目标条件。
    ///
    /// 返回：当前新鲜且就绪的原会话；缺席、旧启动或基线不同均拒绝。
    pub(in crate::admin) fn remote_runtime_inspection_session(
        &self,
        snapshot: &Arc<GatewaySnapshot>,
        request: &InspectionRequest,
    ) -> Result<ActionSession, Status> {
        request
            .validate()
            .map_err(|_| Status::invalid_argument("invalid runtime inspection"))?;
        let _gate = self.publication.read();
        let plan = self.action_plan(snapshot, &request.target.baseline.cluster_id)?;
        let receiver = plan.receiver.as_ref().expect("validated receiver");
        if request.target.node_id == plan.node_id
            || !receiver.nodes.contains_key(&request.target.node_id)
            || !receiver.runtime_targets.contains(&request.target.node_id)
        {
            return Err(Status::failed_precondition(
                "runtime inspection membership unavailable",
            ));
        }
        let mut store = self.store.lock();
        store.reconcile(&plan);
        let entry = store
            .entries
            .get(&request.target.node_id)
            .ok_or_else(|| Status::failed_precondition("runtime inspection node unavailable"))?;
        let address = ActionSession {
            boot: entry.boot.clone(),
            token: entry.session,
        };
        store.runtime_authority(
            &plan,
            &request.target.node_id,
            &address.boot,
            &address.token,
            Phase::Prepare,
        )?;
        let entry = store
            .entries
            .get(&request.target.node_id)
            .expect("validated node");
        // 初始检查必须来自实际空闲原基线；节点自报能力不能覆盖另一个启动或文件代际。
        if address.boot != request.target.boot_id
            || entry.baseline.as_deref() != Some(&request.target.baseline)
            || !entry.facts.as_ref().is_some_and(|facts| {
                facts.config_version.to_string() == request.target.config_version
                    && facts.config_fingerprint.as_deref()
                        == Some(&request.target.config_fingerprint)
            })
        {
            return Err(Status::failed_precondition(
                "runtime inspection original target differs",
            ));
        }
        Ok(address)
    }

    /// 业务作用：从当前认证目录取得原目标会话，不把后来的节点或配置补选为原执行对象。
    ///
    /// 参数说明：
    /// - `snapshot`：授权与原操作共同采用的完整活动实例。
    /// - `intent`：永久冻结的完整目标意图。
    /// - `phase`：本轮实际查询、关闭或新增效果阶段。
    ///
    /// 返回：当前有限会话；新增效果要求原启动和配置，准备还要求原永久基线。
    pub(in crate::admin) fn remote_runtime_action_session(
        &self,
        snapshot: &Arc<GatewaySnapshot>,
        intent: &Intent,
        phase: Phase,
    ) -> Result<ActionSession, Status> {
        let _gate = self.publication.read();
        let plan = self.action_plan(snapshot, &intent.target.baseline.cluster_id)?;
        let receiver = plan.receiver.as_ref().expect("validated receiver");
        // 证书目录只证明接收身份；只有显式选择的运行态成员才能取得本领域会话。
        if intent.target.node_id == plan.node_id
            || !receiver.nodes.contains_key(&intent.target.node_id)
            || !receiver.runtime_targets.contains(&intent.target.node_id)
        {
            return Err(Status::failed_precondition(
                "remote runtime membership unavailable",
            ));
        }
        let mut store = self.store.lock();
        store.reconcile(&plan);
        let entry = store
            .entries
            .get(&intent.target.node_id)
            .ok_or_else(|| Status::failed_precondition("runtime session unavailable"))?;
        let address = ActionSession {
            boot: entry.boot.clone(),
            token: entry.session,
        };
        store.runtime_authority(
            &plan,
            &intent.target.node_id,
            &address.boot,
            &address.token,
            phase,
        )?;
        let entry = store
            .entries
            .get(&intent.target.node_id)
            .expect("validated node");
        if matches!(phase, Phase::Prepare | Phase::Execute)
            && (address.boot != intent.target.boot_id
                || !entry.facts.as_ref().is_some_and(|facts| {
                    facts.config_version.to_string() == intent.target.config_version
                        && facts.config_fingerprint.as_deref()
                            == Some(&intent.target.config_fingerprint)
                })
                || phase == Phase::Prepare
                    && entry.baseline.as_deref() != Some(&intent.target.baseline))
        {
            // 旧回执可以在新启动查询，但新的不可逆效果不得越过原启动、配置或准备基线。
            return Err(Status::failed_precondition(
                "runtime original target differs",
            ));
        }
        Ok(address)
    }
}

impl Store {
    /// 业务作用：独立复验运行态能力和当前会话，未就绪的新启动只允许查询或关闭原收据。
    ///
    /// 参数说明：
    /// - `plan`：当前发布的接收权威。
    /// - `node`：本次证书已绑定的节点。
    /// - `boot`：本次实际接收启动。
    /// - `session`：原管理会话。
    /// - `phase`：投递实际冻结的阶段，不能由结果自报。
    ///
    /// 返回：新鲜且无身份冲突的独立运行态会话有效时成功；不延长心跳或租约。
    pub(in crate::admin::management) fn runtime_authority(
        &mut self,
        plan: &Arc<Plan>,
        node: &str,
        boot: &str,
        session: &[u8],
        phase: Phase,
    ) -> Result<(), Status> {
        self.reconcile(plan);
        let now = Instant::now();
        if !plan
            .receiver
            .as_ref()
            .is_some_and(|receiver| receiver.runtime_targets.contains(node))
            || !self.entries.get(node).is_some_and(|entry| {
                entry.boot == boot
                    && crate::security::auth::constant_time_eq(&entry.session, session)
                    && entry.runtime_actions_enabled
                    && now.saturating_duration_since(entry.at) <= FRESHNESS
                    && entry
                        .conflict
                        .is_none_or(|at| now.saturating_duration_since(at) > FRESHNESS)
                    && entry.facts.as_ref().is_some_and(|facts| {
                        matches!(facts.mode.as_str(), "data" | "sidecar" | "all-in-one")
                            && (!matches!(phase, Phase::Prepare | Phase::Execute) || facts.ready)
                    })
            })
        {
            // 配置动作能力和旧在线目录不能代替本领域当前启用证据。
            return Err(Status::failed_precondition("runtime session unavailable"));
        }
        Ok(())
    }
}

impl Service {
    /// 业务作用：在实际证书、独立能力和精确槽内交接只读条件，结果不能被解释为执行完成。
    ///
    /// 参数说明：
    /// - `request`：当前mTLS连接返回的完整条件结果。
    ///
    /// 返回：原等待者收到有效证据后ACK；不创建持久动作、fence或共享结果。
    pub(super) async fn receive_runtime_inspection_result(
        &self,
        request: Request<protocol::RuntimeInspectionResultRequest>,
    ) -> Result<Response<protocol::RuntimeInspectionResultResponse>, Status> {
        let manager = self
            .manager
            .upgrade()
            .ok_or_else(|| Status::unavailable("receiver stopped"))?;
        let _gate = manager.publication.read();
        let value = request.get_ref();
        let plan = self.authorize(
            &manager,
            &value.node_id,
            request.extensions().get::<PeerIdentity>(),
        )?;
        let offer = manager
            .runtime_action_deliveries
            .lock()
            .get(&value.node_id)
            .and_then(|slot| match slot {
                Slot::Inspection(offer) => Some(offer.clone()),
                Slot::Action(_) => None,
            })
            .ok_or_else(|| Status::failed_precondition("runtime inspection delivery absent"))?;
        manager.store.lock().runtime_authority(
            &plan,
            &value.node_id,
            &value.boot_id,
            &value.session,
            Phase::Prepare,
        )?;
        offer.authorize(
            &manager,
            &value.node_id,
            &value.boot_id,
            &value.session,
            Some(&value.offer_id),
        )?;
        offer.receive(value)?;
        Ok(Response::new(protocol::RuntimeInspectionResultResponse {
            accepted_offer_id: value.offer_id.clone(),
        }))
    }

    /// 业务作用：将完整运行态原报告移交共享调用者，等待提交后再次复验同一精确权威。
    ///
    /// 参数说明：
    /// - `request`：mTLS 绑定的原会话、投递摘要及完整报告。
    ///
    /// 返回：事务确认且原会话仍有效才 ACK；超时、取消或重复回报不制造成功。
    pub(super) async fn receive_runtime_action_result(
        &self,
        request: Request<protocol::RuntimeActionResultRequest>,
    ) -> Result<Response<protocol::RuntimeActionResultResponse>, Status> {
        let manager = self
            .manager
            .upgrade()
            .ok_or_else(|| Status::unavailable("receiver stopped"))?;
        let (offer, confirmation) = {
            let _gate = manager.publication.read();
            let value = request.get_ref();
            let offer = manager
                .runtime_action_deliveries
                .lock()
                .get(&value.node_id)
                .and_then(|slot| match slot {
                    Slot::Action(offer) => Some(offer.clone()),
                    Slot::Inspection(_) => None,
                })
                .ok_or_else(|| Status::failed_precondition("runtime delivery absent"))?;
            self.runtime_offer(
                &manager,
                request.extensions().get::<PeerIdentity>(),
                value,
                &offer,
            )?;
            let confirmation = offer.receive(value)?;
            (offer, confirmation)
        };
        tokio::time::timeout(crate::admin::management::RPC_TIMEOUT, confirmation)
            .await
            .map_err(|_| Status::deadline_exceeded("runtime confirmation expired"))?
            .map_err(|_| Status::unavailable("runtime transaction unconfirmed"))?;
        let _gate = manager.publication.read();
        let value = request.get_ref();
        // 共享提交可能已回收槽；复验保存的原 offer，不能误用后来同节点命令来确认旧消息。
        self.runtime_offer(
            &manager,
            request.extensions().get::<PeerIdentity>(),
            value,
            &offer,
        )?;
        Ok(Response::new(protocol::RuntimeActionResultResponse {
            accepted_offer_id: value.offer_id.clone(),
        }))
    }

    /// 业务作用：让报告前后共用同一证书、会话和精确投递门，结果字段不能补齐执行授权。
    ///
    /// 参数说明：
    /// - `manager`：实际接收监听 owner。
    /// - `identity`：传输已验证的证书主体。
    /// - `value`：本次有限结果请求。
    /// - `offer`：原唯一投递槽，事务之后仍按此原身份复验。
    ///
    /// 返回：当前权威与精确原消息均成立才成功；不更新节点新鲜度。
    fn runtime_offer(
        &self,
        manager: &Manager,
        identity: Option<&PeerIdentity>,
        value: &protocol::RuntimeActionResultRequest,
        offer: &Offer,
    ) -> Result<(), Status> {
        let plan = self.authorize(manager, &value.node_id, identity)?;
        manager.store.lock().runtime_authority(
            &plan,
            &value.node_id,
            &value.boot_id,
            &value.session,
            offer.phase(),
        )?;
        offer.authorize(
            manager,
            &value.node_id,
            &value.boot_id,
            &value.session,
            Some(&value.offer_id),
        )
    }
}
