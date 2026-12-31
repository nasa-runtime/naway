//! 独立的插件撤权同步通道，不占用心跳会话或普通动作槽。

pub(super) mod client;

#[cfg(feature = "admin-operations-pgsql")]
use super::{protocol, runtime, security, Manager};
#[cfg(feature = "admin-operations-pgsql")]
use nasa::grpc::{PeerIdentity, Request, Response, Status};
#[cfg(feature = "admin-operations-pgsql")]
use std::{
    net::SocketAddr,
    sync::{Arc, Weak},
};

#[cfg(feature = "admin-operations-pgsql")]
#[derive(Clone)]
pub(super) struct Service {
    pub manager: Weak<Manager>,
    pub address: SocketAddr,
}

#[cfg(feature = "admin-operations-pgsql")]
#[nasa::grpc::async_trait]
impl protocol::plugin_revocations_server::PluginRevocations for Service {
    /// 业务作用：直接用受信双向连接和节点证书核实请求，不要求该节点已接流或普通配置投递就绪。
    ///
    /// 参数说明:
    /// - `request`：携带本次启动身份、随机挑战及本机已持久撤权前缀的同步请求。
    ///
    /// 返回：当前发行者签名的固定快照页或有界许可。授权被撤销、记录不连续或提交结果未知时不续租。
    async fn sync(
        &self,
        request: Request<protocol::RevocationSyncRequest>,
    ) -> Result<Response<protocol::RevocationSyncResponse>, Status> {
        let manager = self
            .manager
            .upgrade()
            .ok_or_else(|| Status::unavailable("plugin revocation receiver stopped"))?;
        let state = manager
            .owner
            .get()
            .and_then(Weak::upgrade)
            .ok_or_else(|| Status::unavailable("plugin revocation receiver not ready"))?;
        let active = manager.snapshots.load_full();
        let plan = active
            .admin_management
            .as_ref()
            .ok_or_else(|| Status::permission_denied("management disabled"))?;
        let receiver = plan
            .receiver
            .as_ref()
            .filter(|r| r.plugin_revocations && r.revocation_listen == Some(self.address))
            .ok_or_else(|| Status::permission_denied("plugin revocation receiver withdrawn"))?;
        let issuer = receiver
            .issuer
            .as_ref()
            .ok_or_else(|| Status::permission_denied("plugin revocation issuer unavailable"))?;
        let body = request.get_ref();
        let peer = request
            .extensions()
            .get::<PeerIdentity>()
            .ok_or_else(|| Status::unauthenticated("plugin revocation peer required"))?;
        // 无会话节点也可在业务启动前获取撤权事实，身份必须由本机证书映射独立证明。
        if manager.stopping.is_cancelled()
            || runtime::unix_seconds() >= receiver.expires_at
            || receiver.nodes.get(&body.node_id).map(String::as_str) != Some(peer.principal())
            || !security::identifier(&body.node_id)
            || !security::identifier(&body.boot_id)
            || body.challenge.len() != 32
        {
            return Err(Status::permission_denied("plugin revocation peer differs"));
        }
        let ledger = state
            .operations
            .get()
            .and_then(|store| store.revocations.as_ref())
            .ok_or_else(|| Status::unavailable("plugin revocation authority missing"))?;
        let mut response = ledger.synchronize(body, &plan.node_id).await.map_err(|_| {
            Status::failed_precondition("plugin revocation prefix or authority unavailable")
        })?;
        let _gate = manager.publication.read();
        // 只有原签发快照仍有效才可交付已提交结果，不能让在途 RPC 跨权威换代延长许可。
        if manager.stopping.is_cancelled()
            || !Arc::ptr_eq(&active, &manager.snapshots.load_full())
            || runtime::unix_seconds() >= receiver.expires_at
        {
            return Err(Status::permission_denied(
                "plugin revocation authority changed",
            ));
        }
        issuer.sign_revocations(&plan.node_id, body, &mut response)?;
        Ok(Response::new(response))
    }
}
