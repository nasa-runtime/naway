//! 插件清单和轨迹均使用一次性只读证明。不同用途的证明不能相互替代。

use super::{Signer, Verifier};
use crate::admin::management::{protocol::PluginInventoryQuery, security};
use nasa::grpc::{codegen::prost::Message, Status};
use sha2::{Digest, Sha256};

/// 业务作用：把固定用途、目标节点、会话、工作区和当前证据绑定到同一份不可变声明。
///
/// 参数说明:
/// - `query`：接收端为本次只读请求建立的固定字段。
///
/// 返回：校验通过时提供带用途的消息摘要，非法或超界声明不能签发或验证。
fn message(query: &PluginInventoryQuery) -> Result<String, Status> {
    if query.request_id.len() != 16
        || query.session.len() != 32
        || query.evidence_sha256.len() != 32
        || !matches!(query.scope_authority.len(), 0 | 32)
        || query.sequence == 0
        || query.generation == 0
        || query.issued_at_ms == 0
        || !matches!(query.rollout_window_seconds, 0 | 2..=60)
        || !security::identifier(&query.node_id)
        || !security::identifier(&query.boot_id)
        || naway_plugin::identifier(&query.workspace).is_err()
        || query.principal.is_empty()
        || query.principal.len() > 64
        || !query
            .principal
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.-@".contains(&b))
    {
        return Err(Status::invalid_argument("invalid plugin query"));
    }
    let mut digest = Sha256::new();
    if let Some(trace) = &query.trace {
        // 签名用途必须严格分开，旧节点忽略未知字段也不能把轨迹查询当成清单请求。
        if query.rollout_window_seconds != 0 || !trace.valid() {
            return Err(Status::invalid_argument("invalid plugin trace selection"));
        }
        digest.update(b"naway-management-plugin-traces\0");
    } else {
        digest.update(b"naway-management-plugin-inventory\0");
    }
    digest.update(query.encode_to_vec());
    Ok(format!("{:x}", digest.finalize()))
}

impl Signer {
    /// 业务作用：在管理端对已认证主体的单次只读目的签名，限制目标端只能执行指定读取。
    ///
    /// 参数说明:
    /// - `issuer`：当前管理节点的受信身份。
    /// - `query`：已经匹配当前节点会话和插件摘要的请求。
    ///
    /// 返回：签发成功的证明，集群或身份不符时拒绝签发。
    pub(in crate::admin::management) fn sign_inventory(
        &self,
        issuer: &str,
        query: &PluginInventoryQuery,
    ) -> Result<String, Status> {
        // 不能让本地密钥为其它管理节点或集群背书。
        if query.cluster_id != self.cluster || query.issuer != issuer {
            return Err(Status::permission_denied("plugin issuer differs"));
        }
        nasa::crypto::sign_ed25519(&message(query)?, &self.private_key)
            .map_err(|_| Status::unavailable("plugin inventory proof unavailable"))
    }
}

impl Verifier {
    /// 业务作用：在数据节点独立检查签发者和管理会话，不把传输身份当成主体或工作区授权。
    ///
    /// 参数说明:
    /// - `query`：本轮心跳返回的单次读取声明。
    /// - `signature`：绑定该声明的管理端签名。
    /// - `session`：节点此刻持有的同一目标管理会话。
    ///
    /// 返回：只有发行身份、会话和签名全部一致才允许继续本机授权。
    pub(in crate::admin::management) fn verify_inventory(
        &self,
        query: &PluginInventoryQuery,
        signature: &str,
        session: &[u8],
    ) -> Result<(), Status> {
        // 其它会话留下的合法签名也不能转交到当前连接读取运行事实。
        if query.cluster_id != self.cluster
            || query.issuer != self.node
            || signature.len() != 88
            || !crate::security::auth::constant_time_eq(session, &query.session)
            || !nasa::crypto::verify_ed25519(&message(query)?, signature, &self.public_key)
        {
            return Err(Status::permission_denied("plugin inventory proof denied"));
        }
        Ok(())
    }
}
