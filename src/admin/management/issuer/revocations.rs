//! 同步证明只覆盖撤权前缀和本次授权期限，不可用作配置、材料或业务命令。

#[cfg(feature = "admin-operations-pgsql")]
use super::Signer;
use super::Verifier;
use crate::admin::management::{
    plan::stamp,
    protocol::{RevocationSyncRequest, RevocationSyncResponse},
    security,
};
use nasa::grpc::{codegen::prost::Message, Status};
use sha2::{Digest, Sha256};

/// 业务作用：将本次节点挑战、已确认水位和完整签发内容放入独立管理签名域。
///
/// 参数说明:
/// - `request`：带有启动身份和全新挑战的原同步请求。
/// - `response`：明确记录源、快照页和最长剩余授权时长的响应。
///
/// 返回：不包含签名字段自身的稳定摘要。身份、容量或挑战异常时禁止签发和验证。
fn message(
    request: &RevocationSyncRequest,
    response: &RevocationSyncResponse,
) -> Result<String, Status> {
    if !security::identifier(&request.node_id)
        || !security::identifier(&request.boot_id)
        || request.challenge.len() != 32
        || request.encoded_len() > 1024
        || response.encoded_len() > 24 * 1024
    {
        return Err(Status::invalid_argument(
            "invalid plugin revocation proof limits",
        ));
    }
    let mut hash = Sha256::new();
    hash.update(b"naway-management-plugin-revocations\0");
    stamp(&mut hash, &request.encode_to_vec());
    let mut unsigned = response.clone();
    unsigned.signature.clear();
    stamp(&mut hash, &unsigned.encode_to_vec());
    Ok(format!("{:x}", hash.finalize()))
}

#[cfg(feature = "admin-operations-pgsql")]
impl Signer {
    /// 业务作用：仅为当前持久发行域的已提交水位签发一次节点响应。
    ///
    /// 参数说明:
    /// - `issuer`：当前管理配置中已绑定的发行节点名。
    /// - `request`：双向 TLS 已校验的原请求。
    /// - `response`：来自同一个持久快照的水位事实和可选许可。
    ///
    /// 返回：原地填充证明，集群不一致或签名服务不可用时不交付应答。
    pub(in crate::admin::management) fn sign_revocations(
        &self,
        issuer: &str,
        request: &RevocationSyncRequest,
        response: &mut RevocationSyncResponse,
    ) -> Result<(), Status> {
        if response.cluster_id != self.cluster
            || response.issuer_node_id != issuer
            || !response.signature.is_empty()
        {
            return Err(Status::permission_denied(
                "plugin revocation issuer differs",
            ));
        }
        response.signature =
            nasa::crypto::sign_ed25519(&message(request, response)?, &self.private_key)
                .map_err(|_| Status::unavailable("plugin revocation proof unavailable"))?;
        Ok(())
    }
}

impl Verifier {
    /// 业务作用：只接受本地固定发行者针对原节点和本次挑战签发的水位，禁止用旧消息延长租约。
    ///
    /// 参数说明:
    /// - `request`：由本机生成并保留至 RPC 完成的请求。
    /// - `response`：待确认的管理响应。
    ///
    /// 返回：签名有效时才允许节点继续核对水位连续性和截止时间。
    pub(in crate::admin::management) fn verify_revocations(
        &self,
        request: &RevocationSyncRequest,
        response: &RevocationSyncResponse,
    ) -> Result<(), Status> {
        if response.cluster_id != self.cluster
            || response.issuer_node_id != self.node
            || response.signature.len() != 88
            || !nasa::crypto::verify_ed25519(
                &message(request, response)?,
                &response.signature,
                &self.public_key,
            )
        {
            return Err(Status::permission_denied("plugin revocation proof differs"));
        }
        Ok(())
    }
}
