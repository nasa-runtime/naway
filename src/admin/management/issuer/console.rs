//! 来源与诊断证明使用独立用途签名域，受信发行身份不代替目标节点权限和显式同意。

use super::{Signer, Verifier};
use crate::admin::management::console::model::Command;
use nasa::grpc::Status;

impl Signer {
    /// 业务作用：仅对本发行集群、本机身份及完整固定用途签名，不接受请求选择密钥。
    ///
    /// 参数说明：
    /// - `issuer`：当前管理计划中的真实本机身份。
    /// - `command`：绑定原主体、节点、启动、会话、正文摘要与短窗口的完整声明。
    ///
    /// 返回：独立控制台域签名；集群或身份不同、结构非法、签名失败均拒绝。
    pub(in crate::admin::management) fn sign_console(
        &self,
        issuer: &str,
        command: &Command,
    ) -> Result<String, Status> {
        if command.cluster != self.cluster || command.issuer != issuer {
            return Err(Status::permission_denied("console issuer differs"));
        }
        let message = command
            .message()
            .map_err(|_| Status::invalid_argument("invalid console command"))?;
        nasa::crypto::sign_ed25519(&message, &self.private_key)
            .map_err(|_| Status::unavailable("console proof unavailable"))
    }
}

impl Verifier {
    /// 业务作用：将固定用途证明绑定到当前已挑战会话，配置、材料和运行态签名不能借用本用途。
    ///
    /// 参数说明：
    /// - `command`：有界严格解码的原始类型声明。
    /// - `signature`：独立控制台域Ed25519证明。
    /// - `session`：当前连接实际持有的随机令牌，不取命令自报字段代替。
    ///
    /// 返回：完整绑定的消息摘要；发行身份、会话、结构或签名不符均拒绝。
    pub(in crate::admin::management) fn verify_console(
        &self,
        command: &Command,
        signature: &str,
        session: &[u8],
    ) -> Result<String, Status> {
        if command.cluster != self.cluster
            || command.issuer != self.node
            || signature.len() != 88
            || session.len() != 32
            || !crate::security::auth::constant_time_eq(session, &command.session)
        {
            return Err(Status::permission_denied("console proof binding differs"));
        }
        let message = command
            .message()
            .map_err(|_| Status::invalid_argument("invalid console command"))?;
        if !nasa::crypto::verify_ed25519(&message, signature, &self.public_key) {
            return Err(Status::permission_denied("console proof denied"));
        }
        Ok(message)
    }
}
