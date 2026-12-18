//! 运行态证明与身份握手、配置和材料动作使用不同签名域，不能跨用途借用写权。

#[cfg(feature = "admin-operations-workflow-pgsql")]
use super::Signer;
use super::Verifier;
use crate::control::runtime_actions::command::Command;
use crate::control::runtime_actions::inspection;
use nasa::grpc::Status;

#[cfg(feature = "admin-operations-workflow-pgsql")]
impl Signer {
    /// 业务作用：仅为本发行集群的独立条件检查签名，不产生执行令牌或持久操作身份。
    ///
    /// 参数说明：
    /// - `issuer`：当前计划的真实发行节点。
    /// - `command`：完整只读请求与本次短期会话。
    ///
    /// 返回：独立检查域签名；错集群、错发行者或非法请求拒绝。
    pub(in crate::admin::management) fn sign_runtime_inspection(
        &self,
        issuer: &str,
        command: &inspection::Command,
    ) -> Result<String, Status> {
        if command.request.target.baseline.cluster_id != self.cluster
            || command.issuer_node_id != issuer
        {
            return Err(Status::permission_denied(
                "runtime inspection issuer differs",
            ));
        }
        let message = command
            .message()
            .map_err(|_| Status::invalid_argument("invalid runtime inspection"))?;
        nasa::crypto::sign_ed25519(&message, &self.private_key)
            .map_err(|_| Status::unavailable("runtime inspection proof unavailable"))
    }

    /// 业务作用：为同一永久集群和实际发行节点签署完整运行态命令，接管不能替换原意图。
    ///
    /// 参数说明：
    /// - `issuer`：当前已发布管理计划的本机稳定身份。
    /// - `command`：持久业务意图、当前租约、会话及有限phase的完整声明。
    ///
    /// 返回：独立运行态签名；错集群、错发行者或非法合同拒绝，不代替共享租约和主体权限复验。
    pub(in crate::admin::management) fn sign_runtime(
        &self,
        issuer: &str,
        command: &Command,
    ) -> Result<String, Status> {
        // 签名材料不能由命令指定，发行者只对本计划冻结的永久集群和本机身份负责。
        if command.intent.target.baseline.cluster_id != self.cluster
            || command.delivery.issuer_node_id != issuer
        {
            return Err(Status::permission_denied("runtime issuer identity differs"));
        }
        let message = command
            .message()
            .map_err(|_| Status::invalid_argument("invalid runtime command"))?;
        nasa::crypto::sign_ed25519(&message, &self.private_key)
            .map_err(|_| Status::unavailable("runtime proof unavailable"))
    }
}

impl Verifier {
    /// 业务作用：在实际挑战会话中核对独立检查证明，执行命令签名不能借用本用途。
    ///
    /// 参数说明：
    /// - `command`：同次消息解码的完整检查请求。
    /// - `signature`：独立检查域证明。
    /// - `session`：实际连接持有的当前令牌。
    ///
    /// 返回：完整绑定消息摘要；错身份、错会话、错用途或无效签名拒绝。
    pub(in crate::admin::management) fn verify_runtime_inspection(
        &self,
        command: &inspection::Command,
        signature: &str,
        session: &[u8],
    ) -> Result<String, Status> {
        if command.request.target.baseline.cluster_id != self.cluster
            || command.issuer_node_id != self.node
            || signature.len() != 88
            || session.len() != 32
            || !crate::security::auth::constant_time_eq(session, &command.session)
        {
            return Err(Status::permission_denied(
                "runtime inspection binding differs",
            ));
        }
        let message = command
            .message()
            .map_err(|_| Status::invalid_argument("invalid runtime inspection"))?;
        if !nasa::crypto::verify_ed25519(&message, signature, &self.public_key) {
            return Err(Status::permission_denied(
                "runtime inspection signature denied",
            ));
        }
        Ok(message)
    }

    /// 业务作用：在实际受信会话内验证独立运行态证明，节点自报公钥或旧连接不能授权当前命令。
    ///
    /// 参数说明：
    /// - `command`：同次有界响应中的完整强类型命令。
    /// - `signature`：发行者对运行态签名域出具的证明。
    /// - `session`：节点握手已经确认的实际会话，不能取命令自报字段代替。
    ///
    /// 返回：身份、会话和签名均一致时的固定消息摘要；不判断业务权限、租约或实际效果。
    pub(in crate::admin::management) fn verify_runtime(
        &self,
        command: &Command,
        signature: &str,
        session: &[u8],
    ) -> Result<String, Status> {
        if command.intent.target.baseline.cluster_id != self.cluster
            || command.delivery.issuer_node_id != self.node
            || signature.len() != 88
            || session.len() != 32
            || !crate::security::auth::constant_time_eq(session, &command.delivery.session)
        {
            return Err(Status::permission_denied("runtime command binding differs"));
        }
        let message = command
            .message()
            .map_err(|_| Status::invalid_argument("invalid runtime command"))?;
        if !nasa::crypto::verify_ed25519(&message, signature, &self.public_key) {
            return Err(Status::permission_denied(
                "runtime command signature denied",
            ));
        }
        Ok(message)
    }
}
