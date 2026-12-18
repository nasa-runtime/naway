//! 条件检查使用独立短期证明，当前节点权威不能从接入 Admin 或浏览器的摘要推导。

use super::{
    command::{hex, MAX_DELIVERY_MS},
    input::{decimal, Action, Kind},
};
use crate::{config::operations::token, control::baseline::NodeBaseline};
use anyhow::{ensure, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Target {
    pub(crate) node_id: String,
    pub(crate) boot_id: String,
    pub(crate) config_version: String,
    pub(crate) config_fingerprint: String,
    pub(crate) baseline: NodeBaseline,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Request {
    pub(crate) schema: u32,
    pub(crate) inspection_id: String,
    pub(crate) principal: String,
    pub(crate) scope: String,
    pub(crate) action: Action,
    pub(crate) target: Target,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Command {
    pub(crate) request: Request,
    pub(crate) issuer_node_id: String,
    pub(crate) session: [u8; 32],
    pub(crate) issued_at_ms: String,
    pub(crate) expires_at_ms: String,
}

/// 只表达实际执行权威的分组，不在条件检查中选择共享写者或生成持久动作身份。
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(tag = "by", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum EffectAuthority {
    Local,
    Shared {
        group: String,
    },
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(tag = "by", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum Outcome {
    Available {
        authority_sha256: [u8; 32],
        effect: EffectAuthority,
    },
    Unsupported,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Evidence {
    pub(crate) schema: u32,
    pub(crate) request_sha256: [u8; 32],
    pub(crate) outcome: Outcome,
}

impl Request {
    /// 业务作用：验证独立条件请求及原节点条件，检查不携带执行域、fence 或持久操作令牌。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：有限主体、原生动作和完整目标均有效时成功；歧义范围或不完整基线拒绝。
    pub(crate) fn validate(&self) -> Result<()> {
        ensure!(
            self.schema == 1
                && hex(&self.inspection_id, 32)
                && super::identity::principal(&self.principal)
                && super::identity::scope(&self.scope)
                && token(&self.target.node_id, 64)
                && token(&self.target.boot_id, 64)
                && decimal(&self.target.config_version)? > 0
                && hex(&self.target.config_fingerprint, 16)
                && self.target.baseline.valid(),
            "invalid runtime inspection request"
        );
        self.action.clone().prepare(String::new())?;
        ensure!(
            serde_json::to_vec(&self.action)?.len() <= 8192,
            "runtime inspection action exceeds limit"
        );
        Ok(())
    }

    /// 业务作用：把完整原条件与动作绑定为一次检查身份，不能把另一节点或另一作用域的结果拼入创建。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：独立检查域的固定摘要；严格合同不成立时不派生身份。
    pub(crate) fn fingerprint(&self) -> Result<[u8; 32]> {
        self.validate()?;
        let bytes = serde_json::to_vec(self)?;
        let mut digest = Sha256::new();
        digest.update(b"naway-runtime-inspection-request\0");
        digest.update((bytes.len() as u64).to_be_bytes());
        digest.update(bytes);
        Ok(digest.finalize().into())
    }
}

impl Command {
    /// 业务作用：将只读条件请求绑定到当前发行者、会话和短期窗口，检查证明不能改作执行命令。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：独立签名域消息；非法身份、规范整数或超二十秒窗口拒绝。
    pub(crate) fn message(&self) -> Result<String> {
        let request = self.request.fingerprint()?;
        let issued = decimal(&self.issued_at_ms)?;
        let expires = decimal(&self.expires_at_ms)?;
        ensure!(
            token(&self.issuer_node_id, 64)
                && issued > 0
                && expires <= i64::MAX as u64
                && expires
                    .checked_sub(issued)
                    .is_some_and(|span| (1..=MAX_DELIVERY_MS).contains(&span)),
            "invalid runtime inspection delivery"
        );
        let envelope = serde_json::to_vec(&(
            &self.issuer_node_id,
            self.session,
            &self.issued_at_ms,
            &self.expires_at_ms,
        ))?;
        let mut digest = Sha256::new();
        digest.update(b"naway-runtime-inspection-command\0");
        digest.update(request);
        digest.update((envelope.len() as u64).to_be_bytes());
        digest.update(envelope);
        Ok(format!("{:x}", digest.finalize()))
    }
}

impl Evidence {
    /// 业务作用：限制条件回报只属于原完整请求，未支持不能携带伪造权威或共享写者责任。
    ///
    /// 参数说明：
    /// - `request`：同一受管投递冻结的原条件请求。
    ///
    /// 返回：身份及权威分组形状均正确时成功；不证明证据仍具当前权限或允许创建动作。
    pub(crate) fn validate(&self, request: &Request) -> Result<()> {
        ensure!(
            self.schema == 1 && self.request_sha256 == request.fingerprint()?,
            "runtime inspection evidence identity differs"
        );
        if let Outcome::Available {
            effect: EffectAuthority::Shared {
                group,
            },
            ..
        } = &self.outcome
        {
            // 连接注册表只属于本节点，任何检查结果都不能把关闭信号投影为共享权威效果。
            ensure!(
                request.action.kind() != Kind::Connections,
                "runtime inspection connections must be local"
            );
            ensure!(hex(group, 64), "invalid runtime inspection shared group");
        }
        Ok(())
    }
}
