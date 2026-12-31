//! 安全终态释放使用独立证明，不占用工作流的业务效果身份。

use super::command::{field_digest, Delivery, Intent};
use anyhow::{ensure, Result};
use nasa::saga::WorkflowDefinition;
use sha2::{Digest, Sha256};

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Terminal {
    Completed,
    Compensated,
    Recovery(Box<super::recovery::Request>),
}

#[derive(Clone)]
pub(crate) struct Release {
    pub schema: u32,
    pub intent: Intent,
    pub definition_digest: String,
    pub terminal: Terminal,
    pub delivery: Delivery,
}

pub(crate) struct Validated {
    pub intent_sha256: [u8; 32],
    pub message: String,
}

impl Release {
    /// 业务作用：分离普通终态与独立恢复授权，查询用途不能按普通终态关闭节点代际。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：原操作专用的恢复声明，正常完成或补偿返回空。
    pub(crate) fn recovery(&self) -> Option<&super::recovery::Request> {
        match &self.terminal {
            Terminal::Recovery(request) => Some(request),
            _ => None,
        }
    }

    /// 业务作用：明确回报是否必须证明原代际已持久关闭，防止查询结果被解释为释放。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：普通终态与双人封闭均要求关闭证明，仅取证请求不允许关闭。
    pub(crate) fn closes_epoch(&self) -> bool {
        self.recovery()
            .is_none_or(|request| request.close.is_some())
    }

    /// 业务作用：将原业务意图、安全终态和当前投递绑定到独立签名域，释放不能冒充业务执行结果。
    ///
    /// 参数说明：
    /// - definition：本机按冻结目标数量构造的不可变工作流。
    ///
    /// 返回：全部有限字段成立时返回规范摘要；不代替签名、时钟、当前权限或共享终态验证。
    pub(crate) fn validate(&self, definition: &WorkflowDefinition) -> Result<Validated> {
        let intent_sha256 = self.intent.fingerprint()?;
        let mut digest = Sha256::new();
        let terminal = match &self.terminal {
            Terminal::Recovery(request) => {
                // 使用独立用途和协议号。旧读者只认识普通终态，不能把恢复查询当作释放。
                ensure!(self.schema == 2, "plugin recovery schema differs");
                request.validate(&self.intent, &self.delivery)?;
                let purpose = if request
                    .close
                    .as_ref()
                    .is_some_and(|approval| !approval.disposition.closure())
                {
                    digest.update(b"naway-plugin-recovery-restore\0");
                    5
                } else if request.close.is_some() {
                    digest.update(b"naway-plugin-recovery-close\0");
                    4
                } else {
                    digest.update(b"naway-plugin-recovery-query\0");
                    3
                };
                field_digest(&mut digest, &serde_json::to_vec(request)?);
                purpose
            }
            terminal => {
                ensure!(
                    self.schema == 1 && (1..=i64::MAX as u64).contains(&self.delivery.fence),
                    "invalid terminal fence"
                );
                digest.update(b"naway-node-terminal-release\0");
                if *terminal == Terminal::Completed {
                    1
                } else {
                    2
                }
            }
        };
        ensure!(
            definition.name().as_str()
                == format!("naway-config-targets-{}", self.intent.target_count)
                && self.definition_digest == definition.digest()
                && !self.delivery.resolve_compensation
                && crate::admin::management::valid_node_id(&self.delivery.issuer_node_id)
                && crate::admin::management::valid_node_id(&self.delivery.receiving_boot_id)
                && self.delivery.issued_at_ms > 0
                && self.delivery.expires_at_ms > self.delivery.issued_at_ms
                && self.delivery.expires_at_ms <= i64::MAX as u64,
            "invalid node terminal release"
        );
        digest.update(self.schema.to_be_bytes());
        for field in [
            intent_sha256.as_slice(),
            definition.name().as_str().as_bytes(),
            &definition.version().get().to_be_bytes(),
            self.definition_digest.as_bytes(),
            &[terminal],
            self.delivery.issuer_node_id.as_bytes(),
            self.delivery.receiving_boot_id.as_bytes(),
            &self.delivery.fence.to_be_bytes(),
            &self.delivery.session,
            &self.delivery.issued_at_ms.to_be_bytes(),
            &self.delivery.expires_at_ms.to_be_bytes(),
        ] {
            field_digest(&mut digest, field);
        }
        let mut message = String::with_capacity(64);
        for byte in digest.finalize() {
            message.push(char::from(b"0123456789abcdef"[usize::from(byte >> 4)]));
            message.push(char::from(b"0123456789abcdef"[usize::from(byte & 15)]));
        }
        Ok(Validated {
            intent_sha256,
            message,
        })
    }
}
