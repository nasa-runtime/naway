//! 原操作与当前投递分别验真，重投不能续期、换目标或把查询变成写入。

use super::input::{decimal, Action, Kind};
use crate::control::baseline::NodeBaseline;
use anyhow::{ensure, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub(crate) const MAX_OPERATION_MS: u64 = 300_000;
pub(crate) const MAX_DELIVERY_MS: u64 = 20_000;

/// 共享事实只由一个冻结节点写入，各观察者仍独立确认本机数据面。
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(tag = "by", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum EffectRole {
    Local,
    SharedWriter {
        group: String,
    },
    SharedObserver {
        group: String,
        writer: String,
    },
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Target {
    pub(crate) node_id: String,
    pub(crate) boot_id: String,
    pub(crate) config_version: String,
    pub(crate) config_fingerprint: String,
    pub(crate) baseline: NodeBaseline,
    pub(crate) effect: EffectRole,
}

/// 单目标意图属于原操作的完整分母，不能从后来在线目录中补选或替换目标。
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Intent {
    pub(crate) schema: u32,
    pub(crate) execution_store: String,
    pub(crate) operation_id: String,
    pub(crate) target_index: u32,
    pub(crate) target_count: u32,
    pub(crate) principal: String,
    pub(crate) scope: String,
    pub(crate) authority_sha256: [u8; 32],
    pub(crate) created_at_ms: String,
    pub(crate) deadline_at_ms: String,
    pub(crate) expires_at_ms: Option<String>,
    pub(crate) action: Action,
    pub(crate) target: Target,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Phase {
    Prepare,
    Execute,
    Query,
    Cancel,
    Release,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Delivery {
    pub(crate) issuer_node_id: String,
    pub(crate) receiving_boot_id: String,
    pub(crate) session: [u8; 32],
    pub(crate) fence: u64,
    pub(crate) issued_at_ms: String,
    pub(crate) expires_at_ms: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Command {
    pub(crate) schema: u32,
    pub(crate) intent: Intent,
    pub(crate) phase: Phase,
    pub(crate) delivery: Delivery,
}

impl Intent {
    /// 业务作用：复验原动作、目标、绝对期限和权限范围，持久记录与网络声明使用同一严格合同。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：所有有界字段和冻结TTL一致时成功；不验证当前权限，不据此授予节点写权。
    pub(crate) fn validate(&self) -> Result<()> {
        ensure!(self.schema == 1, "runtime intent schema differs");
        ensure!(
            hex(&self.execution_store, 64),
            "invalid runtime execution store"
        );
        ensure!(
            hex(&self.operation_id, 32),
            "invalid runtime operation identity"
        );
        ensure!(
            (1..=crate::config::operations::MAX_TARGETS as u32).contains(&self.target_count)
                && self.target_index < self.target_count,
            "invalid runtime target denominator"
        );
        ensure!(
            super::identity::principal(&self.principal) && super::identity::scope(&self.scope),
            "invalid runtime principal scope"
        );
        let created = decimal(&self.created_at_ms)?;
        let deadline = decimal(&self.deadline_at_ms)?;
        ensure!(
            created > 0
                && deadline <= i64::MAX as u64
                && deadline
                    .checked_sub(created)
                    .is_some_and(|duration| (1_000..=MAX_OPERATION_MS).contains(&duration)),
            "invalid runtime operation window"
        );
        let bytes = serde_json::to_vec(&self.action)?;
        ensure!(bytes.len() <= 8192, "runtime action exceeds limit");
        let prepared = self.action.clone().prepare(String::new())?;
        let expiry = prepared
            .ttl_ms
            .map(|ttl| {
                let expires = created
                    .checked_add(ttl)
                    .filter(|value| *value <= i64::MAX as u64);
                expires.ok_or_else(|| anyhow::anyhow!("runtime fact expiry exceeds limit"))
            })
            .transpose()?;
        ensure!(
            self.expires_at_ms.as_deref().map(decimal).transpose()? == expiry,
            "runtime fact expiry differs"
        );
        if let Action::Connections {
            selector:
                super::input::Selector::Stale {
                    grace_ms,
                    ..
                },
        } = &self.action
        {
            ensure!(
                decimal(grace_ms)? < deadline - created,
                "runtime drain grace exceeds operation window"
            );
        }
        self.target.validate(prepared.kind)?;
        // 观察者必须另有冻结的实际写者，单节点操作不能只报告观察而省略权威写入责任。
        if let EffectRole::SharedObserver {
            ..
        } = self.target.effect
        {
            ensure!(
                self.target_count > 1,
                "runtime shared observer lacks a distinct writer target"
            );
        }
        Ok(())
    }

    /// 业务作用：为节点受理槽和共享结果生成完整原意图身份，投递会话和接管租约不改变业务身份。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：严格合同的域分隔SHA-256；非法持久记录或超限输入拒绝派生。
    pub(crate) fn fingerprint(&self) -> Result<[u8; 32]> {
        self.validate()?;
        let bytes = serde_json::to_vec(self)?;
        let mut digest = Sha256::new();
        digest.update(b"naway-runtime-intent\0");
        digest.update((bytes.len() as u64).to_be_bytes());
        digest.update(bytes);
        Ok(digest.finalize().into())
    }
}

impl Target {
    /// 业务作用：把目标约束到原节点存储、启动和配置，连接关闭不得借共享写者角色扩大范围。
    ///
    /// 参数说明：
    /// - `kind`：已由同一动作正文裁定的精确副作用。
    ///
    /// 返回：节点身份、永久基线和共享角色均合法时成功；不将自报声明视为当前节点证据。
    fn validate(&self, kind: Kind) -> Result<()> {
        ensure!(
            node(&self.node_id)
                && node(&self.boot_id)
                && decimal(&self.config_version)? > 0
                && hex(&self.config_fingerprint, 16)
                && self.baseline.valid(),
            "invalid runtime target baseline"
        );
        match &self.effect {
            EffectRole::Local => {}
            EffectRole::SharedWriter {
                group,
            } => {
                ensure!(hex(group, 64), "invalid runtime shared group");
            }
            EffectRole::SharedObserver {
                group,
                writer,
            } => {
                ensure!(
                    hex(group, 64) && node(writer) && writer != &self.node_id,
                    "invalid runtime shared observer"
                );
            }
        }
        // 连接表没有共享层，不能用观察者角色绕开本机关闭，也不能替另一节点报告信号。
        ensure!(
            kind != Kind::Connections || self.effect == EffectRole::Local,
            "runtime connection effects must be local"
        );
        Ok(())
    }
}

impl Command {
    /// 业务作用：为当前受信会话生成独立签名消息，查询和释放不能被改写成原动作执行。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：完整意图、phase和有界投递的固定摘要；错实例、期限、fence或编码拒绝。
    pub(crate) fn message(&self) -> Result<String> {
        ensure!(self.schema == 1, "runtime command schema differs");
        let intent = self.intent.fingerprint()?;
        let issued = decimal(&self.delivery.issued_at_ms)?;
        let expires = decimal(&self.delivery.expires_at_ms)?;
        ensure!(
            node(&self.delivery.issuer_node_id)
                && node(&self.delivery.receiving_boot_id)
                && (1..=i64::MAX as u64).contains(&self.delivery.fence)
                && issued > 0
                && expires <= i64::MAX as u64
                && expires
                    .checked_sub(issued)
                    .is_some_and(|duration| (1..=MAX_DELIVERY_MS).contains(&duration)),
            "invalid runtime delivery"
        );
        // 新启动只能查询原持久事实；即使共享owner接管，也不能把旧操作应用到后来建立的连接或缓存。
        if matches!(self.phase, Phase::Prepare | Phase::Execute) {
            ensure!(
                self.delivery.receiving_boot_id == self.intent.target.boot_id
                    && issued >= decimal(&self.intent.created_at_ms)?
                    && expires <= decimal(&self.intent.deadline_at_ms)?,
                "runtime original execution window differs"
            );
        }
        let envelope = serde_json::to_vec(&(self.schema, self.phase, &self.delivery))?;
        let mut digest = Sha256::new();
        digest.update(b"naway-runtime-command\0");
        digest.update(intent);
        digest.update((envelope.len() as u64).to_be_bytes());
        digest.update(envelope);
        Ok(format!("{:x}", digest.finalize()))
    }
}

/// 业务作用：限定管理节点与启动标识，拒绝路径、控制字符或无界身份进入持久命令。
///
/// 参数说明：
/// - `value`：来自冻结目录或投递声明的标识。
///
/// 返回：当前有限ASCII身份合法时为真，不证明节点存在或获得管理权。
fn node(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-_.".contains(&byte))
}

/// 业务作用：校验固定长度小写十六进制身份，避免相同字节存在多种持久键编码。
///
/// 参数说明：
/// - `value`：操作、配置或后端组的摘要文本。
/// - `length`：该字段合同规定的精确字符数。
///
/// 返回：长度与全部字符均规范时为真。
pub(crate) fn hex(value: &str, length: usize) -> bool {
    value.len() == length
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
}
