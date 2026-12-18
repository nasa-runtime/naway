//! 共享效果由后端永久域和原操作收据共同证明，节点本地权限摘要不参与后端分组。

use super::{
    command::{hex, EffectRole, Intent},
    input::{decimal, Kind},
};
use crate::config::operations::token;
use anyhow::{ensure, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Authority {
    pub(crate) schema: u32,
    pub(crate) cluster_id: String,
    pub(crate) domain_id: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(tag = "by", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum Effect {
    Fact,
    Cache {
        epoch: String,
        generation: String,
    },
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Receipt {
    pub(crate) schema: u32,
    pub(crate) group: String,
    pub(crate) operation_sha256: [u8; 32],
    pub(crate) writer: String,
    pub(crate) effect: Effect,
}

impl Authority {
    /// 业务作用：将实际后端保存的永久随机域绑定到原发行集群，地址别名不能制造新的共享写者。
    ///
    /// 参数说明：
    /// - `cluster`：原节点永久基线与受信发行者共同确认的集群。
    ///
    /// 返回：独立分组摘要；缺失、畸形或异集群后端域拒绝，不从URL或凭据推导替代身份。
    pub(crate) fn group(&self, cluster: &str) -> Result<String> {
        ensure!(
            self.schema == 1
                && token(&self.cluster_id, 128)
                && self.cluster_id == cluster
                && hex(&self.domain_id, 64),
            "runtime shared authority unavailable"
        );
        let mut digest = Sha256::new();
        digest.update(b"naway-runtime-shared-authority\0");
        digest.update((self.cluster_id.len() as u64).to_be_bytes());
        digest.update(self.cluster_id.as_bytes());
        digest.update(self.domain_id.as_bytes());
        Ok(format!("{:x}", digest.finalize()))
    }
}

/// 业务作用：让同一共享写者和观察者引用同一原操作，节点各自的权限、启动及目标序号不能冒充第二次写入。
///
/// 参数说明：
/// - `intent`：完整验证且已经永久冻结的节点意图。
///
/// 返回：绑定原执行域、操作、主体、范围、动作、绝对期限与完整分母的共享摘要；本地或非法角色拒绝。
pub(crate) fn operation(intent: &Intent) -> Result<[u8; 32]> {
    intent.validate()?;
    let group = match &intent.target.effect {
        EffectRole::SharedWriter {
            group,
        }
        | EffectRole::SharedObserver {
            group,
            ..
        } => group,
        EffectRole::Local => anyhow::bail!("runtime local effect has no shared receipt"),
    };
    let bytes = serde_json::to_vec(&(
        intent.schema,
        &intent.execution_store,
        &intent.operation_id,
        &intent.target.baseline.cluster_id,
        intent.target_count,
        &intent.principal,
        &intent.scope,
        &intent.action,
        &intent.created_at_ms,
        &intent.deadline_at_ms,
        &intent.expires_at_ms,
        group,
    ))?;
    let mut digest = Sha256::new();
    digest.update(b"naway-runtime-shared-operation\0");
    digest.update((bytes.len() as u64).to_be_bytes());
    digest.update(bytes);
    Ok(digest.finalize().into())
}

impl Receipt {
    /// 业务作用：限制实际后端收据的永久域和原生值形状，畸形旧收据不能污染后续条件检查。
    ///
    /// 参数说明：
    /// - `authority`：本次实际后端读取的永久域。
    /// - `cluster`：受信原集群身份。
    ///
    /// 返回：域、写者和精确缓存代均合法时成功；尚不证明属于任何指定原操作。
    pub(crate) fn validate_domain(&self, authority: &Authority, cluster: &str) -> Result<()> {
        ensure!(
            self.schema == 1 && self.group == authority.group(cluster)? && token(&self.writer, 64),
            "runtime shared receipt domain differs"
        );
        if let Effect::Cache {
            epoch,
            generation,
        } = &self.effect
        {
            ensure!(
                hex(epoch, 32) && (1..=i64::MAX as u64).contains(&decimal(generation)?),
                "runtime shared cache receipt generation differs"
            );
        }
        Ok(())
    }

    /// 业务作用：只接受同一永久域中由原指定写者确认的原操作效果，观察者不能继承另一操作的成功。
    ///
    /// 参数说明：
    /// - `intent`：本节点原冻结意图，包含原分组及唯一写者责任。
    /// - `authority`：实际后端本次读取的永久域，不使用命令自报值替代。
    ///
    /// 返回：原操作身份、写者和原生效果形状全部一致才成功；不授予本机发布或新的业务副作用资格。
    pub(crate) fn validate(&self, intent: &Intent, authority: &Authority) -> Result<()> {
        self.validate_domain(authority, &intent.target.baseline.cluster_id)?;
        let group = authority.group(&intent.target.baseline.cluster_id)?;
        let writer = match &intent.target.effect {
            EffectRole::SharedWriter {
                group: expected,
            } if expected == &group => &intent.target.node_id,
            EffectRole::SharedObserver {
                group: expected,
                writer,
            } if expected == &group => writer,
            _ => anyhow::bail!("runtime shared receipt authority differs"),
        };
        ensure!(
            self.schema == 1
                && self.group == group
                && token(&self.writer, 64)
                && &self.writer == writer
                && self.operation_sha256 == operation(intent)?,
            "runtime shared receipt identity differs"
        );
        match (&self.effect, intent.action.kind()) {
            (Effect::Fact, Kind::Blacklist(_) | Kind::InterfaceDisable(_)) => Ok(()),
            (
                Effect::Cache {
                    epoch,
                    generation,
                },
                Kind::CacheInvalidate,
            ) => {
                ensure!(
                    hex(epoch, 32) && (1..=i64::MAX as u64).contains(&decimal(generation)?),
                    "runtime shared cache receipt generation differs"
                );
                Ok(())
            }
            _ => anyhow::bail!("runtime shared receipt native effect differs"),
        }
    }
}
