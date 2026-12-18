//! 节点观察只陈述原操作的已知事实，关闭水位、受理和实际效果不能互相替代。

use super::{
    command::{EffectRole, Intent},
    input::{decimal, Kind},
};
use anyhow::{ensure, Result};
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Stage {
    Unseen,
    Prepared,
    Entered,
    Completed,
    Rejected,
    Closed,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Reason {
    ConditionChanged,
    Expired,
    PermissionDenied,
    Unsupported,
    Capacity,
    RuntimeUnavailable,
    Cancelled,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(tag = "by", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum Observation {
    Connections {
        matched: String,
        signalled: String,
        remaining: String,
    },
    Fact {
        authority_written: bool,
        local_observed: bool,
        close_signals: String,
    },
    Cache {
        /// 本机原代表示已不可达；共享收据已知但当前发布资格失效时保持false。
        l1_invalidated: bool,
        l2_advanced: bool,
        generation: Option<String>,
        /// 共享失效的随机域与计数共同定位效果，本地L1不声明此字段。
        #[serde(default, skip_serializing_if = "Option::is_none")]
        generation_epoch: Option<String>,
    },
}

/// 只包含实际观察及有限原因，不携带底层错误正文、连接URL或动作固定响应原文。
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Report {
    pub(crate) schema: u32,
    pub(crate) intent_sha256: [u8; 32],
    pub(crate) stage: Stage,
    pub(crate) cohort_before: Option<String>,
    pub(crate) observation: Option<Observation>,
    pub(crate) rejection: Option<Reason>,
}

impl Report {
    /// 业务作用：为没有业务结果的受理、未见或关闭事实建立固定报告，不伪造节点效果。
    ///
    /// 参数说明：
    /// - `intent`：同一已验真的原目标与业务身份。
    /// - `stage`：未见、准备、进入副作用或代际关闭的有限阶段。
    /// - `cohort_before`：仅原连接准备或进入阶段允许携带的冻结截止序号。
    ///
    /// 返回：完整结构一致的报告；结果阶段、错误截止或非法原意图拒绝构造。
    pub(crate) fn pending(
        intent: &Intent,
        stage: Stage,
        cohort_before: Option<u64>,
    ) -> Result<Self> {
        let report = Self {
            schema: 1,
            intent_sha256: intent.fingerprint()?,
            stage,
            cohort_before: cohort_before.map(|value| value.to_string()),
            observation: None,
            rejection: None,
        };
        report.validate(intent)?;
        Ok(report)
    }

    /// 业务作用：核对阶段与实际证据的封闭组合，未知受理记录不能因网络成功被解释为已完成。
    ///
    /// 参数说明：
    /// - `intent`：共享原操作和节点永久槽保存的同一完整意图。
    ///
    /// 返回：身份、连接范围、结果种类和共享角色均一致时成功；矛盾或越权声明拒绝。
    pub(crate) fn validate(&self, intent: &Intent) -> Result<()> {
        ensure!(
            self.schema == 1 && self.intent_sha256 == intent.fingerprint()?,
            "runtime report intent differs"
        );
        let cohort = self.cohort_before.as_deref().map(decimal).transpose()?;
        ensure!(
            cohort.is_none_or(|value| value > 0),
            "invalid runtime connection cohort"
        );
        let connections = intent.action.kind() == Kind::Connections;
        ensure!(
            connections || cohort.is_none(),
            "runtime nonconnection report contains a cohort"
        );
        let fields_valid = match self.stage {
            Stage::Unseen | Stage::Closed => {
                cohort.is_none() && self.observation.is_none() && self.rejection.is_none()
            }
            Stage::Prepared | Stage::Entered => {
                cohort.is_some() == connections
                    && self.observation.is_none()
                    && self.rejection.is_none()
            }
            Stage::Completed => {
                cohort.is_some() == connections
                    && self.observation.is_some()
                    && self.rejection.is_none()
            }
            Stage::Rejected => self.observation.is_none() && self.rejection.is_some(),
        };
        // Closed只证明原代际不可再受理；Entered缺结果必须保留未知，二者均不提供成功或未执行证明。
        ensure!(
            fields_valid,
            "runtime report stage contradicts its evidence"
        );
        if let Some(observation) = &self.observation {
            observation.validate(intent)?;
        }
        Ok(())
    }
}

impl Observation {
    /// 业务作用：保持每类副作用和每个共享写者的真实分母，不能累计观察者为额外共享写入。
    ///
    /// 参数说明：
    /// - `intent`：原动作种类、目标角色及完整范围。
    ///
    /// 返回：固定证据种类、宽整数与写者资格一致时成功；不将关闭信号解释为客户端确认。
    fn validate(&self, intent: &Intent) -> Result<()> {
        let kind = intent.action.kind();
        let observer = matches!(intent.target.effect, EffectRole::SharedObserver { .. });
        match (self, kind) {
            (
                Self::Connections {
                    matched,
                    signalled,
                    remaining,
                },
                Kind::Connections,
            ) => {
                ensure!(
                    decimal(signalled)? <= decimal(matched)?,
                    "runtime close signals exceed matches"
                );
                // 登记与注销可跨两次采样，remaining可能晚于matched观察，不能以弱一致计数推断对端完成。
                decimal(remaining)?;
            }
            (
                Self::Fact {
                    authority_written,
                    close_signals,
                    ..
                },
                Kind::Blacklist(_) | Kind::InterfaceDisable(_),
            ) => {
                ensure!(
                    *authority_written != observer,
                    "runtime shared fact writer differs"
                );
                let signals = decimal(close_signals)?;
                ensure!(
                    matches!(kind, Kind::Blacklist(_)) || signals == 0,
                    "runtime interface fact cannot claim connection signals"
                );
            }
            (
                Self::Cache {
                    l1_invalidated,
                    l2_advanced,
                    generation,
                    generation_epoch,
                },
                Kind::CacheInvalidate,
            ) => {
                match intent.target.effect {
                    EffectRole::Local => {
                        ensure!(
                            *l1_invalidated,
                            "runtime cache completion lacks local invalidation"
                        );
                        ensure!(
                            !l2_advanced && generation.is_none() && generation_epoch.is_none(),
                            "runtime local cache claimed a shared effect"
                        );
                    }
                    EffectRole::SharedWriter {
                        ..
                    }
                    | EffectRole::SharedObserver {
                        ..
                    } => {
                        // 共享收据与本机发布分别记账；已知L2不能因失权而丢失，也不能反向虚称L1已观察。
                        ensure!(
                            *l2_advanced != observer,
                            "runtime shared cache writer differs"
                        );
                        ensure!(
                            generation
                                .as_deref()
                                .map(decimal)
                                .transpose()?
                                .is_some_and(|value| value > 0 && value <= i64::MAX as u64)
                                && generation_epoch.as_deref().is_some_and(cache_epoch),
                            "runtime shared cache generation is absent"
                        );
                    }
                }
            }
            _ => anyhow::bail!("runtime observation kind differs"),
        }
        Ok(())
    }
}

/// 业务作用：保持共享缓存随机域的固定身份，权威重建后相同计数不能冒充原失效效果。
///
/// 参数说明：
/// - `value`：实际Redis权威返回的完整随机域文本。
///
/// 返回：精确32字节小写十六进制时为真，空值、别名或其它字符均拒绝。
fn cache_epoch(value: &str) -> bool {
    value.len() == 32
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}
