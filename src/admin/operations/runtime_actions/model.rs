//! 父操作冻结实际独立检查与完整目标，失联和未支持条目不从分母移除。

use crate::{
    config::operations::{token, MAX_TARGETS},
    control::runtime_actions::{
        command::{hex, EffectRole, Intent, MAX_OPERATION_MS},
        input::{decimal, Action, Selector},
        inspection::{EffectAuthority, Evidence, Outcome, Request, Target},
    },
};
use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

pub(super) const MAX_FROZEN_BYTES: usize = 256 * 1024;
pub(super) const MAX_ACTIVE: usize = 16;
pub(super) const MAX_RETAINED: usize = 1024;

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(tag = "by", rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum Assessment {
    Unavailable,
    Checked {
        inspection_id: String,
        target: Box<Target>,
        evidence: Evidence,
    },
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct Member {
    pub(super) node_id: String,
    pub(super) boot_id: Option<String>,
    pub(super) assessment: Assessment,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct FrozenTarget {
    pub(super) member: Member,
    pub(super) effect: Option<EffectRole>,
}

pub(super) struct Preview {
    pub(super) cluster: String,
    pub(super) principal: String,
    pub(super) scope: String,
    pub(super) ingress_authority: [u8; 32],
    pub(super) action: Action,
    pub(super) operation_ms: String,
    pub(super) members: Vec<Member>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct Frozen {
    pub(super) schema: u32,
    pub(super) cluster: String,
    pub(super) execution_store: String,
    pub(super) operation_id: String,
    pub(super) condition_sha256: String,
    pub(super) target_count: u32,
    pub(super) principal: String,
    pub(super) scope: String,
    pub(super) ingress_authority: [u8; 32],
    pub(super) action: Action,
    pub(super) created_at_ms: String,
    pub(super) deadline_at_ms: String,
    pub(super) expires_at_ms: Option<String>,
    pub(super) targets: Vec<FrozenTarget>,
}

impl Member {
    /// 业务作用：复验实际节点检查与父操作的原主体、范围、动作和集群，不把自报分组当作后端证明。
    ///
    /// 参数说明：
    /// - `cluster`：共享数据库永久绑定的唯一集群。
    /// - `principal`：入口实际认证的原主体。
    /// - `scope`：原操作明确选中的授权范围。
    /// - `action`：完整原生动作，包含精确原参数。
    ///
    /// 返回：可执行条目的当前检查结果，或保留在分母中的缺席/未支持；不完整或串域证明拒绝。
    fn outcome(
        &self,
        cluster: &str,
        principal: &str,
        scope: &str,
        action: &Action,
    ) -> Result<Option<&Outcome>> {
        ensure!(token(&self.node_id, 64), "runtime member identity differs");
        ensure!(
            self.boot_id.as_ref().is_none_or(|boot| token(boot, 64)),
            "runtime member boot differs"
        );
        match &self.assessment {
            Assessment::Unavailable => Ok(None),
            Assessment::Checked {
                inspection_id,
                target,
                evidence,
            } => {
                // 缺席条目可以没有基线；有检查的条目必须仍指向原固定启动，不能借后来实例补齐。
                ensure!(
                    target.node_id == self.node_id
                        && self.boot_id.as_deref() == Some(target.boot_id.as_str())
                        && target.baseline.cluster_id == cluster,
                    "runtime checked member differs"
                );
                let request = Request {
                    schema: 1,
                    inspection_id: inspection_id.clone(),
                    principal: principal.into(),
                    scope: scope.into(),
                    action: action.clone(),
                    target: target.as_ref().clone(),
                };
                evidence.validate(&request)?;
                Ok(Some(&evidence.outcome))
            }
        }
    }
}

impl Preview {
    /// 业务作用：把同一业务选择绑定为可复核条件，新的检查随机身份不改变实际相同条件的摘要。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：原主体、动作、完整分母和各节点实际语义的SHA-256；空分母、乱序、过期形状或假证明拒绝。
    pub(super) fn condition(&self) -> Result<String> {
        validate_header(&self.cluster, &self.principal, &self.scope, &self.action)?;
        let duration = decimal(&self.operation_ms)?;
        ensure!(
            (1000..=MAX_OPERATION_MS).contains(&duration),
            "runtime operation duration differs"
        );
        if let Action::Connections {
            selector: Selector::Stale {
                grace_ms,
                ..
            },
        } = &self.action
        {
            ensure!(
                decimal(grace_ms)? < duration,
                "runtime drain grace exceeds operation window"
            );
        }
        let roles = roles(
            &self.cluster,
            &self.principal,
            &self.scope,
            &self.action,
            &self.members,
        )?;
        let semantic: Vec<_> = self
            .members
            .iter()
            .map(|member| match &member.assessment {
                Assessment::Unavailable => serde_json::json!({
                    "node_id": member.node_id,
                    "boot_id": member.boot_id,
                    "by": "unavailable",
                }),
                Assessment::Checked {
                    target,
                    evidence,
                    ..
                } => serde_json::json!({
                    "node_id": member.node_id,
                    "boot_id": member.boot_id,
                    "target": target,
                    "outcome": evidence.outcome,
                }),
            })
            .collect();
        let bytes = serde_json::to_vec(&(
            &self.cluster,
            &self.principal,
            &self.scope,
            self.ingress_authority,
            &self.action,
            &self.operation_ms,
            semantic,
            roles,
        ))?;
        ensure!(
            bytes.len() <= MAX_FROZEN_BYTES,
            "runtime condition exceeds limit"
        );
        let mut digest = Sha256::new();
        digest.update(b"naway-runtime-operation-condition\0");
        digest.update((bytes.len() as u64).to_be_bytes());
        digest.update(bytes);
        Ok(format!("{:x}", digest.finalize()))
    }

    /// 业务作用：在父操作首次提交时分配原身份和绝对期限，共享写者按原完整有序分母唯一选择。
    ///
    /// 参数说明：
    /// - `execution_store`：同一PostgreSQL永久运行态域，不由地址或本进程随机值替代。
    /// - `operation_id`：这次幂等事务唯一分配的原操作身份。
    /// - `created_at_ms`：数据库首次创建时刻，接管和重试不得重新计算。
    /// - `expected`：操作者已经复核的完整条件摘要。
    ///
    /// 返回：仍属于原条件的完整冻结操作；条件漂移、时间溢出或无可执行目标拒绝，不缩减分母。
    pub(super) fn freeze(
        self,
        execution_store: String,
        operation_id: String,
        created_at_ms: u64,
        expected: &str,
    ) -> Result<Frozen> {
        // 浏览器条件不授予执行资格，但当前独立检查必须与原复核一致，不能静默换目标或分组。
        ensure!(
            self.condition()? == expected,
            "runtime operation condition changed"
        );
        let effects = roles(
            &self.cluster,
            &self.principal,
            &self.scope,
            &self.action,
            &self.members,
        )?;
        ensure!(
            effects.iter().any(Option::is_some),
            "runtime operation has no executable target"
        );
        let deadline_at_ms = created_at_ms
            .checked_add(decimal(&self.operation_ms)?)
            .filter(|value| *value <= i64::MAX as u64)
            .context("runtime deadline overflow")?;
        let prepared = self.action.clone().prepare(String::new())?;
        let expires_at_ms = prepared
            .ttl_ms
            .map(|ttl| {
                created_at_ms
                    .checked_add(ttl)
                    .filter(|value| *value <= i64::MAX as u64)
                    .map(|value| value.to_string())
                    .context("runtime original fact expiry overflow")
            })
            .transpose()?;
        let frozen = Frozen {
            schema: 1,
            cluster: self.cluster,
            execution_store,
            operation_id,
            condition_sha256: expected.into(),
            target_count: self.members.len() as u32,
            principal: self.principal,
            scope: self.scope,
            ingress_authority: self.ingress_authority,
            action: self.action,
            created_at_ms: created_at_ms.to_string(),
            deadline_at_ms: deadline_at_ms.to_string(),
            expires_at_ms,
            targets: self
                .members
                .into_iter()
                .zip(effects)
                .map(|(member, effect)| FrozenTarget {
                    member,
                    effect,
                })
                .collect(),
        };
        frozen.encode()?;
        Ok(frozen)
    }
}

impl Frozen {
    /// 业务作用：复验已提交父操作的原身份、期限及全部角色，读取不能依当前目录重新选择共享写者。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：严格完整的原执行意图；被删分母、替换角色、串域或畸形持久记录拒绝交付。
    fn validate(&self) -> Result<()> {
        ensure!(
            self.schema == 1
                && hex(&self.execution_store, 64)
                && hex(&self.operation_id, 32)
                && hex(&self.condition_sha256, 64)
                && self.target_count as usize == self.targets.len(),
            "runtime parent identity differs"
        );
        validate_header(&self.cluster, &self.principal, &self.scope, &self.action)?;
        let members = self
            .targets
            .iter()
            .map(|target| target.member.clone())
            .collect::<Vec<_>>();
        let duration = decimal(&self.deadline_at_ms)?
            .checked_sub(decimal(&self.created_at_ms)?)
            .context("runtime parent time order differs")?;
        let preview = Preview {
            cluster: self.cluster.clone(),
            principal: self.principal.clone(),
            scope: self.scope.clone(),
            ingress_authority: self.ingress_authority,
            action: self.action.clone(),
            operation_ms: duration.to_string(),
            members: members.clone(),
        };
        // 原复核摘要独立保存，连不可执行条目的删除或替换也不能在恢复时悄悄改变完整分母。
        ensure!(
            preview.condition()? == self.condition_sha256,
            "runtime parent original condition differs"
        );
        let expected = roles(
            &self.cluster,
            &self.principal,
            &self.scope,
            &self.action,
            &members,
        )?;
        ensure!(
            expected.iter().any(Option::is_some)
                && self
                    .targets
                    .iter()
                    .zip(expected)
                    .all(|(target, role)| target.effect == role),
            "runtime parent frozen roles differ"
        );
        for index in 0..self.targets.len() {
            if let Some(intent) = self.build_intent(index)? {
                intent.validate()?;
            }
        }
        Ok(())
    }

    /// 业务作用：从原分母位置构造唯一节点意图，不可执行条目不伪造基线，也不压缩后续目标序号。
    ///
    /// 参数说明：
    /// - `index`：父操作冻结的原目标序号。
    ///
    /// 返回：实际可执行条目的完整原意图，或缺席/未支持条目的空；越界、矛盾证明或无效意图拒绝。
    pub(super) fn intent(&self, index: usize) -> Result<Option<Intent>> {
        self.validate()?;
        self.build_intent(index)
    }

    /// 业务作用：在完整父操作已复验后生成同一原位置的节点命令，共同正文和期限不按目标重新计算。
    ///
    /// 参数说明：
    /// - `index`：原分母中固定的目标位置。
    ///
    /// 返回：保持原完整分母的单节点意图，或从未取得执行资格条目的空。
    fn build_intent(&self, index: usize) -> Result<Option<Intent>> {
        let target = self
            .targets
            .get(index)
            .context("runtime parent target index differs")?;
        // 缺席和未支持条目保留在原分母中；缺少实际执行权威时不能为它补造基线或签发命令。
        let Some(effect) = &target.effect else {
            return Ok(None);
        };
        let Assessment::Checked {
            target: condition,
            evidence,
            ..
        } = &target.member.assessment
        else {
            anyhow::bail!("runtime executable target lacks inspection");
        };
        let Outcome::Available {
            authority_sha256,
            ..
        } = &evidence.outcome
        else {
            anyhow::bail!("runtime executable target lacks authority");
        };
        let intent = Intent {
            schema: 1,
            execution_store: self.execution_store.clone(),
            operation_id: self.operation_id.clone(),
            target_index: index as u32,
            target_count: self.target_count,
            principal: self.principal.clone(),
            scope: self.scope.clone(),
            authority_sha256: *authority_sha256,
            created_at_ms: self.created_at_ms.clone(),
            deadline_at_ms: self.deadline_at_ms.clone(),
            expires_at_ms: self.expires_at_ms.clone(),
            action: self.action.clone(),
            target: crate::control::runtime_actions::command::Target {
                node_id: condition.node_id.clone(),
                boot_id: condition.boot_id.clone(),
                config_version: condition.config_version.clone(),
                config_fingerprint: condition.config_fingerprint.clone(),
                baseline: condition.baseline.clone(),
                effect: effect.clone(),
            },
        };
        intent.validate()?;
        Ok(Some(intent))
    }

    /// 业务作用：持久保存完整父操作前同时复验语义和总字节预算，原动作正文只保存一份。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：规范有界JSON；任何目标或原期限非法时不产生可提交正文。
    pub(super) fn encode(&self) -> Result<Vec<u8>> {
        self.validate()?;
        let bytes = serde_json::to_vec(self)?;
        ensure!(
            bytes.len() <= MAX_FROZEN_BYTES,
            "runtime parent exceeds limit"
        );
        Ok(bytes)
    }

    /// 业务作用：按原记录恢复完整目标和期限，未知字段或摘要漂移不能被接管者解释为新的操作。
    ///
    /// 参数说明：
    /// - `bytes`：数据库保存的原完整JSON字节。
    /// - `digest`：同一行冻结的SHA-256。
    ///
    /// 返回：全部合同和原摘要成立的父操作；不连接后端或改变任何目标状态。
    pub(super) fn decode(bytes: &[u8], digest: &[u8]) -> Result<Self> {
        ensure!(
            bytes.len() <= MAX_FROZEN_BYTES && Sha256::digest(bytes).as_slice() == digest,
            "runtime parent digest differs"
        );
        let frozen: Self = serde_json::from_slice(bytes)?;
        frozen.validate()?;
        Ok(frozen)
    }

    /// 业务作用：为单节点责任和实际共享域建立持久排他键，未知效果不能因租约到期被另一操作覆盖。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：排序且去重的有限排他键；缺席及未支持条目没有实际受理责任，不伪造共享域。
    pub(super) fn exclusions(&self) -> Result<Vec<String>> {
        self.validate()?;
        let mut keys = BTreeSet::new();
        for target in &self.targets {
            let Some(effect) = &target.effect else {
                continue;
            };
            keys.insert(format!("node:{}", target.member.node_id));
            match effect {
                EffectRole::Local => {}
                EffectRole::SharedWriter {
                    group,
                }
                | EffectRole::SharedObserver {
                    group,
                    ..
                } => {
                    keys.insert(format!("group:{group}"));
                }
            }
        }
        Ok(keys.into_iter().collect())
    }
}

/// 业务作用：让平台或工作区原请求使用与节点相同的严格主体、范围和原生输入合同。
///
/// 参数说明：
/// - `cluster`：实际持久集群。
/// - `principal`：认证主体。
/// - `scope`：原请求的显式授权范围。
/// - `action`：严格类型化业务参数。
///
/// 返回：有限合法的父请求；本函数不代替当前RBAC复验。
fn validate_header(cluster: &str, principal: &str, scope: &str, action: &Action) -> Result<()> {
    ensure!(
        token(cluster, 128)
            && crate::control::runtime_actions::identity::principal(principal)
            && crate::control::runtime_actions::identity::scope(scope),
        "runtime parent scope differs"
    );
    action.clone().prepare(String::new())?;
    ensure!(
        serde_json::to_vec(action)?.len() <= 8192,
        "runtime parent action exceeds limit"
    );
    Ok(())
}

/// 业务作用：从独立实际检查中选出每个共享域的唯一原写者，各节点本地权威保持独立责任。
///
/// 参数说明：
/// - `cluster`：永久数据库集群。
/// - `principal`：原认证主体。
/// - `scope`：原授权范围。
/// - `action`：所有目标共同执行或观察的原动作。
/// - `members`：完整且按node_id严格排序的原分母，不能仅传入在线子集。
///
/// 返回：逐原位置的固定角色；空、超限、重号、乱序或不属于原请求的证据拒绝。
pub(super) fn roles(
    cluster: &str,
    principal: &str,
    scope: &str,
    action: &Action,
    members: &[Member],
) -> Result<Vec<Option<EffectRole>>> {
    ensure!(
        (1..=MAX_TARGETS).contains(&members.len())
            && !members
                .windows(2)
                .any(|pair| pair[0].node_id >= pair[1].node_id),
        "runtime parent target denominator differs"
    );
    let mut writers = BTreeMap::new();
    let mut effects = Vec::with_capacity(members.len());
    for member in members {
        let effect = match member.outcome(cluster, principal, scope, action)? {
            Some(Outcome::Available {
                effect,
                ..
            }) => Some(effect),
            Some(Outcome::Unsupported) | None => None,
        };
        if let Some(EffectAuthority::Shared {
            group,
        }) = effect
        {
            // 只按原有序分母首次分配写者，后续恢复也使用这些原条目，不能因后来失联重新分配。
            writers
                .entry(group.clone())
                .or_insert_with(|| member.node_id.clone());
        }
        effects.push(effect);
    }
    Ok(members
        .iter()
        .zip(effects)
        .map(|(member, effect)| match effect {
            None => None,
            Some(EffectAuthority::Local) => Some(EffectRole::Local),
            Some(EffectAuthority::Shared {
                group,
            }) => {
                let writer = writers.get(group).expect("shared writer selected");
                Some(if writer == &member.node_id {
                    EffectRole::SharedWriter {
                        group: group.clone(),
                    }
                } else {
                    EffectRole::SharedObserver {
                        group: group.clone(),
                        writer: writer.clone(),
                    }
                })
            }
        })
        .collect())
}
