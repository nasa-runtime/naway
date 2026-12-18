//! 页面只投影原完整分母和持久证据，信号、共享提交、本机观察和代际关闭分别计数。

use super::{
    model::{Assessment, Preview},
    progress::TerminalKind,
    records::Stored,
};
use crate::{
    admin::operations::model::Error,
    control::runtime_actions::{
        command::EffectRole, input::Kind, inspection::Outcome, report::Observation,
    },
};
use serde_json::{json, Value};
use std::collections::BTreeSet;

/// 业务作用：给操作者展示原完整条件，未取得独立证据的节点保留原位置而不提供虚假执行基线。
///
/// 参数说明：
/// - `preview`：同一原主体和范围实际取得的完整检查。
///
/// 返回：有界条件摘要、完整成员结果和当前可执行数量，不含签名、连接地址或持久动作身份。
pub(super) fn condition(preview: &Preview) -> Result<Value, Error> {
    let roles = super::model::roles(
        &preview.cluster,
        &preview.principal,
        &preview.scope,
        &preview.action,
        &preview.members,
    )
    .map_err(|_| Error::Unavailable)?;
    let mut available = 0;
    let members: Vec<_> = preview
        .members
        .iter()
        .enumerate()
        .map(|(index, member)| {
            let (outcome, effect) = match &member.assessment {
                Assessment::Unavailable => ("unavailable", None),
                Assessment::Checked {
                    evidence,
                    ..
                } => match &evidence.outcome {
                    Outcome::Available {
                        effect,
                        ..
                    } => {
                        available += 1;
                        ("available", Some(effect))
                    }
                    Outcome::Unsupported => ("unsupported", None),
                },
            };
            json!({
                "target_index": index,
                "node_id": member.node_id,
                "boot_id": member.boot_id,
                "outcome": outcome,
                "effect": effect,
                "effect_role": roles[index],
            })
        })
        .collect();
    Ok(json!({
        "execution_scope": "cluster",
        "cluster_id": preview.cluster,
        "scope": preview.scope,
        "action": preview.action,
        "operation_ms": preview.operation_ms,
        "condition_sha256": preview.condition().map_err(|_| Error::Unavailable)?,
        "target_count": members.len(),
        "available_count": available,
        "can_submit": available > 0,
        "shared_effect_may_affect_unselected_consumers": roles.iter().flatten().any(|role| !matches!(role, EffectRole::Local)),
        "targets": members,
    }))
}

/// 业务作用：从同一持久快照展示全部原责任，已知部分效果不升级为全节点成功，关闭也不冒充业务结果。
///
/// 参数说明：
/// - `stored`：已按完整原文、原目标和进度严格复验的事实。
///
/// 返回：固定低敏父操作与逐目标投影，所有宽时间和代号保持十进制文本。
pub(super) fn record(stored: &Stored) -> Value {
    let mut completed = 0;
    let mut settled = 0;
    let mut released = 0;
    let mut unknown = 0;
    let mut observed = 0;
    let mut shared_writes = BTreeSet::new();
    let targets: Vec<_> = stored.targets.iter().enumerate().map(|(index, target)| {
        let member = &stored.frozen.targets[index];
        let initial = match &member.member.assessment {
            Assessment::Unavailable => "unavailable",
            Assessment::Checked { evidence, .. } => match evidence.outcome {
                Outcome::Available { .. } => "available",
                Outcome::Unsupported => "unsupported",
            },
        };
        let progress = target.progress.as_ref();
        let terminal = progress.and_then(|progress| progress.terminal.as_ref());
        let observation = terminal.and_then(|terminal| terminal.report.observation.as_ref());
        let unresolved_effect = progress.is_some_and(|progress| progress.execute_sent_at_ms.is_some() && progress.terminal.is_none());
        let is_settled = progress.is_none() || terminal.is_some();
        let is_released = progress.is_none_or(|progress| progress.released);
        completed += usize::from(terminal.is_some_and(|terminal| terminal.kind == TerminalKind::Completed));
        settled += usize::from(is_settled);
        released += usize::from(is_released);
        unknown += usize::from(unresolved_effect);
        observed += usize::from(matches!(observation,
            Some(Observation::Fact { local_observed: true, .. })
                | Some(Observation::Cache { l1_invalidated: true, .. })
        ));
        if let Some(EffectRole::SharedWriter { group }) = &member.effect {
            if matches!(observation,
                Some(Observation::Fact { authority_written: true, .. })
                    | Some(Observation::Cache { l2_advanced: true, .. })
            ) {
                // 共享域只按原唯一写者计数，观察者回报不能被叠加为另一笔共享写入。
                shared_writes.insert(group.clone());
            }
        }
        json!({
            "target_index": index,
            "node_id": member.member.node_id,
            "original_boot_id": member.member.boot_id,
            "initial_outcome": initial,
            "effect_role": member.effect,
            "no_issued_responsibility": progress.is_none(),
            "prepare_sent_at_ms": progress.and_then(|progress| progress.prepare_sent_at_ms).map(|value| value.to_string()),
            "execute_sent_at_ms": progress.and_then(|progress| progress.execute_sent_at_ms).map(|value| value.to_string()),
            "last_stage": progress.and_then(|progress| progress.last_report.as_ref()).map(|report| report.stage),
            "terminal": terminal.map(|terminal| terminal.kind),
            "observation": observation,
            "rejection": terminal.and_then(|terminal| terminal.report.rejection),
            "cohort_before": progress.and_then(|progress| progress.prepare_report.as_ref()).and_then(|report| report.cohort_before.as_deref()),
            "effect_unknown": unresolved_effect,
            "settled": is_settled,
            "released": is_released,
            "query_attempts": progress.map(|progress| progress.queries),
            "recovery_only": progress.is_some_and(|progress| progress.recovery_only),
            "last_error": target.last_error,
        })
    }).collect();
    json!({
        "execution_scope": "cluster",
        "cluster_id": stored.frozen.cluster,
        "scope": stored.frozen.scope,
        "operation_id": stored.frozen.operation_id,
        "principal": stored.frozen.principal,
        "action": stored.frozen.action,
        "condition_sha256": stored.frozen.condition_sha256,
        "state": stored.state,
        "cancel_requested": stored.cancel_requested,
        "target_count": stored.frozen.target_count,
        "available_count": stored.targets.iter().filter(|target| target.intent.is_some()).count(),
        "completed_count": completed,
        "settled_count": settled,
        "released_count": released,
        "effect_unknown_count": unknown,
        "shared_write_count": shared_writes.len(),
        "local_observed_count": if stored.frozen.action.kind() == Kind::Connections { None } else { Some(observed) },
        "created_at_ms": stored.frozen.created_at_ms,
        "deadline_at_ms": stored.frozen.deadline_at_ms,
        "expires_at_ms": stored.frozen.expires_at_ms,
        "targets": targets,
    })
}
