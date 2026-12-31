//! 双人处置只接受完整原目标证据，提交、批准和投递是三个独立可回查的动作。

mod delivery;

use super::{
    authorize, collect, hex, original, recover, AdminState, Context, Error, Evidence, Frozen,
    Inspection, Request,
};
use crate::{
    admin::{
        audit::{AdminAuditPayload, WorkspaceAudit},
        operations::{
            api::execution::persist_audit,
            recovery::{Decision, Submission},
        },
        plugins::change::execution::identity,
    },
    config::model::{AdminAction, AdminResource},
    control::actions::recovery::Disposition,
};
use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
enum Operation {
    Propose {
        #[serde(default)]
        disposition: Disposition,
        candidate_sha256: String,
        workflow_sha256: String,
        evidence_sha256: Vec<String>,
        reason: String,
    },
    Approve {
        recovery_id: String,
        review_sha256: String,
    },
    Finish {
        recovery_id: String,
        review_sha256: String,
    },
}

/// 业务作用：从当前项目重新取得封闭处置权。读取、发布或紧急停用均不能单独创建处置提案。
///
/// 参数说明:
/// - `context`：已认证的真实管理请求及原范围。
/// - `request`：原提案绑定的项目和本次核实人员。
///
/// 返回：具备独立读写权限的有效权限图摘要，用于拒绝复核后发生的职责变化。
pub(super) fn writer(context: &Context<'_>, request: &Request) -> Result<String, Error> {
    authorize(context, request)?;
    let scope = &context.query.scope.key;
    let principal =
        identity(context.snapshot, scope, &request.principal).map_err(|_| Error::Denied)?;
    if !principal.allows(AdminResource::PluginRecovery, AdminAction::Write) {
        return Err(Error::Denied);
    }
    let graph = recover(context.snapshot, scope, request).map_err(|_| Error::Denied)?;
    Ok(hex(&graph))
}

/// 业务作用：再次验证提交人、复核人和调用者的关系，不能由第三人借复核记录续发动作。
///
/// 参数说明:
/// - `context`：当前管理进程及认证人员。
/// - `read`：原项目及当前认证身份。
/// - `decision`：已存的待审或已批准决定。
///
/// 返回：提交人和复核人不同且仍在批准的同一权限图内才成功。缺席、失权或自行复核一律拒绝。
fn pair(context: &Context<'_>, read: &Request, decision: &Decision) -> Result<(), Error> {
    let creator = &decision.review.creator;
    let reviewer = decision.reviewer.as_deref().unwrap_or(context.principal);
    if reviewer == creator || (context.principal != creator && context.principal != reviewer) {
        return Err(Error::Denied);
    }
    for principal in [creator.as_str(), reviewer] {
        let request = Request {
            principal: principal.into(),
            ..read.clone()
        };
        if writer(context, &request)? != decision.review.authority_sha256 {
            return Err(Error::Denied);
        }
    }
    Ok(())
}

/// 业务作用：提交或批准前对原工作流的完整分母重新取证，拒绝隐式缩小到当前在线节点。
///
/// 参数说明:
/// - `state`：实际管理发行者。
/// - `context`：当前操作范围及资格。
/// - `frozen`：所有原目标。
/// - `request`：独立取证身份。
/// - `status`：之前已核实的持久关闭收据。
///
/// 返回：顺序与原目标一致的完整证据。任何一个未知节点都不得推进复核。
async fn evidence(
    state: &Arc<AdminState>,
    context: &Context<'_>,
    frozen: &Frozen,
    request: &Request,
    status: &Inspection,
) -> Result<Vec<Evidence>, Error> {
    collect(state, context, frozen, request, status)
        .await?
        .into_iter()
        .enumerate()
        .map(|(index, row)| {
            row.evidence
                .ok_or(Error::Recovery("target_unknown", Some(index as u16)))
        })
        .collect()
}

/// 业务作用：把本次认证与原提案恢复声明送入唯一动作分支。网络取证和投递不在推进事务中等待。
///
/// 参数说明:
/// - `state`：实际管理进程。
/// - `context`：原范围认证和当前执行开关。
/// - `frozen`：从原共享持久事实重建的完整执行。
/// - `request`：原租户、项目和本次调用主体。
/// - `operation`：有界解析且只含原证据身份的动作。
///
/// 返回：持久决定或逐目标关闭进度。不能确认效果时要求按原恢复身份回查。
async fn execute(
    state: &Arc<AdminState>,
    context: &Context<'_>,
    frozen: &Frozen,
    request: &Request,
    operation: Operation,
) -> Result<Value, Error> {
    let status = context.store.inspect_recovery(frozen).await?;
    match operation {
        Operation::Propose {
            disposition,
            candidate_sha256,
            workflow_sha256,
            evidence_sha256,
            reason,
        } => {
            // 只有明确装有独立补偿事务的发行端可以受理恢复旧版本的意图。
            if !disposition.closure() && !context.store.plugin_restore_installed {
                return Err(Error::Unavailable);
            }
            if candidate_sha256 != hex(&frozen.targets[0].candidate_sha256)
                || Some(&workflow_sha256) != status.workflow_sha256.as_ref()
                || evidence_sha256.len() != frozen.targets.len()
            {
                return Err(Error::Recovery("operation_changed", None));
            }
            if reason.trim().is_empty()
                || reason.len() > 512
                || reason.chars().any(char::is_control)
            {
                return Err(Error::Invalid);
            }
            let targets = evidence(state, context, frozen, request, &status).await?;
            // 阅读后哪怕只有一个节点变更了方向或收据，本次操作也不能代为接受新证据。
            for ((proof, intent), digest) in
                targets.iter().zip(&frozen.targets).zip(evidence_sha256)
            {
                if proof.digest(intent).map_err(|_| Error::Conflict)? != digest {
                    return Err(Error::Recovery(
                        "target_changed",
                        Some(intent.target_index as u16),
                    ));
                }
            }
            let submission = Submission {
                disposition,
                creator: context.principal.into(),
                authority_sha256: writer(context, request)?,
                workflow_sha256,
                reason_digest: hex(&Sha256::digest(reason.as_bytes())),
                targets,
            };
            let authorize = || writer(context, request).map(|_| ());
            context
                .store
                .propose_recovery(frozen, submission, &authorize)
                .await?
                .summary(frozen)
        }
        Operation::Approve {
            recovery_id,
            review_sha256,
        } => {
            // 已确认但回包丢失时只回读原批准，不重复暂停或投递。
            if let Some(done) = status
                .approved
                .as_ref()
                .filter(|d| d.matches(&recovery_id, &review_sha256))
            {
                if done.reviewer.as_deref() != Some(context.principal) {
                    return Err(Error::Denied);
                }
                pair(context, request, done)?;
                return done.summary(frozen);
            }
            let pending = status
                .proposed
                .as_ref()
                .filter(|d| d.matches(&recovery_id, &review_sha256))
                .ok_or(Error::Conflict)?;
            let authorize = || pair(context, request, pending);
            authorize()?;
            let targets = evidence(state, context, frozen, request, &status).await?;
            context
                .store
                .approve_recovery(frozen, pending, context.principal, &targets, &authorize)
                .await?
                .summary(frozen)
        }
        Operation::Finish {
            recovery_id,
            review_sha256,
        } => {
            let approved = status
                .approved
                .as_ref()
                .filter(|d| d.matches(&recovery_id, &review_sha256))
                .ok_or(Error::Conflict)?;
            pair(context, request, approved)?;
            delivery::finish(state, context, frozen, request, &status, approved).await
        }
    }
}

/// 业务作用：将原操作每次处置请求写入强制审计，任何已提交但未回报的动作都保留回查身份。
///
/// 参数说明:
/// - `state`：当前管理进程。
/// - `context`：已认证的原范围及管理调用人。
/// - `id`：原插件执行标识。
/// - `bytes`：有界的处置请求，不接受命令、正文或新的节点清单。
///
/// 返回：持久处置进度。前置审计失败时不执行，提交后失权或审计不可证时报告未知。
pub(in crate::admin::operations::api) async fn write(
    state: &Arc<AdminState>,
    context: &Context<'_>,
    id: &str,
    bytes: &[u8],
) -> Result<Value, Error> {
    if !context.store.plugin_recovery_installed {
        return Err(Error::Unavailable);
    }
    let operation: Operation = serde_json::from_slice(bytes).map_err(|_| Error::Invalid)?;
    let (frozen, request) = original(context, id).await?;
    writer(context, &request)?;
    let action = match &operation {
        Operation::Propose {
            disposition: Disposition::Restore,
            ..
        } => "propose_restore",
        Operation::Propose {
            ..
        } => "propose",
        Operation::Approve {
            ..
        } => "approve",
        Operation::Finish {
            ..
        } => "finish",
    };
    let workspace = context
        .query
        .scope
        .workspace
        .as_deref()
        .map(|scope| {
            context
                .snapshot
                .ownership
                .binding(scope)
                .map(|binding| WorkspaceAudit {
                    binding,
                    candidate_sha256: hex(&frozen.targets[0].candidate_sha256),
                    approved_by: None,
                })
                .ok_or(Error::Denied)
        })
        .transpose()?;
    let mut audit = AdminAuditPayload {
        workspace,
        ts_ms: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| Error::Unavailable)?
            .as_millis(),
        principal: context.principal.into(),
        method: context.request.method.to_string(),
        path: context.request.uri.path().into(),
        resource: "plugin-recovery".into(),
        action: action.into(),
        phase: "attempt".into(),
        status: None,
        query_sha256: context
            .request
            .uri
            .query()
            .map(|value| hex(&Sha256::digest(value.as_bytes()))),
        config_version: context.snapshot.version,
    };
    // 必须先持久记录实际发起人和精确操作，原因正文不外送。
    persist_audit(context, audit.clone()).await?;
    let result = execute(state, context, &frozen, &request, operation).await;
    audit.phase = "completed".into();
    audit.status = Some(match &result {
        Ok(_) => 200,
        Err(Error::Denied) => 403,
        Err(Error::Invalid) => 400,
        Err(Error::Conflict | Error::Recovery(..)) => 409,
        Err(Error::Expired) => 410,
        Err(_) => 503,
    });
    audit.ts_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Error::OutcomeUnknown)?
        .as_millis();
    persist_audit(context, audit)
        .await
        .map_err(|_| Error::OutcomeUnknown)?;
    writer(context, &request).map_err(|_| Error::OutcomeUnknown)?;
    result
}
