//! 显式确认原摘要后创建执行，审计先于持久决定，未知结果只能按原身份回读。

use super::Context;
use crate::admin::{
    audit::{AdminAuditPayload, WorkspaceAudit},
    operations::{
        execution::authority::{self, Authority},
        model::{hex, Error},
        rollout::{Directive, Gate},
        workflow::start::Request,
    },
};
use crate::control::ownership::config::Action;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Confirmation {
    candidate_sha256: String,
    #[serde(default)]
    plugin_review_sha256: Option<String>,
    #[serde(default)]
    rollout: Option<Directive>,
}

struct Confirmed {
    candidate: [u8; 32],
    plugin_review: Option<[u8; 32]>,
    rollout: Option<Directive>,
}

/// 业务作用：以原提案和原摘要创建唯一执行，并将当前请求主体纳入持久审计与提交门。
///
/// 参数说明：
/// - context：冻结完整快照、认证主体、范围和共享存储。
/// - id：已经过规范路径检查的原提案。
/// - bytes：至多 256 字节的确认正文。
///
/// 返回：已提交的执行、分批控制修订或原身份重放。提交后审计或授权变化返回未知结果，只能回读原操作。
pub(in crate::admin::operations::api) async fn execute(
    context: &Context<'_>,
    id: &str,
    bytes: &[u8],
) -> Result<serde_json::Value, Error> {
    context.query.scope.check(
        context.snapshot,
        context.principal,
        context.query.domain,
        Action::Write,
    )?;
    authority::running(context.state, context.store, context.snapshot)?;
    let confirmed = confirmation(context.request, bytes)?;
    let record = context.store.read(&context.query.scope.key, id).await?;
    if record.domain != context.query.domain.identity().0 {
        return Err(Error::Missing);
    }
    // 单一候选摘要无法证明执行者确认了每个节点的文件与插件计划。
    if record.candidate_sha256 != hex(&confirmed.candidate)
        || record
            .targets
            .iter()
            .any(|target| target.plugin_batch.is_some() != confirmed.plugin_review.is_some())
    {
        return Err(Error::Conflict);
    }
    let multiple = record
        .targets
        .windows(2)
        .any(|pair| pair[0].plugin_batch != pair[1].plugin_batch);
    if !multiple && confirmed.rollout.is_some() {
        return Err(Error::Invalid);
    }
    let workspace = context
        .query
        .scope
        .workspace
        .as_deref()
        .map(|workspace| {
            context
                .snapshot
                .ownership
                .binding(workspace)
                .map(|binding| WorkspaceAudit {
                    binding,
                    candidate_sha256: record.candidate_sha256.clone(),
                    approved_by: record.reviewer.clone(),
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
        principal: context.principal.to_owned(),
        method: context.request.method.to_string(),
        path: context.request.uri.path().to_owned(),
        resource: crate::admin::audit::resource_name(context.query.domain.identity().1).to_owned(),
        action: "write".to_owned(),
        phase: "attempt".to_owned(),
        status: None,
        query_sha256: context
            .request
            .uri
            .query()
            .map(|query| hex(&Sha256::digest(query.as_bytes()))),
        config_version: context.snapshot.version,
    };
    // 完整持久审计先于任何执行创建；取消等待不能截断已经开始的审计追加。
    persist_audit(context, audit.clone()).await?;
    let authority = Authority::new(context.state, Arc::clone(context.snapshot)).await;
    // 持有共享推进锁期间不得等待节点回包。入事务后仍须核实原修订和全部观察未失效。
    let gate = if multiple {
        Some(
            Gate::new(
                &authority,
                context.principal,
                context.store,
                &context.query.scope.key,
                id,
                confirmed.plugin_review,
                confirmed.rollout,
            )
            .await?,
        )
    } else {
        None
    };
    let frozen_by = gate.as_ref().and_then(|gate| gate.frozen_by);
    let authorize = |frozen: &crate::admin::operations::execution::frozen::Frozen, initial| {
        authority.check(context.store, frozen, initial, Some(context.principal))
    };
    let started = context
        .store
        .start_execution(
            &Request {
                id,
                scope: &context.query.scope.key,
                domain: context.query.domain,
                digest: &confirmed.candidate,
                plugin_review: confirmed.plugin_review,
                gate,
            },
            &authorize,
        )
        .await?;
    // 已提交决定不会因随后审计或请求快照失权而撤销；必须保留原身份并明确要求回读。
    authorize(&started.frozen, false).map_err(|_| Error::OutcomeUnknown)?;
    audit.phase = "completed".to_owned();
    audit.status = Some(if frozen_by.is_some() {
        409
    } else {
        200
    });
    audit.ts_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Error::OutcomeUnknown)?
        .as_millis();
    persist_audit(context, audit)
        .await
        .map_err(|_| Error::OutcomeUnknown)?;
    authorize(&started.frozen, false).map_err(|_| Error::OutcomeUnknown)?;
    // 冻结已经持久生效后才向推进方报告阻断，不能让事务错误把冻结一起回滚。
    if let Some(reason) = frozen_by {
        return Err(reason);
    }
    let mut value = serde_json::json!({
        "operation_id": id,
        "cluster_id": context.store.plan.config.cluster_id,
        "candidate_sha256": record.candidate_sha256,
        "created": started.created,
        "replayed": !started.created,
        "target_count": record.targets.len()
    });
    if let Some(rollout) = started.rollout {
        value["replayed"] = rollout.replayed.into();
        value["rollout"] = serde_json::json!(rollout);
    }
    Ok(value)
}

/// 业务作用：限制执行请求只能确认原摘要并按已知修订控制分批发布，禁止补选目标或改写候选。
///
/// 参数说明：
/// - request：实际请求头。
/// - bytes：有界确认原文。
///
/// 返回：规范候选摘要及可选的整组插件审批摘要，未知字段、重复字段或编码不合规范时拒绝。
fn confirmation(request: &http::request::Parts, bytes: &[u8]) -> Result<Confirmed, Error> {
    let mut types = request.headers.get_all(http::header::CONTENT_TYPE).iter();
    let content_type = types
        .next()
        .and_then(|value| value.to_str().ok())
        .ok_or(Error::Invalid)?;
    if types.next().is_some()
        || !matches!(
            content_type,
            "application/json" | "application/json; charset=utf-8"
        )
        || bytes.len() > 256
    {
        return Err(Error::Invalid);
    }
    let confirmation: Confirmation = serde_json::from_slice(bytes).map_err(|_| Error::Invalid)?;
    let read = |value: &str| {
        crate::admin::plugins::change::execution::digest(value).map_err(|_| Error::Invalid)
    };
    Ok(Confirmed {
        candidate: read(&confirmation.candidate_sha256)?,
        rollout: confirmation.rollout,
        plugin_review: confirmation
            .plugin_review_sha256
            .as_deref()
            .map(read)
            .transpose()?,
    })
}

/// 业务作用：限制请求等待时间，同时沿用不会被请求取消截断的强制审计写入。
///
/// 参数说明：
/// - context：当前真实审计 owner 与请求权威。
/// - payload：仅含低敏操作身份的固定载荷。
///
/// 返回：审计明确持久后成功；超时或失败不会授权后续创建。
pub(in crate::admin::operations::api) async fn persist_audit(
    context: &Context<'_>,
    payload: AdminAuditPayload,
) -> Result<(), Error> {
    tokio::time::timeout(
        Duration::from_secs(5),
        context.state.audit.record_required(payload),
    )
    .await
    .map_err(|_| Error::Unavailable)?
    .map_err(|_| Error::Unavailable)
}
