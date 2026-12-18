//! 固定类型用途只调用目标节点的原生来源与诊断实现，传输层没有任意HTTP代理能力。

#[cfg(feature = "config-providers")]
use super::model::SourceFormat;
use super::model::{Command, Purpose};
use crate::admin::{AdminAction, AdminResource, AdminState, BoxBody};
use anyhow::{ensure, Result};
use http::{Method, Response, StatusCode};
use http_body_util::BodyExt;
use std::sync::Arc;
use zeroize::Zeroizing;

pub(in crate::admin) struct Reply {
    pub status: u16,
    pub etag: Option<String>,
    pub json: bool,
    pub body: Zeroizing<Vec<u8>>,
    pub task: Option<String>,
}

/// 业务作用：每次原文交付重新检查原节点、当前主体、用途和任务可用性，缓存不能替代权限或延长采样TTL。
///
/// 参数说明：
/// - `state`：实际目标节点的当前管理状态。
/// - `command`：最初绑定的用途和配置身份。
/// - `task`：原生成功申请、审批或下载关联的任务；只核实原任务，不生成替代任务。
///
/// 返回：当前节点原启动、配置与精确领域权限仍成立；来源条件、成员或原诊断任务失效时拒绝交付。
pub(in crate::admin) fn authorize(
    state: &AdminState,
    command: &Command,
    task: Option<&str>,
) -> Result<()> {
    #[cfg(not(feature = "telemetry-otlp"))]
    let _ = task;
    command.validate()?;
    let active = state.snap.load_full();
    let plan = active
        .admin_management
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("console plan unavailable"))?;
    ensure!(
        command.target.node_id == plan.node_id
            && command.target.boot_id == state.monitor.boot_id()
            && command.target.config_version == active.version.to_string(),
        "console original target changed"
    );
    let enabled = if command.issuer == plan.node_id {
        plan.receiver
            .as_ref()
            .is_some_and(|receiver| match command.purpose.family() {
                super::model::Family::Sources => receiver.sources,
                super::model::Family::Diagnostics => receiver.diagnostics,
            })
    } else {
        match command.purpose.family() {
            super::model::Family::Sources => plan.sources_enabled,
            super::model::Family::Diagnostics => plan.diagnostics_enabled,
        }
    };
    ensure!(enabled, "console target consent withdrawn");
    let (parts, _) = http::Request::new(()).into_parts();
    let caller = crate::admin::caller::Caller::issued(
        command.principal.clone(),
        command.scope.clone(),
        command.scope_authority,
        active.version,
    );
    let identity = caller
        .resolve(&parts, state)
        .map_err(|_| anyhow::anyhow!("console principal authority withdrawn"))?;
    match command.purpose.family() {
        #[cfg(feature = "config-providers")]
        super::model::Family::Sources => {
            let providers = active
                .providers
                .as_ref()
                .ok_or_else(|| anyhow::anyhow!("console sources unavailable"))?;
            let candidate = matches!(command.purpose, Purpose::SourceCandidate { .. });
            let (source, etag) = match &command.purpose {
                Purpose::SourceStatus {
                    source,
                } => (Some(source), None),
                Purpose::SourceExplain {
                    source,
                    etag,
                    ..
                } => (Some(source), etag.as_deref()),
                Purpose::SourceExport {
                    source,
                    etag,
                }
                | Purpose::SourceCandidate {
                    source,
                    etag,
                    ..
                } => (Some(source), Some(etag.as_str())),
                _ => (None, None),
            };
            if let Some(source) = source {
                let (_, owner) = providers
                    .owners()
                    .find(|(id, _)| *id == source)
                    .ok_or_else(|| anyhow::anyhow!("console source absent"))?;
                ensure!(
                    caller.source_allowed(&active, &identity, owner, candidate),
                    "console source scope withdrawn"
                );
                if let Some(etag) = etag {
                    ensure!(
                        providers.etag(source).as_deref() == Some(etag),
                        "console original source condition changed"
                    );
                }
            } else {
                ensure!(
                    providers
                        .owners()
                        .any(|(_, owner)| caller.source_allowed(&active, &identity, owner, false))
                        || (command.scope == "platform"
                            && identity.allows(AdminResource::Config, AdminAction::Read)),
                    "console source scope unavailable"
                );
            }
        }
        #[cfg(feature = "telemetry-otlp")]
        super::model::Family::Diagnostics => {
            let readable = identity.allows(AdminResource::Diagnostics, AdminAction::Read);
            let writable = identity.allows(AdminResource::Diagnostics, AdminAction::Write);
            // 定向核实先验证当前领域资格，原正文仍按原用途重新授权；仅写主体不能借查询取得样本或目录。
            let allowed = match command.purpose {
                Purpose::DiagnosticsPropose {}
                | Purpose::DiagnosticsApprove {
                    ..
                }
                | Purpose::DiagnosticsStop {
                    ..
                } => writable,
                Purpose::Resolve {
                    ..
                } => readable || writable,
                _ => readable,
            };
            ensure!(
                command.scope == "platform"
                    && crate::observability::telemetry::tap::enabled(&active)
                    && allowed,
                "console diagnostics authority withdrawn"
            );
            if let Some(task) = task {
                ensure!(
                    state.telemetry.tap.available(task, active.version),
                    "console original task retired"
                );
            }
        }
        #[allow(unreachable_patterns)]
        _ => anyhow::bail!("console family unsupported"),
    }
    if command.purpose.changes_state()
        || matches!(
            command.purpose,
            Purpose::SourceExport { .. } | Purpose::SourceCandidate { .. }
        )
    {
        // 外发原文与诊断额度变化均要求目标节点先持久审计，发行端的审计不能替代实际执行端。
        ensure!(
            active.admin_audit.enabled && active.admin_audit.fsync,
            "console durable audit unavailable"
        );
    }
    Ok(())
}

/// 业务作用：在签名、窗口、启动和正文摘要已通过后，以当前目标节点主体进入原生业务门禁。
///
/// 参数说明：
/// - `state`：实际持有来源构建器、审计器及诊断注册表的目标进程。
/// - `command`：原始固定用途与同一节点配置声明。
/// - `body`：完整验真且不重新编码的候选或诊断申请。
///
/// 返回：有界原生响应和原任务身份；不支持的领域返回404，查询旧收据由上层独立处理。
pub(in crate::admin) async fn execute(
    state: Arc<AdminState>,
    command: &Command,
    body: Zeroizing<Vec<u8>>,
) -> Result<Reply> {
    command.validate()?;
    authorize(&state, command, None)?;
    ensure!(
        body.len() == command.body_bytes as usize,
        "console native body differs"
    );
    ensure!(
        <[u8; 32]>::from(sha2::Sha256::digest(body.as_slice())) == command.body_sha256,
        "console native body digest differs"
    );
    use sha2::Digest;
    let (method, path, condition, content_type) = match &command.purpose {
        #[cfg(feature = "config-providers")]
        Purpose::Sources {} => (Method::GET, "/api/providers".to_owned(), None, None),
        #[cfg(feature = "config-providers")]
        Purpose::SourceStatus {
            source,
        } => (
            Method::GET,
            format!("/api/providers/{source}/status"),
            None,
            None,
        ),
        #[cfg(feature = "config-providers")]
        Purpose::SourceExplain {
            source,
            offset,
            limit,
            etag,
        } => (
            Method::GET,
            format!("/api/providers/{source}/explain?offset={offset}&limit={limit}"),
            etag.as_deref(),
            None,
        ),
        #[cfg(feature = "config-providers")]
        Purpose::SourceExport {
            source,
            etag,
        } => (
            Method::GET,
            format!("/api/providers/{source}/export"),
            Some(etag.as_str()),
            None,
        ),
        #[cfg(feature = "config-providers")]
        Purpose::SourceCandidate {
            source,
            etag,
            diff,
            format,
        } => (
            Method::POST,
            format!(
                "/api/providers/{source}/{}",
                if *diff {
                    "diff"
                } else {
                    "dry-run"
                }
            ),
            Some(etag.as_str()),
            Some(match format {
                SourceFormat::Json => "application/json",
                SourceFormat::Yaml => "application/yaml",
            }),
        ),
        #[cfg(feature = "telemetry-otlp")]
        Purpose::Diagnostics {} => (Method::GET, "/api/diagnostics".to_owned(), None, None),
        #[cfg(feature = "telemetry-otlp")]
        Purpose::DiagnosticsPropose {} => (
            Method::POST,
            "/api/diagnostics".to_owned(),
            None,
            Some("application/json"),
        ),
        #[cfg(feature = "telemetry-otlp")]
        Purpose::DiagnosticsApprove {
            task,
            digest,
        } => (
            Method::POST,
            format!("/api/diagnostics/{task}/approve"),
            Some(digest.as_str()),
            None,
        ),
        #[cfg(feature = "telemetry-otlp")]
        Purpose::DiagnosticsStop {
            task,
        } => (
            Method::POST,
            format!("/api/diagnostics/{task}/stop"),
            None,
            None,
        ),
        #[cfg(feature = "telemetry-otlp")]
        Purpose::DiagnosticsDownload {
            task,
        } => (
            Method::POST,
            format!("/api/diagnostics/{task}/download"),
            None,
            None,
        ),
        _ => {
            return collect(
                crate::admin::plain(StatusCode::NOT_FOUND, "not found\n"),
                None,
            )
            .await
        }
    };
    let mut request = http::Request::builder().method(method).uri(path);
    if let Some(condition) = condition {
        request = request.header(http::header::IF_MATCH, condition);
    }
    if let Some(content_type) = content_type {
        request = request.header(http::header::CONTENT_TYPE, content_type);
    }
    // 路径只能由闭合用途生成；内部声明不包含Authorization，目标节点必须独立读取当前主体权限。
    let request = request.body(axum::body::Body::from(body.to_vec()))?;
    #[cfg(any(feature = "config-providers", feature = "telemetry-otlp"))]
    let caller = crate::admin::caller::Caller::issued(
        command.principal.clone(),
        command.scope.clone(),
        command.scope_authority,
        super::model::decimal(&command.target.config_version)?,
    );
    let response = match command.purpose.family() {
        #[cfg(feature = "config-providers")]
        super::model::Family::Sources => {
            crate::admin::providers::serve(request, state, caller).await
        }
        #[cfg(feature = "telemetry-otlp")]
        super::model::Family::Diagnostics => {
            crate::admin::diagnostics::serve(request, state, caller).await
        }
        #[allow(unreachable_patterns)]
        _ => crate::admin::plain(StatusCode::NOT_FOUND, "not found\n"),
    };
    let explicit_task = match &command.purpose {
        Purpose::DiagnosticsApprove {
            task,
            ..
        }
        | Purpose::DiagnosticsDownload {
            task,
        } => Some(task.clone()),
        _ => None,
    };
    let mut reply = collect(response, explicit_task).await?;
    if matches!(command.purpose, Purpose::DiagnosticsPropose {})
        && reply.status == StatusCode::ACCEPTED.as_u16()
    {
        // 只为成功原申请登记原生任务身份，后续缓存交付仍受该任务原TTL与当前配置约束。
        let value: serde_json::Value = serde_json::from_slice(&reply.body)?;
        reply.task = value["id"].as_str().map(str::to_owned);
        ensure!(reply.task.is_some(), "console diagnostics task absent");
    }
    Ok(reply)
}

/// 业务作用：消费原生响应后立即释放原生构建或下载名额，跨节点缓存仍受独立有限内存预算。
///
/// 参数说明：
/// - `response`：已经完成原生最终授权门禁的私有响应。
/// - `task`：需要继续复验原TTL的明确任务身份。
///
/// 返回：唯一可清零正文，不接受任意响应头、位置跳转、超限正文或无界流。
async fn collect(response: Response<BoxBody>, task: Option<String>) -> Result<Reply> {
    let status = response.status().as_u16();
    let etag = response
        .headers()
        .get(http::header::ETAG)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    ensure!(
        etag.as_ref().is_none_or(|value| value.len() <= 128),
        "console reply condition exceeds budget"
    );
    let json = response
        .headers()
        .get(http::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.starts_with("application/json"));
    let mut body = response.into_body();
    let mut bytes = Zeroizing::new(Vec::new());
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|_| anyhow::anyhow!("console native reply unavailable"))?;
        if let Ok(data) = frame.into_data() {
            ensure!(
                bytes
                    .len()
                    .checked_add(data.len())
                    .is_some_and(|size| size <= super::model::MAX_REPLY),
                "console native reply exceeds budget"
            );
            bytes.extend_from_slice(&data);
        }
    }
    Ok(Reply {
        status,
        etag,
        json,
        body: bytes,
        task,
    })
}
