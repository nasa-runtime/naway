//! 签名包导入只有受限取件和入库权限。安装、授权、路由编辑仍须走独立的配置提案。

mod ledger;
mod read;

use crate::extensions::platform::storage as files;

use super::{
    json, plain, request_content_type, request_key, AdminAction, AdminRequest, AdminRequestParts,
    AdminResource, AdminState, BoxBody, GatewaySnapshot,
};
use crate::{
    admin::{
        approval_now_ms, collect_bounded_admin_body, prepare_config_action, record_admin_audit,
        PreparedConfigWrite,
    },
    extensions::platform::distribution::hex,
};
use bytes::Bytes;
use hyper::{Response, StatusCode};
use ledger::Accepted;
use serde::Deserialize;
use std::{path::Path, sync::Arc, time::Duration};
use tokio::sync::{oneshot, Semaphore};

pub(super) use read::query;
static UPLOAD: Semaphore = Semaphore::const_new(2);

struct Input {
    id: String,
    namespace: String,
    repository: Option<String>,
    expected: Option<String>,
    bytes: Bytes,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Reference {
    repository: String,
    artifact: String,
}

/// 业务作用：所有导入和仓库取件均固定在当前部署目录，不能使用请求中的文件位置。
///
/// 参数说明:
/// - `active`：本次验证固定的活动网关快照。
///
/// 返回：与插件装载路径一致的节点配置目录。
fn root(active: &GatewaySnapshot) -> &Path {
    active
        .source_config_path
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

/// 业务作用：只允许具有本机持久来源和显式身份的管理节点接收制品。
///
/// 参数说明:
/// - `active`：当前网关的部署事实。
///
/// 返回：受管文件、统一配置与独立资源授权均可核实才允许导入。
pub(super) fn available(active: &GatewaySnapshot) -> bool {
    cfg!(unix)
        && active.plugins.unified()
        && active.admin_auth.rbac_enabled
        && !active.named_configuration
        && !active.config_source.nacos.enabled
}

/// 业务作用：为上传和按摘要取件统一执行制品写入资格、来源基线和尝试审计。
///
/// 参数说明:
/// - `request`：已匹配制品导入入口的管理请求。
/// - `state`：管理身份、审计和活动发布代。
///
/// 返回：仅确认受理事实。结果审计失败时要求按同一操作键核对，不能宣称验证未发生。
pub(super) async fn handle(request: AdminRequest, state: Arc<AdminState>) -> Response<BoxBody> {
    let (parts, body) = request.into_parts();
    let resource = AdminResource::PluginArtifacts;
    let action = AdminAction::Write;
    let prepared = match prepare_config_action(&parts, &state, resource, action).await {
        Ok(value) => value,
        Err(response) => return *response,
    };
    let result = submit(&parts, body, &state, &prepared).await;
    if record_admin_audit(
        &state,
        &prepared.identity,
        &parts,
        resource,
        action,
        "completed",
        Some(result.status().as_u16()),
    )
    .await
    .is_err()
    {
        return json(
            StatusCode::SERVICE_UNAVAILABLE,
            json!({
                "ok":false,"error":"import receipt audit unavailable","operation_may_have_completed":true
            }),
        );
    }
    result
}

/// 业务作用：在读取正文前限制并发和来源，按操作键提交一份有界、不可执行的封套。
///
/// 参数说明:
/// - `parts`：命名空间、幂等键与正文类型。
/// - `body`：签名包原文或受管仓库取件引用。
/// - `state`：验签工作使用的当前管理权威。
/// - `prepared`：认证、基线与尝试审计的受理结果。
///
/// 返回：持久任务回执或明确拒绝，异步验证不持有 HTTP 连接和配置发布锁。
async fn submit(
    parts: &AdminRequestParts,
    body: axum::body::Body,
    state: &Arc<AdminState>,
    prepared: &PreparedConfigWrite,
) -> Response<BoxBody> {
    let active = state.snap.load_full();
    if active.version != prepared.base_version
        || !available(&active)
        || prepared.identity.permissions.is_none()
    {
        return plain(StatusCode::CONFLICT, "local artifact import unavailable\n");
    }
    if !prepared
        .identity
        .allows(AdminResource::PluginArtifacts, AdminAction::Read)
    {
        return plain(StatusCode::FORBIDDEN, "artifact read required\n");
    }
    let Some(id) = request_key(parts, &prepared.identity) else {
        return plain(StatusCode::BAD_REQUEST, "idempotency key required\n");
    };
    let mut names = parts.headers.get_all("naway-plugin-namespace").iter();
    let name = names
        .next()
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default();
    if names.next().is_some()
        || parts.uri.query().is_some()
        || naway_plugin::identifier(name).is_err()
        || parts
            .headers
            .get_all(hyper::header::CONTENT_TYPE)
            .iter()
            .count()
            != 1
        || parts.headers.contains_key(hyper::header::CONTENT_ENCODING)
    {
        return plain(StatusCode::BAD_REQUEST, "invalid import headers\n");
    }
    let Some(trust) = active.plugins.importer(name) else {
        return plain(StatusCode::FORBIDDEN, "publisher unavailable\n");
    };
    let upload = request_content_type(parts, "application/octet-stream");
    if !upload && !request_content_type(parts, "application/json") {
        return plain(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "expected signed package or repository reference\n",
        );
    }
    // 两个接收槽覆盖全部正文读取和真实验签生命周期，客户端取消不能提前归还后端容量。
    let Ok(permit) = UPLOAD.try_acquire() else {
        return plain(
            StatusCode::SERVICE_UNAVAILABLE,
            "import capacity unavailable\n",
        );
    };
    if upload && !trust.allows(None, approval_now_ms()) {
        return plain(StatusCode::FORBIDDEN, "upload unavailable\n");
    }
    let limit = if upload {
        naway_plugin::MAX_PACKAGE
    } else {
        4096
    };
    let bytes = match tokio::time::timeout(
        Duration::from_secs(30),
        collect_bounded_admin_body(parts, body, limit),
    )
    .await
    {
        Ok(Ok(bytes)) => bytes,
        Ok(Err(response)) => return *response,
        Err(_) => return plain(StatusCode::REQUEST_TIMEOUT, "artifact upload expired\n"),
    };
    let (repository, expected) = if upload {
        (None, None)
    } else {
        let Ok(reference) = serde_json::from_slice::<Reference>(&bytes) else {
            return plain(StatusCode::BAD_REQUEST, "invalid repository reference\n");
        };
        if !trust.allows(Some(&reference.repository), approval_now_ms())
            || hex(&reference.artifact).is_err()
        {
            return plain(StatusCode::FORBIDDEN, "repository or digest unavailable\n");
        }
        (Some(reference.repository), Some(reference.artifact))
    };
    let mut input = Input {
        id,
        namespace: name.to_owned(),
        repository,
        expected,
        bytes,
    };
    let (accepted, receiver) = oneshot::channel();
    let state = state.clone();
    // 入队后工作单元独立负责验签和终态持久化，等待者取消不会留下无人负责的写事务。
    tokio::task::spawn_blocking(move || -> anyhow::Result<()> {
        let _permit = permit;
        if let (Some(repository), Some(artifact)) = (&input.repository, &input.expected) {
            input.bytes = files::fetch(root(&active), repository, artifact)?.into();
        }
        ledger::run(&state, &active, input, accepted)
    });
    match receiver.await {
        Ok(Accepted::Conflict) => {
            plain(StatusCode::CONFLICT, "import key bound to other content\n")
        }
        Ok(Accepted::Full) => plain(StatusCode::INSUFFICIENT_STORAGE, "import ledger full\n"),
        Ok(Accepted::Job(job)) => json(StatusCode::ACCEPTED, job),
        Err(_) => plain(
            StatusCode::SERVICE_UNAVAILABLE,
            "import storage or source unavailable\n",
        ),
    }
}
