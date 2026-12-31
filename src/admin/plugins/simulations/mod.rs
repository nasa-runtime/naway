//! 受限插件试跑。每次使用本机任务都复验主体、授权代和持久审计能力。

mod store;

use super::{
    audit_simulation, collect_bounded_admin_body, json, parameters_available, plain,
    request_content_type, request_key, workspace::Scope, AdminAction, AdminIdentity,
    AdminRequestParts, AdminResource, AdminState, BoxBody, GatewaySnapshot,
};
use crate::extensions::platform::simulation::{Suite, Trial};
use hyper::{Method, Response, StatusCode};
use serde::Deserialize;
use std::sync::Arc;
pub(in crate::admin) use store::Store;
use store::{Job, Owner};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Launch {
    workspace: String,
    proxy: String,
    route: String,
    plan_sha256: String,
    suite: Suite,
}

/// 业务作用：将试算执行权与静态解释、业务发布及普通读取权限分开。
///
/// 参数说明:
/// - `active`：本次授权使用的配置代。
/// - `identity`：平台或工作区内的实际权限。
///
/// 返回：明确获准执行且具备强制审计时才允许启动或取消。
pub(super) fn available(active: &GatewaySnapshot, identity: &AdminIdentity) -> bool {
    parameters_available(active, identity)
        && identity.allows(AdminResource::PluginSimulations, AdminAction::DryRun)
}

/// 业务作用：限制单页读取数量并拒绝歧义或越界的样本位置。
///
/// 参数说明:
/// - `query`：任务详情请求携带的分页参数。
///
/// 返回：零起始下标和单页数量，重复、未知或非法字段不予读取。
fn pagination(query: Option<&str>) -> Option<(usize, usize)> {
    let mut offset = None;
    let mut limit = None;
    if let Some(query) = query {
        for pair in query.split('&') {
            let (key, value) = pair.split_once('=')?;
            if !value.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            let target = match key {
                "offset" => &mut offset,
                "limit" => &mut limit,
                _ => return None,
            };
            if target.replace(value.parse::<usize>().ok()?).is_some() {
                return None;
            }
        }
    }
    let offset = offset.unwrap_or(0);
    let limit = limit.unwrap_or(4);
    (offset <= 32 && (1..=8).contains(&limit)).then_some((offset, limit))
}

/// 业务作用：在真实入口和授权代内受理一次试跑或操作原主体的存量任务。
///
/// 参数说明:
/// - `parts`：已校验来源的请求元数据，含项目入口的固定归属。
/// - `body`：仅启动时允许的合成样本及目标。
/// - `state`：管理审计、执行名额及活动快照。
/// - `who`：当前入口明确授予的身份。
/// - `generation`：认证时固定的配置代。
///
/// 返回：启动返回已受理的任务，读取和取消返回分页状态。未授权、审计失败或换代不运行代码。
pub(super) async fn handle(
    parts: AdminRequestParts,
    body: axum::body::Body,
    state: &Arc<AdminState>,
    who: &AdminIdentity,
    generation: u64,
) -> Response<BoxBody> {
    let active = state.snap.load_full();
    if active.version != generation {
        return plain(StatusCode::CONFLICT, "plugin generation changed\n");
    }
    let tail = parts
        .uri
        .path()
        .rsplit_once("/plugins/simulations")
        .map(|(_, tail)| tail)
        .unwrap_or("");
    let launch = tail.is_empty() && parts.method == Method::POST;
    let cancel = tail.ends_with("/cancel") && parts.method == Method::POST;
    let select = parts.method == Method::GET && !tail.is_empty();
    if !(launch || cancel || select) {
        return plain(StatusCode::NOT_FOUND, "simulation not found\n");
    }
    let id = tail
        .strip_suffix("/cancel")
        .filter(|_| cancel)
        .unwrap_or(tail);
    if !launch
        && !id
            .strip_prefix('/')
            .is_some_and(|id| id.len() == 64 && id.bytes().all(|c| c.is_ascii_hexdigit()))
    {
        return plain(StatusCode::NOT_FOUND, "simulation not found\n");
    }
    // 查询仍需当前主体具备参数读取权，执行和取消额外要求独立试算动作位。
    if !parameters_available(&active, who) || !select && !available(&active, who) {
        return plain(
            StatusCode::FORBIDDEN,
            "simulation permission and audit required\n",
        );
    }
    if !select && parts.uri.query().is_some() {
        return plain(StatusCode::BAD_REQUEST, "unexpected simulation query\n");
    }
    let Some((offset, limit)) = pagination(parts.uri.query()) else {
        return plain(StatusCode::BAD_REQUEST, "invalid simulation page\n");
    };
    let owner = Owner {
        principal: who.principal_id.to_string(),
        project: parts
            .extensions
            .get::<Scope>()
            .map(|scope| scope.binding.owner.workspace.clone()),
        generation,
        watermark: active.plugins.revocation_watermark(),
    };
    if launch && !request_content_type(&parts, "application/json") {
        return plain(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "expected application/json\n",
        );
    }
    let bytes = match collect_bounded_admin_body(
        &parts,
        body,
        if launch {
            128 * 1024
        } else {
            0
        },
    )
    .await
    {
        Ok(bytes) => bytes,
        Err(response) => return *response,
    };
    let input = if launch {
        bytes.as_ref()
    } else {
        parts.uri.query().unwrap_or_default().as_bytes()
    };
    let action = if select {
        "read"
    } else {
        "dry-run"
    };
    // 先为具体任务和请求摘要持久留痕，避免审计不可用时仍交付数据或启动进程。
    if !audit_simulation(state, who, &parts, generation, action, input).await {
        return plain(
            StatusCode::SERVICE_UNAVAILABLE,
            "simulation audit unavailable\n",
        );
    }
    if state.snap.load().version != generation
        || active.plugins.revocation_watermark() != owner.watermark
    {
        return plain(StatusCode::CONFLICT, "simulation authority changed\n");
    }
    let jobs = &state.plugin_simulations;
    if launch {
        let Some(key) = request_key(&parts, who) else {
            return plain(StatusCode::BAD_REQUEST, "idempotency key required\n");
        };
        let Ok(launch) = serde_json::from_slice::<Launch>(&bytes) else {
            return plain(StatusCode::BAD_REQUEST, "invalid simulation\n");
        };
        if owner
            .project
            .as_ref()
            .is_some_and(|scope| scope != &launch.workspace)
        {
            return plain(StatusCode::NOT_FOUND, "plan not found\n");
        }
        if launch.suite.validate().is_err() {
            return plain(StatusCode::BAD_REQUEST, "invalid sample set\n");
        }
        let Ok(trial) = active.plugins.trial(
            &launch.workspace,
            &launch.proxy,
            &launch.route,
            &launch.plan_sha256,
            &launch.suite,
        ) else {
            return plain(StatusCode::CONFLICT, "simulation plan unavailable\n");
        };
        let Some(job) = Job::new(
            owner,
            key,
            naway_plugin::digest(&bytes),
            launch.workspace,
            &trial,
            &launch.suite,
        ) else {
            return plain(StatusCode::SERVICE_UNAVAILABLE, "simulation unavailable\n");
        };
        let (job, start) = match jobs.reserve(job) {
            Ok(reserved) => reserved,
            Err(status) => return plain(status, "simulation unavailable\n"),
        };
        if start {
            // 受理后由任务持有清理责任，HTTP 断开不会释放仍在运行的子进程额度。
            tokio::spawn(
                job.clone()
                    .execute(Arc::downgrade(state), launch.suite, trial),
            );
        }
        return json(StatusCode::ACCEPTED, job.page(offset, limit));
    }
    let Some(job) = id.strip_prefix('/').and_then(|id| jobs.get(id, &owner)) else {
        return plain(StatusCode::NOT_FOUND, "simulation not found\n");
    };
    if cancel {
        job.cancel();
    }
    json(StatusCode::OK, job.page(offset, limit))
}
