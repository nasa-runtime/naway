//! 有时限的本机插件编辑。预检只返回变化对象，登记时重新物化并比对相同的完整有效差异。

use super::super::{
    approval_now_ms, candidate, collect_bounded_admin_body, config_etag,
    current_config_baseline_matches, json, plain, prepare_config_action, record_admin_audit,
    request_content_type, AdminAction, AdminIdentity, AdminRequest, AdminRequestParts,
    AdminResource, AdminState, BoxBody, GatewaySnapshot, PreparedConfigWrite,
};
use super::{approval, edit};
use bytes::Bytes;
use hyper::{Response, StatusCode};
use serde_json::json;
use std::sync::{Arc, OnceLock};

const TTL_MS: u128 = 5 * 60 * 1000;
const MAX_INTENT_BYTES: usize = 128 * 1024;

/// 业务作用：把预检资格绑定本机进程、当前管理主体、配置代和截止时间。
///
/// 参数说明:
/// - `active`：签发时使用的活动基线。
/// - `identity`：已认证的实际操作者。
/// - `expires`：服务器计算的过期时刻。
///
/// 返回：只可在当前进程内复核的作用域标识，随机源或指纹缺失时不签发。
fn scope(active: &GatewaySnapshot, identity: &AdminIdentity, expires: u128) -> Option<String> {
    static KEY: OnceLock<String> = OnceLock::new();
    if KEY.get().is_none() {
        let mut bytes = [0u8; 32];
        getrandom::getrandom(&mut bytes).ok()?;
        let _ = KEY.set(naway_plugin::digest(&bytes));
    }
    let message = serde_json::to_string(&(
        "naway.plugin.local",
        active.version,
        active.config_fingerprint?,
        active.plugins.revocation_watermark(),
        identity.principal_id.as_ref(),
        expires,
    ))
    .ok()?;
    Some(format!(
        "{expires}.{}",
        nasa::crypto::hmac_sha256(&message, KEY.get()?)
    ))
}

/// 业务作用：为本机有权预检的主体签发短期配置上下文，不暴露主配置原文。
///
/// 参数说明:
/// - `active`：本次请求的活动配置版本。
/// - `identity`：具备插件读取权限的主体。
///
/// 返回：整组文档强 ETag、截止时间和绑定上下文；来源或权限不满足时不分配。
pub(super) fn context(active: &GatewaySnapshot, identity: &AdminIdentity) -> Response<BoxBody> {
    if !identity.allows(AdminResource::Plugins, AdminAction::DryRun) {
        return plain(
            StatusCode::FORBIDDEN,
            "plugin dry-run permission required\n",
        );
    }
    let expires = approval_now_ms() + TTL_MS;
    let (Some(token), Some(fingerprint)) =
        (scope(active, identity, expires), active.config_fingerprint)
    else {
        return plain(
            StatusCode::SERVICE_UNAVAILABLE,
            "plugin context unavailable\n",
        );
    };
    if !approval::available(active) {
        return plain(StatusCode::CONFLICT, "local plugin review is not enabled\n");
    }
    let etag = config_etag(fingerprint);
    let mut response = json(
        StatusCode::OK,
        json!({
            "scope":"local","context_id":token,"etag":etag,"generation":active.version,
            "revocation_watermark":active.plugins.revocation_watermark(),
            "expires_at_ms":expires,"authority":"file","max_actions":64,
            "required_approvals":1,"max_intent_bytes":MAX_INTENT_BYTES
        }),
    );
    if let Ok(value) = http::HeaderValue::from_str(&etag) {
        response.headers_mut().insert(http::header::ETAG, value);
    }
    response
}

/// 业务作用：在接收原文前执行与主配置一致的角色、来源、CAS、容量和审计校验。
///
/// 参数说明:
/// - `request`：带 If-Match 和明确结构化意图的请求。
/// - `state`：本机已发布配置及其审计与审批表。
///
/// 返回：预检或待复核收据；完成审计不明时禁止将写入视为可自动重试。
pub(super) async fn handle(request: AdminRequest, state: Arc<AdminState>) -> Response<BoxBody> {
    let (parts, body) = request.into_parts();
    let commit = parts.uri.path() == "/api/plugins/drafts";
    let action = if commit {
        AdminAction::Write
    } else {
        AdminAction::DryRun
    };
    let resource = AdminResource::Plugins;
    let prepared = match prepare_config_action(&parts, &state, resource, action).await {
        Ok(value) => value,
        Err(response) => return *response,
    };
    let response = execute(&state, &parts, body, &prepared, commit).await;
    if record_admin_audit(
        &state,
        &prepared.identity,
        &parts,
        resource,
        action,
        "completed",
        Some(response.status().as_u16()),
    )
    .await
    .is_err()
    {
        return json(
            StatusCode::INTERNAL_SERVER_ERROR,
            json!({
                "ok":false,"error":"plugin result audit unavailable","operation_may_have_completed":commit
            }),
        );
    }
    response
}

/// 业务作用：锁定归属、原始文档和有效计划，在同一预检摘要下登记独立复核。
///
/// 参数说明:
/// - `state`：候选限流与审批记录的本机权威。
/// - `parts`：所属接口及重放键。
/// - `body`：只允许有界的 JSON 意图。
/// - `prepared`：认证、CAS、审计和归档读取已完成的上下文。
/// - `commit`：为真时必须携带完整预检摘要，只创建待审批记录。
///
/// 返回：预检仅揭示业务标识；重放、权限漂移、错误作用域或字段不合法时不产生发布副作用。
async fn execute(
    state: &Arc<AdminState>,
    parts: &AdminRequestParts,
    body: axum::body::Body,
    prepared: &PreparedConfigWrite,
    commit: bool,
) -> Response<BoxBody> {
    let who = &prepared.identity;
    if parts.uri.query().is_some() || !request_content_type(parts, "application/json") {
        return plain(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "expected JSON intent without query\n",
        );
    }
    if !who.allows(AdminResource::Plugins, AdminAction::Read)
        || !who.allows(AdminResource::Plugins, AdminAction::DryRun)
    {
        return plain(
            StatusCode::FORBIDDEN,
            "plugin read and dry-run permissions required\n",
        );
    }
    let bytes = match collect_bounded_admin_body(parts, body, MAX_INTENT_BYTES).await {
        Ok(bytes) => bytes,
        Err(response) => return *response,
    };
    // 结构化动作内还有参数对象和授权字段，先拒绝重复键，避免送审内容与操作者看到的字段不一致。
    if naway_plugin::document(&bytes).is_err() {
        return plain(StatusCode::BAD_REQUEST, "invalid plugin intent document\n");
    }
    let Ok(intent) = serde_json::from_slice::<edit::Intent>(&bytes) else {
        return plain(StatusCode::BAD_REQUEST, "invalid plugin intent\n");
    };
    let Some(expiry) = intent
        .context_id
        .split_once('.')
        .and_then(|(value, _)| value.parse::<u128>().ok())
    else {
        return plain(StatusCode::PRECONDITION_FAILED, "invalid plugin context\n");
    };
    let active = state.snap.load_full();
    // 客户端不能利用被撤销的草稿上下文读取另一来源或用旧权限选择新版本。
    if active.version != prepared.base_version
        || !approval::available(&active)
        || expiry <= approval_now_ms()
        || scope(&active, who, expiry).as_ref() != Some(&intent.context_id)
    {
        return plain(
            StatusCode::PRECONDITION_FAILED,
            "reload the plugin context\n",
        );
    }
    let limit = active.admin_max_config_body_bytes;
    let baseline = prepared.baseline.gateway.clone();
    let workspace = intent.workspace.clone();
    let preview = intent.preview_digest.clone();
    let watermark = active.plugins.revocation_watermark();
    let context = intent.context_id.clone();
    let permit = match state.candidate_builds.acquire() {
        Ok(permit) => permit,
        Err(error) => return error.response(),
    };
    let edited = match permit
        .spawn(move |_permit| edit::apply(&baseline, &intent, limit))
        .await
    {
        Ok(Ok(edited)) => edited,
        Ok(Err(_)) => {
            return plain(
                StatusCode::BAD_REQUEST,
                "plugin intent does not match the document\n",
            )
        }
        Err(_) => return plain(StatusCode::SERVICE_UNAVAILABLE, "plugin edit unavailable\n"),
    };
    if edited.rollback && !who.allows(AdminResource::Plugins, AdminAction::Rollback) {
        return plain(
            StatusCode::FORBIDDEN,
            "plugin rollback permission required\n",
        );
    }
    let source = Bytes::from(edited.source);
    let candidate = match candidate::build_main(state, source.clone()).await {
        Ok(candidate) => candidate,
        Err(candidate::BuildError::Invalid(message)) => {
            // 仅发布稳定的准备失败类别，通用错误或来自制品的任意字符串均不回显。
            if let Some(code) = crate::extensions::platform::preparation_reason(&message) {
                return json(
                    StatusCode::BAD_REQUEST,
                    json!({
                        "ok": false,
                        "error": code,
                    }),
                );
            }
            return plain(
                StatusCode::BAD_REQUEST,
                "plugin configuration, plan or grant rejected\n",
            );
        }
        Err(error) => return error.response(),
    };
    let changes = active.plugins.differences(&candidate.plugins);
    if changes.iter().any(|item| item.change == "rollback")
        && !who.allows(AdminResource::Plugins, AdminAction::Rollback)
    {
        return plain(
            StatusCode::FORBIDDEN,
            "plugin rollback permission required\n",
        );
    }
    // 实际展开后的变更不能夹带其他归属的同名对象，也不能接受没有业务效果的空提案。
    if !approval::authority_unchanged(&active, &candidate)
        || changes
            .iter()
            .any(|change| change.object.workspace != workspace)
    {
        return plain(StatusCode::FORBIDDEN, "plugin scope changed\n");
    }
    if changes.is_empty() || changes.len() > 512 {
        return plain(
            StatusCode::CONFLICT,
            "requires 1 to 512 effective plugin changes\n",
        );
    }
    if !current_config_baseline_matches(state, prepared.base_version, prepared.base_fingerprint)
        .await
        || approval_now_ms() >= expiry
        || scope(&active, who, expiry).as_ref() != Some(&context)
        || active.plugins.revocation_watermark() != watermark
    {
        return plain(
            StatusCode::PRECONDITION_FAILED,
            "plugin baseline or context expired\n",
        );
    }
    let review = approval::Review {
        body: source,
        difference: changes.into(),
        key: naway_plugin::digest(context.as_bytes()),
        version: prepared.base_version,
        watermark,
        fingerprint: prepared.base_fingerprint,
    };
    let digest = approval::seal(&review);
    if !commit {
        return json(
            StatusCode::OK,
            json!({
                "ok":true,"scope":"local","applied":false,"preview_digest":digest,
                "generation":active.version,"binding_ids":edited.binding_ids,"changes":review.difference.as_ref(),
                "can_submit":approval::can_propose(who,&review.difference),
                "expires_at_ms":expiry,"required_approvals":1,"comments_preserved":false
            }),
        );
    }
    if preview.as_deref() != Some(digest.as_str()) {
        return plain(
            StatusCode::CONFLICT,
            "preflight is missing or no longer matches\n",
        );
    }
    approval::submit(
        state,
        parts,
        who,
        review.body,
        &active,
        watermark,
        review.difference.to_vec(),
    )
}
