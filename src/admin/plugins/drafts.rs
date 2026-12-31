//! 有时限的本机插件编辑。预检只返回变化对象，登记时重新物化并比对相同的完整有效差异。

use super::super::{
    approval_now_ms, candidate, collect_bounded_admin_body, config_etag,
    current_config_baseline_matches, json, plain, prepare_config_action, record_admin_audit,
    request_content_type, AdminAction, AdminIdentity, AdminRequest, AdminRequestParts,
    AdminResource, AdminState, BoxBody, GatewaySnapshot, PreparedConfigWrite,
};
use super::{approval, edit, workspace::Scope};
use crate::control::ownership::Binding;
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
/// - `binding`：已冻结的项目归属及权限图，平台提案没有项目委派。
///
/// 返回：只可在当前进程内复核的作用域标识，随机源或指纹缺失时不签发。
fn scope(
    active: &GatewaySnapshot,
    identity: &AdminIdentity,
    expires: u128,
    binding: Option<&Binding>,
) -> Option<String> {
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
        binding,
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
/// - `binding`：项目调用中由服务端附带的固定归属，平台调用不携带。
///
/// 返回：整组文档强 ETag、截止时间和绑定上下文；来源或权限不满足时不分配。
pub(super) fn context(
    active: &GatewaySnapshot,
    identity: &AdminIdentity,
    binding: Option<&Binding>,
) -> Response<BoxBody> {
    if !identity.allows(AdminResource::Plugins, AdminAction::DryRun) {
        return plain(
            StatusCode::FORBIDDEN,
            "plugin dry-run permission required\n",
        );
    }
    let expires = approval_now_ms() + TTL_MS;
    let (Some(token), Some(fingerprint)) = (
        scope(active, identity, expires, binding),
        active.config_fingerprint,
    ) else {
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
            "revocation_watermark":binding.is_none().then(|| active.plugins.revocation_watermark()),
            "owner":binding.map(|scope|&scope.owner),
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
    let (mut parts, body) = request.into_parts();
    let commit = parts.uri.path().ends_with("/plugins/drafts");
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
    let response = execute(&state, &mut parts, body, &prepared, commit).await;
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
/// - `parts`：所属接口及重放键，项目请求在完整意图通过校验后附带本域审计凭据。
/// - `body`：只允许有界的 JSON 意图。
/// - `prepared`：认证、CAS、审计和归档读取已完成的上下文。
/// - `commit`：为真时必须携带完整预检摘要，只创建待审批记录。
///
/// 返回：预检仅揭示业务标识；重放、权限漂移、错误作用域或字段不合法时不产生发布副作用。
async fn execute(
    state: &Arc<AdminState>,
    parts: &mut AdminRequestParts,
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
    let requested = intent.preview_digest.clone();
    let workspace = intent.workspace.clone();
    let Inspection {
        active,
        candidate,
        review,
        expiry,
        binding_ids,
    } = match inspect(state, parts, prepared, intent, commit).await {
        Ok(inspection) => inspection,
        Err(response) => return *response,
    };
    let binding = review.binding.as_ref();
    let digest = approval::seal(&review);
    if !commit {
        let plans = super::simulations::available(&active, who)
            .then(|| candidate.trial_plans(&active.plugins, &workspace));
        return json(
            StatusCode::OK,
            json!({
                "ok":true,"scope":"local","applied":false,"preview_digest":digest,
                "inspection":"static","execution_verified":false,"trial_plans":plans,
                "generation":active.version,"binding_ids":binding_ids,"changes":review.difference.as_ref(),
                "can_submit":approval::can_propose(who,&review.difference,binding),
                "expires_at_ms":expiry,"required_approvals":1,"comments_preserved":false
            }),
        );
    }
    if requested.as_deref() != Some(digest.as_str()) {
        return plain(
            StatusCode::CONFLICT,
            "preflight is missing or no longer matches\n",
        );
    }
    approval::submit(state, parts, who, &active, review)
}

struct Inspection {
    active: Arc<GatewaySnapshot>,
    candidate: Arc<crate::extensions::platform::Catalog>,
    review: approval::Review,
    expiry: u128,
    binding_ids: Vec<String>,
}

/// 业务作用：让预检、隔离试跑和送审从同一强条件基线构建完整候选，检查归属与实际差异。
///
/// 参数说明:
/// - `state`：本机候选容量、审计和当前配置权威。
/// - `parts`：持有项目归属的认证请求。
/// - `prepared`：通过配置基线和角色检查的原文及身份。
/// - `intent`：待展开并验证的结构化动作。
/// - `commit`：仅实际送审时使用写入动作登记工作区审计。
///
/// 返回：通过静态编译的只读候选目录及复核依据，不取得业务执行池和发布权。
async fn inspect(
    state: &Arc<AdminState>,
    parts: &mut AdminRequestParts,
    prepared: &PreparedConfigWrite,
    intent: edit::Intent,
    commit: bool,
) -> Result<Inspection, Box<Response<BoxBody>>> {
    let who = &prepared.identity;
    let Some(expiry) = intent
        .context_id
        .split_once('.')
        .and_then(|(value, _)| value.parse::<u128>().ok())
    else {
        return Err(Box::new(plain(
            StatusCode::PRECONDITION_FAILED,
            "invalid plugin context\n",
        )));
    };
    let active = state.snap.load_full();
    let domain = parts.extensions.get::<Scope>().cloned();
    let binding = domain.as_ref().map(|scope| &scope.binding);
    // 先核对路径限定的项目及动作，尚未获准的对象不得进入外部准备流程。
    if binding.is_some_and(|scope| {
        active.ownership.binding(&scope.owner.workspace).as_ref() != Some(scope)
            || scope.owner.workspace != intent.workspace
            || !intent.delegated(&active, who)
    }) {
        return Err(Box::new(plain(
            StatusCode::FORBIDDEN,
            "outside delegated plugin permissions\n",
        )));
    }
    // 升级冲突包含原始参数，只有同时具备原文读取权的管理者可以取得这些值。
    if intent
        .actions
        .iter()
        .any(|action| matches!(action, edit::Action::UpdateTemplateLink { .. }))
        && !who.allows(AdminResource::Config, AdminAction::Read)
    {
        return Err(Box::new(plain(
            StatusCode::FORBIDDEN,
            "configuration read permission required for template upgrade\n",
        )));
    }
    // 客户端不能利用被撤销的草稿上下文读取另一来源或用旧权限选择新版本。
    if active.version != prepared.base_version
        || !approval::available(&active)
        || expiry <= approval_now_ms()
        || scope(&active, who, expiry, binding).as_ref() != Some(&intent.context_id)
    {
        return Err(Box::new(plain(
            StatusCode::PRECONDITION_FAILED,
            "reload the plugin context\n",
        )));
    }
    let limit = active.admin_max_config_body_bytes;
    let baseline = prepared.baseline.gateway.clone();
    let workspace = intent.workspace.clone();
    let watermark = active.plugins.revocation_watermark();
    let context = intent.context_id.clone();
    let permit = match state.candidate_builds.acquire() {
        Ok(permit) => permit,
        Err(error) => return Err(Box::new(error.response())),
    };
    let edited = match permit
        .spawn(move |_permit| edit::apply(&baseline, &intent, limit))
        .await
    {
        Ok(Ok(edited)) => edited,
        Ok(Err(error)) => {
            if let Some(conflict) = error.downcast_ref::<edit::TemplateConflict>() {
                return Err(Box::new(json(
                    StatusCode::CONFLICT,
                    json!({"ok": false, "conflict": conflict}),
                )));
            }
            return Err(Box::new(plain(
                StatusCode::BAD_REQUEST,
                "plugin intent does not match the document\n",
            )));
        }
        Err(_) => {
            return Err(Box::new(plain(
                StatusCode::SERVICE_UNAVAILABLE,
                "plugin edit unavailable\n",
            )))
        }
    };
    if edited.rollback && !who.allows(AdminResource::Plugins, AdminAction::Rollback) {
        return Err(Box::new(plain(
            StatusCode::FORBIDDEN,
            "plugin rollback permission required\n",
        )));
    }
    let source = Bytes::from(edited.source);
    if let Some(binding) = binding {
        // 归档中的完整主文档不进入工作区读面。外部准备前用精确候选摘要登记项目审计。
        parts
            .extensions
            .insert(crate::admin::audit::WorkspaceAudit {
                binding: binding.clone(),
                candidate_sha256: naway_plugin::digest(&source),
                approved_by: None,
            });
        let action = if commit {
            AdminAction::Write
        } else {
            AdminAction::DryRun
        };
        if record_admin_audit(
            state,
            who,
            parts,
            AdminResource::Plugins,
            action,
            "attempt",
            None,
        )
        .await
        .is_err()
        {
            return Err(Box::new(plain(
                StatusCode::SERVICE_UNAVAILABLE,
                "workspace plugin audit unavailable\n",
            )));
        }
        if state.snap.load().version != active.version
            || active.plugins.revocation_watermark() != watermark
        {
            return Err(Box::new(plain(
                StatusCode::PRECONDITION_FAILED,
                "workspace changed\n",
            )));
        }
    }
    let candidate = match candidate::build_main(
        state,
        source.clone(),
        crate::extensions::platform::Preparation::Inspect,
    )
    .await
    {
        Ok(candidate) => candidate,
        Err(candidate::BuildError::Invalid(message)) => {
            // 仅发布稳定的准备失败类别，通用错误或来自制品的任意字符串均不回显。
            if let Some(code) = crate::extensions::platform::preparation_reason(&message) {
                return Err(Box::new(json(
                    StatusCode::BAD_REQUEST,
                    json!({
                        "ok": false,
                        "error": code,
                    }),
                )));
            }
            return Err(Box::new(plain(
                StatusCode::BAD_REQUEST,
                "plugin configuration, plan or grant rejected\n",
            )));
        }
        Err(error) => return Err(Box::new(error.response())),
    };
    let changes = active.plugins.differences(&candidate.plugins);
    if changes.iter().any(|item| item.change == "rollback")
        && !who.allows(AdminResource::Plugins, AdminAction::Rollback)
    {
        return Err(Box::new(plain(
            StatusCode::FORBIDDEN,
            "plugin rollback permission required\n",
        )));
    }
    // 实际展开后的变更不能夹带其他归属的同名对象，也不能接受没有业务效果的空提案。
    if !approval::authority_unchanged(&active, &candidate)
        || changes
            .iter()
            .any(|change| change.object.workspace != workspace)
    {
        return Err(Box::new(plain(
            StatusCode::FORBIDDEN,
            "plugin scope changed\n",
        )));
    }
    if changes.is_empty() || changes.len() > 512 {
        return Err(Box::new(plain(
            StatusCode::CONFLICT,
            "requires 1 to 512 effective plugin changes\n",
        )));
    }
    if !current_config_baseline_matches(state, prepared.base_version, prepared.base_fingerprint)
        .await
        || approval_now_ms() >= expiry
        || scope(&active, who, expiry, binding).as_ref() != Some(&context)
        || active.plugins.revocation_watermark() != watermark
    {
        return Err(Box::new(plain(
            StatusCode::PRECONDITION_FAILED,
            "plugin baseline or context expired\n",
        )));
    }
    let review = approval::Review {
        body: source,
        lock: active.plugins.transition_lock(&candidate.plugins),
        binding: binding.cloned(),
        difference: changes.into(),
        key: naway_plugin::digest(context.as_bytes()),
        version: prepared.base_version,
        watermark,
        fingerprint: prepared.base_fingerprint,
    };
    Ok(Inspection {
        active,
        candidate: candidate.plugins,
        review,
        expiry,
        binding_ids: edited.binding_ids,
    })
}

/// 业务作用：只为已预检的本域草稿重新构建试算候选，禁止将新授权或变更后的保护策略带入执行。
///
/// 参数说明:
/// - `state`：原受理节点的配置权威与候选限额。
/// - `parts`：携带原基线强条件和工作区范围的请求。
/// - `intent`：与预检一致且含服务端摘要的草稿。
/// - `generation`：申请独立试算许可时读取的配置代。
///
/// 返回：仅返回静态候选插件目录及授权截止时间，不创建审批项或业务进程。
pub(super) async fn trial_catalog(
    state: &Arc<AdminState>,
    parts: &mut AdminRequestParts,
    intent: edit::Intent,
    generation: u64,
) -> Result<(Arc<crate::extensions::platform::Catalog>, u128), Box<Response<BoxBody>>> {
    use crate::extensions::platform::Kind;
    let requested = intent.preview_digest.clone();
    let prepared =
        prepare_config_action(parts, state, AdminResource::Plugins, AdminAction::DryRun).await?;
    if prepared.base_version != generation
        || !super::parameters_available(&state.snap.load(), &prepared.identity)
    {
        return Err(Box::new(plain(
            StatusCode::PRECONDITION_FAILED,
            "trial baseline changed\n",
        )));
    }
    let inspection = inspect(state, parts, &prepared, intent, false).await?;
    let review = &inspection.review;
    // 预检与执行两次展开结果必须完全相同，不能允许借草稿自行签发执行权。
    if requested.as_deref() != Some(approval::seal(review).as_str()) {
        return Err(Box::new(plain(
            StatusCode::CONFLICT,
            "trial preflight changed\n",
        )));
    }
    if !review.difference.iter().all(|item| {
        matches!(
            item.object.kind,
            Kind::Installation | Kind::Binding | Kind::Route
        )
    }) {
        return Err(Box::new(plain(
            StatusCode::FORBIDDEN,
            "trial requires existing grants and policy\n",
        )));
    }
    Ok((inspection.candidate, inspection.expiry))
}
