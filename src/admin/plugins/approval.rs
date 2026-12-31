//! 单机主配置发布沿用有界双人复核。实际差异、原文、操作人和整组基线同时冻结。

use super::super::{
    approval_payload_digest, candidate, config_etag, json, plain, publish_validated_config,
    AdminIdentity, AdminRequestParts, AdminState, ApprovalPayload, BoxBody,
};
use crate::config::model::{AdminAction, AdminResource};
use crate::config::GatewaySnapshot;
use crate::control::ownership::Binding;
use crate::extensions::platform::{Difference, Kind, Preparation};
use bytes::Bytes;
use hyper::{Response, StatusCode};
use serde_json::json;
use std::sync::Arc;

pub(in crate::admin) struct Review {
    pub(super) body: Bytes,
    pub(super) lock: [u8; 32],
    pub(in crate::admin) binding: Option<Binding>,
    pub(in crate::admin) difference: Arc<[Difference]>,
    pub(in crate::admin) key: String,
    pub(super) version: u64,
    pub(super) watermark: u64,
    pub(super) fingerprint: u64,
}

/// 业务作用：计算原文及解析后差异的共同摘要，阻止相同文本在依赖变化后复用旧批准。
///
/// 参数说明:
/// - `review`：已冻结的本机候选、基线、幂等键摘要与实际变化。
///
/// 返回：长度分隔的内部摘要，任何一项替换都会使旧复核失效。
pub(in crate::admin) fn seal(review: &Review) -> String {
    use sha2::{Digest, Sha256};

    let mut hash = Sha256::new();
    hash.update(b"naway.local.plugin.approval");
    hash.update(review.version.to_be_bytes());
    hash.update(review.watermark.to_be_bytes());
    hash.update(review.lock);
    hash.update(review.fingerprint.to_be_bytes());
    hash.update(review.key.as_bytes());
    hash.update(serde_json::to_vec(&review.binding).expect("serializable plugin owner"));
    for item in review.difference.iter() {
        let bytes = serde_json::to_vec(&(item, &item.before, &item.after))
            .expect("serializable plugin difference");
        hash.update((bytes.len() as u64).to_be_bytes());
        hash.update(bytes);
    }
    hash.update(&review.body);
    format!("{:x}", hash.finalize())
}

/// 业务作用：以活动配置中的职责检查每个实际变化，配置写权不自动获得插件或路由写权。
///
/// 参数说明:
/// - `identity`：当前授权快照解析出的主体。
/// - `difference`：候选完整构建后的双向差异。
/// - `binding`：项目提案固定的归属，平台提案不携带项目委派。
///
/// 返回：全部职责都具备且没有改动本机发布信任根时为真。
pub(super) fn can_propose(
    identity: &AdminIdentity,
    difference: &[Difference],
    binding: Option<&Binding>,
) -> bool {
    identity.permissions.is_some()
        && (binding.is_some() || identity.allows(AdminResource::Config, AdminAction::Write))
        && identity.allows(AdminResource::Plugins, AdminAction::Read)
        && identity.allows(AdminResource::Plugins, AdminAction::Write)
        && difference.iter().all(|item| {
            // 项目持有人仅能在本域操作安装、绑定与路由引用。不得借同名差异取得平台签发资格。
            if binding.is_some_and(|scope| {
                item.object.workspace != scope.owner.workspace
                    || !matches!(
                        item.object.kind,
                        Kind::Installation | Kind::Binding | Kind::Route
                    )
            }) {
                return false;
            }
            if item.change == "rollback"
                && !identity.allows(AdminResource::Plugins, AdminAction::Rollback)
            {
                return false;
            }
            let resource = match item.object.kind {
                Kind::Publisher => return false,
                Kind::Artifact => AdminResource::PluginArtifacts,
                Kind::Grant | Kind::Requirement | Kind::Revocation => AdminResource::PluginGrants,
                Kind::Route => AdminResource::Routes,
                Kind::Binding
                | Kind::Installation
                | Kind::Diagnostics
                | Kind::Template
                | Kind::TemplateLink => AdminResource::Plugins,
            };
            identity.allows(resource, AdminAction::Write)
        })
}

/// 业务作用：限制双人复核为单机单文档，未接入的来源不能直接将本机批准当作集群发布证明。
///
/// 参数说明:
/// - `active`：提交前固定的活动快照。
///
/// 返回：单机已启用认证、审计与插件审批且存在统一插件配置时为真。
pub(super) fn available(active: &GatewaySnapshot) -> bool {
    active.plugins.unified()
        && !active.named_configuration
        && !active.config_source.nacos.enabled
        && active.admin_auth.rbac_enabled
        && active.admin_approval.enabled
        && active
            .admin_approval
            .resources
            .contains(&AdminResource::Plugins)
}

/// 业务作用：校验管理候选的本机信任边界，阻止通过改写管理角色或审批配置取得额外权限。
///
/// 参数说明:
/// - `active`：当前可信配置。
/// - `next`：准备写入的完整目标。
///
/// 返回：未启用统一模型时沿用原有路径，已启用时要求管理权威与配置合同保持不变。
pub(in crate::admin) fn authority_unchanged(
    active: &GatewaySnapshot,
    next: &GatewaySnapshot,
) -> bool {
    if !active.plugins.unified() && !next.plugins.unified() {
        return true;
    }
    active.plugins.unified() == next.plugins.unified()
        && active.ownership.same_plugin_authority(&next.ownership)
        && active.admin_auth == next.admin_auth
        && active.admin_approval == next.admin_approval
        && active.admin_audit.same_bootstrap(&next.admin_audit)
}

/// 业务作用：在未承载独立插件复核记录的旧写入路径上拦截跨域变更。
///
/// 参数说明:
/// - `active`：CAS 所属的完整活动代。
/// - `next`：已物化并解析来源的候选。
///
/// 返回：插件声明、执行计划与管理权威均保持时为真。
pub(in crate::admin) fn unchanged(active: &GatewaySnapshot, next: &GatewaySnapshot) -> bool {
    authority_unchanged(active, next) && active.plugins.same_inventory(&next.plugins)
}

/// 业务作用：剥离允许单独复核的安装声明和逐路由引用，其余配置必须与原文基线完全等价。
///
/// 参数说明:
/// - `source`：尚未应用导入、占位符或环境覆盖的主文档。
/// - `limit`：活动代允许的最大编辑字节数。
///
/// 返回：可做原始语义比较的非插件配置，无法证明范围时拒绝。
pub(super) fn outside_plugins(source: &[u8], limit: usize) -> anyhow::Result<serde_json::Value> {
    let mut document = crate::config::document::parse(source, limit)?;
    let root = document
        .as_object_mut()
        .ok_or_else(|| anyhow::anyhow!("gateway must be a mapping"))?;
    root.remove("extensions");
    for route in root
        .get_mut("routes")
        .and_then(serde_json::Value::as_array_mut)
        .into_iter()
        .flatten()
        .filter_map(serde_json::Value::as_object_mut)
    {
        route.remove("plugins");
    }
    for route in root
        .get_mut("proxies")
        .and_then(serde_json::Value::as_array_mut)
        .into_iter()
        .flatten()
        .filter_map(|proxy| proxy.get_mut("routes")?.as_array_mut())
        .flatten()
        .filter_map(serde_json::Value::as_object_mut)
    {
        route.remove("plugins");
    }
    Ok(document)
}

/// 业务作用：构建单机主配置后分流，插件变更一律冻结为待复核对象，普通变更沿用文件事务。
///
/// 参数说明:
/// - `state`：本机配置权威、候选额度和复核登记表。
/// - `parts`：经过认证与基线校验的请求头。
/// - `identity`：发起变更的当前主体。
/// - `body`：只读且有界的主配置原文。
/// - `active`：与请求强条件一致的活动代。
///
/// 返回：普通变更的真实发布结果，或独立插件审批收据；候选失效不写文件。
pub(in crate::admin) async fn submit_main(
    state: &Arc<AdminState>,
    parts: &AdminRequestParts,
    identity: &AdminIdentity,
    body: Bytes,
    active: Arc<GatewaySnapshot>,
) -> Response<BoxBody> {
    let watermark = active.plugins.revocation_watermark();
    let next = match candidate::build_main(state, body.clone(), Preparation::Current).await {
        Ok(next) => next,
        Err(error) => return error.response(),
    };
    if state.snap.load().version != active.version {
        return plain(
            StatusCode::PRECONDITION_FAILED,
            "configuration changed during validation\n",
        );
    }
    // 禁止把配置权威与受其约束的插件变更混在一次审批中。
    if !authority_unchanged(&active, &next) {
        return plain(
            StatusCode::FORBIDDEN,
            "plugin authority requires local deployment\n",
        );
    }
    let changes = active.plugins.differences(&next.plugins);
    if changes.is_empty() {
        let Some(fingerprint) = active.config_fingerprint else {
            return plain(
                StatusCode::CONFLICT,
                "configuration fingerprint unavailable\n",
            );
        };
        return publish_validated_config(state, body, fingerprint, next).await;
    }
    // 原文发布不允许夹带改变监听、上游、归属或其他业务行为的未展示字段。
    let history = state.config_history.clone();
    let version = active.version;
    let limit = active.admin_max_config_body_bytes;
    let proposed = body.clone();
    let scope = tokio::task::spawn_blocking(move || {
        let original = history.read_archived(version)?;
        Ok::<_, anyhow::Error>(
            outside_plugins(original.gateway.as_bytes(), limit)?
                == outside_plugins(&proposed, limit)?,
        )
    })
    .await;
    if !matches!(scope, Ok(Ok(true))) {
        return json(
            StatusCode::CONFLICT,
            json!({"ok":false,"error":"submit plugin changes separately"}),
        );
    }
    if super::super::record_admin_audit(
        state,
        identity,
        parts,
        AdminResource::Plugins,
        AdminAction::Write,
        "attempt",
        None,
    )
    .await
    .is_err()
    {
        return json(
            StatusCode::SERVICE_UNAVAILABLE,
            json!({"ok":false,"error":"plugin audit unavailable"}),
        );
    }
    let Some(fingerprint) = active.config_fingerprint else {
        return plain(
            StatusCode::CONFLICT,
            "configuration fingerprint unavailable\n",
        );
    };
    let proposal = Review {
        body,
        lock: active.plugins.transition_lock(&next.plugins),
        binding: None,
        difference: changes.into(),
        key: String::new(),
        version: active.version,
        watermark,
        fingerprint,
    };
    let response = submit(state, parts, identity, &active, proposal);
    super::super::finish_config_write(state, identity, parts, AdminResource::Plugins, response)
        .await
}

/// 业务作用：只保存通过预检和逐项验权的插件提案，不向磁盘或数据面发布。
///
/// 参数说明:
/// - `state`：有界审批表及其配置权威。
/// - `parts`：含幂等键的已认证请求。
/// - `identity`：原始提交主体。
/// - `active`：基线所属活动快照。
/// - `proposal`：绑定原文、授权、实际差异与两代计划的静态审阅内容。
///
/// 返回：登记成功时返回待复核收据，不支持的部署、越权、冲突或过载均不保存新提案。
pub(super) fn submit(
    state: &AdminState,
    parts: &AdminRequestParts,
    identity: &AdminIdentity,
    active: &GatewaySnapshot,
    mut proposal: Review,
) -> Response<BoxBody> {
    let binding = parts
        .extensions
        .get::<super::workspace::Scope>()
        .map(|scope| &scope.binding);
    let changes = &proposal.difference;
    if proposal.binding.as_ref() != binding || !can_propose(identity, changes, binding) {
        return plain(
            StatusCode::FORBIDDEN,
            "plugin proposal permissions required\n",
        );
    }
    // 许可内容变更须另领新 ID。保留旧声明和撤权记录，防止先删除再复用旧批准。
    if changes
        .iter()
        .any(|item| item.object.kind == Kind::Grant && item.change != "add")
    {
        return plain(StatusCode::CONFLICT, "new plugin grant identity required\n");
    }
    if !available(active) || changes.is_empty() || changes.len() > 512 {
        return plain(
            StatusCode::CONFLICT,
            "requires local plugin approval and 1 to 512 changes\n",
        );
    }
    let Some(fingerprint) = active.config_fingerprint else {
        return plain(
            StatusCode::CONFLICT,
            "configuration fingerprint unavailable\n",
        );
    };
    let Some(key) = super::request_key(parts, identity) else {
        return plain(StatusCode::BAD_REQUEST, "valid Idempotency-Key required\n");
    };
    let watermark = proposal.watermark;
    proposal.key = key;
    let payload = ApprovalPayload::Plugins(proposal);
    let digest = approval_payload_digest(&payload);
    let policy = &active.admin_approval;
    // 异步审计可能让位给紧急撤权，先冻结新水位下的证据才能再次提交。
    if state.snap.load().version != active.version
        || active.plugins.revocation_watermark() != watermark
    {
        return plain(StatusCode::PRECONDITION_FAILED, "plugin baseline changed\n");
    }
    match state.approvals.submit(
        policy,
        AdminResource::Plugins,
        &identity.principal_id,
        active.version,
        fingerprint,
        digest,
        payload,
        active.ownership.approval_capacity(
            binding.map(|scope| scope.owner.workspace.as_str()),
            policy.max_pending,
        ),
    ) {
        Ok((id, digest)) => json(
            StatusCode::ACCEPTED,
            json!({
                "ok":true,"applied":false,"scope":"local","change_id":id,"status":"awaiting_approval",
                "candidate_etag":format!("\"sha256-{digest}\""),"source_etag":config_etag(fingerprint),
                "expires_in_seconds":policy.ttl_seconds
            }),
        ),
        Err(error) => {
            let status = if error == "plugin idempotency conflict" {
                StatusCode::CONFLICT
            } else {
                StatusCode::TOO_MANY_REQUESTS
            };
            json(status, json!({"ok":false,"error":error}))
        }
    }
}

/// 业务作用：在双人审批取得唯一执行权后重新构建候选，按当前权限和冻结差异复验后交给文件事务。
///
/// 参数说明:
/// - `state`：配置与审计权威。
/// - `review`：通过审批的精确原文与预检记录。
/// - `creator`：原提案发起人。
/// - `reviewer`：复核请求中认证的独立主体。
///
/// 返回：真实文件事务与热加载结果，任何权威或依赖变化都在写入前停止。
pub(in crate::admin) async fn execute(
    state: &Arc<AdminState>,
    review: Review,
    creator: &str,
    reviewer: &AdminIdentity,
) -> Response<BoxBody> {
    let current = state.snap.load_full();
    // 审批不能跨越换代、撤权或外部依赖变化，即便配置原文字节相同也要重新核对有效计划。
    if !available(&current)
        || current.version != review.version
        || review.binding.as_ref().is_some_and(|binding| {
            current.ownership.binding(&binding.owner.workspace).as_ref() != Some(binding)
        })
        || current.plugins.revocation_watermark() != review.watermark
        || current.config_fingerprint != Some(review.fingerprint)
    {
        return plain(
            StatusCode::PRECONDITION_FAILED,
            "plugin review baseline changed\n",
        );
    }
    let maker = current
        .admin_auth
        .principals
        .iter()
        .find(|item| item.id.as_ref() == creator);
    let checker = current
        .admin_auth
        .principals
        .iter()
        .find(|item| item.id == reviewer.principal_id);
    // 独立复核时从同一活动目录重新取双方权限，工作区批准不能复用平台身份的更大权限。
    let current_identity = |user: &crate::config::AdminPrincipalRuntime| AdminIdentity {
        principal_id: user.id.clone(),
        permissions: Some(review.binding.as_ref().map_or_else(
            || user.permission_bits(),
            |binding| {
                current
                    .ownership
                    .plugin_permissions(&binding.owner.workspace, &user.id)
            },
        )),
    };
    if !maker.is_some_and(|user| {
        can_propose(
            &current_identity(user),
            &review.difference,
            review.binding.as_ref(),
        )
    }) || !checker.is_some_and(|user| {
        let checked = current_identity(user);
        user.id.as_ref() != creator
            && checked.allows(AdminResource::PluginReviews, AdminAction::Read)
            && checked.allows(AdminResource::PluginReviews, AdminAction::Write)
            && Some(user.permission_bits()) == reviewer.permissions
    }) {
        return plain(
            StatusCode::FORBIDDEN,
            "plugin review authority unavailable\n",
        );
    }
    // 先复核双方资格，再让编译器在启动执行器之前核对实际部署与审批计划。
    let next = match candidate::build_main(
        state,
        review.body.clone(),
        Preparation::Approved(review.lock),
    )
    .await
    {
        Ok(next) => next,
        Err(error) => return error.response(),
    };
    // 远端协商可能跨越本机发布或撤权。放弃迟到的准备结果，不能带入新的权威代。
    if state.snap.load().version != current.version
        || current.plugins.revocation_watermark() != review.watermark
        || !authority_unchanged(&current, &next)
        || current.plugins.differences(&next.plugins).as_slice() != review.difference.as_ref()
    {
        return plain(
            StatusCode::PRECONDITION_FAILED,
            "plugin review baseline changed\n",
        );
    }
    publish_validated_config(state, review.body, review.fingerprint, next).await
}
