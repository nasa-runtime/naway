//! 集群来源与诊断 HTTP 入口只发行固定用途；不确定结果只能核实原键，不自动重新调用节点。

mod directory;
mod model;
mod policy;

use crate::{
    admin::{
        self,
        management::console::{
            clock,
            model::{Command, Family, Purpose, Target},
            native::Reply,
        },
        AdminRequest, AdminState, BoxBody,
    },
    config::GatewaySnapshot,
};
use bytes::Bytes;
use http::{Method, Response, StatusCode};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::sync::{Arc, OnceLock};
use tokio::sync::OwnedSemaphorePermit;
use zeroize::Zeroizing;

#[derive(Clone, Copy)]
enum Error {
    Invalid,
    Denied,
    Unavailable,
    Capacity,
    Expired,
    Unknown,
    AuthorityChanged,
}

struct ResponseOwner {
    reply: Arc<Reply>,
    _ingress: OwnedSemaphorePermit,
    _workspace: Option<crate::control::ownership::admission::Permit>,
}

#[derive(Clone, Copy)]
struct Context<'a> {
    state: &'a Arc<AdminState>,
    snapshot: &'a Arc<GatewaySnapshot>,
    parts: &'a http::request::Parts,
    identity: &'a admin::AdminIdentity,
    family: Family,
    cluster: &'a str,
    issuer: &'a str,
}

impl AsRef<[u8]> for ResponseOwner {
    /// 业务作用：向 HTTP 正文借用完整原结果，慢客户端仍持有实际请求与工作区名额。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：不复制的原结果字节；最后一个正文持有者结束后才归还并发预算。
    fn as_ref(&self) -> &[u8] {
        &self.reply.body
    }
}

/// 业务作用：为有界来源和诊断提供独立集群入口，原凭据不转发给节点，Data 公共面不开放此路径。
///
/// 参数说明：
/// - `request`：同源管理监听的固定领域请求。
/// - `state`：当前认证、节点通道及本机原生状态。
///
/// 返回：完整当前目录或原节点决定；失联与派发后不确定状态只允许显式原键核实。
pub(super) async fn handle(request: AdminRequest, state: Arc<AdminState>) -> Response<BoxBody> {
    let Some((family, suffix)) = model::route(request.uri().path()) else {
        return failure(Error::Invalid);
    };
    if !state.mode.full_control_plane() {
        return admin::plain(StatusCode::NOT_FOUND, "not found\n");
    }
    let (parts, body) = request.into_parts();
    let identity = match admin::authenticate_admin_request(&parts, &state) {
        Ok(identity) => identity,
        Err(response) => return private(*response),
    };
    if let Some(response) = admin::reject_untrusted_admin_browser_origin(&parts, &state) {
        return private(response);
    }
    let snapshot = state.snap.load_full();
    let Some((cluster, issuer)) = state.management.console_issuance(&snapshot, family) else {
        return failure(Error::Unavailable);
    };
    static INGRESS: OnceLock<Arc<tokio::sync::Semaphore>> = OnceLock::new();
    let permit = match INGRESS
        .get_or_init(|| Arc::new(tokio::sync::Semaphore::new(4)))
        .clone()
        .try_acquire_owned()
    {
        Ok(permit) => permit,
        Err(_) => return failure(Error::Capacity),
    };
    let context = Context {
        state: &state,
        snapshot: &snapshot,
        parts: &parts,
        identity: &identity,
        family,
        cluster: &cluster,
        issuer: &issuer,
    };
    let result = if parts.method == Method::GET && suffix.is_empty() {
        drop(body);
        match model::query(parts.uri.query(), false) {
            Ok((scope, _)) => match policy::authorize(&snapshot, &identity, &scope, family, None) {
                Ok(authority) => directory::read(
                    &state, &snapshot, &scope, family, authority, &cluster, &issuer,
                )
                .and_then(|value| {
                    let workspace = if let Some(name) = scope.strip_prefix("workspace.") {
                        Some(
                            state
                                .workspace_operations
                                .acquire_admin(&snapshot.ownership, name, 2)
                                .map_err(|_| Error::Capacity)?,
                        )
                    } else {
                        None
                    };
                    Ok((json_reply(value), workspace))
                }),
                Err(error) => Err(error),
            },
            Err(_) => Err(Error::Invalid),
        }
    } else if parts.method == Method::GET && suffix == "resolve" {
        drop(body);
        match model::query(parts.uri.query(), true) {
            Ok((scope, Some(target))) => {
                match key(&parts) {
                    Ok(original) => {
                        let now = clock::now_ms().map_err(|_| Error::Unavailable);
                        match now {
                            Ok(now) if original.issued <= now => {
                                let mut random = [0u8; 16];
                                if getrandom::getrandom(&mut random).is_err() {
                                    Err(Error::Unavailable)
                                } else {
                                    let id = random.iter().map(|b| format!("{b:02x}")).collect();
                                    execute(
                                    &context,
                                    scope,
                                    target,
                                    Purpose::Resolve {
                                        family,
                                        original_request: original.request,
                                    },
                                    Zeroizing::new(Vec::new()),
                                    model::Key {
                                        request: id,
                                        issued: now,
                                        expires: now.saturating_add(crate::admin::management::console::model::MAX_WINDOW_MS),
                                        target_sha256: original.target_sha256,
                                    },
                                )
                                .await
                                }
                            }
                            Ok(_) => Err(Error::Invalid),
                            Err(error) => Err(error),
                        }
                    }
                    Err(error) => Err(error),
                }
            }
            _ => Err(Error::Invalid),
        }
    } else if parts.method == Method::POST
        && suffix == "request"
        && parts.uri.query().is_none()
        && admin::request_content_type(&parts, "application/json")
    {
        match tokio::time::timeout(
            std::time::Duration::from_secs(2),
            axum::body::to_bytes(body, model::MAX_ENVELOPE),
        )
        .await
        {
            Ok(Ok(bytes)) => {
                let raw = Zeroizing::new(bytes.to_vec());
                match serde_json::from_slice::<model::Submission>(&raw) {
                    Ok(mut submission)
                        if submission.purpose.family() == family
                            && !matches!(submission.purpose, Purpose::Resolve { .. }) =>
                    {
                        let original = key(&parts);
                        let now = clock::now_ms().map_err(|_| Error::Unavailable);
                        match (original, now) {
                            (Ok(original), Ok(now)) if original.active(now).is_ok() => {
                                let body = submission
                                    .body
                                    .take()
                                    .map(|mut text| {
                                        Zeroizing::new(std::mem::take(&mut *text.0).into_bytes())
                                    })
                                    .unwrap_or_else(|| Zeroizing::new(Vec::new()));
                                execute(
                                    &context,
                                    submission.scope,
                                    submission.target,
                                    submission.purpose,
                                    body,
                                    original,
                                )
                                .await
                            }
                            (Ok(_), Ok(_)) => Err(Error::Expired),
                            _ => Err(Error::Invalid),
                        }
                    }
                    _ => Err(Error::Invalid),
                }
            }
            _ => Err(Error::Invalid),
        }
    } else {
        Err(Error::Invalid)
    };
    let (reply, workspace) = match result {
        Ok(value) => value,
        Err(error) => return failure(error),
    };
    if policy::current(&state, &snapshot, &parts, &identity.principal_id).is_err() {
        return failure(if suffix.is_empty() {
            Error::Denied
        } else {
            Error::AuthorityChanged
        });
    }
    deliver(reply, permit, workspace)
}

/// 业务作用：从固定用途建立原命令，先复验入口与原节点，再等待一次本机或 mTLS 决定。
///
/// 参数说明：
/// - `context`：同一请求冻结的入口、身份、权限实例和固定发行领域。
/// - `scope`：原显式范围。
/// - `target`：原节点、启动和配置代。
/// - `purpose`：固定原生用途。
/// - `body`：原文本字节。
/// - `key`：原键派生身份或核实的新只读身份，以及不可续期的原窗口。
///
/// 返回：完整原决定及仍持有的工作区名额；一旦开始派发，任何异常都按原键结果未知处理。
async fn execute(
    context: &Context<'_>,
    scope: String,
    target: Target,
    purpose: Purpose,
    body: Zeroizing<Vec<u8>>,
    key: model::Key,
) -> Result<
    (
        Arc<Reply>,
        Option<crate::control::ownership::admission::Permit>,
    ),
    Error,
> {
    let Context {
        state,
        snapshot,
        parts,
        identity,
        family,
        cluster,
        issuer,
    } = *context;
    let model::Key {
        request: request_id,
        issued,
        expires,
        target_sha256,
    } = key;
    // 原节点即使重启并清空短期收据，也不能把原键换成后来启动再调用一次原用途。
    model::Key {
        request: request_id.clone(),
        issued,
        expires,
        target_sha256,
    }
    .binds(&scope, &target)
    .map_err(|_| Error::Invalid)?;
    policy::current(state, snapshot, parts, &identity.principal_id)?;
    let authority = policy::authorize(snapshot, identity, &scope, family, Some(&purpose))?;
    let workspace = if let Some(name) = scope.strip_prefix("workspace.") {
        let (workspace, digest) = snapshot
            .ownership
            .cluster_scope(name)
            .ok_or(Error::Denied)?;
        // 工作区分母与完整权限证明同时成立才允许选择节点，不能用用户提供的 node id 绕过成员门。
        if Some(*digest) != authority || !workspace.cluster_nodes.contains(&target.node_id) {
            return Err(Error::Denied);
        }
        Some(
            state
                .workspace_operations
                .acquire_admin(&snapshot.ownership, name, 2)
                .map_err(|_| Error::Capacity)?,
        )
    } else {
        None
    };
    let local = target.node_id == issuer;
    let session = if local {
        let mut token = [0u8; 32];
        getrandom::getrandom(&mut token).map_err(|_| Error::Unavailable)?;
        token
    } else {
        state
            .management
            .console_session(snapshot, &target, family, &scope, authority)
            .map_err(|_| Error::Unavailable)?
    };
    let command = Command {
        schema: 1,
        cluster: cluster.into(),
        issuer: issuer.into(),
        session,
        request_id,
        principal: identity.principal_id.to_string(),
        scope,
        scope_authority: authority,
        target,
        purpose,
        body_bytes: body.len() as u32,
        body_sha256: Sha256::digest(body.as_slice()).into(),
        issued_at_ms: issued.to_string(),
        expires_at_ms: expires.to_string(),
    };
    command.validate().map_err(|_| Error::Invalid)?;
    policy::current(state, snapshot, parts, &identity.principal_id)?;
    let reply = if local {
        // 本机也走原节点收据与当前原生授权；任何取消不能让原请求获得第二次执行权。
        state
            .management
            .local_console(state.clone(), &command, body)
            .await
            .map_err(|_| Error::Unknown)?
    } else {
        let mut ticket = state
            .management
            .offer_console(snapshot.clone(), command, body)
            .map_err(|_| Error::Unavailable)?;
        // 投递槽安装后就可能已被原节点领取，后面的失败不能宣称未执行或自动重新提交用途。
        let reply = ticket.receive().await.map_err(|_| Error::Unknown)?;
        ticket.authorize().map_err(|_| Error::Unknown)?;
        Arc::new(reply)
    };
    policy::current(state, snapshot, parts, &identity.principal_id)
        .map_err(|_| Error::AuthorityChanged)?;
    Ok((reply, workspace))
}

/// 业务作用：只接受一个原请求键头，重复或代理合并值不能产生另一份节点请求身份。
///
/// 参数说明：
/// - `parts`：原 HTTP 头部。
///
/// 返回：规范唯一键；缺失、重复或非法格式拒绝。
fn key(parts: &http::request::Parts) -> Result<model::Key, Error> {
    let mut values = parts.headers.get_all("idempotency-key").iter();
    let value = values
        .next()
        .and_then(|value| value.to_str().ok())
        .ok_or(Error::Invalid)?;
    if values.next().is_some() {
        return Err(Error::Invalid);
    }
    model::Key::parse(value).map_err(|_| Error::Invalid)
}

/// 业务作用：将已编码的低敏目录转换为统一有界结果，不关联可下载诊断任务。
///
/// 参数说明：
/// - `value`：固定目录结构。
///
/// 返回：禁止缓存的 JSON 原结果，后续与节点结果共享同一 HTTP 正文预算。
fn json_reply(value: serde_json::Value) -> Arc<Reply> {
    Arc::new(Reply {
        status: 200,
        etag: None,
        json: true,
        body: Zeroizing::new(serde_json::to_vec(&value).expect("fixed console directory")),
        task: None,
    })
}

/// 业务作用：只发布完整原结果和有限头部，保留在途名额直到慢客户端结束正文。
///
/// 参数说明：
/// - `reply`：原节点或固定目录的完整决定。
/// - `permit`：本次入口独立预算。
/// - `workspace`：当前工作区独立预算。
///
/// 返回：无任意上游头、重定向或部分正文的私有响应。
fn deliver(
    reply: Arc<Reply>,
    permit: OwnedSemaphorePermit,
    workspace: Option<crate::control::ownership::admission::Permit>,
) -> Response<BoxBody> {
    let mut builder = Response::builder().status(reply.status).header(
        http::header::CONTENT_TYPE,
        if reply.json {
            "application/json; charset=utf-8"
        } else {
            "application/octet-stream"
        },
    );
    if let Some(etag) = &reply.etag {
        builder = builder.header(http::header::ETAG, etag);
    }
    private(
        builder
            .body(crate::full_body(Bytes::from_owner(ResponseOwner {
                reply,
                _ingress: permit,
                _workspace: workspace,
            })))
            .expect("fixed console response"),
    )
}

/// 业务作用：在固定集群入口明确区分派发前拒绝与结果未知，不反射节点内部错误或输入正文。
///
/// 参数说明：
/// - `error`：本入口自身的封闭错误类型。
///
/// 返回：只有结果未知要求原键核实；其它固定拒绝不宣称已产生节点效果。
fn failure(error: Error) -> Response<BoxBody> {
    let (status, code, unknown) = match error {
        Error::Invalid => (StatusCode::BAD_REQUEST, "node_console_invalid", false),
        Error::Denied => (StatusCode::FORBIDDEN, "node_console_denied", false),
        Error::Unavailable => (
            StatusCode::SERVICE_UNAVAILABLE,
            "node_console_unavailable",
            false,
        ),
        Error::Capacity => (
            StatusCode::TOO_MANY_REQUESTS,
            "node_console_capacity",
            false,
        ),
        Error::Expired => (StatusCode::CONFLICT, "node_console_expired", false),
        Error::Unknown => (
            StatusCode::SERVICE_UNAVAILABLE,
            "node_console_outcome_unknown",
            true,
        ),
        Error::AuthorityChanged => (
            StatusCode::FORBIDDEN,
            "node_console_authority_changed",
            true,
        ),
    };
    private(admin::json(
        status,
        json!({"schema_version":1,"execution_scope":"cluster","code":code,"resolve_original_key":unknown,"not_dispatched":!unknown,"error":if unknown{"原结果未知，请显式核实原请求键。"}else{"当前请求未派发。"}}),
    ))
}

/// 业务作用：管理结果禁止浏览器缓存，错误与成功都不允许 MIME 猜测。
///
/// 参数说明：
/// - `response`：当前固定领域响应。
///
/// 返回：仅补充私有结果头，不改变原业务状态和字节。
fn private(mut response: Response<BoxBody>) -> Response<BoxBody> {
    response.headers_mut().insert(
        http::header::CACHE_CONTROL,
        http::HeaderValue::from_static("no-store"),
    );
    response.headers_mut().insert(
        "x-content-type-options",
        http::HeaderValue::from_static("nosniff"),
    );
    response
}
