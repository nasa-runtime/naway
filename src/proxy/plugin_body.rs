//! 完整实体入口使用现有 HTTP 收集和重放边界，只有验证完成的表示才进入转发或提交响应。

use super::{
    collect_http_entity, normalize_content_length, replay_http_entity, EntityReadError,
    ENTITY_READ_TIMEOUT,
};
use crate::extensions::platform::{Call, EntityActionError, StreamEntity};
use crate::io::resp::{BoxBody, BoxError};
use bytes::Bytes;
use http::{header, request::Parts, HeaderMap, Method, Response, StatusCode};
use http_body_util::BodyExt;
use hyper::body::{Body, Frame, SizeHint};
use std::{
    pin::Pin,
    task::{Context, Poll},
};
use tokio::sync::{Semaphore, SemaphorePermit};

static BUFFERED: Semaphore = Semaphore::const_new(64);

/// 业务作用：正文变更后同时清除头和尾部中失效的校验和、长度与范围语义。
/// 参数说明:
/// - `headers`：正在准备提交的实体头或尾部字段。
///
/// 返回：移除原表示的元数据，保留业务字段。
pub(super) fn clear_entity_metadata(headers: &mut HeaderMap) {
    for name in [
        "content-length",
        "content-md5",
        "digest",
        "content-digest",
        "repr-digest",
        "etag",
        "last-modified",
        "content-range",
        "accept-ranges",
    ] {
        headers.remove(name);
    }
}

struct BufferedEntity {
    body: BoxBody,
    _memory: SemaphorePermit<'static>,
}

impl Body for BufferedEntity {
    type Data = Bytes;
    type Error = BoxError;

    /// 业务作用: 原序交付验证完成的实体帧，在最后的发送方释放前保留聚合名额。
    ///
    /// 参数说明:
    /// - `context`：当前下游的帧调度上下文。
    ///
    /// 返回: 这份有界实体的下一帧或结束。
    fn poll_frame(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        Pin::new(&mut self.body).poll_frame(context)
    }

    /// 业务作用: 保持实体终止判断与实际 HTTP 帧一致。
    /// 参数说明: 无。
    /// 返回: 没有剩余帧时为真。
    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }

    /// 业务作用: 将已提交实体的长度提示交给传输层。
    /// 参数说明: 无。
    /// 返回: 字节范围或适用于带尾部实体的未知上限。
    fn size_hint(&self) -> SizeHint {
        self.body.size_hint()
    }
}

pub(super) enum Rejected {
    Limit,
    Representation,
    Read,
    Deadline,
    Denied,
    Unavailable,
}

impl From<EntityActionError> for Rejected {
    /// 业务作用: 在实体尚未提交时区分业务拒绝与处理器不可用。
    ///
    /// 参数说明:
    /// - `error`：正文或尾部动作未通过的原因。
    ///
    /// 返回: 供请求和响应提交边界选择宿主状态的拒绝类型。
    fn from(error: EntityActionError) -> Self {
        match error {
            EntityActionError::Denied => Self::Denied,
            EntityActionError::Invalid => Self::Unavailable,
        }
    }
}

impl Rejected {
    /// 业务作用: 在请求尚未发送时把实体错误映射到明确的下游状态。
    /// 参数说明: 无。
    /// 返回: 限额、格式、拒绝和执行器不可用分别使用宿主固定状态。
    pub(super) fn request_status(&self) -> StatusCode {
        match self {
            Self::Limit => StatusCode::PAYLOAD_TOO_LARGE,
            Self::Representation => StatusCode::UNSUPPORTED_MEDIA_TYPE,
            Self::Read => StatusCode::BAD_REQUEST,
            Self::Deadline => StatusCode::REQUEST_TIMEOUT,
            Self::Denied => StatusCode::FORBIDDEN,
            Self::Unavailable => StatusCode::SERVICE_UNAVAILABLE,
        }
    }

    /// 业务作用: 最终上游表示无法安全提交时保留回源故障与扩展不可用的区分。
    /// 参数说明: 无。
    /// 返回: 读取或表示失败映射为 502，扩展不可用映射为 503。
    pub(super) fn response_status(&self) -> StatusCode {
        match self {
            Self::Unavailable | Self::Denied => StatusCode::SERVICE_UNAVAILABLE,
            Self::Limit | Self::Representation | Self::Read => StatusCode::BAD_GATEWAY,
            Self::Deadline => StatusCode::GATEWAY_TIMEOUT,
        }
    }
}

/// 业务作用: 在业务发送副本生成前验证和变换完整请求实体，再冻结用于提交的授权。
///
/// 参数说明:
/// - `call`：当前请求的统一插件上下文。
/// - `parts`：尚未发送的请求头部及发送许可。
/// - `body`：尚未发送的请求实体所有权。
/// - `special_protocol`：请求使用独立流式、RPC 或隧道合同。
///
/// 返回: 在已声明预算内提交完整表示。失败时调用方必须结束本次请求。
pub(super) async fn request(
    call: &mut Call,
    parts: &mut Parts,
    body: &mut Option<BoxBody>,
    special_protocol: bool,
) -> Result<(), Rejected> {
    if let Some(method) = call.grpc_method() {
        // 特殊协议不得用普通实体路径降级。调用前复核真实方法和精确路由，阻止同一路径的非 RPC 请求。
        if !super::is_native_grpc(parts)
            || parts.method != Method::POST
            || method != parts.uri.path()
        {
            return Err(Rejected::Representation);
        }
        validate_rpc(&parts.headers)?;
        call.start_rpc().await?;
        if let Some(settings) = call
            .claim_entity_stream("grpc_message_in", false)
            .map_err(|_| Rejected::Unavailable)?
        {
            if let Some(original) = body.take() {
                *body = Some(super::plugin_stream::attach(
                    call.clone(),
                    "grpc_message_in",
                    settings,
                    &mut parts.headers,
                    original,
                )?);
            }
        }
        call.include_entity_permissions(parts);
        return Ok(());
    }
    let limit = call.entity_limit("request_body");
    let stream = call
        .claim_entity_stream("request_body_stream", true)
        .map_err(|_| Rejected::Unavailable)?;
    if limit.is_none() && stream.is_none() {
        return Ok(());
    }
    if special_protocol || super::has_native_grpc_content_type(&parts.headers) {
        // 普通正文保护不能因客户端声明专用协议而被绕过。
        return Err(Rejected::Representation);
    }
    let Some(original) = body.take() else {
        return Ok(());
    };
    if let Some(limit) = limit {
        // 上游开始读取前必须完成完整实体判断，拒绝状态不会产生部分上传。
        *body = Some(
            transform(
                call,
                "request_body",
                limit,
                stream.as_ref(),
                &mut parts.headers,
                original,
            )
            .await?,
        );
    } else if let Some(stream) = stream {
        // 流式入口在头部交付前取得授权，正文帧随真实上传需求处理。
        if stream.chunk.is_some() {
            validate_representation(&parts.headers)?;
        }
        *body = Some(super::plugin_stream::attach(
            call.clone(),
            "request_body_stream",
            stream,
            &mut parts.headers,
            original,
        )?);
    }
    call.include_entity_permissions(parts);
    Ok(())
}

/// 业务作用: 在最终响应提交前完成整包处理，或为流式正文和协商过的尾部安装有界处理器。
///
/// 参数说明:
/// - `call`：已参加本次请求阶段的插件上下文。
/// - `method`：原始请求方法。
/// - `allow_trailers`：入口按原始协议与 TE 字段确定的响应尾部接收能力。
/// - `response`：已经选定且尚未提交给客户端的最终响应。
///
/// 返回: 可交付的完整实体或流。提交前失败由宿主生成错误响应，流中失败终止传输。
pub(super) async fn response(
    call: &mut Call,
    method: &Method,
    allow_trailers: bool,
    response: Response<BoxBody>,
) -> Result<Response<BoxBody>, Rejected> {
    #[cfg(feature = "lua-scripts")]
    if call.sse() {
        if !super::is_sse_response(&response) {
            // 普通错误仍按 HTTP 返回，成功实体不能靠切换媒体类型绕开事件策略。
            if response.status().is_success() && response.status() != StatusCode::NO_CONTENT {
                return Err(Rejected::Representation);
            }
            return Ok(response);
        }
        if response.status() != StatusCode::OK
            || response
                .headers()
                .get_all(header::CONTENT_TYPE)
                .iter()
                .count()
                != 1
        {
            return Err(Rejected::Representation);
        }
        validate_representation(response.headers())?;
        let settings = call
            .claim_entity_stream("sse_event", false)
            .map_err(|_| Rejected::Unavailable)?
            .ok_or(Rejected::Unavailable)?;
        return super::plugin_stream::sse::attach(
            call.clone(),
            settings.chunk.ok_or(Rejected::Unavailable)?,
            response,
        );
    }
    if call.grpc_method().is_some() {
        if !super::is_native_grpc_response(&response) {
            // 宿主的失败响应仍由 HTTP 交付，成功上游不能通过变更媒体类型逃过消息检查。
            if response.status().is_success() {
                return Err(Rejected::Representation);
            }
            return Ok(response);
        }
        validate_rpc(response.headers())?;
        let Some(settings) = call
            .claim_entity_stream("grpc_message_out", false)
            .map_err(|_| Rejected::Unavailable)?
        else {
            return Ok(response);
        };
        let (mut head, original) = response.into_parts();
        let stream = super::plugin_stream::attach(
            call.clone(),
            "grpc_message_out",
            settings,
            &mut head.headers,
            original,
        )?;
        return Ok(Response::from_parts(head, stream));
    }
    let limit = call.entity_limit("response_body");
    let stream = call
        .claim_entity_stream("response_body_stream", allow_trailers)
        .map_err(|_| Rejected::Unavailable)?;
    if limit.is_none() && stream.is_none() {
        return Ok(response);
    }
    if response.status() == StatusCode::SWITCHING_PROTOCOLS
        || super::is_sse_response(&response)
        || super::has_native_grpc_content_type(response.headers())
    {
        // 升级、事件流与消息帧由独立协议拥有，不能在提交前当作普通实体聚合。
        return Err(Rejected::Representation);
    }
    if *method == Method::HEAD
        || response.status().is_informational()
        || matches!(
            response.status(),
            StatusCode::NO_CONTENT | StatusCode::RESET_CONTENT | StatusCode::NOT_MODIFIED
        )
    {
        return Ok(response);
    }
    let (mut parts, original) = response.into_parts();
    let body = if let Some(limit) = limit {
        transform(
            call,
            "response_body",
            limit,
            stream.as_ref(),
            &mut parts.headers,
            original,
        )
        .await?
    } else if let Some(stream) = stream {
        if stream.chunk.is_some() {
            validate_representation(&parts.headers)?;
        }
        super::plugin_stream::attach(
            call.clone(),
            "response_body_stream",
            stream,
            &mut parts.headers,
            original,
        )?
    } else {
        original
    };
    Ok(Response::from_parts(parts, body))
}

/// 业务作用: 逐帧强制聚合预算，使用获准投影执行部署方的完整实体策略并重建 HTTP 表示。
///
/// 参数说明:
/// - `call`：本请求固定授权和工作进程。
/// - `phase`：实际正在执行的完整实体方向。
/// - `limit`：本方法匹配的所有入口中最严格的输入字节上限。
/// - `settings`：与完整正文共同生效的尾部许可。
/// - `headers`：当前表示的头部。
/// - `original`：唯一的原始实体流。
///
/// 返回: 原表示或完整合规的新表示，失败时没有待发送的部分输出。
async fn transform(
    call: &mut Call,
    phase: &str,
    limit: usize,
    settings: Option<&StreamEntity>,
    headers: &mut HeaderMap,
    original: BoxBody,
) -> Result<BoxBody, Rejected> {
    if original.is_end_stream() {
        return Ok(original);
    }
    validate_representation(headers)?;
    if original.size_hint().lower() > limit as u64 {
        return Err(Rejected::Limit);
    }
    // 未占用聚合内存额度前不读取正文，慢上传也必须使用现有实体读取期限。
    let memory = BUFFERED.try_acquire().map_err(|_| Rejected::Unavailable)?;
    let entity = tokio::time::timeout(ENTITY_READ_TIMEOUT, collect_http_entity(original, limit))
        .await
        .map_err(|_| Rejected::Deadline)?
        .map_err(|error| match error {
            EntityReadError::TooLarge => Rejected::Limit,
            EntityReadError::Read(_) => Rejected::Read,
        })?;
    let mut trailers = entity.trailers;
    let changed = call
        .execute_entity(phase, entity.bytes.clone())
        .await
        .map_err(Rejected::from)?;
    if changed != entity.bytes {
        // 旧校验和、长度与范围不再适用。宿主根据完整新表示重新决定 HTTP 分帧。
        clear_entity_metadata(headers);
        if let Some(fields) = &mut trailers {
            clear_entity_metadata(fields);
        }
    }
    // 原传输的分块边界在收集时已消费。无实际尾部时不能让旧声明与新长度共同进入编码器。
    headers.remove(header::TRANSFER_ENCODING);
    if trailers.is_none() {
        headers.remove(header::TRAILER);
        normalize_content_length(headers, changed.len());
    } else {
        headers.remove(header::CONTENT_LENGTH);
    }
    if let (Some(settings), Some(fields)) = (settings, &mut trailers) {
        // 尾部仍处于整包事务内，拒绝或越权时整个实体都不能交付。
        call.execute_trailers(settings.trailers, fields)
            .await
            .map_err(Rejected::from)?;
        super::plugin_stream::declare_trailers(headers, settings)?;
    }
    Ok(BufferedEntity {
        body: replay_http_entity(changed, trailers),
        _memory: memory,
    }
    .boxed())
}

/// 业务作用: 保证正文策略只收到完整、未编码的普通 HTTP 表示。
///
/// 参数说明:
/// - `headers`：已经通过宿主解析的表示元数据。
///
/// 返回: 身份编码且无范围截断时继续，不能解释的表示按宿主协议错误处理。
fn validate_representation(headers: &HeaderMap) -> Result<(), Rejected> {
    // 编码、分段和范围响应不能作为完整原文交付给拥有正文修改权的入口。
    if headers.contains_key(header::CONTENT_RANGE)
        || headers
            .get_all(header::CONTENT_ENCODING)
            .iter()
            .any(|value| !value.as_bytes().eq_ignore_ascii_case(b"identity"))
    {
        return Err(Rejected::Representation);
    }
    Ok(())
}

/// 业务作用: 将 RPC 消息解码限制在无外层编码且使用原始消息的单一表示。
///
/// 参数说明:
/// - `headers`：当前方向尚未提交的实体首部。
///
/// 返回: 支持的表示可以交给消息解码器，重复类型或压缩表示在提交前拒绝。
fn validate_rpc(headers: &HeaderMap) -> Result<(), Rejected> {
    validate_representation(headers)?;
    if headers.get_all(header::CONTENT_TYPE).iter().count() != 1
        || headers
            .get_all("grpc-encoding")
            .iter()
            .any(|value| value.as_bytes() != b"identity")
    {
        return Err(Rejected::Representation);
    }
    Ok(())
}
