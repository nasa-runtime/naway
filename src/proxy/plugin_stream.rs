//! 普通 HTTP 的流式正文入口沿单槽通道交付，通过取消信号回收正在等待的工作。

use super::plugin_body::{clear_entity_metadata, Rejected};
use crate::extensions::platform::{Call, StreamEntity};
use crate::io::resp::{BoxBody, BoxError};
use bytes::Bytes;
use http::{header, HeaderMap, HeaderValue};
use http_body_util::{channel, BodyExt};
use hyper::body::{Body, Frame, SizeHint};
use naway_plugin::headers::FrameView;
use std::{
    fmt,
    pin::Pin,
    task::{Context, Poll},
};
use tokio::sync::{Semaphore, SemaphorePermit};
use tokio_util::sync::{CancellationToken, DropGuard};

#[cfg(feature = "lua-scripts")]
pub(super) mod sse;

static STREAMS: Semaphore = Semaphore::const_new(128);

struct StreamBody {
    source: channel::Channel<Bytes, BoxError>,
    _cancel: DropGuard,
    _capacity: SemaphorePermit<'static>,
}

#[derive(Debug)]
struct Interrupted;

impl fmt::Display for Interrupted {
    /// 业务作用: 将流式处理失败表达为固定传输终止原因，避免输出业务正文或执行器异常原文。
    ///
    /// 参数说明:
    /// - `out`：固定错误的接收端。
    ///
    /// 返回: 记录成功时写入稳定终止原因。
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str("HTTP entity processing interrupted")
    }
}

impl std::error::Error for Interrupted {}

impl Body for StreamBody {
    type Data = Bytes;
    type Error = BoxError;

    /// 业务作用: 只在业务端或客户端继续拉取时提供下一帧，保持宿主通道的背压。
    ///
    /// 参数说明:
    /// - `context`：当前传输的唤醒上下文。
    ///
    /// 返回: 有界通道中的数据、尾部、结束或错误。
    fn poll_frame(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        Pin::new(&mut self.source).poll_frame(context)
    }

    /// 业务作用: 将传输的流结束判断与通道实际状态保持一致。
    /// 参数说明: 无。
    /// 返回: 生产完成且数据已经取完时为真。
    fn is_end_stream(&self) -> bool {
        self.source.is_end_stream()
    }

    /// 业务作用: 流式改写后使用通道给出的长度边界，避免对尚未产生的数据声明固定长度。
    /// 参数说明: 无。
    /// 返回: 目前可证明的数据长度范围。
    fn size_hint(&self) -> SizeHint {
        self.source.size_hint()
    }
}

/// 业务作用: 在交付首部前声明本方向允许写入的业务尾部，让 HTTP/1 编码器保留尾帧。
///
/// 参数说明:
/// - `headers`：提交前的实体首部。
/// - `settings`：按路由与方法冻结的尾部写入范围。
///
/// 返回: 保留原始声明并补齐有界候选名，超过尾部预算或无法编码时拒绝交付。
pub(super) fn declare_trailers(
    headers: &mut HeaderMap,
    settings: &StreamEntity,
) -> Result<(), Rejected> {
    if settings.declared.is_empty() {
        return Ok(());
    }
    let declared = headers
        .get_all(header::TRAILER)
        .iter()
        .flat_map(|value| value.as_bytes().split(|&byte| byte == b','))
        .take(129)
        .map(|name| name.trim_ascii())
        .collect::<Vec<_>>();
    let extra = settings
        .declared
        .iter()
        .filter(|name| {
            !declared
                .iter()
                .any(|prior| prior.eq_ignore_ascii_case(name.as_bytes()))
        })
        .map(String::as_str)
        .collect::<Vec<_>>();
    if declared.len() + extra.len() > 128
        || headers
            .get_all(header::TRAILER)
            .iter()
            .map(HeaderValue::len)
            .sum::<usize>()
            + extra.iter().map(|name| name.len() + 2).sum::<usize>()
            > 8192
    {
        return Err(Rejected::Limit);
    }
    if !extra.is_empty() {
        let value =
            HeaderValue::from_str(&extra.join(", ")).map_err(|_| Rejected::Representation)?;
        headers
            .try_append(header::TRAILER, value)
            .map_err(|_| Rejected::Limit)?;
    }
    // 固定长度只能描述 DATA，HTTP/1 会在读满长度后丢弃尾帧。
    headers.remove(header::CONTENT_LENGTH);
    Ok(())
}

/// 业务作用: 为明确选择流式处理的请求或响应交付一个有界生产任务。
///
/// 参数说明:
/// - `call`：具有同代业务许可的请求上下文副本。
/// - `phase`：当前实体方向的流式阶段。
/// - `settings`：本方法获准的逐次视图预算及操作能力。
/// - `headers`：尚未提交的实体头部。
/// - `body`：原有数据和尾部的唯一所有者。
///
/// 返回: 有背压和取消保护的发送实体。超载时保留宿主拒绝，不能绕过必要处理。
pub(super) fn attach(
    mut call: Call,
    phase: &'static str,
    settings: StreamEntity,
    headers: &mut HeaderMap,
    body: BoxBody,
) -> Result<BoxBody, Rejected> {
    if body.is_end_stream() {
        return Ok(body);
    }
    declare_trailers(headers, &settings)?;
    let capacity = STREAMS.try_acquire().map_err(|_| Rejected::Unavailable)?;
    if settings.writes {
        // 头部提交后不能再更换固定长度或旧实体校验值，流式输出由宿主重新分帧。
        clear_entity_metadata(headers);
    }
    let cancel = CancellationToken::new();
    let producer = cancel.clone();
    let (mut sender, source) = channel::Channel::new(1);
    tokio::spawn(async move {
        let revoked = call.clone();
        let result = tokio::select! {
            biased;
            _ = producer.cancelled() => return,
            _ = revoked.entity_revoked(phase, settings.trailers) => Err(Interrupted),
            result = produce(&mut call, phase, settings, body, &mut sender) => result,
        };
        if let Err(reason) = result {
            sender.abort(Box::new(reason));
        }
    });
    Ok(StreamBody {
        source,
        _cancel: cancel.drop_guard(),
        _capacity: capacity,
    }
    .boxed())
}

/// 业务作用: 按阶段预算切分已有数据帧，逐次提交，并在结束动作后按协议顺序转发尾部。
///
/// 参数说明:
/// - `call`：本次流的独立执行上下文。
/// - `phase`：当前网络方向的正文阶段。
/// - `settings`：获准的分片大小和正文修改权限。
/// - `source`：按需求读取的原始 HTTP 数据流。
/// - `sender`：仅保留一个待交付帧的背压通道。
///
/// 返回: 完整交付或终止流，不重放已成功写入的字节。
async fn produce(
    call: &mut Call,
    phase: &str,
    settings: StreamEntity,
    mut source: BoxBody,
    sender: &mut channel::Sender<Bytes, BoxError>,
) -> Result<(), Interrupted> {
    if matches!(phase, "grpc_message_in" | "grpc_message_out") {
        // 消息分界由 gRPC 长度前缀决定，HTTP 数据帧和普通流式结束片都不能成为 RPC 消息。
        return rpc_messages(
            call,
            phase,
            settings.chunk.ok_or(Interrupted)?,
            source,
            sender,
        )
        .await;
    }
    let mut index = 0u32;
    let mut trailers = None;
    while let Some(frame) = source.frame().await {
        let frame = frame.map_err(|_| Interrupted)?;
        match frame.into_data() {
            Ok(mut data) => {
                if trailers.is_some() {
                    return Err(Interrupted);
                }
                let Some(chunk) = settings.chunk else {
                    // 仅启用尾部时不得合并数据帧、触发正文投影或消耗正文回调预算。
                    sender.send_data(data).await.map_err(|_| Interrupted)?;
                    continue;
                };
                while !data.is_empty() {
                    index = index.checked_add(1).ok_or(Interrupted)?;
                    let input = data.split_to(data.len().min(chunk));
                    let result = call
                        .execute_frame(
                            phase,
                            input,
                            FrameView {
                                index,
                                end_of_stream: false,
                            },
                        )
                        .await
                        .map_err(|_| Interrupted)?;
                    if !result.is_empty() {
                        sender.send_data(result).await.map_err(|_| Interrupted)?;
                    }
                }
            }
            Err(frame) => {
                let mut fields = frame.into_trailers().map_err(|_| Interrupted)?;
                if trailers.is_some()
                    || fields.len() > 128
                    || fields
                        .iter()
                        .map(|(name, value)| name.as_str().len() + value.len())
                        .sum::<usize>()
                        > 8192
                {
                    return Err(Interrupted);
                }
                if settings.writes {
                    clear_entity_metadata(&mut fields);
                }
                trailers = Some(fields);
            }
        }
    }
    if settings.chunk.is_some() {
        index = index.checked_add(1).ok_or(Interrupted)?;
        let end = call
            .execute_frame(
                phase,
                Bytes::new(),
                FrameView {
                    index,
                    end_of_stream: true,
                },
            )
            .await
            .map_err(|_| Interrupted)?;
        if !end.is_empty() {
            sender.send_data(end).await.map_err(|_| Interrupted)?;
        }
    }
    if let Some(mut trailers) = trailers {
        // 正文的结束输出先入队，尾部动作失败时只能中止该流，不能向已提交的对端改发状态。
        call.execute_trailers(settings.trailers, &mut trailers)
            .await
            .map_err(|_| Interrupted)?;
        sender
            .send_trailers(trailers)
            .await
            .map_err(|_| Interrupted)?;
    }
    Ok(())
}

/// 业务作用: 依照 gRPC 五字节前缀重组完整消息，在交付前逐条执行获准的方向策略。
///
/// 参数说明:
/// - `call`：本次 RPC 的执行上下文和许可。
/// - `phase`：消息的真实网络方向。
/// - `limit`：所有参与者扣除投影开销后能够共同接收的最大消息长度。
/// - `source`：上游或下游原始 HTTP/2 帧流。
/// - `sender`：只允许单帧积压的交付通道。
///
/// 返回: 完整消息重新分帧后按序交付。压缩、截断、超限及策略失败只中断当前流。
async fn rpc_messages(
    call: &mut Call,
    phase: &str,
    limit: usize,
    mut source: BoxBody,
    sender: &mut channel::Sender<Bytes, BoxError>,
) -> Result<(), Interrupted> {
    use bytes::{Buf, BufMut, BytesMut};
    let mut index = 0u32;
    let mut pending = BytesMut::new();
    let mut length = None;
    let mut trailers = None;
    while let Some(frame) = source.frame().await {
        if trailers.is_some() {
            return Err(Interrupted);
        }
        let mut data = match frame.map_err(|_| Interrupted)?.into_data() {
            Ok(data) => data,
            Err(frame) => {
                // 尾部不能使未结束的消息提前成功，也不能再被普通尾部入口改写协议状态。
                if !pending.is_empty() || length.is_some() {
                    return Err(Interrupted);
                }
                trailers = Some(frame.into_trailers().map_err(|_| Interrupted)?);
                continue;
            }
        };
        while !data.is_empty() {
            if length.is_none() {
                let prefix = data.split_to(data.len().min(5 - pending.len()));
                pending.extend_from_slice(&prefix);
                if pending.len() < 5 {
                    continue;
                }
                let compressed = pending.get_u8();
                let size = pending.get_u32() as usize;
                // 长度来自对端。先核对方向预算再接纳正文，未知压缩格式不能伪装成明文。
                if compressed != 0 || size > limit {
                    return Err(Interrupted);
                }
                length = Some(size);
            }
            let size = length.ok_or(Interrupted)?;
            let payload = data.split_to(data.len().min(size - pending.len()));
            pending.extend_from_slice(&payload);
            if pending.len() != size {
                continue;
            }
            length = None;
            index = index.checked_add(1).ok_or(Interrupted)?;
            let output = call
                .execute_frame(
                    phase,
                    pending.split().freeze(),
                    FrameView {
                        index,
                        end_of_stream: false,
                    },
                )
                .await
                .map_err(|_| Interrupted)?;
            let size = u32::try_from(output.len()).map_err(|_| Interrupted)?;
            let mut frame = BytesMut::with_capacity(output.len() + 5);
            frame.put_u8(0);
            frame.put_u32(size);
            frame.extend_from_slice(&output);
            sender
                .send_data(frame.freeze())
                .await
                .map_err(|_| Interrupted)?;
        }
    }
    if !pending.is_empty() || length.is_some() {
        return Err(Interrupted);
    }
    if let Some(fields) = trailers {
        sender
            .send_trailers(fields)
            .await
            .map_err(|_| Interrupted)?;
    }
    Ok(())
}
