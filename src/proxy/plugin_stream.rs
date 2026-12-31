//! 普通 HTTP 的流式正文入口沿单槽通道交付，通过取消信号回收正在等待的工作。

use super::plugin_body::Rejected;
use crate::extensions::platform::{Call, FrameView, StreamEntity};
use crate::io::resp::{BoxBody, BoxError};
use bytes::Bytes;
use http::HeaderMap;
use http_body_util::{channel, BodyExt};
use hyper::body::{Body, Frame, SizeHint};
use std::{
    fmt,
    pin::Pin,
    task::{Context, Poll},
};
use tokio::sync::{Semaphore, SemaphorePermit};
use tokio_util::sync::{CancellationToken, DropGuard};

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
    let capacity = STREAMS.try_acquire().map_err(|_| Rejected::Unavailable)?;
    if settings.writes {
        // 头部提交后不能再更换固定长度或旧实体校验值，流式输出由宿主重新分帧。
        super::scripts::clear_entity_metadata(headers);
    }
    let cancel = CancellationToken::new();
    let producer = cancel.clone();
    let (mut sender, source) = channel::Channel::new(1);
    tokio::spawn(async move {
        let revoked = call.clone();
        let result = tokio::select! {
            biased;
            _ = producer.cancelled() => return,
            _ = revoked.entity_revoked(phase) => Err(Interrupted),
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
    let mut index = 0u32;
    let mut trailers = None;
    while let Some(frame) = source.frame().await {
        let frame = frame.map_err(|_| Interrupted)?;
        match frame.into_data() {
            Ok(mut data) => {
                if trailers.is_some() {
                    return Err(Interrupted);
                }
                while !data.is_empty() {
                    index = index.checked_add(1).ok_or(Interrupted)?;
                    let input = data.split_to(data.len().min(settings.chunk));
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
                    super::scripts::clear_entity_metadata(&mut fields);
                }
                trailers = Some(fields);
            }
        }
    }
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
    if let Some(trailers) = trailers {
        sender
            .send_trailers(trailers)
            .await
            .map_err(|_| Interrupted)?;
    }
    Ok(())
}
