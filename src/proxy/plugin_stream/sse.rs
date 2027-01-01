//! SSE 只交付完整事件。类型与多行数据单独投影，过滤时连同本事件的续传字段一起丢弃。

use super::{Call, Interrupted, Rejected, STREAMS};
use crate::extensions::platform::SseProgress;
use crate::io::resp::{BoxBody, BoxError};
use bytes::Bytes;
use http::Response;
use http_body_util::BodyExt;
use hyper::body::{Body, Frame};
use naway_plugin::headers::StreamReason;
use std::{
    pin::Pin,
    task::{Context, Poll},
};
use tokio::sync::{mpsc, SemaphorePermit};

enum Output {
    Data(Frame<Bytes>, Option<u32>),
    Filtered,
    Failed(StreamReason),
    End,
}

struct EventBody {
    progress: SseProgress,
    call: Call,
    receiver: mpsc::Receiver<Output>,
    done: bool,
    _capacity: SemaphorePermit<'static>,
}

impl Body for EventBody {
    type Data = Bytes;
    type Error = BoxError;

    /// 业务作用: 交付前最后复核会话权限，在本层确认业务事件和过滤结果，心跳不计入位置。
    ///
    /// 参数说明:
    /// - `cx`：由下游驱动的唤醒上下文。
    ///
    /// 返回: 一个可发送帧、明确的结束或流错误，未被消费的队列内容不记作已交付。
    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        while !self.done {
            let output = match self.receiver.poll_recv(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(value) => value.unwrap_or(Output::Failed(StreamReason::BodyError)),
            };
            // 入口撤权优先于已排队的帧，不能把先前生成的结果跨越撤权边界交付。
            let output = if self.call.stream_authorized() {
                output
            } else {
                Output::Failed(StreamReason::Revoked)
            };
            match output {
                Output::Data(frame, index) => {
                    if index.is_some() {
                        self.progress.record(index);
                    }
                    self.done = frame.is_trailers();
                    return Poll::Ready(Some(Ok(frame)));
                }
                Output::Filtered => self.progress.record(None),
                Output::End => self.done = true,
                Output::Failed(reason) => {
                    self.done = true;
                    self.receiver.close();
                    self.progress.stop(reason);
                    // 内外两个空闲期限都按宿主的正常轮转收尾，绝对期限与传输故障仍然截断。
                    if matches!(reason, StreamReason::Idle) {
                        return Poll::Ready(None);
                    }
                    return Poll::Ready(Some(Err(Box::new(Interrupted))));
                }
            }
        }
        Poll::Ready(None)
    }

    /// 业务作用: 向 HTTP 编码层报告真实收尾状态，过滤全部事件仍须等待流结束。
    /// 参数说明: 无。
    /// 返回: 消费了终态、尾部或失败后才为真。
    fn is_end_stream(&self) -> bool {
        self.done
    }
}

/// 业务作用: 将受保护的 SSE 响应移交单槽队列，保证消费取消与空闲撤权能终止源端读取。
///
/// 参数说明:
/// - `call`：已锁定事件策略的同代请求上下文。
/// - `limit`：最严格的单次输入预算。
/// - `response`：已核对媒体类型与内容编码的上游响应。
///
/// 返回: 持有事件位置和终态的流式响应，容量不足时在提交前拒绝。
pub(in crate::proxy) fn attach(
    call: Call,
    limit: usize,
    response: Response<BoxBody>,
) -> Result<Response<BoxBody>, Rejected> {
    let capacity = STREAMS.try_acquire().map_err(|_| Rejected::Unavailable)?;
    let (mut head, source) = response.into_parts();
    // 事件过滤与换行规范化会改变表示，不能复用旧长度和实体校验。
    super::super::scripts::clear_entity_metadata(&mut head.headers);
    let progress = SseProgress::default();
    head.extensions.insert(progress.clone());
    let (sender, receiver) = mpsc::channel(1);
    let mut execution = call.clone();
    tokio::spawn(async move {
        let watch = execution.clone();
        let result = tokio::select! {
            biased;
            _ = sender.closed() => return,
            _ = watch.entity_revoked("sse_event", None) => Err(StreamReason::Revoked),
            result = parse(&mut execution, limit.min(65536), source, &sender) => result,
        };
        let terminal = match result {
            Ok(()) => Output::End,
            Err(reason) => Output::Failed(reason),
        };
        let _ = sender.send(terminal).await;
    });
    Ok(Response::from_parts(
        head,
        EventBody {
            progress,
            call,
            receiver,
            done: false,
            _capacity: capacity,
        }
        .boxed(),
    ))
}

#[derive(Default)]
struct Record {
    bytes: Vec<u8>,
    line: usize,
    index: u32,
    first_line: bool,
    after_cr: bool,
}

impl Record {
    /// 业务作用: 将字节按 SSE 的 CR、LF 和 CRLF 分行，立即识别独立 CR，不必等待下一次读取。
    ///
    /// 参数说明:
    /// - `byte`：上游当前数据字节。
    /// - `limit`：包括注释、标识和业务字段的单条记录上限。
    ///
    /// 返回: 空行或可独立交付的心跳到达时返回真，超过上限即终止。
    fn push(&mut self, byte: u8, limit: usize) -> Result<bool, StreamReason> {
        if std::mem::take(&mut self.after_cr) && byte == b'\n' {
            return Ok(false);
        }
        // 单个字段或连续注释也不能借跨片传输扩大保留量。
        if self.bytes.len() >= limit {
            return Err(StreamReason::ParseError);
        }
        self.after_cr = byte == b'\r';
        if !matches!(byte, b'\r' | b'\n') {
            self.bytes.push(byte);
            return Ok(false);
        }
        if std::mem::take(&mut self.first_line) && self.bytes.starts_with(b"\xef\xbb\xbf") {
            self.bytes.drain(..3);
        }
        let complete =
            self.bytes.len() == self.line || self.line == 0 && self.bytes.first() == Some(&b':');
        self.bytes.push(b'\n');
        self.line = self.bytes.len();
        Ok(complete)
    }

    /// 业务作用: 将完整记录中的 data 按协议拼接，只调用一次业务策略，独立控制记录原样保留字段。
    ///
    /// 参数说明:
    /// - `call`：事件策略的固定授权和执行上下文。
    ///
    /// 返回: 通过时交付整条记录，拒绝时过滤整个记录。输入和执行故障都不能回退到透传。
    async fn dispatch(&mut self, call: &mut Call) -> Result<Output, StreamReason> {
        self.line = 0;
        let bytes = Bytes::from(std::mem::take(&mut self.bytes));
        let raw = std::str::from_utf8(&bytes).map_err(|_| StreamReason::ParseError)?;
        let mut event = "";
        let mut data = String::new();
        for line in raw.split_terminator('\n') {
            let (field, value) = line.split_once(':').unwrap_or((line, ""));
            let value = value.strip_prefix(' ').unwrap_or(value);
            match field {
                "event" => event = value,
                "data" => {
                    data.push_str(value);
                    data.push('\n');
                }
                _ => {}
            }
        }
        if data.pop().is_none() {
            return Ok(Output::Data(Frame::data(bytes), None));
        }
        self.index = self.index.checked_add(1).ok_or(StreamReason::ParseError)?;
        let event = if event.is_empty() {
            "message"
        } else {
            event
        };
        if event.len() > 128 {
            return Err(StreamReason::ParseError);
        }
        let allowed = call
            .sse_event(event.to_owned(), Bytes::from(data), self.index)
            .await
            .map_err(|_| StreamReason::PolicyError)?;
        if !allowed {
            // 保留原可续传位置，不能单独下发被过滤事件的 id 或 retry。
            return Ok(Output::Filtered);
        }
        Ok(Output::Data(Frame::data(bytes), Some(self.index)))
    }
}

/// 业务作用: 顺序消费 HTTP 数据帧并重组事件。未完成的记录不能因 EOF 或尾部到达而被提升为完整事件。
///
/// 参数说明:
/// - `call`：被此生产任务独占的事件处理上下文。
/// - `limit`：单条记录的最大占用字节。
/// - `source`：原响应的唯一读取端。
/// - `sender`：下游逐帧消费的有界通道。
///
/// 返回: 干净 EOF 或尾部交付后成功，截断、解析错误、执行失败或取消时返回明确原因。
async fn parse(
    call: &mut Call,
    limit: usize,
    mut source: BoxBody,
    sender: &mpsc::Sender<Output>,
) -> Result<(), StreamReason> {
    let mut record = Record {
        first_line: true,
        ..Record::default()
    };
    while let Some(frame) = source.frame().await {
        let frame = frame.map_err(|error| {
            if error
                .downcast_ref::<std::io::Error>()
                .and_then(std::io::Error::get_ref)
                .is_some_and(|inner| inner.is::<super::super::forward::StreamIdle>())
            {
                StreamReason::Idle
            } else {
                StreamReason::BodyError
            }
        })?;
        if let Some(data) = frame.data_ref() {
            for &byte in data {
                if record.push(byte, limit)? {
                    let output = record.dispatch(call).await?;
                    sender
                        .send(output)
                        .await
                        .map_err(|_| StreamReason::Cancelled)?;
                }
            }
        } else if frame.is_trailers() {
            if !record.bytes.is_empty() {
                return Err(StreamReason::ParseError);
            }
            sender
                .send(Output::Data(frame, None))
                .await
                .map_err(|_| StreamReason::Cancelled)?;
            break;
        }
    }
    if !record.bytes.is_empty() {
        return Err(StreamReason::ParseError);
    }
    Ok(())
}
