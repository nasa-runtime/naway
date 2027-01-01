//! HTTP 最终实体按方向窗口移交，未提交的余字节仍由网关持有。

use bytes::Bytes;
use http::{Response, StatusCode};
use http_body_util::BodyExt;
use hyper::body::{Body, Frame, SizeHint};
use std::{
    future::Future,
    pin::Pin,
    task::{Context, Poll},
};
use tokio::time::{Instant, Sleep};

use crate::{extensions::platform::DeliveryPermit, BoxBody, BoxError};

#[derive(Debug)]
struct Closed;

impl std::fmt::Display for Closed {
    /// 业务作用: 提供固定的交付关闭原因，不暴露许可或响应内容。
    ///
    /// 参数说明:
    /// - `out`：接收错误描述的格式化目标。
    ///
    /// 返回: 成功时写入固定诊断。
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.write_str("response delivery authorization unavailable")
    }
}

impl std::error::Error for Closed {}

/// 业务作用: 在任何业务实体发布之前准备第一个受管交付窗口。
///
/// 参数说明:
/// - `response`：已经完成业务变换的最终 HTTP 响应。
/// - `permit`：原请求的连续交付许可。
///
/// 返回: 无实体时保持原响应，首轮无解或可证明总长度超界时返回本地拒绝。
pub(super) fn wrap(response: Response<BoxBody>, permit: DeliveryPermit) -> Response<BoxBody> {
    if response.body().is_end_stream() {
        return response;
    }
    let hint = response.body().size_hint();
    if hint.lower() > permit.max_bytes() || response.status() == StatusCode::SWITCHING_PROTOCOLS {
        return crate::text_status(502, "response exceeds delivery budget");
    }
    let planned = hint.upper().and_then(|bytes| usize::try_from(bytes).ok());
    let Some(window) = permit.window(0, planned.unwrap_or(usize::MAX).max(1)) else {
        // 在第一个可交付帧前关闭失败，避免发布成功头后才发现没有资格。
        return crate::text_status(503, "response delivery unavailable");
    };
    response.map(|inner| {
        GrantBody {
            inner: Some(inner),
            permit,
            pending: Bytes::new(),
            delivered: 0,
            remaining: window.bytes,
            deadline: Box::pin(tokio::time::sleep(window.timeout)),
        }
        .boxed()
    })
}

struct GrantBody {
    inner: Option<BoxBody>,
    permit: DeliveryPermit,
    pending: Bytes,
    delivered: u64,
    remaining: usize,
    deadline: Pin<Box<Sleep>>,
}

impl GrantBody {
    /// 业务作用: 失去窗口或授权后立即释放输入，禁止传输重试未移交实体。
    ///
    /// 参数说明: 无。
    ///
    /// 返回: 单次固定错误帧；后续读取确认响应结束。
    fn reject(&mut self) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        self.inner.take();
        self.pending = Bytes::new();
        Poll::Ready(Some(Err(Box::new(Closed))))
    }
}

impl Body for GrantBody {
    type Data = Bytes;
    type Error = BoxError;

    /// 业务作用: 根据当前窗口切分帧，在同步复验成功后才计入移交字节。
    ///
    /// 参数说明:
    /// - `cx`：协议消费者的异步轮询上下文。
    ///
    /// 返回: 已获批准的原始字节、尾部、背压或终态错误；保留原始帧的顺序。
    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        let this = self.as_mut().get_mut();
        if this.inner.is_none() && this.pending.is_empty() {
            return Poll::Ready(None);
        }
        if !this.permit.valid() || this.deadline.as_mut().poll(cx).is_ready() {
            // 正文背压或源站迟到都不延长已取得的窗口，旧窗口的剩余字节不得继续移交。
            return this.reject();
        }
        if this.pending.is_empty() {
            let Some(inner) = this.inner.as_mut() else {
                return Poll::Ready(None);
            };
            match Pin::new(inner).poll_frame(cx) {
                Poll::Ready(Some(Ok(frame))) => match frame.into_data() {
                    Ok(bytes) if !bytes.is_empty() => this.pending = bytes,
                    Ok(bytes) => return Poll::Ready(Some(Ok(Frame::data(bytes)))),
                    Err(frame) => {
                        return if let Some(frame) = this.permit.commit(|| frame) {
                            Poll::Ready(Some(Ok(frame)))
                        } else {
                            this.reject()
                        };
                    }
                },
                Poll::Ready(None) => {
                    this.inner.take();
                    return Poll::Ready(None);
                }
                Poll::Ready(Some(Err(error))) => {
                    this.inner.take();
                    return Poll::Ready(Some(Err(error)));
                }
                Poll::Pending => return Poll::Pending,
            }
        }
        if this.remaining == 0 {
            let Some(window) = this.permit.window(this.delivered, this.pending.len()) else {
                return this.reject();
            };
            this.remaining = window.bytes;
            this.deadline
                .as_mut()
                .reset(Instant::now() + window.timeout);
        }
        let length = this.remaining.min(this.pending.len());
        let delivered = this.delivered + length as u64;
        if let Some(frame) = this.permit.commit(|| this.pending.split_to(length)) {
            this.remaining -= length;
            this.delivered = delivered;
            if this.remaining == 0 {
                // 上一段耗尽后，等待下一帧也占用有限交付时间，不能让上游无限期挂起此方向。
                this.deadline
                    .as_mut()
                    .reset(Instant::now() + this.permit.window_timeout());
            }
            Poll::Ready(Some(Ok(Frame::data(frame))))
        } else {
            this.reject()
        }
    }

    /// 业务作用: 保留分段后尚未移交的原始字节，不让协议提前结束。
    ///
    /// 参数说明: 无。
    ///
    /// 返回: 缓存的待交付字节为空且原实体结束时为真。
    fn is_end_stream(&self) -> bool {
        self.pending.is_empty() && self.inner.as_ref().is_none_or(Body::is_end_stream)
    }

    /// 业务作用: 在已切分的响应中维持原实体 framing 所需的准确长度提示。
    ///
    /// 参数说明: 无。
    ///
    /// 返回: 待发片段与原实体余量的联合长度界限。
    fn size_hint(&self) -> SizeHint {
        let pending = self.pending.len() as u64;
        let original = self
            .inner
            .as_ref()
            .map_or_else(|| SizeHint::with_exact(0), Body::size_hint);
        let mut hint = SizeHint::new();
        hint.set_lower(original.lower().saturating_add(pending));
        if let Some(upper) = original
            .upper()
            .and_then(|value| value.checked_add(pending))
        {
            hint.set_upper(upper);
        }
        hint
    }
}
