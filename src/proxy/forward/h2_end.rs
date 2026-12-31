//! H2 上游的最后一个数据帧和 END_STREAM 可能分开发送。HTTP/1 定长响应写满后不再
//! 轮询正文，此时丢弃未排空的 H2 流会触发 CANCEL，影响同一连接的后续复用。

use super::{Body, BoxError, Bytes, Context, Frame, Pin, Poll, SizeHint, UpstreamResponseBody};

/// 只在 H2 转 HTTP/1 非空定长响应时使用。末帧与结束标志一起到达时直接透传。
pub(super) struct FixedLength {
    inner: UpstreamResponseBody,
    pending: Option<Frame<Bytes>>,
}

impl FixedLength {
    /// 业务作用：在原超时、取消和计数包装内确认完整的 H2 流。
    ///
    /// 参数说明：
    /// - `inner`：保留分片活动占位和轮换责任的原始响应正文。
    ///
    /// 返回：不预读数据、不增加独立任务的流式正文。
    pub(super) fn new(inner: UpstreamResponseBody) -> Self {
        Self {
            inner,
            pending: None,
        }
    }
}

impl Body for FixedLength {
    type Data = Bytes;
    type Error = BoxError;

    /// 业务作用：只在声明的字节数耗尽而 H2 尚未结束时暂存最后一个数据帧。
    ///
    /// 参数说明：
    /// - `cx`：使用原响应消费者的唤醒和背压，不独立读取后续帧。
    ///
    /// 返回：按原顺序交付数据和尾部字段。若协议复位，不能把截断的响应交付为完整正文。
    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        if self.pending.as_ref().is_some_and(Frame::is_trailers) {
            return Poll::Ready(self.pending.take().map(Ok));
        }
        loop {
            let frame = match std::task::ready!(Pin::new(&mut self.inner).poll_frame(cx)) {
                Some(Ok(frame)) => frame,
                Some(Err(error)) => {
                    self.pending = None;
                    return Poll::Ready(Some(Err(error)));
                }
                None => return Poll::Ready(self.pending.take().map(Ok)),
            };
            if self.pending.is_some() {
                if frame.is_trailers() {
                    return Poll::Ready(self.pending.replace(frame).map(Ok));
                }
                if frame.data_ref().is_some_and(|data| !data.is_empty()) {
                    self.pending = None;
                    return Poll::Ready(Some(Err("upstream exceeded content length".into())));
                }
                if self.inner.is_end_stream() {
                    return Poll::Ready(self.pending.take().map(Ok));
                }
                continue;
            }
            if !self.inner.is_end_stream()
                && self.inner.size_hint().exact() == Some(0)
                && frame.data_ref().is_some_and(|data| !data.is_empty())
            {
                self.pending = Some(frame);
                continue;
            }
            return Poll::Ready(Some(Ok(frame)));
        }
    }

    /// 业务作用：等待交付的数据和尾部字段不能被上游的结束状态跳过。
    fn is_end_stream(&self) -> bool {
        self.pending.is_none() && self.inner.is_end_stream()
    }

    /// 业务作用：暂存的字节仍属于尚未交付的实体，尾部字段不计入长度。
    fn size_hint(&self) -> SizeHint {
        match &self.pending {
            Some(frame) => {
                SizeHint::with_exact(frame.data_ref().map_or(0, |data| data.len() as u64))
            }
            None => self.inner.size_hint(),
        }
    }
}
