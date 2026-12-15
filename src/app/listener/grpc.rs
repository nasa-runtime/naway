//! 将同一原生 gRPC 响应内相邻的小段正文交给 HTTP/2 编码器。

use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::{buf::Chain, Buf, Bytes};
use gateway::{BoxBody, BoxError};
use http::{header, Response, Version};
use hyper::body::{Body, Frame, SizeHint};

// 即使下一帧很大，每次也至多在一帧之外多持有 127 字节。较大的前缀直接交给写侧推进。
const SMALL_PREFIX_LIMIT: usize = 128;

type Outgoing = Chain<Bytes, Bytes>;

/// 原生 gRPC 按消息长度定界，允许相邻 DATA 共用一次发送。其他响应保留原有帧界。
pub(super) struct DownstreamBody {
    inner: BoxBody,
    pair: bool,
    done: bool,
    // 空 DATA、尾部元数据和错误必须排在已经读到的正文之后，不能因内层结束而丢失。
    next: Option<Result<Frame<Bytes>, BoxError>>,
}

impl DownstreamBody {
    /// 业务作用：仅在 HTTP/2 下游接收原生 gRPC 响应时允许拼接相邻 DATA。
    ///
    /// 参数说明：
    /// - `response`：经过路由与响应策略处理的最终响应，保留状态、元数据和扩展。
    /// - `downstream_h2`：下游请求是否使用 HTTP/2，避免根据上游协议推断客户端能力。
    ///
    /// 返回：保留原响应头与正文所有权，首次轮询前不向上游取帧。
    pub(super) fn wrap(response: Response<BoxBody>, downstream_h2: bool) -> Response<Self> {
        let pair = downstream_h2
            && response.version() == Version::HTTP_2
            && response
                .headers()
                .get(header::CONTENT_TYPE)
                .and_then(|value| value.to_str().ok())
                .and_then(|value| value.split(';').next())
                .is_some_and(|value| {
                    let media = value.trim();
                    media == "application/grpc" || media.starts_with("application/grpc+")
                });
        response.map(|inner| Self {
            inner,
            pair,
            done: false,
            next: None,
        })
    }

    /// 业务作用：让小段正文与紧邻的就绪数据共享一次流控申请，保留两个原始缓冲区。
    ///
    /// 参数说明：
    /// - `first`：已取得且必须立即交给写侧的 DATA。
    /// - `cx`：当前下游流的轮询上下文，用于检查下一帧能否立即取得。
    ///
    /// 返回：原数据与至多一个后继 DATA 的有序视图。若后继是其他帧或错误，原样留给下次轮询。
    fn ready_pair(&mut self, first: Bytes, cx: &mut Context<'_>) -> Outgoing {
        if !self.pair
            || first.is_empty()
            || first.len() >= SMALL_PREFIX_LIMIT
            || self.inner.is_end_stream()
        {
            return first.chain(Bytes::new());
        }
        // 只能再观察一次。等待后续消息会推迟首帧，双向流的对端还可能正在等待这段数据。
        match Pin::new(&mut self.inner).poll_frame(cx) {
            Poll::Pending => {}
            Poll::Ready(None) => {
                self.done = true;
            }
            Poll::Ready(Some(Ok(frame)))
                if frame.data_ref().is_some_and(|data| !data.is_empty()) =>
            {
                return first.chain(frame.into_data().expect("non-empty DATA"));
            }
            Poll::Ready(Some(other)) => {
                self.next = Some(other);
            }
        }
        first.chain(Bytes::new())
    }
}

impl Body for DownstreamBody {
    type Data = Outgoing;
    type Error = BoxError;

    /// 业务作用：按上游顺序交付下游帧，让下游流控决定何时继续读取响应。
    ///
    /// 参数说明：
    /// - `cx`：下游写任务的唤醒上下文。
    ///
    /// 返回：发送就绪正文或原始尾帧，透传读取错误，没有就绪帧时等待上游唤醒，结束后停止轮询。
    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        if self.done {
            return Poll::Ready(None);
        }
        let next = match self.next.take() {
            Some(next) => Some(next),
            None => std::task::ready!(Pin::new(&mut self.inner).poll_frame(cx)),
        };
        match next {
            Some(Ok(frame)) => {
                Poll::Ready(Some(Ok(frame.map_data(|first| self.ready_pair(first, cx)))))
            }
            Some(Err(error)) => {
                self.done = true;
                Poll::Ready(Some(Err(error)))
            }
            None => {
                self.done = true;
                Poll::Ready(None)
            }
        }
    }

    /// 业务作用：在最后一帧仍待发时阻止编码器提前设置 END_STREAM。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：读到终态，或没有待发项且内层已结束时才允许关闭下游流。
    fn is_end_stream(&self) -> bool {
        self.done || (self.next.is_none() && self.inner.is_end_stream())
    }

    /// 业务作用：保留原有实体长度提示，避免改变编码器选用的传输方式。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：结束后长度为零，其他情况下沿用内层提示，暂存项没有待发的实体字节。
    fn size_hint(&self) -> SizeHint {
        if self.done {
            SizeHint::with_exact(0)
        } else {
            self.inner.size_hint()
        }
    }
}
