//! 连接池按请求数轮换时，协调最后一个响应与旧连接驱动归还的物理名额。
use super::{
    Arc, Body, BoxError, Bytes, Context, Duration, Frame, Future, Ordering,
    PhysicalConnectionBudget, Pin, Poll, Response, SizeHint, StatusCode, UpstreamResponseBody,
};
use tokio::sync::watch;

/// 连接关闭的协作期限只覆盖末帧交付，不给满载下的新请求增加排队时间。
const RELEASE_GRACE: Duration = Duration::from_millis(20);

/// 只在分配完当前池的最后一次请求时登记，普通发送和不限次数的连接不订阅。
#[derive(Clone)]
pub(super) struct Retirement {
    budget: Arc<PhysicalConnectionBudget>,
    released: watch::Receiver<()>,
}

impl Retirement {
    /// 业务作用：在撤下连接池前订阅物理名额归还，覆盖驱动先于响应结束的情况。
    ///
    /// 参数说明：
    /// - `budget`：跨连接池共用的同一上游身份的物理名额。
    ///
    /// 返回：有限额时取得本次轮换的观察句柄，无物理上限时不需要协调。
    pub(super) fn observe(budget: &Arc<PhysicalConnectionBudget>) -> Option<Box<Self>> {
        if budget.limit.load(Ordering::Acquire) == 0 {
            return None;
        }
        let released = budget
            .released
            .get_or_init(|| watch::channel(()).0)
            .subscribe();
        Some(Box::new(Self {
            budget: budget.clone(),
            released,
        }))
    }

    /// 业务作用：在下游看到本次响应结束前，给已排空的连接驱动一次归还名额的机会。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：名额已经归还、尚有空位或协作时限用尽时完成，不取得名额也不改变连接计数。
    pub(super) async fn settle(mut self: Box<Self>) {
        let limit = self.budget.limit.load(Ordering::Acquire);
        // 只处理临界满额。缩容后仍超额或已有其它连接归还时，不等待其它请求退出。
        if limit == 0
            || self.budget.active.load(Ordering::Acquire) != limit
            || self.released.has_changed().unwrap_or(true)
        {
            return;
        }
        // 调度权可能仍在连接驱动之外，响应末帧不能无限依赖其它流、上传或协议升级。
        // 到期即交付原响应。新拨号仍须独立通过物理上限检查，绝不预支即将归还的名额。
        let _ = tokio::time::timeout(RELEASE_GRACE, self.released.changed()).await;
    }

    /// 业务作用：让耗尽请求额度的池只在真实响应结束的位置协调连接关闭。
    ///
    /// 参数说明：
    /// - `response`：已经收到响应头的上游交换，正文可能为空、分帧或携带尾帧。
    ///
    /// 返回：保留原状态、头和正文的流式响应，升级后的连接由隧道继续持有。
    pub(super) fn wrap(
        self: Box<Self>,
        response: Response<UpstreamResponseBody>,
    ) -> Response<UpstreamResponseBody> {
        // 升级交给独立隧道，不能把握手成功当作物理连接即将关闭。
        if response.status() == StatusCode::SWITCHING_PROTOCOLS {
            return response;
        }
        if let UpstreamResponseBody::DirectH2(body) = response.body() {
            // 同一物理连接仍服务其它流或上传时，当前响应结束也不能让驱动退出。
            // 不让这些独立工作拖慢当前响应，后续拨号仍由真实的连接占位决定。
            if body
                .active
                .connection
                .as_ref()
                .is_some_and(|connection| connection.activity.usage.lock().active_parts > 1)
            {
                return response;
            }
        }
        response.map(|body| {
            UpstreamResponseBody::Retiring(Box::new(Tail::Streaming {
                body,
                retirement: self,
            }))
        })
    }
}

/// 仅在到达结束边界后暂存一个末帧。流式正文、背压与中途取消仍由原来的传输层处理。
pub(super) enum Tail {
    Streaming {
        body: UpstreamResponseBody,
        retirement: Box<Retirement>,
    },
    Closing {
        frame: Option<Frame<Bytes>>,
        settled: Pin<Box<dyn Future<Output = ()> + Send + Sync>>,
    },
    Done,
}

impl Tail {
    /// 业务作用：在上游首包计时结束后分离不会再被轮询的空响应。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：确定没有后续数据或尾帧时，先释放正文再交给调用方协调退出。其余响应保留原状态。
    pub(super) fn finish_empty(&mut self) -> Option<Box<Retirement>> {
        if matches!(self, Self::Streaming { body, .. } if body.is_end_stream()) {
            // 空响应可能从不被轮询，不能等到下游结束后才放开 H2 发送引用。
            let Self::Streaming {
                retirement,
                ..
            } = std::mem::replace(self, Self::Done)
            else {
                unreachable!()
            };
            return Some(retirement);
        }
        None
    }
}

impl Body for Tail {
    type Data = Bytes;
    type Error = BoxError;

    /// 业务作用：先归还最后一个响应对旧连接的引用，再交付终帧或结束信号。
    ///
    /// 参数说明：
    /// - `cx`：当前响应消费者的唤醒上下文。
    ///
    /// 返回：中间帧和错误直接透传，终帧在驱动归还名额或协作时限结束后只交付一次。
    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        loop {
            match &mut *self {
                Self::Streaming {
                    body,
                    ..
                } => {
                    let frame = match std::task::ready!(Pin::new(&mut *body).poll_frame(cx)) {
                        Some(Ok(frame)) if !frame.is_trailers() && !body.is_end_stream() => {
                            return Poll::Ready(Some(Ok(frame)));
                        }
                        Some(Ok(frame)) => Some(frame),
                        Some(Err(error)) => {
                            *self = Self::Done;
                            return Poll::Ready(Some(Err(error)));
                        }
                        None => None,
                    };
                    // 不能持有正文等待驱动。H2 响应本身持有发送端，顺序反转会妨碍连接排空。
                    let Self::Streaming {
                        body,
                        retirement,
                    } = std::mem::replace(&mut *self, Self::Done)
                    else {
                        unreachable!()
                    };
                    drop(body);
                    *self = Self::Closing {
                        frame,
                        settled: Box::pin(retirement.settle()),
                    };
                }
                Self::Closing {
                    frame,
                    settled,
                } => {
                    std::task::ready!(settled.as_mut().poll(cx));
                    let end = frame.take().map(Ok);
                    *self = Self::Done;
                    return Poll::Ready(end);
                }
                Self::Done => return Poll::Ready(None),
            }
        }
    }

    /// 业务作用：避免下游在暂存的最后一帧实际交付前提前结束流。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：全部响应已交付或已发生终止错误时返回真。
    fn is_end_stream(&self) -> bool {
        match self {
            Self::Streaming {
                body,
                ..
            } => body.is_end_stream(),
            Self::Closing {
                ..
            } => false,
            Self::Done => true,
        }
    }

    /// 业务作用：对下游准确报告尚未交付的正文长度，不将尾帧计入字节数。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：读取期间保留原长度约束，等待关闭期间仅计算暂存的数据帧。
    fn size_hint(&self) -> SizeHint {
        match self {
            Self::Streaming {
                body,
                ..
            } => body.size_hint(),
            Self::Closing {
                frame,
                ..
            } => SizeHint::with_exact(
                frame
                    .as_ref()
                    .and_then(Frame::data_ref)
                    .map_or(0, |bytes| bytes.len() as u64),
            ),
            Self::Done => SizeHint::with_exact(0),
        }
    }
}
