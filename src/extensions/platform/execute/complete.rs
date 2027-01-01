//! 普通 HTTP 请求的终态只在正文结束、取消、错误或连接移交时登记一次。

use super::super::{diagnostics, supervision::Fault, Plan};
use super::{InputFacts, Lease};
use crate::io::resp::{BoxBody, BoxError};
use bytes::Bytes;
use http::{HeaderMap, Method, Response, StatusCode};
use http_body_util::BodyExt;
use hyper::body::{Body, Frame, SizeHint};
use naway_plugin::headers::{SseView, StreamReason, TerminalOutcome, TerminalView};
use std::pin::Pin;
use std::sync::{atomic::Ordering, Arc};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::sync::Semaphore;

static PENDING: Semaphore = Semaphore::const_new(64);

#[derive(Default, Clone)]
pub(crate) struct SseProgress(Arc<parking_lot::Mutex<Events>>);

#[derive(Default)]
struct Events {
    sent: u32,
    filtered: u32,
    last_index: u32,
    reason: Option<StreamReason>,
}

impl SseProgress {
    /// 业务作用: 仅在下游正文取到业务帧时确认交付位置，过滤记录不推动可续传位置。
    ///
    /// 参数说明:
    /// - `index`：成功交付的事件序号，过滤时为空。
    ///
    /// 返回: 更新本流的已交付或过滤数量，序号来自经过溢出检查的同一事件流。
    #[cfg(feature = "lua-scripts")]
    pub(crate) fn record(&self, index: Option<u32>) {
        let mut events = self.0.lock();
        if let Some(index) = index {
            events.sent += 1;
            events.last_index = index;
        } else {
            events.filtered += 1;
        }
    }

    /// 业务作用: 将解析器或连接管理确认的停止原因保留到请求终态。
    ///
    /// 参数说明:
    /// - `reason`：已经在下游边界生效的事件流终态。
    ///
    /// 返回: 只接受首个原因，后续正文释放不能覆盖已确认的停止事件。
    pub(crate) fn stop(&self, reason: StreamReason) {
        self.0.lock().reason.get_or_insert(reason);
    }

    /// 业务作用: 将已交付的位置和确切终态冻结为不包含业务内容的观察视图。
    ///
    /// 参数说明:
    /// - `outcome`：没有更具体的协议原因时使用的 HTTP 正文终态。
    ///
    /// 返回: 可交给本次流观察入口的有限摘要。
    fn snapshot(&self, outcome: TerminalOutcome) -> SseView {
        let events = self.0.lock();
        SseView::End {
            reason: events.reason.unwrap_or(match outcome {
                TerminalOutcome::BodyError => StreamReason::BodyError,
                TerminalOutcome::Completed => StreamReason::Eof,
                TerminalOutcome::Handoff | TerminalOutcome::Cancelled => StreamReason::Cancelled,
            }),
            sent: events.sent,
            filtered: events.filtered,
            last_index: events.last_index,
        }
    }
}

pub(crate) struct CompleteScope {
    pending: Option<Box<Pending>>,
    sse: Option<SseProgress>,
    rpc: bool,
    grpc_status: Option<u8>,
}

struct Pending {
    lease: Lease,
    request: String,
    generation: u64,
    method: Method,
}

impl CompleteScope {
    /// 业务作用: 在一条具体路由命中后冻结可观察终态的入口，旧请求结束时不借用新代权限。
    ///
    /// 参数说明:
    /// - `plan`：本次请求命中的编译计划。
    /// - `method`：宿主确认的请求方法。
    /// - `request`：宿主为本请求分配的关联号。
    /// - `generation`：此路由所属配置代。
    ///
    /// 返回: 只持有终态观察入口的权限，未绑定或无法取得观察资格时不占用流处理资源。
    pub(crate) fn start(
        plan: &Arc<Plan>,
        method: &Method,
        request: &str,
        generation: u64,
    ) -> Option<Self> {
        if !plan.complete
            && !plan
                .steps
                .iter()
                .any(|step| step.binding.contract.grpc_end || step.binding.contract.stream_end)
        {
            return None;
        }
        let lease = plan.generation.acquire_complete(plan, method).ok()?;
        if lease.slots.iter().all(Option::is_none) {
            return None;
        }
        Some(Self {
            sse: None,
            rpc: false,
            grpc_status: None,
            pending: Some(Box::new(Pending {
                lease,
                request: request.to_owned(),
                generation,
                method: method.clone(),
            })),
        })
    }

    /// 业务作用: 确认本次已通过 RPC 入口检查，后续失败或取消均属于该次 RPC。
    /// 参数说明: 无。
    /// 返回: 普通 HTTP 短路和 RPC 启动前的拒绝不会获得消息终态。
    #[cfg(feature = "lua-scripts")]
    pub(crate) fn start_rpc(&mut self) {
        self.rpc = true;
    }

    /// 业务作用: 从协议终态提取唯一且合法的 grpc-status，缺失或歧义时保留未知状态。
    ///
    /// 参数说明:
    /// - `fields`：仅头部终态的首部或实际收到的最终尾部。
    ///
    /// 返回: 记录合法枚举，不从 HTTP 状态或错误描述推断 RPC 成功。
    fn observe_status(&mut self, fields: &HeaderMap) {
        let mut values = fields.get_all("grpc-status").iter();
        self.grpc_status = values.next().and_then(|value| {
            let text = value.to_str().ok()?;
            let code = text.parse::<u8>().ok()?;
            (code <= 16 && text == code.to_string() && values.next().is_none()).then_some(code)
        });
    }

    /// 业务作用: 在最终响应上留存观察者，长正文结束前不提前登记终态。
    ///
    /// 参数说明:
    /// - `response`：准备交给协议层的最终响应。
    ///
    /// 返回: 含原始正文和背压的响应，空响应与升级交接在当前边界注册终态。
    pub(crate) fn response(mut self, response: Response<BoxBody>) -> Response<BoxBody> {
        // 只有已接入解析器且真正交付的响应才能产生事件流终态，普通错误不冒充空流。
        self.sse = response.extensions().get::<SseProgress>().cloned();
        if self.rpc && response.body().is_end_stream() {
            self.observe_status(response.headers());
        }
        let status = response.status().as_u16();
        let method = self.pending.as_ref().map(|pending| &pending.method);
        if response.status() == StatusCode::SWITCHING_PROTOCOLS
            || method == Some(&Method::CONNECT) && response.status().is_success()
        {
            self.finish(TerminalOutcome::Handoff, Some(status));
            return response;
        }
        if method == Some(&Method::HEAD)
            || matches!(
                response.status(),
                StatusCode::NO_CONTENT | StatusCode::NOT_MODIFIED
            )
            || response.body().is_end_stream()
        {
            self.finish(TerminalOutcome::Completed, Some(status));
            return response;
        }
        response.map(|body| {
            CompleteBody {
                inner: Some(body),
                scope: self,
                status,
            }
            .boxed()
        })
    }

    /// 业务作用: 将终态投递给有限的工作量，观察者故障、过载或停机不能改变已形成的业务结果。
    ///
    /// 参数说明:
    /// - `outcome`：宿主确认的正文终态。
    /// - `status`：已经形成响应时的 HTTP 状态码。
    ///
    /// 返回: 在当前终态首次发生时取得观察任务，之后调用不再投递。
    fn finish(&mut self, outcome: TerminalOutcome, status: Option<u16>) {
        let Some(pending) = self.pending.take() else {
            return;
        };
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            pending.skipped();
            return;
        };
        // 观察任务独立于业务响应。满载时记录未投递并释放原租约，不另建积压队列。
        let Ok(permit) = PENDING.try_acquire() else {
            pending.skipped();
            return;
        };
        // 协议终态与 HTTP 终态共用一次排队，按编译顺序先通知 RPC 再通知 complete。
        let sse = self.sse.as_ref().map(|progress| progress.snapshot(outcome));
        let rpc = self.rpc.then_some(naway_plugin::headers::RpcView::End {
            outcome,
            status: self.grpc_status,
        });
        handle.spawn(async move {
            let _permit = permit;
            pending
                .notify(
                    TerminalView {
                        outcome,
                        status,
                    },
                    rpc,
                    sse,
                )
                .await;
        });
    }
}

impl Drop for CompleteScope {
    /// 业务作用: 对还未形成最终响应的取消登记终态，释放原请求的观察权。
    /// 参数说明: 无。
    /// 返回: 只有尚未登记的请求能产生取消通知。
    fn drop(&mut self) {
        self.finish(TerminalOutcome::Cancelled, None);
    }
}

impl Pending {
    /// 业务作用: 观察容量不足时逐入口登记未投递，避免将本机过载误计为已执行的终态。
    /// 参数说明: 无。
    /// 返回: 有租约的观察入口各增加一次跳过数。
    fn skipped(&self) {
        for (step, slot) in self.lease.plan.steps.iter().zip(&self.lease.slots) {
            if slot.is_some() {
                step.metrics.skipped.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    /// 业务作用: 对每个观察入口独立复核许可和剩余资源，只投影固定的低敏终态。
    ///
    /// 参数说明:
    /// - `terminal`：同一请求只分配一次的终态。
    /// - `rpc`：已开始的原生 RPC 所观察到的终止原因和协议状态。
    /// - `sse`：已交付事件流的终止原因和最后交付位置。
    ///
    /// 返回: 有界执行可用观察入口。缺少权限、超时或故障时只记录该入口的结果。
    async fn notify(
        &self,
        terminal: TerminalView,
        rpc: Option<naway_plugin::headers::RpcView>,
        sse: Option<SseView>,
    ) {
        let plan = &self.lease.plan;
        let mut used = vec![false; plan.steps.len()];
        for (position, (step, slot)) in plan.steps.iter().zip(&self.lease.slots).enumerate() {
            let Some(slot) = slot else {
                continue;
            };
            if step.binding.contract.grpc_end && rpc.is_none()
                || step.binding.contract.stream_end && sse.is_none()
            {
                continue;
            }
            used[position] = true;
            let input = {
                // 投影时必须持有当前观察入口的读门。此门不会跨越子进程的异步等待。
                let granted = self.lease.validate(&used);
                used[position] = false;
                let Ok(_gate) = granted else {
                    step.metrics.skipped.fetch_add(1, Ordering::Relaxed);
                    continue;
                };
                step.encode(
                    None,
                    &HeaderMap::new(),
                    &[],
                    InputFacts {
                        target: plan
                            .matched_target
                            .as_ref()
                            .map(|target| (target, self.method.as_str())),
                        terminal: Some(terminal),
                        rpc: rpc.clone(),
                        sse: sse.clone(),
                        ..InputFacts::default()
                    },
                )
            };
            let Ok(input) = input else {
                step.metrics.errors.fetch_add(1, Ordering::Relaxed);
                continue;
            };
            let context = diagnostics::Context {
                request: &self.request,
                generation: self.generation,
                position,
                attempt: None,
            };
            let event = super::super::trace::Trace::default().span("binding", Some(position), None);
            step.metrics.calls.fetch_add(1, Ordering::Relaxed);
            let timeout = Duration::from_millis(step.binding.binding.timeout_ms);
            let result = tokio::select! {
                biased;
                _ = slot.revoked() => Err(Fault::Unavailable),
                result = tokio::time::timeout(timeout, step.invoke(slot, &input, &event)) =>
                    result.unwrap_or(Err(Fault::Timeout)),
            };
            match result {
                Ok(reply) => {
                    // 观察结果只对同次获准的终态有效，撤权后的迟到回包不再产生诊断。
                    used[position] = true;
                    let authorized = self.lease.validate(&used);
                    used[position] = false;
                    if let Ok(_gate) = authorized {
                        step.diagnostics(&reply, context);
                        step.metrics.continued.fetch_add(1, Ordering::Relaxed);
                    } else {
                        step.metrics.skipped.fetch_add(1, Ordering::Relaxed);
                    }
                }
                Err(fault) => {
                    step.metrics.errors.fetch_add(1, Ordering::Relaxed);
                    step.metrics.faults.record(fault);
                    step.runtime(fault, context);
                }
            }
        }
    }
}

struct CompleteBody {
    inner: Option<BoxBody>,
    scope: CompleteScope,
    status: u16,
}

impl CompleteBody {
    /// 业务作用: 先归还本响应流水线持有的资源，再安排只读终态观察。
    ///
    /// 参数说明:
    /// - `outcome`：本次正文结束的实际原因。
    ///
    /// 返回: 正文和任务许可已经分离，重复收尾不会重新投递。
    fn finish(&mut self, outcome: TerminalOutcome) {
        self.inner.take();
        self.scope.finish(outcome, Some(self.status));
    }
}

impl Body for CompleteBody {
    type Data = Bytes;
    type Error = BoxError;

    /// 业务作用: 透明传递正文帧和尾部，观察结束状态时不增加预读或延迟。
    ///
    /// 参数说明:
    /// - `cx`：协议消费者的原始轮询上下文。
    ///
    /// 返回: 上游实际交给下游的帧或原始错误；终态触发独立观察。
    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        let Some(body) = self.inner.as_mut() else {
            return Poll::Ready(None);
        };
        let result = Pin::new(&mut *body).poll_frame(cx);
        let ended = body.is_end_stream();
        if let Poll::Ready(Some(Ok(frame))) = &result {
            if let Some(trailers) = frame.trailers_ref() {
                if self.scope.rpc {
                    self.scope.observe_status(trailers);
                }
            }
        }
        match &result {
            Poll::Ready(Some(Err(_))) => self.finish(TerminalOutcome::BodyError),
            Poll::Ready(None) => self.finish(TerminalOutcome::Completed),
            // HTTP/2 交付最终尾部后不会保证再轮询正文。调用方在此处放弃包装器仍是正常结束。
            Poll::Ready(Some(Ok(frame)))
                if ended || (self.scope.rpc || self.scope.sse.is_some()) && frame.is_trailers() =>
            {
                self.finish(TerminalOutcome::Completed)
            }
            _ => {}
        }
        result
    }

    /// 业务作用: 保留内层正文与协议协商的结束规则。
    /// 参数说明: 无。
    /// 返回: 内层确认已结束或已释放时为真。
    fn is_end_stream(&self) -> bool {
        self.inner.as_ref().is_none_or(Body::is_end_stream)
    }

    /// 业务作用: 不改变网关已经确定的响应分帧和长度。
    /// 参数说明: 无。
    /// 返回: 内层的原长度提示，已释放时为零。
    fn size_hint(&self) -> SizeHint {
        self.inner
            .as_ref()
            .map_or_else(|| SizeHint::with_exact(0), Body::size_hint)
    }
}

impl Drop for CompleteBody {
    /// 业务作用: 下游丢弃尚未消费的正文时停止读取并登记取消。
    /// 参数说明: 无。
    /// 返回: 只为尚未结束的正文登记一次取消。
    fn drop(&mut self) {
        let complete = self.inner.as_ref().is_some_and(Body::is_end_stream);
        self.finish(if complete {
            TerminalOutcome::Completed
        } else {
            TerminalOutcome::Cancelled
        });
    }
}
