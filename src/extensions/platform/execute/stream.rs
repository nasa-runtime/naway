//! 流式实体使用单次请求的批准范围和逐片预算，不借用其它请求的运行状态。

use super::{entity::EntityActionError, Call, InputFacts, RequestRejected};
use anyhow::{ensure, Result};
use bytes::Bytes;
use futures::{stream::FuturesUnordered, StreamExt};
use http::HeaderMap;
use naway_plugin::headers::FrameView;
use std::collections::BTreeSet;

pub(crate) struct StreamEntity {
    pub(crate) chunk: Option<usize>,
    pub(crate) trailers: Option<&'static str>,
    pub(crate) declared: BTreeSet<String>,
    pub(crate) writes: bool,
}

impl Call {
    /// 业务作用: 判断最终响应是否需要经过 SSE 事件验证。
    /// 参数说明: 无。
    /// 返回: 当前路由已声明业务事件入口时为真。
    #[cfg(feature = "lua-scripts")]
    pub(crate) fn sse(&self) -> bool {
        self.plan.sse()
    }

    /// 业务作用: 在有界队列出队时复验业务授权，防止撤销后继续下发暂存事件。
    /// 参数说明: 无。
    /// 返回: 参与该流的授权都连续有效时为真。
    #[cfg(feature = "lua-scripts")]
    pub(crate) fn stream_authorized(&self) -> bool {
        self.lease.validate(&self.used).is_ok()
    }

    /// 业务作用: 按事件而非底层分片调用业务策略，游标、重试和注释始终由宿主保留。
    ///
    /// 参数说明:
    /// - `event`：事件类型，空类型按协议使用 message。
    /// - `data`：按行合并后的 UTF-8 数据。
    /// - `index`：业务事件序号，不含心跳。
    ///
    /// 返回: 成功允许交付，明确拒绝只过滤当前事件，其余错误终止流。
    #[cfg(feature = "lua-scripts")]
    pub(crate) async fn sse_event(
        &mut self,
        event: String,
        data: Bytes,
        index: u32,
    ) -> Result<bool, EntityActionError> {
        self.sse = Some(naway_plugin::headers::SseView::Event {
            event,
        });
        let result = self
            .execute_frame(
                "sse_event",
                data,
                FrameView {
                    index,
                    end_of_stream: false,
                },
            )
            .await;
        self.sse = None;
        match result {
            Ok(_) => Ok(true),
            Err(EntityActionError::Denied) => Ok(false),
            Err(error) => Err(error),
        }
    }

    /// 业务作用: 将原生 RPC 分派限定在命中计划的固定方法，普通请求没有此方法。
    /// 参数说明: 无。
    /// 返回: 原生 RPC 方法或普通路由的空值。
    pub(crate) fn grpc_method(&self) -> Option<&str> {
        self.plan.grpc_method.as_deref()
    }

    /// 业务作用: 在取得方法和目标许可后执行业务拒绝门，拒绝或失权不允许发起 RPC。
    /// 参数说明: 无。
    /// 返回: 全部入口放行时才可挂接上传解码器，错误由请求提交边界裁决。
    pub(crate) async fn start_rpc(&mut self) -> Result<(), EntityActionError> {
        self.phase("grpc_start", None, &mut HeaderMap::new())
            .await
            .map_err(|error| {
                if error.is::<RequestRejected>() {
                    EntityActionError::Denied
                } else {
                    EntityActionError::Invalid
                }
            })
    }

    /// 业务作用: 在交付请求或响应头前固定所有匹配的流式处理许可和逐片输入边界。
    ///
    /// 参数说明:
    /// - `phase`：本次实体的流式方向。
    /// - `allow_trailers`：请求方向允许读取，响应方向取自入口的原始协议协商。
    ///
    /// 返回: 匹配入口的最小分片容量、正文变换权限与尾部写入范围。未绑定时保留原始流。
    pub(crate) fn claim_entity_stream(
        &mut self,
        phase: &str,
        allow_trailers: bool,
    ) -> Result<Option<StreamEntity>> {
        let (enabled, tail_enabled, tail_phase) =
            if matches!(phase, "grpc_message_in" | "grpc_message_out") {
                (self.plan.grpc(), false, "")
            } else if phase == "sse_event" {
                (self.plan.sse(), false, "")
            } else if phase == "request_body_stream" {
                (
                    self.plan.request_stream(),
                    self.plan.request_trailers(),
                    "request_trailers",
                )
            } else {
                (
                    self.plan.response_stream(),
                    self.plan.response_trailers(),
                    "response_trailers",
                )
            };
        if !(enabled || tail_enabled && allow_trailers) {
            return Ok(None);
        }
        let mut limit = None::<usize>;
        let mut writes = false;
        let mut trailers = None;
        let mut declared = BTreeSet::new();
        for (position, step) in self.plan.steps.iter().enumerate() {
            let entry = &step.binding;
            if !entry.methods.contains(self.method.as_str()) {
                continue;
            }
            if allow_trailers && entry.binding.phase == tail_phase {
                // 写入候选名必须在 HTTP 首部提交前确定，后续尾部回调不能扩大声明范围。
                declared.extend(entry.contract.write_trailers.iter().cloned());
                trailers = Some(tail_phase);
                self.used[position] = true;
                continue;
            }
            if entry.binding.phase != phase {
                continue;
            }
            let frame = FrameView {
                index: u32::MAX,
                end_of_stream: false,
            };
            let overhead = step
                .encode(
                    None,
                    &HeaderMap::new(),
                    &[],
                    InputFacts {
                        sse: entry.contract.sse_event.then(|| {
                            naway_plugin::headers::SseView::Event {
                                event: "message".to_owned(),
                            }
                        }),
                        body: Some(&[]),
                        frame: Some(frame),
                        ..InputFacts::default()
                    },
                )?
                .len();
            // 先为冻结参数和分片坐标留出编码空间，再按 Base64 的最坏开销决定原始切片大小。
            let available = entry.grant.limits.max_input_bytes.saturating_sub(overhead) / 4 * 3;
            ensure!(available > 0, "stream frame input budget exhausted");
            limit = Some(limit.map_or(available, |size| size.min(available)));
            writes |= entry.contract.write_body;
            self.used[position] = true;
        }
        // 逐片内容可能在头提交后才出现。交付头部前须先确认所有流式入口仍有执行资格。
        let _gate = self.lease.validate(&self.used)?;
        Ok(
            (limit.is_some() || trailers.is_some()).then_some(StreamEntity {
                chunk: limit,
                writes,
                trailers,
                declared,
            }),
        )
    }

    /// 业务作用: 按宿主给出的序号处理一个片段或输入结束，执行结果只用于当前片段。
    ///
    /// 参数说明:
    /// - `phase`：本次实体的流式方向。
    /// - `input`：已经按当前入口预算确定的单片数据。
    /// - `frame`：宿主分配的顺序与输入结束事实。
    ///
    /// 返回: 本片合法字节。失败时丢弃暂存结果，由宿主结束正在进行的传输。
    pub(crate) async fn execute_frame(
        &mut self,
        phase: &str,
        input: Bytes,
        frame: FrameView,
    ) -> Result<Bytes, EntityActionError> {
        self.frame = Some(frame);
        let result = self.execute_entity(phase, input).await;
        self.frame = None;
        result
    }

    /// 业务作用: 在正文结束后按独立授权处理真实尾部，所有入口成功时才提交字段。
    ///
    /// 参数说明:
    /// - `phase`：当前方法获准的尾部阶段，未协商或无绑定时为空。
    /// - `fields`：本方向唯一的真实尾部帧。
    ///
    /// 返回: 原子提交有效结果，明确拒绝与执行失败分别交给当前传输边界处理。
    pub(crate) async fn execute_trailers(
        &mut self,
        phase: Option<&str>,
        fields: &mut HeaderMap,
    ) -> Result<(), EntityActionError> {
        let Some(phase) = phase.filter(|_| !fields.is_empty()) else {
            return Ok(());
        };
        self.phase(phase, None, fields).await.map_err(|error| {
            if error.is::<RequestRejected>() {
                EntityActionError::Denied
            } else {
                EntityActionError::Invalid
            }
        })
    }

    /// 业务作用: 即使输入方正等待下一片，也能因参与流的绑定失权而结束传输。
    ///
    /// 参数说明:
    /// - `phase`：需要持续持有控制权的流式阶段。
    /// - `trailers`：同时参与该方向的尾部入口。
    ///
    /// 返回: 任一参与该流的执行权限被撤销时完成。
    pub(crate) async fn entity_revoked(&self, phase: &str, trailers: Option<&str>) {
        let mut waiting = FuturesUnordered::new();
        for (position, step) in self.plan.steps.iter().enumerate() {
            let current = step.binding.binding.phase.as_str();
            if self.used[position] && (current == phase || Some(current) == trailers) {
                if let Some(slot) = &self.lease.slots[position] {
                    waiting.push(slot.revoked());
                }
            }
        }
        if waiting.next().await.is_none() {
            std::future::pending::<()>().await;
        }
    }
}
