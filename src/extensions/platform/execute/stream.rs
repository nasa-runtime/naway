//! 流式实体使用单次请求的批准范围和逐片预算，不借用其它请求的运行状态。

use super::{entity::EntityActionError, Call, InputFacts};
use anyhow::{ensure, Result};
use bytes::Bytes;
use futures::{stream::FuturesUnordered, StreamExt};
use http::HeaderMap;
use naway_plugin::headers::FrameView;

pub(crate) struct StreamEntity {
    pub(crate) chunk: usize,
    pub(crate) writes: bool,
}

impl Call {
    /// 业务作用: 在交付请求或响应头前固定所有匹配的流式处理许可和逐片输入边界。
    ///
    /// 参数说明:
    /// - `phase`：本次实体的流式方向。
    ///
    /// 返回: 匹配入口的最小安全分片容量和是否允许改变表示。未绑定时保留原始流。
    pub(crate) fn claim_entity_stream(&mut self, phase: &str) -> Result<Option<StreamEntity>> {
        let enabled = if phase == "request_body_stream" {
            self.plan.request_stream()
        } else {
            self.plan.response_stream()
        };
        if !enabled {
            return Ok(None);
        }
        let mut limit = None::<usize>;
        let mut writes = false;
        for (position, step) in self.plan.steps.iter().enumerate() {
            let entry = &step.binding;
            if entry.binding.phase != phase || !entry.methods.contains(self.method.as_str()) {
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
        Ok(limit.map(|chunk| StreamEntity {
            chunk,
            writes,
        }))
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

    /// 业务作用: 即使输入方正等待下一片，也能因参与流的绑定失权而结束传输。
    ///
    /// 参数说明:
    /// - `phase`：需要持续持有控制权的流式阶段。
    ///
    /// 返回: 任一参与该流的执行权限被撤销时完成。
    pub(crate) async fn entity_revoked(&self, phase: &str) {
        let mut waiting = FuturesUnordered::new();
        for (position, step) in self.plan.steps.iter().enumerate() {
            if self.used[position] && step.binding.binding.phase == phase {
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
