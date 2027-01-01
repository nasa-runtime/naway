//! 每次回源尝试借用同一次请求的属性，在独立副本中执行逐次字段策略。

use super::{AttemptFacts, Call, Lease};
use anyhow::{ensure, Result};
use http::HeaderMap;
use std::sync::Arc;

mod result;

#[derive(Clone)]
pub(in crate::extensions::platform) struct AttemptHooks {
    call: Arc<Call>,
    results: Option<Arc<Lease>>,
}

impl AttemptHooks {
    /// 业务作用: 在请求级入口结束后冻结属性和授权位置，重试与并发尝试都从同一原值开始。
    ///
    /// 参数说明:
    /// - `call`：已完成请求级字段和主体裁决的运行上下文。
    ///
    /// 返回: 不含可变尝试状态的执行依据。
    pub(in crate::extensions::platform) fn new(call: &Call) -> Self {
        let results = call
            .plan
            .attempt_result
            .then(|| {
                call.plan
                    .generation
                    .acquire_results(&call.plan, &call.method)
                    .ok()
            })
            .flatten()
            .map(Arc::new);
        Self {
            call: Arc::new(call.clone()),
            results,
        }
    }

    /// 业务作用: 在固定来源的可用层内投影一次性句柄，由同一次调用将返回值解析回宿主实例。
    ///
    /// 参数说明:
    /// - `ordinal`：从一开始的本次业务尝试序号。
    /// - `nodes`：宿主排除历史、失效和越界目标后冻结的有序候选。
    ///
    /// 返回: 本次获准的唯一实例。失权、无候选或句柄不匹配时不分派。
    pub(in crate::extensions::platform) async fn choose(
        &self,
        ordinal: usize,
        nodes: &[Arc<crate::upstream::UpstreamInstance>],
    ) -> Result<Arc<crate::upstream::UpstreamInstance>> {
        use anyhow::Context;
        let mut call = self.call.as_ref().clone();
        let entry = call
            .plan
            .steps
            .iter()
            .find(|step| step.binding.contract.select_upstream)
            .context("missing selection binding")?;
        ensure!((1..=32).contains(&nodes.len()), "invalid candidate count");
        {
            // 不向失权执行器投影服务拓扑，等待异步结果期间不持有许可锁。
            let _gate = call.lease.validate(&call.used)?;
            for node in nodes {
                let mut nonce = [0u8; 16];
                getrandom::getrandom(&mut nonce)
                    .map_err(|_| anyhow::anyhow!("candidate nonce unavailable"))?;
                call.candidates.push(naway_plugin::headers::Candidate {
                    handle: format!("{:032x}", u128::from_be_bytes(nonce)),
                    zone: if entry.binding.contract.read_zone {
                        node.zone.as_deref().map(str::to_owned)
                    } else {
                        None
                    },
                });
            }
        }
        call.attempt = Some(AttemptFacts {
            ordinal: u32::try_from(ordinal)?,
            trace: None,
        });
        call.phase("select_upstream", None, &mut HeaderMap::new())
            .await?;
        let _gate = call.lease.validate(&call.used)?;
        Ok(nodes[call.selected.context("no upstream selected")?].clone())
    }

    /// 业务作用: 判断业务副本是否需要单独处理普通请求头。
    /// 参数说明: 无。
    /// 返回: 绑定了逐次普通字段策略时为真。
    pub(in crate::extensions::platform) fn has_headers(&self) -> bool {
        self.call.plan.before_attempt
    }

    /// 业务作用: 判断传输结束后是否需要投递独立的结果。
    /// 参数说明: 无。
    /// 返回: 路由绑定结果观察入口时为真。
    pub(in crate::extensions::platform) fn has_results(&self) -> bool {
        self.results.is_some()
    }

    /// 业务作用: 只处理本次选址后的普通字段，并把使用过的许可交给后续签名与同步交付门复验。
    ///
    /// 参数说明:
    /// - `ordinal`：宿主统计的业务尝试编号，从 1 开始。
    /// - `trace`：本次尝试的可选诊断位置。
    /// - `headers`：独立的上游请求头副本。
    ///
    /// 返回: 处理成功后的完整许可使用集合。失权、预算耗尽或协议错误时不允许交付。
    pub(in crate::extensions::platform) async fn write(
        &self,
        ordinal: usize,
        trace: Option<u32>,
        headers: &mut HeaderMap,
    ) -> Result<Vec<bool>> {
        let ordinal = u32::try_from(ordinal)?;
        ensure!(ordinal != 0, "attempt ordinal missing");
        let mut call = self.call.as_ref().clone();
        call.attempt = Some(AttemptFacts {
            ordinal,
            trace,
        });
        call.phase("before_attempt", None, headers).await?;
        Ok(call.used)
    }
}
