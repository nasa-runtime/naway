//! 全部副本使用同一描述与参数检查结果。回复中的标识只做关联校验，不能指定状态键。
use super::super::{remote::Member, Remote};
use super::{Bound, Deployment, ManagedFlow, RateContract, RateDomain};
use crate::extensions::platform::supervision::Fault;
use anyhow::{ensure, Context, Result};
use naway_plugin::{
    digest,
    rate::{Proposal, Verdict},
};
use naway_processor::{rate as wire, Processor};
use serde_json::{json, Value};
use std::{
    sync::{Arc, OnceLock},
    time::Duration,
};

#[derive(PartialEq, Eq)]
pub(super) struct Limits {
    bytes: usize,
    idle_ms: u64,
    max_retry_ms: u32,
    config: Vec<u8>,
}

pub(in crate::extensions::platform) struct Provider {
    pub(in crate::extensions::platform::processor) deployment: Arc<Deployment>,
    pub(super) contract: RateContract,
    pub(super) limits: OnceLock<Limits>,
}

#[derive(PartialEq, Eq)]
pub(in crate::extensions::platform::processor) struct Checked {
    reference: String,
    bytes: u32,
    max_retry_ms: u32,
    idle_ms: u64,
}
impl Checked {
    /// 业务作用: 回显提供者已确认的状态和回收要求。
    ///
    /// 参数说明: 无。
    ///
    /// 返回: 返回状态字节、等待建议及空闲回收约束。
    pub(in crate::extensions::platform::processor) fn describe(&self) -> Value {
        json!({"required_bytes":self.bytes,"max_retry_ms":self.max_retry_ms,"after_idle_ms":self.idle_ms})
    }
}

impl Provider {
    /// 业务作用: 用同一绑定约束远程计算的状态与提交预算。
    ///
    /// 参数说明:
    /// - `b`：已批准的入口及其执行预算。
    /// - `r`：绑定所服务的速率规则。
    /// - `d`：承载该规则的受管账本域。
    /// - `granted`：授权允许的状态字节上限。
    ///
    /// 返回: 规则与域的预算一致时登记校验输入，否则拒绝。
    pub(super) fn link(
        &self,
        b: &Bound,
        r: &ManagedFlow,
        d: &RateDomain,
        granted: usize,
    ) -> Result<()> {
        let bytes = r.state.max_state_bytes;
        let config = serde_json::to_vec(&b.config)?;
        let budget = &b.grant.limits;
        ensure!(
            bytes <= granted
                && bytes <= self.contract.max_state_bytes
                && config.len() + bytes + b.binding.entry.len() + 384 <= budget.max_input_bytes
                && bytes + 256 <= budget.max_output_bytes,
            "insufficient rate transfer budget"
        );
        let limits = Limits {
            bytes,
            config,
            idle_ms: r.state.idle_ttl_ms,
            max_retry_ms: d.max_retry_ms,
        };
        if let Err(other) = self.limits.set(limits) {
            ensure!(
                self.limits.get() == Some(&other),
                "rate binding requires identical state limits"
            );
        }
        Ok(())
    }

    /// 业务作用: 逐副本确认服务身份、安全投影和配置可执行的边界。
    ///
    /// 参数说明:
    /// - `b`：用于核对包、入口、配置和授权的绑定。
    /// - `client`：按部署记录建立的副本连接。
    /// - `release`：锁定的服务发行标识。
    ///
    /// 返回: 返回已确认的校验凭据和传输预算。描述、关联、能力或容量不符时阻断准备。
    pub(in crate::extensions::platform::processor) async fn negotiate(
        &self,
        b: &Bound,
        client: &Processor,
        release: &str,
    ) -> Result<(Checked, usize, usize)> {
        let limits = self.limits.get().context("missing rate limits")?;
        let info = client
            .describe_rate(
                wire::DescribeRequest {
                    plugin: b.plugin.clone(),
                    artifact: b.artifact.clone(),
                    entry: b.binding.entry.clone(),
                    required_features: self.contract.features.clone(),
                },
                Duration::from_secs(2),
            )
            .await
            .map_err(|_| anyhow::anyhow!("rate description unavailable"))?;
        ensure!(
            info.plugin == b.plugin
                && info.artifact == b.artifact
                && info.entry == b.binding.entry
                && info.release == release
                && info.state_format == self.contract.state_format
                && info.features.len() == self.contract.features.len()
                && self
                    .contract
                    .features
                    .iter()
                    .all(|f| info.features.contains(f))
                && info.max_state_bytes as usize >= limits.bytes,
            "rate description mismatch"
        );
        let input = (info.max_input_bytes as usize).min(b.grant.limits.max_input_bytes);
        let output = (info.max_output_bytes as usize).min(b.grant.limits.max_output_bytes);
        ensure!(
            input >= limits.config.len() + limits.bytes + b.binding.entry.len() + 384
                && output >= limits.bytes + 256,
            "rate replica cannot carry state"
        );
        let config_digest = digest(&limits.config);
        let call_id = super::invoke::next_id()?;
        let reply = client
            .check_rate(
                wire::ConfigRequest {
                    call_id: call_id.clone(),
                    entry: b.binding.entry.clone(),
                    state_format: self.contract.state_format.clone(),
                    config_json: limits.config.clone(),
                    config_digest: config_digest.clone(),
                    max_state_bytes: limits.bytes as u32,
                    idle_ttl_ms: limits.idle_ms,
                    max_retry_ms: limits.max_retry_ms,
                    remaining_ms: 2000,
                },
                input,
                output,
            )
            .await
            .map_err(|_| anyhow::anyhow!("rate configuration unavailable"))?;
        ensure!(
            reply.call_id == call_id && reply.config_digest == config_digest,
            "rate configuration reply mismatch"
        );
        let Some(wire::config_reply::Result::Checked(check)) = reply.result else {
            anyhow::bail!("rate configuration rejected")
        };
        let Some(wire::checked::Eviction::AfterIdleMs(idle_ms)) = check.eviction else {
            anyhow::bail!("local rate requires bounded idle retention")
        };
        ensure!(
            check.state_format == info.state_format
                && (1..=limits.bytes as u32).contains(&check.required_bytes)
                && (1..=limits.idle_ms).contains(&idle_ms)
                && check.max_retry_ms <= limits.max_retry_ms,
            "rate configuration exceeds approved bounds"
        );
        let reference = digest(&serde_json::to_vec(&(
            &b.identity,
            &config_digest,
            &check.state_format,
            limits.bytes,
            limits.idle_ms,
            limits.max_retry_ms,
            check.required_bytes,
            check.max_retry_ms,
            idle_ms,
        ))?);
        Ok((
            Checked {
                reference,
                bytes: check.required_bytes,
                max_retry_ms: check.max_retry_ms,
                idle_ms,
            },
            input,
            output,
        ))
    }

    /// 业务作用: 用一次宿主采样请求远端纯计算，并验证结果关联。
    ///
    /// 参数说明:
    /// - `client`：已通过同代协商的受管执行通道。
    /// - `entry`：本次绑定允许调用的入口。
    /// - `generation`：命中的配置版本。
    /// - `snap`：账本提供的状态及采样时间。
    /// - `remaining_ms`：本次调用与重算共用的剩余时间。
    ///
    /// 返回: 返回可提交的有界提案。过期、无效关联和执行故障均不得更新账本。
    pub(super) async fn propose(
        &self,
        client: &Remote,
        entry: &str,
        generation: u64,
        snap: &super::ledger::Snapshot,
        remaining_ms: u32,
    ) -> Result<Proposal, Fault> {
        let checked = client.rate.as_ref().ok_or(Fault::Unavailable)?;
        let limits = self.limits.get().ok_or(Fault::Unavailable)?;
        let Member::Grpc(member) = client.member() else {
            return Err(Fault::Unavailable);
        };
        let call_id = super::invoke::next_id().map_err(|_| Fault::Unavailable)?;
        let snapshot = match &snap.value {
            None => wire::decision_request::Snapshot::Absent(wire::Empty {}),
            Some(bytes) => wire::decision_request::Snapshot::State(bytes.to_vec()),
        };
        let response = member
            .decide_rate(
                wire::DecisionRequest {
                    call_id: call_id.clone(),
                    generation,
                    entry: entry.to_owned(),
                    check_ref: checked.reference.clone(),
                    config_json: limits.config.clone(),
                    now_ms: snap.now_ms,
                    snapshot: Some(snapshot),
                    remaining_ms,
                },
                client.input,
                client.output,
            )
            .await
            .map_err(super::super::invoke::transport_fault)?;
        if response.call_id != call_id
            || response.generation != generation
            || response.check_ref != checked.reference
        {
            return Err(Fault::InvalidReply);
        }
        let proposed = match response.result {
            Some(wire::decision_reply::Result::Proposal(p)) => p,
            Some(wire::decision_reply::Result::Failure(_)) => return Err(Fault::Unavailable),
            None => return Err(Fault::InvalidReply),
        };
        let verdict = match proposed.verdict {
            Some(wire::proposal::Verdict::Allow(_)) => Verdict::Allow,
            Some(wire::proposal::Verdict::Limited(l))
                if l.retry_ms
                    .is_none_or(|ms| ms > 0 && ms <= checked.max_retry_ms) =>
            {
                Verdict::Limited {
                    retry_ms: l.retry_ms,
                }
            }
            _ => return Err(Fault::InvalidReply),
        };
        if proposed.next_state.len() > checked.bytes as usize {
            return Err(Fault::InvalidReply);
        }
        Ok(Proposal {
            state: proposed.next_state,
            verdict,
            valid_before_ms: proposed.valid_before_ms,
        })
    }
}
