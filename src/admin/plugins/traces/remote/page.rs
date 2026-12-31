//! 节点与控制端共用的只读轨迹投影。未知字段一律拒绝，目标自报的任意文本不能成为诊断输出。

use super::Request;
use crate::{control::ownership::Owner, extensions::platform::distribution::hex};
use naway_plugin::identifier;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(in crate::admin) struct Page {
    records: Vec<Row>,
    more: bool,
    retention_seconds: u64,
    capacity: u32,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Row {
    request_id: String,
    generation: String,
    observed_at_ms: u64,
    expires_at_ms: u64,
    duration_us: u64,
    proxy: String,
    route: String,
    owner: Option<Owner>,
    plan_sha256: Option<String>,
    result: String,
    status: Option<u16>,
    cache_hit: bool,
    steps: Vec<Step>,
    disabled: Option<Vec<Step>>,
    source: String,
    attempts: Option<u32>,
    reservations: u32,
    truncated: bool,
    events: Vec<Event>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Step {
    binding: String,
    phase: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    entry: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    installation: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    artifact: Option<String>,
    result: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Event {
    kind: String,
    position: Option<usize>,
    attempt: Option<u32>,
    started_us: u64,
    elapsed_us: u64,
    dispatched: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    target_ref: Option<String>,
    result: String,
}

/// 业务作用：限制节点可上报的结果为宿主定义的有限类别，不接收插件错误原文。
///
/// 参数说明:
/// - `label`：步骤或一次观察的结果名。
///
/// 返回：能作为宿主状态展示时为真，未知类别必须重新协商。
fn known(label: &str) -> bool {
    matches!(
        label,
        "not_reached"
            | "disabled"
            | "unknown"
            | "cancelled"
            | "interrupted"
            | "cache_hit"
            | "rejected_before_chain"
            | "condition_not_matched"
            | "unavailable"
            | "revoked"
            | "projection_failed"
            | "continued"
            | "allowed"
            | "denied"
            | "capacity"
            | "timeout"
            | "callback_failed"
            | "worker_exit"
            | "worker_channel"
            | "worker_start"
            | "restart_backoff"
            | "remote_transport"
            | "invalid_reply"
            | "credential_unavailable"
            | "required_claim_denied"
            | "invalid"
            | "exhausted"
            | "admitted"
            | "processor_failure"
            | "signed"
            | "not_sent"
            | "uncertain"
            | "responded"
    )
}

impl Step {
    /// 业务作用：区分已编入执行计划的步骤与只有绑定身份的停用引用。
    ///
    /// 参数说明:
    /// - `disabled`：该步骤是否来自停用清单。
    ///
    /// 返回：入口身份、阶段、摘要与用途完全符合时为真。
    fn valid(&self, disabled: bool) -> bool {
        if identifier(&self.binding).is_err()
            || !known(&self.result)
            || !matches!(
                self.phase.as_str(),
                "authenticate"
                    | "authorize"
                    | "admit"
                    | "sign_attempt"
                    | "request_headers"
                    | "response_headers"
            )
        {
            return false;
        }
        match (&self.entry, &self.installation, &self.artifact) {
            (None, None, None) => disabled && self.result == "disabled",
            (Some(entry), Some(installation), Some(artifact)) => {
                !disabled
                    && identifier(entry).is_ok()
                    && identifier(installation).is_ok()
                    && hex(artifact).is_ok()
            }
            _ => false,
        }
    }
}

impl Row {
    /// 业务作用：复核节点返回行是否属于签发的工作区、请求和计划，禁止候选检索携带步骤明细。
    ///
    /// 参数说明:
    /// - `request`：控制端保留的原始读取约束。
    ///
    /// 返回：范围、时间、标识、事件结构与投影粒度均一致时为真。
    fn valid(&self, request: &Request) -> bool {
        let selection = &request.selection;
        if request
            .owner
            .as_ref()
            .is_some_and(|owner| self.owner.as_ref() != Some(owner))
            || !selection.request_id.is_empty() && self.request_id != selection.request_id
            || !selection.plan_sha256.is_empty()
                && self.plan_sha256.as_ref() != Some(&selection.plan_sha256)
            || selection.candidates_only
                && (!self.steps.is_empty() || self.disabled.is_some() || !self.events.is_empty())
        {
            return false;
        }
        let token = |name: &str| {
            !name.is_empty() && name.len() <= 256 && !name.chars().any(char::is_control)
        };
        super::super::internal_id(&self.request_id)
            && self
                .generation
                .parse::<u64>()
                .is_ok_and(|generation| generation != 0)
            && self.expires_at_ms.checked_sub(self.observed_at_ms) == Some(300_000)
            && self.duration_us <= 300_000_000
            && token(&self.proxy)
            && token(&self.route)
            && self.owner.as_ref().is_none_or(|owner| {
                token(&owner.workspace) && token(&owner.tenant) && token(&owner.environment)
            })
            && self
                .plan_sha256
                .as_deref()
                .is_none_or(|digest| hex(digest).is_ok())
            && matches!(
                self.result.as_str(),
                "completed"
                    | "cancelled"
                    | "not_bound"
                    | "disabled"
                    | "rejected_before_chain"
                    | "cache_hit"
            )
            && self.status.is_none_or(|code| (100..=999).contains(&code))
            && matches!(
                self.source.as_str(),
                "gateway" | "http_cache" | "unknown" | "upstream"
            )
            && self.steps.len() <= 2048
            && self.steps.iter().all(|step| step.valid(false))
            && self.disabled.as_ref().is_none_or(|steps| {
                steps.len() <= 2048 && steps.iter().all(|step| step.valid(true))
            })
            && self.events.len() <= 64
            && self.events.iter().all(|event| {
                matches!(
                    event.kind.as_str(),
                    "binding" | "lease" | "quota" | "attempt"
                ) && event.position.is_none_or(|index| index < self.steps.len())
                    && event
                        .attempt
                        .is_none_or(|ordinal| (1..=self.reservations).contains(&ordinal))
                    && event
                        .target_ref
                        .as_ref()
                        .is_none_or(|target| identifier(target).is_ok())
                    && known(&event.result)
            })
    }
}

impl Page {
    /// 业务作用：控制端对完整收帧后的页面再次核对条数、容量和查询范围。
    ///
    /// 参数说明:
    /// - `bytes`：通过会话和完整性校验的节点页面。
    /// - `request`：本次实际签发的读取约束。
    ///
    /// 返回：整页通过才保留，不以跳过异常行掩盖不完整的观察。
    pub(in crate::admin) fn decode(bytes: &[u8], request: &Request) -> Option<Self> {
        let page: Self = serde_json::from_slice(bytes).ok()?;
        (page.retention_seconds == 300
            && page.capacity == 512
            && page.records.len() <= 16
            && page.records.iter().all(|row| row.valid(request)))
        .then_some(page)
    }

    /// 业务作用：在汇总结束时再次剔除已过期的轨迹，不把等待其他节点的时间算成续期。
    ///
    /// 参数说明:
    /// - `now`：控制端交付时的 Unix 毫秒时间。
    ///
    /// 返回：仍可交付的当次投影，空列表不承诺业务请求从未发生。
    pub(super) fn project(&self, now: u128) -> Value {
        let rows: Vec<_> = self
            .records
            .iter()
            .filter(|row| {
                u128::from(row.expires_at_ms) > now
                    && u128::from(row.observed_at_ms)
                        <= now + crate::admin::management::FRESHNESS.as_millis()
            })
            .collect();
        json!({"records":rows,"capacity":self.capacity,"more":self.more,"retention_seconds":self.retention_seconds})
    }
}
