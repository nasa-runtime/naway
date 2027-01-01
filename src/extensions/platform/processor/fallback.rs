//! 只将已批准的熔断降级表示交给仍持有相应授权的请求。

use super::super::{lifecycle::Lease, model, supervision::Fault, trace::Trace, Step};
use crate::config::model::{CircuitFallback, FallbackResponse, ManagedCircuit};
use crate::io::resp::{full_body, BoxBody};
use anyhow::{ensure, Context, Result};
use bytes::Bytes;
use http::{header, HeaderValue, Response, StatusCode};
use naway_plugin::fallback::Reason;
use serde_json::{json, Map, Value};
use std::{collections::BTreeMap, sync::atomic::Ordering};

pub(super) struct Operation {
    pub(super) position: usize,
    templates: BTreeMap<String, FallbackResponse>,
}

/// 宿主已经承接的本机模板，后续不得使用错误页改派或填入共享缓存。
#[derive(Clone, Copy)]
pub(crate) struct Delivery;

/// 业务作用: 仅向纯选择器提供原始原因和允许的模板标识。
///
/// 参数说明:
/// - `rule`：已经关联完整提供者的降级声明。
///
/// 返回: 只包含选择所需字段的有效投影。无效状态或超出范围时拒绝候选。
pub(super) fn project(rule: &CircuitFallback) -> Result<Value> {
    ensure!(rule.failures.len() <= 32, "too many fallback failures");
    let mut config = Map::new();
    if let Some(open) = &rule.open {
        config.insert("open".into(), json!(open));
    }
    let failures = rule
        .failures
        .iter()
        .map(|(status, template)| {
            ensure!(
                status.len() == 3
                    && status.starts_with('5')
                    && status.bytes().all(|b| b.is_ascii_digit()),
                "invalid fallback failure status"
            );
            let status: u16 = status.parse().context("invalid fallback failure status")?;
            Ok(json!({"status":status,"template":template}))
        })
        .collect::<Result<Vec<_>>>()?;
    config.insert("failures".into(), json!(failures));
    Ok(Value::Object(config))
}

/// 业务作用: 验证独立的选择实现可用且只能选择受管的有限响应表示。
///
/// 参数说明:
/// - `binding`：批准的降级入口及目标约束。
/// - `source`：请求使用的发行实现身份。
/// - `config`：由宿主投影的选择规则。
/// - `rule`：声明模板和用途的同一熔断规则。
///
/// 返回: 全部模板有明确原因且通过响应约束时准备出口，否则阻止候选。
pub(super) fn prepare(
    binding: &model::Binding,
    source: &model::Builtin,
    config: &Value,
    rule: &CircuitFallback,
) -> Result<(super::rate::Binding, Value, &'static [u8], &'static str)> {
    let entry = &super::super::BUILTIN_FALLBACK;
    ensure!(
        source.id == entry.id && source.api == entry.api && binding.entry == entry.entry,
        "unknown builtin fallback provider"
    );
    ensure!(
        (1..=16).contains(&rule.templates.len()),
        "fallback template count"
    );
    for (name, template) in &rule.templates {
        // 降级不能宣告业务成功。静态纯文本限制状态、副作用和传输成本。
        naway_plugin::identifier(name)?;
        ensure!(
            (500..=599).contains(&template.status) && template.body.len() <= 4096,
            "fallback template must be a bounded server error"
        );
    }
    ensure!(
        rule.open
            .iter()
            .chain(rule.failures.values())
            .all(|id| rule.templates.contains_key(id)),
        "unknown fallback template"
    );
    let schema = (entry.schema)();
    naway_plugin::schema::check(&schema)?;
    naway_plugin::schema::validate(&schema, config, false)?;
    Ok((
        super::rate::Binding::Fallback((entry.prepare)(config)?),
        schema,
        entry.implementation,
        "fallback.selection.v1",
    ))
}

/// 业务作用: 将路由显式启用的降级绑定链接到对应已批准的模板。
///
/// 参数说明:
/// - `rule`：成对熔断规则，包含可选的降级资源。
/// - `step`：候选中真实启用的降级位置。
///
/// 返回: 返回独立降级操作或空。孤立入口、绑定错配或缺少模板导致候选无效。
pub(super) fn link(
    rule: &ManagedCircuit,
    step: Option<(usize, &Step)>,
) -> Result<Option<Operation>> {
    match (
        rule.providers.fallback.as_ref(),
        rule.fallback.as_ref(),
        step,
    ) {
        (None, None, None) => Ok(None),
        (Some(provider), Some(config), Some((position, step)))
            if step.binding.binding.id == provider.binding
                && matches!(step.binding.rate, Some(super::rate::Binding::Fallback(_))) =>
        {
            Ok(Some(Operation {
                position,
                templates: config.templates.clone(),
            }))
        }
        _ => anyhow::bail!("fallback requires its approved template and enabled route binding"),
    }
}

/// 业务作用: 只有在独立的降级授权仍有效时，将实际选择物化为本机响应。
///
/// 参数说明:
/// - `lease`：当前请求持有的插件许可。
/// - `used`：本次请求已通过的原有阶段集合。
/// - `trace`：当前请求的执行跟踪。
/// - `reason`：宿主证实的明确开路或最终失败。
///
/// 返回: 输出预审批的不可缓存响应。无选择、失权或故障时保持原响应。
pub(in crate::extensions::platform) fn select(
    lease: &Lease,
    used: &mut [bool],
    trace: &Trace,
    reason: Reason,
) -> Option<Response<BoxBody>> {
    let op = lease.plan.circuit.as_ref()?.fallback.as_ref()?;
    let step = &lease.plan.steps[op.position];
    let Some(super::rate::Binding::Fallback(policy)) = &step.binding.rate else {
        return None;
    };
    let span = trace.span("binding", Some(op.position), None);
    // 只做同步选择与输出投影。已撤权的回调不能读取上游结果，也不能替换原保护响应。
    let _gate = lease.validate(used).ok()?;
    if !lease.slots[op.position]
        .as_ref()
        .is_some_and(|slot| slot.valid())
    {
        span.finish("revoked");
        return None;
    }
    span.dispatched();
    step.metrics.calls.fetch_add(1, Ordering::Relaxed);
    let selection =
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| policy.select(reason)));
    let template = match selection {
        Ok(None) => {
            span.finish("skipped");
            step.metrics.skipped.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        Ok(Some(id)) => op.templates.get(id),
        Err(_) => None,
    };
    let Some(template) = template else {
        span.finish("invalid_reply");
        step.metrics.errors.fetch_add(1, Ordering::Relaxed);
        step.metrics.faults.record(Fault::InvalidReply);
        return None;
    };
    let mut response = Response::new(full_body(Bytes::copy_from_slice(template.body.as_bytes())));
    *response.status_mut() = StatusCode::from_u16(template.status).ok()?;
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response.extensions_mut().insert(Delivery);
    used[op.position] = true;
    span.finish("continued");
    step.metrics.continued.fetch_add(1, Ordering::Relaxed);
    Some(response)
}
