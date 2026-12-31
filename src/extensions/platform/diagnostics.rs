//! 诊断与业务返回分别确认。模板、关联身份和限额由宿主管理，日志失败不参与业务裁决。

use super::{revocation::Access, supervision::Fault, Step};
use crate::observability::logging::{
    delivery::{self, Delivery, Stage},
    scoped,
};
use naway_plugin::headers::Reply;
use parking_lot::Mutex;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc, OnceLock,
};
use std::time::Instant;

#[derive(Default)]
pub(super) struct Report {
    received: AtomicU64,
    invalid: AtomicU64,
    suppressed: AtomicU64,
    filtered: AtomicU64,
    fallback: AtomicU64,
    queued: AtomicU64,
    written: AtomicU64,
    full: AtomicU64,
    closed: AtomicU64,
    oversize: AtomicU64,
    revoked: AtomicU64,
    failed: AtomicU64,
    warning: AtomicU64,
    last_fault: AtomicU64,
}

#[derive(Default)]
struct Budget {
    second: u64,
    total: u32,
    workspaces: BTreeMap<String, u32>,
    instances: BTreeMap<(String, String), u32>,
    bindings: BTreeMap<(String, String), u32>,
}

struct Ticket {
    access: Arc<Access>,
    report: Arc<Report>,
}

/// 业务作用：以进程单调时钟划分诊断额度，不让墙钟回拨改变等待和限流顺序。
///
/// 参数说明: 无。
///
/// 返回：从一开始递增的本机秒编号，仅用于限频。
fn second() -> u64 {
    static START: OnceLock<Instant> = OnceLock::new();
    START.get_or_init(Instant::now).elapsed().as_secs() + 1
}

impl Budget {
    /// 业务作用：为每条主动诊断同时核对节点、项目、安装实例和绑定的限额，避免共享引用绕过限制。
    ///
    /// 参数说明:
    /// - `step`：提供由宿主冻结的归属和稳定业务标识。
    ///
    /// 返回：全部额度可用才同时计入；冲突或额度用完直接放弃本条，不等待日志锁。
    fn admit(step: &Step) -> bool {
        static BUDGET: OnceLock<Mutex<Budget>> = OnceLock::new();
        let Some(mut budget) = BUDGET.get_or_init(Default::default).try_lock() else {
            return false;
        };
        let now = second();
        if budget.second != now {
            *budget = Self {
                second: now,
                ..Default::default()
            };
        }
        let spec = &step.binding.binding;
        let workspace = &spec.workspace;
        let installation = (workspace.clone(), spec.installation.clone());
        let binding = (workspace.clone(), spec.id.clone());
        if budget.total >= 1024
            || budget.workspaces.get(workspace).copied().unwrap_or(0) >= 256
            || budget.instances.get(&installation).copied().unwrap_or(0) >= 64
            || budget.bindings.get(&binding).copied().unwrap_or(0) >= 16
        {
            return false;
        }
        budget.total += 1;
        *budget.workspaces.entry(workspace.clone()).or_default() += 1;
        *budget.instances.entry(installation).or_default() += 1;
        *budget.bindings.entry(binding).or_default() += 1;
        true
    }
}

impl Delivery for Ticket {
    /// 业务作用：重验原入口授权，不允许已撤销的排队记录继续写入私有目录。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：原入口未过期且未收到停用信号时为真。
    fn permitted(&self) -> bool {
        !self.access.blocked()
    }

    /// 业务作用：按事件实际经过的阶段记录文件排队、写入及故障，绝不递归输出错误信息。
    ///
    /// 参数说明:
    /// - `stage`：范围文件任务反馈的处理状态。
    ///
    /// 返回：原步骤相应计数增加一次，不更改调用和裁决计数。
    fn observe(&self, stage: Stage) {
        let counter = match stage {
            Stage::Queued => &self.report.queued,
            Stage::Written => &self.report.written,
            Stage::Full => &self.report.full,
            Stage::Closed => &self.report.closed,
            Stage::Oversize => &self.report.oversize,
            Stage::Revoked => &self.report.revoked,
            Stage::Failed => &self.report.failed,
        };
        counter.fetch_add(1, Ordering::Relaxed);
    }
}

impl Report {
    /// 业务作用：区分主动诊断的交付状态与宿主确认的故障告警，管理读取不暴露原始日志。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：当前计划步骤累计的计数，进程兜底只证明交给全局输出，不声称文件已写入。
    pub(super) fn describe(&self) -> Value {
        json!({
            "received":self.received.load(Ordering::Relaxed),
            "invalid":self.invalid.load(Ordering::Relaxed),
            "suppressed":self.suppressed.load(Ordering::Relaxed),
            "filtered":self.filtered.load(Ordering::Relaxed),
            "global_dispatch":self.fallback.load(Ordering::Relaxed),
            "queued":self.queued.load(Ordering::Relaxed),
            "written":self.written.load(Ordering::Relaxed),
            "queue_full":self.full.load(Ordering::Relaxed),
            "queue_closed":self.closed.load(Ordering::Relaxed),
            "oversize":self.oversize.load(Ordering::Relaxed),
            "revoked":self.revoked.load(Ordering::Relaxed),
            "write_failed":self.failed.load(Ordering::Relaxed),
            "runtime_warnings":self.warning.load(Ordering::Relaxed),
        })
    }
}

#[derive(Clone, Copy)]
pub(super) struct Context<'a> {
    pub(super) request: &'a str,
    pub(super) generation: u64,
    pub(super) position: usize,
    pub(super) attempt: Option<u32>,
}

/// 业务作用：在原调用的输出作用域内判断管理员为主动诊断启用的级别。
///
/// 参数说明:
/// - `level`：安装时核准的模板级别。
///
/// 返回：仅固定目标和已知级别通过当前输出过滤时允许交付。
fn enabled(level: &str) -> bool {
    match level {
        "trace" => tracing::enabled!(target:"naway::extensions::plugin",tracing::Level::TRACE),
        "debug" => tracing::enabled!(target:"naway::extensions::plugin",tracing::Level::DEBUG),
        "info" => tracing::enabled!(target:"naway::extensions::plugin",tracing::Level::INFO),
        "warn" => tracing::enabled!(target:"naway::extensions::plugin",tracing::Level::WARN),
        "error" => tracing::enabled!(target:"naway::extensions::plugin",tracing::Level::ERROR),
        _ => false,
    }
}

impl Step {
    /// 业务作用：验证主动诊断模板，按当前监听的输出规则交付并保留原授权供后台复验。
    ///
    /// 参数说明:
    /// - `reply`：已确认调用归属并通过业务动作校验的回包。
    /// - `context`：宿主生成的调用关联信息。
    ///
    /// 返回：分项累计日志处理结果，不改变已验证的业务动作。
    pub(super) fn diagnostics(&self, reply: &Reply, context: Context<'_>) {
        let entry = &self.binding;
        let report = &self.metrics.delivery;
        let mut invalid = u64::from(reply.dropped_events);
        let count = reply.events.len() as u64;
        if invalid + count == 0 {
            return;
        }
        report
            .received
            .fetch_add(invalid + count, Ordering::Relaxed);
        let mut dispatched = 0;
        for event in &reply.events {
            // 无法确认整个批次边界或单项权限时，只计数，不格式化任何外部参数。
            if count > 8 || entry.blocked() {
                invalid += 1;
                continue;
            }
            let Ok(template) = entry.contract.event(event) else {
                invalid += 1;
                continue;
            };
            if !enabled(&template.level) {
                report.filtered.fetch_add(1, Ordering::Relaxed);
                continue;
            }
            if !Budget::admit(self) {
                report.suppressed.fetch_add(1, Ordering::Relaxed);
                continue;
            }
            macro_rules! record {
                ($level:expr) => {
                    tracing::event!(
                        target:"naway::extensions::plugin", $level,
                        origin="plugin",request_id=%context.request,generation=context.generation,
                        position=context.position,attempt=context.attempt,
                        workspace=%entry.binding.workspace,installation=%entry.binding.installation,
                        binding=%entry.binding.id,phase=%entry.binding.phase,hook=%entry.binding.entry,
                        plugin=%entry.plugin,artifact=%entry.artifact,template=%event.template,
                        parameters=?event.fields,message=%template.message
                    )
                };
            }
            let emit = || match template.level.as_str() {
                "trace" => record!(tracing::Level::TRACE),
                "debug" => record!(tracing::Level::DEBUG),
                "info" => record!(tracing::Level::INFO),
                "warn" => record!(tracing::Level::WARN),
                "error" => record!(tracing::Level::ERROR),
                _ => {}
            };
            if scoped::current().is_some() {
                // 回执仅对原作用域有效，后台写入失败也不得回退到进程公共目录。
                delivery::record(
                    Arc::new(Ticket {
                        access: entry.access.clone(),
                        report: report.clone(),
                    }),
                    emit,
                );
            } else {
                emit();
                report.fallback.fetch_add(1, Ordering::Relaxed);
            }
            dispatched += 1;
        }
        report.invalid.fetch_add(invalid, Ordering::Relaxed);
        self.metrics.logs.fetch_add(dispatched, Ordering::Relaxed);
        self.metrics.dropped_logs.fetch_add(
            count + u64::from(reply.dropped_events) - dispatched,
            Ordering::Relaxed,
        );
    }

    /// 业务作用：用宿主确认的故障码记录执行器异常，主动日志耗尽额度也不能压掉宿主告警。
    ///
    /// 参数说明:
    /// - `fault`：已归类的调用失败，不包含远程错误文本。
    /// - `context`：宿主分配的请求、计划代与步骤位置。
    ///
    /// 返回：每个步骤每秒至多一条自动记录，严重的本地进程故障独立于自动警告开关。
    pub(super) fn runtime(&self, fault: Fault, context: Context<'_>) {
        let entry = &self.binding;
        let report = &self.metrics.delivery;
        let severe = matches!(
            entry.binding.phase.as_str(),
            "request_headers" | "response_headers"
        ) && !fault.recoverable();
        if !severe
            && (!entry.warn_on_err
                || !tracing::enabled!(target:"naway::extensions::runtime",tracing::Level::WARN))
        {
            return;
        }
        let now = second();
        if report.last_fault.fetch_max(now, Ordering::Relaxed) >= now {
            return;
        }
        macro_rules! record {
            ($level:expr) => {
                tracing::event!(
                    target:"naway::extensions::runtime",$level,
                    origin="runtime",event="plugin_error",code=fault.name(),
                    request_id=%context.request,generation=context.generation,position=context.position,
                    attempt=context.attempt,workspace=%entry.binding.workspace,
                    installation=%entry.binding.installation,binding=%entry.binding.id,
                    phase=%entry.binding.phase,hook=%entry.binding.entry,plugin=%entry.plugin,
                    "plugin invocation failed"
                )
            };
        }
        if severe {
            record!(tracing::Level::ERROR);
        } else {
            record!(tracing::Level::WARN);
            report.warning.fetch_add(1, Ordering::Relaxed);
        }
    }
}
