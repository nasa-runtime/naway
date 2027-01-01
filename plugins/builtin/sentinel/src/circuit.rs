//! 按错误次数、错误比例或响应头耗时决定是否继续向目标发起请求。

use anyhow::{ensure, Context, Result};
use naway_plugin::circuit::{Descriptor, Outcome, Policy};
use serde_json::{json, Value};

pub const CIRCUIT: Descriptor = Descriptor {
    id: "naway.sentinel",
    api: 1,
    acquire: "circuit_acquire",
    record: "circuit_record",
    implementation: include_bytes!("circuit.rs"),
    schema: || {
        json!({
            "type": "object",
            "additionalProperties": false,
            "required": ["strategy", "window_ms", "min_requests", "break_ms"],
            "properties": {
                "strategy": {"type": "string", "enum": ["error_count", "error_ratio", "slow_ratio"]},
                "window_ms": {"type": "integer", "minimum": 1, "maximum": 3600000},
                "min_requests": {"type": "integer", "minimum": 1, "maximum": 4096},
                "break_ms": {"type": "integer", "minimum": 1, "maximum": 3600000},
                "failure_threshold": {"type": "integer", "minimum": 1, "maximum": 4096},
                "ratio_bps": {"type": "integer", "minimum": 1, "maximum": 10000},
                "slow_ms": {"type": "integer", "minimum": 1, "maximum": 3600000}
            }
        })
    },
    prepare,
};

enum Criterion {
    Errors(usize),
    ErrorRatio(usize),
    SlowRatio {
        bps: usize,
        ms: u64,
    },
}

struct Circuit {
    criterion: Criterion,
    window_ms: u64,
    cooldown_ms: u64,
    min_requests: usize,
}

/// 业务作用: 将已批准参数编译为独立的上游保护判据。
/// 参数说明:
/// - `config`：取自实际绑定的策略参数。
///
/// 返回: 有界的策略实例，字段缺失、参数互斥或超界时拒绝准备。
fn prepare(config: &Value) -> Result<Box<dyn Policy>> {
    let window_ms = config["window_ms"].as_u64().context("missing window_ms")?;
    let cooldown_ms = config["break_ms"].as_u64().context("missing break_ms")?;
    let min_requests = config["min_requests"]
        .as_u64()
        .context("missing min_requests")?;
    ensure!(
        (1..=3_600_000).contains(&window_ms)
            && (1..=3_600_000).contains(&cooldown_ms)
            && (1..=4096).contains(&min_requests),
        "invalid circuit timing or minimum"
    );
    let count = config["failure_threshold"].as_u64();
    let ratio = config["ratio_bps"].as_u64();
    let slow = config["slow_ms"].as_u64();
    let criterion = match (config["strategy"].as_str(), count, ratio, slow) {
        (Some("error_count"), Some(count @ 1..=4096), None, None) => {
            Criterion::Errors(count as usize)
        }
        (Some("error_ratio"), None, Some(ratio @ 1..=10_000), None) => {
            Criterion::ErrorRatio(ratio as usize)
        }
        (Some("slow_ratio"), None, Some(ratio @ 1..=10_000), Some(ms @ 1..=3_600_000)) => {
            Criterion::SlowRatio {
                bps: ratio as usize,
                ms,
            }
        }
        _ => anyhow::bail!("invalid or conflicting circuit criterion"),
    };
    Ok(Box::new(Circuit {
        criterion,
        window_ms,
        cooldown_ms,
        min_requests: min_requests as usize,
    }))
}

impl Policy for Circuit {
    /// 业务作用: 固定上游统计所用的滚动窗口。
    /// 参数说明: 无。
    /// 返回: 已验证的窗口毫秒数。
    fn window_ms(&self) -> u64 {
        self.window_ms
    }

    /// 业务作用: 为上游恢复保留开路冷却时间。
    /// 参数说明: 无。
    /// 返回: 已验证的冷却毫秒数。
    fn cooldown_ms(&self) -> u64 {
        self.cooldown_ms
    }

    /// 业务作用: 根据本策略从已完成的上游请求中识别负样本。
    /// 参数说明:
    /// - `outcome`：上游状态码及响应头等待时间。
    ///
    /// 返回: 达到慢阈值或符合错误判据时为真。
    fn negative(&self, outcome: Outcome) -> bool {
        match self.criterion {
            Criterion::Errors(_) | Criterion::ErrorRatio(_) => outcome.status >= 500,
            Criterion::SlowRatio {
                ms,
                ..
            } => outcome.elapsed > std::time::Duration::from_millis(ms),
        }
    }

    /// 业务作用: 未达到最小样本数前维持正常接流，比例比较使用整数保留边界精度。
    /// 参数说明:
    /// - `total`：当前窗口样本数。
    /// - `negative`：当前窗口负样本数。
    ///
    /// 返回: 实际达到该策略阈值时为真。
    fn trip(&self, total: usize, negative: usize) -> bool {
        total >= self.min_requests
            && match self.criterion {
                Criterion::Errors(count) => negative >= count,
                Criterion::ErrorRatio(bps)
                | Criterion::SlowRatio {
                    bps,
                    ..
                } => negative as u128 * 10_000 >= total as u128 * bps as u128,
            }
    }

    /// 业务作用: 探测必须同时具备真实响应、非上游错误和该策略所要求的时延。
    /// 参数说明:
    /// - `outcome`：唯一试探取得的上游头部事实。
    ///
    /// 返回: 可以从半开恢复时为真。
    fn probe_succeeded(&self, outcome: Outcome) -> bool {
        outcome.status < 500 && !self.negative(outcome)
    }
}
