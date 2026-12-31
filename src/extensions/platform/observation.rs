//! 按实际生效的路由入口保留有限的单调时间窗口，换代不继承旧流量。

use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::time::Instant;

const HISTORY: u64 = 60;
const BINS: usize = 26;

#[derive(Default)]
struct Bucket {
    second: u64,
    errors: u64,
    denied: u64,
    latency: [u64; BINS],
}

pub(super) struct Meter {
    origin: Instant,
    buckets: Mutex<VecDeque<Bucket>>,
}

impl Default for Meter {
    /// 业务作用：为新代建立独立的单调时钟，尚未处理请求的入口不分配时间桶。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：没有业务样本和耗时数据的窗口。
    fn default() -> Self {
        Self {
            origin: Instant::now(),
            buckets: Mutex::default(),
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug)]
#[serde(deny_unknown_fields)]
pub(crate) struct Samples {
    pub window_seconds: u32,
    pub full_window: bool,
    pub completed: u64,
    pub errors: u64,
    pub denied: u64,
    pub p99_upper_us: Option<u32>,
}

impl Samples {
    /// 业务作用：在接收节点观测时排除无调用却带延迟和异常计数超过总样本等矛盾。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：窗口有界，错误、拒绝与耗时上界均能归属于已结束调用时为真。
    pub(super) fn valid(&self) -> bool {
        (2..=HISTORY as u32).contains(&self.window_seconds)
            && self
                .errors
                .checked_add(self.denied)
                .is_some_and(|n| n <= self.completed)
            && self.p99_upper_us.is_some() == (self.completed > 0)
            && self.p99_upper_us != Some(0)
    }
}

enum Outcome {
    Failed,
    Passed,
    #[cfg(feature = "plugin-processor")]
    Denied,
}

pub(super) struct Trial<'a> {
    meter: &'a Meter,
    started: Instant,
    outcome: Outcome,
}

impl Meter {
    /// 业务作用：仅为实际分派的入口或额度判断计时，跳过、握手与预检不会增加业务样本。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：持有到宿主完成判断的计时凭据，取消或异常提前返回按失败计入窗口。
    pub(super) fn start(&self) -> Trial<'_> {
        Trial {
            meter: self,
            started: Instant::now(),
            outcome: Outcome::Failed,
        }
    }

    /// 业务作用：按完成时刻合并最近的整数秒桶，只计算仍落在观测窗内的样本。
    ///
    /// 参数说明:
    /// - `window_seconds`：配置权威已校验的观测长度，最大一分钟。
    ///
    /// 返回：互斥的故障和业务拒绝计数，以及向上取整的 P99 微秒上界。零样本没有分位值。
    pub(super) fn samples(&self, window_seconds: u32) -> Samples {
        let buckets = self.buckets.lock();
        let elapsed = self.origin.elapsed().as_secs();
        let mut latency = [0_u64; BINS];
        let mut errors = 0;
        let mut denied = 0;
        // 只取当前秒和最近的完整桶，左端不足一秒的旧桶整体舍弃，避免沿用窗前的流量。
        for row in buckets
            .iter()
            .rev()
            .take_while(|row| elapsed.saturating_sub(row.second) < u64::from(window_seconds))
        {
            errors += row.errors;
            denied += row.denied;
            for (total, count) in latency.iter_mut().zip(row.latency) {
                *total += count;
            }
        }
        drop(buckets);
        let completed = latency.iter().sum::<u64>();
        let mut rank = completed - completed / 100;
        let p99_upper_us = (completed > 0).then(|| {
            for (i, count) in latency.iter().enumerate() {
                if rank <= *count {
                    return if i == BINS - 1 {
                        u32::MAX
                    } else {
                        1_u32 << i
                    };
                }
                rank -= count;
            }
            u32::MAX
        });
        Samples {
            window_seconds,
            full_window: elapsed >= u64::from(window_seconds),
            completed,
            errors,
            denied,
            p99_upper_us,
        }
    }
}

impl Trial<'_> {
    /// 业务作用：仅在宿主接受并应用返回值后将本次调用计为成功。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：结束计时并按成功登记唯一一份样本。
    pub(super) fn pass(mut self) {
        self.outcome = Outcome::Passed;
    }

    /// 业务作用：将有效的业务拒绝和服务故障分开，避免拒绝率变化被计入可用性。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：结束计时并登记受策略拒绝的样本。
    #[cfg(feature = "plugin-processor")]
    pub(super) fn deny(mut self) {
        self.outcome = Outcome::Denied;
    }
}

impl Drop for Trial<'_> {
    /// 业务作用：为包括异步取消在内的每个分派只登记一次结果，不需要保留单次调用或主体。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：按单调时钟淘汰窗外数据，并更新当前秒的计数与对数耗时直方图。
    fn drop(&mut self) {
        let micros = self.started.elapsed().as_nanos().div_ceil(1000).max(1);
        let bin = (u128::BITS - (micros - 1).leading_zeros()) as usize;
        let mut buckets = self.meter.buckets.lock();
        let second = self.meter.origin.elapsed().as_secs();
        while buckets
            .front()
            .is_some_and(|row| second.saturating_sub(row.second) >= HISTORY)
        {
            buckets.pop_front();
        }
        if buckets.back().is_none_or(|row| row.second != second) {
            buckets.push_back(Bucket {
                second,
                ..Bucket::default()
            });
        }
        let row = buckets.back_mut().expect("current observation bucket");
        row.latency[bin.min(BINS - 1)] += 1;
        match self.outcome {
            Outcome::Failed => {
                row.errors += 1;
            }
            Outcome::Passed => {}
            #[cfg(feature = "plugin-processor")]
            Outcome::Denied => {
                row.denied += 1;
            }
        }
    }
}
