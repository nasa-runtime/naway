//! 每个实际入口调用都在新进程内执行，不取得活动池句柄，也不把诊断写入业务日志。

use super::super::{supervision::Fault, worker};
use super::{Control, Trial};
use naway_plugin::headers::Reply;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Semaphore;

impl Trial {
    /// 业务作用：独立准备一个执行器，受任务取消、许可失效和原绑定期限共同约束。
    ///
    /// 参数说明:
    /// - `index`：选中计划中的入口位置。
    /// - `input`：经原入口合同和大小上限验证的合成投影。
    /// - `control`：仅属于本次试跑的授权检查与取消信号。
    ///
    /// 返回：返回是否实际投递及执行结果。任务失效或进程退出未确认时停止继续分派。
    pub(super) async fn local(
        &self,
        index: usize,
        input: &[u8],
        control: &Control,
    ) -> Result<(bool, Result<Reply, Fault>), &'static str> {
        let entry = &self.plan.steps[index].binding;
        let Some(source) = &self.sources[index] else {
            return Ok((false, Err(Fault::Unavailable)));
        };
        let timeout = entry.binding.timeout_ms;
        let limits = &entry.grant.limits;
        let program = source
            .program(&entry.contract, limits, timeout)
            .map_err(|_| "invalid_program")?;
        let capacity = Arc::new(Semaphore::new(1));
        let permit = capacity.clone();
        let access = entry.access.clone();
        // 阻塞握手有自己的有限期限，取消也要等它交还子进程句柄，不能丢下后台启动任务。
        let pool = tokio::task::spawn_blocking(move || {
            if access.blocked() {
                anyhow::bail!("grant unavailable");
            }
            worker::Pool::start(program, permit)
        })
        .await;
        let result = match pool {
            Ok(Ok(pool)) => {
                // 握手期间可能换代或撤权，先检查再投递，不能把已失效结果当成新样本证据。
                let outcome = tokio::select! {
                    biased;
                    reason = control.stopped() => Err(reason),
                    _ = entry.access.cancelled() => Err("grant_unavailable"),
                    result = tokio::time::timeout(
                        Duration::from_millis(timeout),
                        pool.invoke(input,limits.max_output_bytes),
                    ) => Ok((true,result.unwrap_or(Err(Fault::Timeout)))),
                };
                drop(pool);
                outcome
            }
            _ => Ok((false, Err(Fault::Restart))),
        };
        // Worker 只在 wait 确认退出后归还许可。不能确认时保留本任务执行额度并标记待回收。
        match tokio::time::timeout(Duration::from_secs(4), capacity.acquire_owned()).await {
            Ok(Ok(_)) => result,
            _ => Err("cleanup_pending"),
        }
    }
}
