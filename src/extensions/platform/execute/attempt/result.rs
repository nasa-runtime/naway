//! 结果入口只接收传输终态，可以收紧重试决定而不改变实际响应或原请求。

use super::{AttemptFacts, AttemptHooks};
use http::HeaderMap;
use naway_plugin::headers::AttemptResultView;
use tokio::sync::Semaphore;

static CANCELLED_OBSERVERS: Semaphore = Semaphore::const_new(64);

impl AttemptHooks {
    /// 业务作用: 只向当前尝试的观察入口提供固定终态，不复用前次尝试的输出或回写真实响应。
    ///
    /// 参数说明:
    /// - `result`：由宿主根据是否提交及是否收到响应头生成的终态。
    /// - `trace`：本次尝试的诊断位置。
    ///
    /// 返回: 观察入口是否给出合法的停止建议，故障不扩大宿主重试权限。
    pub(in crate::extensions::platform) async fn observe(
        &self,
        result: AttemptResultView,
        trace: Option<u32>,
    ) -> bool {
        let Some(lease) = &self.results else {
            return false;
        };
        let mut call = self.call.as_ref().clone();
        call.lease = lease.clone();
        call.used.fill(false);
        call.outputs.iter_mut().for_each(|outputs| outputs.clear());
        call.attempt = Some(AttemptFacts {
            ordinal: result.attempt,
            trace,
        });
        call.result = Some(result);
        call.phase("attempt_result", None, &mut HeaderMap::new())
            .await
            .is_ok()
            && call.stop_retry
    }

    /// 只接受本轮唯一的明确表决。后续 21、22 和发送门使用含裁决授权的新副本。
    pub(in crate::extensions::platform) async fn retry(
        &mut self,
        result: AttemptResultView,
        trace: Option<u32>,
    ) -> Option<(u64, usize)> {
        use naway_plugin::headers::RetryVote;
        let mut call = self.call.as_ref().clone();
        let index = call
            .plan
            .steps
            .iter()
            .position(|step| step.binding.contract.retry_decide)?;
        call.attempt = Some(AttemptFacts {
            ordinal: result.attempt,
            trace,
        });
        call.result = Some(result);
        call.phase("retry_decide", None, &mut HeaderMap::new())
            .await
            .ok()?;
        let ms = match call.retry_vote? {
            RetryVote::Stop => return None,
            RetryVote::Continue => 0,
            RetryVote::Delay(ms) => u64::from(ms),
        };
        std::sync::Arc::make_mut(&mut self.call).used[index] = true;
        Some((ms, index))
    }

    /// 业务作用: 被取消的尝试也只登记一次结果，观察任务受独立容量限制。
    ///
    /// 参数说明:
    /// - `result`：取消时已经确认的传输终态。
    /// - `trace`：本次尝试所属诊断位置。
    ///
    /// 返回: 在当前运行时有空余观察容量时安排只读回调。
    pub(in crate::extensions::platform) fn cancelled(
        self,
        result: AttemptResultView,
        trace: Option<u32>,
    ) {
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            return;
        };
        // 取消是同步资源归还路径。观察者不能延迟它，也不能靠无限排队占用旧代。
        let Ok(permit) = CANCELLED_OBSERVERS.try_acquire() else {
            return;
        };
        handle.spawn(async move {
            let _permit = permit;
            self.observe(result, trace).await;
        });
    }
}
