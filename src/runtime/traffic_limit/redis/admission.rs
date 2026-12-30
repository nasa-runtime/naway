//! 主体固定窗口的逻辑准入。每次有独立且不可续期的操作号，回执丢失时只能查询原结果。

use super::Ledger;
use anyhow::{ensure, Context, Result};
use sha2::{Digest, Sha256};
use std::{
    sync::LazyLock,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const SCRIPT: &str = include_str!("admission.lua");
static SHA: LazyLock<String> =
    LazyLock::new(|| format!("{:x}", sha1::Sha1::digest(SCRIPT.as_bytes())));

impl Ledger {
    /// 业务作用：在同一 Redis slot 原子提交主体计数和稳定回执，超时后只读查询且不另行补扣。
    ///
    /// 参数说明:
    /// - `request_id`：当前逻辑请求的宿主关联，另有独立随机操作号避免跨节点碰撞。
    /// - `window_ms`：策略批准的固定窗口宽度。
    /// - `limit`：当前请求可用的最严格上限。
    /// - `cost`：本次已授权的正整数单位。
    /// - `deadline`：主体与本次计量剩余期限中的较早者。
    /// - `authority`：已核准的 Redis 进程与复制代组合，提交和查询必须一致。
    ///
    /// 返回：明确允许或超额拒绝，后端不可用、回执缺失、内容冲突或时间超限均返回错误。
    pub(crate) async fn admit_principal(
        &self,
        request_id: &str,
        window_ms: u64,
        limit: u64,
        cost: u64,
        deadline: Instant,
        authority: &str,
    ) -> Result<bool> {
        let mut nonce = [0u8; 24];
        getrandom::getrandom(&mut nonce)
            .map_err(|_| anyhow::anyhow!("admission identity unavailable"))?;
        let receipt = format!("{}:decision:{:x}", self.data, Sha256::digest(nonce));
        let keys = [self.data.as_str(), self.index.as_str(), receipt.as_str()];
        let now = Instant::now();
        let remaining = deadline.saturating_duration_since(now);
        ensure!(
            remaining >= Duration::from_millis(1),
            "admission deadline exhausted"
        );
        let started = SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis();
        let until = started + remaining.as_millis();
        let payload = serde_json::to_vec(&(
            request_id, &self.data, &receipt, window_ms, limit, cost, started, until, authority,
        ))?;
        let arguments = [
            self.capacity.clone(),
            window_ms.to_string(),
            limit.to_string(),
            cost.to_string(),
            started.to_string(),
            until.to_string(),
            format!("{:x}", Sha256::digest(payload)),
            authority.to_owned(),
        ];
        let mut args = arguments.iter().map(String::as_str).collect::<Vec<_>>();
        args.push("submit");
        let submit_until = now + remaining.mul_f32(0.75);
        let outcome = tokio::time::timeout_at(
            submit_until.into(),
            self.invoke_keys(SCRIPT, &SHA, &keys, &args),
        )
        .await;
        let result = match outcome {
            Ok(Ok(data)) => data,
            _ => {
                // 请求可能已经扣减。余下时间只允许按同一操作号核对原回执，绝不再次发出写入。
                *args.last_mut().context("admission operation missing")? = "lookup";
                tokio::time::timeout_at(
                    deadline.into(),
                    self.invoke_keys(SCRIPT, &SHA, &keys, &args),
                )
                .await
                .context("admission status unknown")?
                .map_err(|_| anyhow::anyhow!("admission receipt unavailable"))?
            }
        };
        ensure!(Instant::now() < deadline, "late admission result");
        match result.as_slice() {
            [1] => Ok(true),
            [0] => Ok(false),
            _ => anyhow::bail!("unconfirmed admission"),
        }
    }
}
