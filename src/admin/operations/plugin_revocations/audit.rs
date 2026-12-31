//! 外部审计异步确认。事务只取得一条短租约，等待日志或远端回执时不保留任何数据库连接。

use super::{nonce, Authority, Command};
use anyhow::{ensure, Result};
use sqlx::Row;

pub(in crate::admin) struct Claim {
    pub command: Command,
    position: i64,
    id: String,
}

impl Authority {
    /// 业务作用：取回同一投递目的地下的一条未确认意图，允许其它管理进程接手已过期的等待。
    ///
    /// 参数说明:
    /// - `destination`：当前已校验的审计目的地摘要。
    ///
    /// 返回：取到排他投递权时交付命令及租约标识，无到期项时为空。数据库失败不改变撤权状态。
    pub(in crate::admin) async fn claim(&self, destination: &str) -> Result<Option<Claim>> {
        let id = nonce()?;
        // 只授予同一时刻一个活跃投递者。进程在外送后退出时，同一操作可能再次外送。
        let row = sqlx::query("WITH now AS (SELECT floor(extract(epoch FROM clock_timestamp())*1000)::bigint AS ms),
            ready AS (SELECT a.position FROM naway_plugin_revocation_audit a, now
                WHERE a.cluster_id=$1 AND a.destination=$2 AND a.delivered_ms IS NULL
                AND a.claimed_until_ms<=now.ms ORDER BY a.position LIMIT 1 FOR UPDATE OF a SKIP LOCKED)
            UPDATE naway_plugin_revocation_audit a SET claim_id=$3,claimed_until_ms=now.ms+30000
                FROM ready,now,naway_plugin_revocations r
                WHERE a.cluster_id=$1 AND a.position=ready.position AND r.cluster_id=$1 AND r.position=a.position
                RETURNING a.position,r.command")
            .bind(&self.cluster).bind(destination).bind(&id).fetch_optional(&self.readers).await?;
        let Some(row) = row else {
            return Ok(None);
        };
        let command: Command = serde_json::from_slice(row.try_get("command")?)?;
        ensure!(
            command.destination == destination,
            "plugin revocation audit scope differs"
        );
        Ok(Some(Claim {
            command,
            position: row.try_get("position")?,
            id,
        }))
    }

    /// 业务作用：仅使用本次已完成外送的原始投递资格标记审计成功。
    ///
    /// 参数说明:
    /// - `claim`：本进程已按要求写入并取得确认的操作及原租约。
    ///
    /// 返回：同一投递者仍拥有该记录时确认，已被接管或结果不明时保留原状态供重新核实。
    pub(in crate::admin) async fn confirm(&self, claim: &Claim) -> Result<()> {
        let changed = sqlx::query(
            "UPDATE naway_plugin_revocation_audit
            SET delivered_ms=floor(extract(epoch FROM clock_timestamp())*1000)::bigint
            WHERE cluster_id=$1 AND position=$2 AND claim_id=$3 AND delivered_ms IS NULL",
        )
        .bind(&self.cluster)
        .bind(claim.position)
        .bind(&claim.id)
        .execute(&self.readers)
        .await?;
        ensure!(
            changed.rows_affected() == 1,
            "plugin revocation audit claim replaced"
        );
        Ok(())
    }
}
