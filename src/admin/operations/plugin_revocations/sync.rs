//! 同步只在锁内比较已持久前缀。一次请求可以取一页，或以完整前缀换取有限租约。

use super::{nonce, stream, Authority};
use crate::admin::management::{
    RevocationSyncEntry, RevocationSyncRequest, RevocationSyncResponse,
};
use anyhow::{ensure, Result};
use sqlx::Row;

impl Authority {
    /// 业务作用：在撤权头行的共享锁内核实节点前缀、确认原目标并决定是否允许短时离线运行。
    ///
    /// 参数说明:
    /// - `request`：受信节点本次随机挑战、上次落盘身份和回收进度。
    /// - `issuer`：本次管理快照中具有签发资格的节点标识。
    ///
    /// 返回：同一持久读点内的有界记录页或新鲜许可，存储回退、域变更或前缀不符时拒绝。
    pub(in crate::admin) async fn synchronize(
        &self,
        request: &RevocationSyncRequest,
        issuer: &str,
    ) -> Result<RevocationSyncResponse> {
        let cluster = &self.cluster;
        let position = request.position;
        ensure!(
            (0..=stream::LIMIT).contains(&position)
                && (0..=position).contains(&request.reclaimed_through)
                && (3..=60).contains(&request.offline_seconds)
                && (position == 0 || (request.detected_ms > 0 && request.blocked_ms > 0))
                && (request.snapshot_end == 0 || request.snapshot_end > position),
            "invalid plugin synchronization cursor"
        );
        let mut tx = self.sync.begin().await?;
        // 首个合法节点也能初始化空源，不能在已有水位被删除时凭节点旧证据重建源。
        if request.source_id.is_empty() {
            ensure!(
                position == 0 && request.snapshot_end == 0,
                "plugin revocation source missing"
            );
            sqlx::query(
                "INSERT INTO naway_plugin_revocation_heads(cluster_id,source_id,watermark,digest)
                VALUES ($1,$2,0,$3) ON CONFLICT (cluster_id) DO NOTHING",
            )
            .bind(cluster)
            .bind(nonce()?)
            .bind(stream::INITIAL)
            .execute(&mut *tx)
            .await?;
        }
        // 续租与撤权使用同一头行，先取得锁的事务决定本轮许可是否覆盖最新记录。
        let head=sqlx::query("SELECT source_id,watermark,digest FROM naway_plugin_revocation_heads WHERE cluster_id=$1 FOR SHARE")
            .bind(cluster).fetch_one(&mut *tx).await?;
        let source_id: String = head.try_get("source_id")?;
        let watermark: i64 = head.try_get("watermark")?;
        let digest: String = head.try_get("digest")?;
        let end = if request.snapshot_end == 0 {
            watermark
        } else {
            request.snapshot_end
        };
        ensure!(
            (request.source_id.is_empty() || source_id == request.source_id)
                && position <= end
                && end <= watermark,
            "plugin revocation authority or watermark changed"
        );
        let expected = if position == 0 {
            stream::INITIAL.into()
        } else {
            sqlx::query_scalar::<_, String>(
                "SELECT digest FROM naway_plugin_revocations WHERE cluster_id=$1 AND position=$2",
            )
            .bind(cluster)
            .bind(position)
            .fetch_one(&mut *tx)
            .await?
        };
        ensure!(
            expected == request.digest && (position != watermark || expected == digest),
            "plugin revocation prefix differs"
        );
        let checked_ms: i64 =
            sqlx::query_scalar("SELECT floor(extract(epoch FROM clock_timestamp())*1000)::bigint")
                .fetch_one(&mut *tx)
                .await?;
        let mut entries = Vec::new();
        let mut offline_seconds = 0;
        if position < end {
            // 每页均使用首次读取的固定截止位置。追赶期间有新撤权时本页不授予任何续期。
            let rows=sqlx::query("SELECT position,domain_digest,domain_sequence,target_digest,committed_ms,digest
                FROM naway_plugin_revocations WHERE cluster_id=$1 AND position>$2 AND position<=$3 ORDER BY position LIMIT 48")
                .bind(cluster).bind(position).bind(end).fetch_all(&mut *tx).await?;
            ensure!(
                rows.len() == usize::try_from((end - position).min(48))?,
                "plugin revocation gap"
            );
            for row in rows {
                entries.push(RevocationSyncEntry {
                    position: row.try_get("position")?,
                    domain: row.try_get("domain_digest")?,
                    sequence: row.try_get("domain_sequence")?,
                    target: row.try_get("target_digest")?,
                    committed_ms: row.try_get("committed_ms")?,
                    digest: row.try_get("digest")?,
                });
            }
        } else {
            ensure!(
                position == watermark,
                "plugin revocation snapshot incomplete"
            );
            offline_seconds = request.offline_seconds;
        }
        // 两个启动身份不可同时获权。旧进程的租约结束前新进程只能等待，禁止把旧进程的回收证据移交。
        let expires_ms = checked_ms + i64::from(offline_seconds) * 1000;
        let accepted=sqlx::query("INSERT INTO naway_plugin_revocation_leases AS l(cluster_id,node_id,boot_id,position,checked_ms,expires_ms)
            VALUES ($1,$2,$3,$4,$5,$6)
            ON CONFLICT (cluster_id,node_id) DO UPDATE SET boot_id=excluded.boot_id,
                position=excluded.position,checked_ms=excluded.checked_ms,expires_ms=GREATEST(l.expires_ms,excluded.expires_ms)
            WHERE l.checked_ms<=excluded.checked_ms AND
                ((l.boot_id=excluded.boot_id AND l.position<=excluded.position) OR l.expires_ms<=excluded.checked_ms)")
            .bind(cluster).bind(&request.node_id).bind(&request.boot_id).bind(position)
            .bind(checked_ms).bind(expires_ms).execute(&mut *tx).await?;
        ensure!(
            accepted.rows_affected() == 1,
            "plugin revocation node lease changed"
        );
        if position > 0 {
            // 只有下一次请求携带完整落盘摘要才能确认，回收按已证明全部退出的连续前缀单独推进。
            sqlx::query(
                "UPDATE naway_plugin_revocation_targets SET
                detected_ms=COALESCE(detected_ms,$4),blocked_ms=COALESCE(blocked_ms,$5),
                confirmed_ms=COALESCE(confirmed_ms,$6),
                reclaimed_ms=CASE WHEN position<=$7 THEN $6 ELSE NULL END
                WHERE cluster_id=$1 AND node_id=$2 AND position<=$3 AND reclaimed_ms IS NULL
                    AND (confirmed_ms IS NULL OR position<=$7)",
            )
            .bind(cluster)
            .bind(&request.node_id)
            .bind(position)
            .bind(request.detected_ms)
            .bind(request.blocked_ms)
            .bind(checked_ms)
            .bind(request.reclaimed_through)
            .execute(&mut *tx)
            .await?;
        }
        // 先提交确认和最长离线期限，数据库结果未知时不能签发早于持久证据的许可。
        tx.commit().await?;
        Ok(RevocationSyncResponse {
            cluster_id: cluster.clone(),
            issuer_node_id: issuer.into(),
            source_id,
            snapshot_end: end,
            watermark,
            digest,
            checked_ms,
            offline_seconds,
            entries,
            signature: String::new(),
        })
    }
}
