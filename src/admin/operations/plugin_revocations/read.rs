//! 回执只按已鉴权的项目身份与冻结名单读取，列表不返回操作者、原因或其它项目水位。
use super::{stream, Authority, Command, Owner};
use anyhow::{ensure, Result};
use serde_json::{json, Value};
use sqlx::Row;

impl Authority {
    /// 业务作用：返回已授权范围内最近的有限操作身份，供应急值守人员在断连后定位原始确认。
    ///
    /// 参数说明:
    /// - `owner`：项目操作只读取当前完整归属，平台身份可跨域核查。
    ///
    /// 返回：按持久顺序倒排的最近操作，节点仍需逐项查询。
    pub(in crate::admin) async fn recent(&self, owner: Option<&Owner>) -> Result<Value> {
        let scope = owner.map(|v| stream::domain(Some(v))).transpose()?;
        let records:Vec<String> = sqlx::query_scalar("SELECT operation_id FROM naway_plugin_revocations
            WHERE cluster_id=$1 AND ($2::text IS NULL OR domain_digest=$2) ORDER BY position DESC LIMIT 32")
            .bind(&self.cluster).bind(scope).fetch_all(&self.readers).await?;
        Ok(json!({"scope":"cluster","records":records}))
    }

    /// 业务作用：在一个数据库快照下核实原始目标、剩余许可上界和独立审计状态。
    ///
    /// 参数说明:
    /// - `id`：由原主体、范围路径和请求键共同生成的操作身份。
    /// - `owner`：当前请求的完整项目归属，平台请求可查询全域。
    ///
    /// 返回：缺少该作用域的记录时为空，证据缺失或分母变化时拒绝给出完成结论。
    pub(in crate::admin) async fn status(
        &self,
        id: &str,
        owner: Option<&Owner>,
    ) -> Result<Option<Value>> {
        let mut tx = self.readers.begin().await?;
        sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
            .execute(&mut *tx)
            .await?;
        let Some(row) = sqlx::query(
            "SELECT r.position,r.command,r.target_count,r.domain_sequence,
            r.domain_digest,r.target_digest,h.watermark,a.delivered_ms,r.committed_ms,
            floor(extract(epoch FROM clock_timestamp())*1000)::bigint AS observed_ms
            FROM naway_plugin_revocations r
            JOIN naway_plugin_revocation_heads h USING(cluster_id)
            JOIN naway_plugin_revocation_audit a USING(cluster_id,position)
            WHERE r.cluster_id=$1 AND r.operation_id=$2",
        )
        .bind(&self.cluster)
        .bind(id)
        .fetch_optional(&mut *tx)
        .await?
        else {
            return Ok(None);
        };
        let command: Command = serde_json::from_slice(row.try_get("command")?)?;
        let expected = command.binding.as_ref().map(|b| &b.owner);
        if owner.is_some() && owner != expected {
            return Ok(None);
        }
        let domain = stream::domain(expected)?;
        let position: i64 = row.try_get("position")?;
        let watermark: i64 = row.try_get("watermark")?;
        ensure!(
            command.id == id
                && watermark >= position
                && row.try_get::<&str, _>("domain_digest")? == domain
                && row.try_get::<&str, _>("target_digest")?
                    == stream::marker(&domain, &command.target)?
                && row.try_get::<i64, _>("committed_ms")? == i64::try_from(command.at_ms)?,
            "plugin revocation identity differs"
        );
        let members = sqlx::query(
            "SELECT t.node_id,t.detected_ms,t.blocked_ms,t.confirmed_ms,t.reclaimed_ms,
            l.expires_ms,l.checked_ms
            FROM naway_plugin_revocation_targets t
            LEFT JOIN naway_plugin_revocation_leases l USING(cluster_id,node_id)
            WHERE t.cluster_id=$1 AND t.position=$2 ORDER BY t.node_id LIMIT 4097",
        )
        .bind(&self.cluster)
        .bind(position)
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;
        // 过期和失联只能说明不应再有新许可，不能替代目标节点关于阻断或资源回收的事实。
        ensure!(
            members.len() == usize::try_from(row.try_get::<i32, _>("target_count")?)?
                && !members.is_empty(),
            "plugin revocation targets incomplete"
        );
        let mut targets = Vec::with_capacity(members.len());
        let mut confirmed = 0;
        let mut reclaimed = 0;
        for member in members {
            let persisted = member.try_get::<Option<i64>, _>("confirmed_ms")?;
            let ended = member.try_get::<Option<i64>, _>("reclaimed_ms")?;
            confirmed += usize::from(persisted.is_some());
            reclaimed += usize::from(ended.is_some());
            targets.push(json!({
                "node_id":member.try_get::<&str,_>("node_id")?,
                "detected_at_ms":member.try_get::<Option<i64>,_>("detected_ms")?,
                "blocked_at_ms":member.try_get::<Option<i64>,_>("blocked_ms")?,
                "confirmed_at_ms":persisted,
                "reclaimed_at_ms":ended,
                "last_contact_ms":member.try_get::<Option<i64>,_>("checked_ms")?,
                "last_lease_until_ms":member.try_get::<Option<i64>,_>("expires_ms")?,
            }));
        }
        let delivered = row.try_get::<Option<i64>, _>("delivered_ms")?.is_some();
        let mut result = json!({
            "scope":"cluster","operation_id":id,"sequence":row.try_get::<i64,_>("domain_sequence")?,
            "observed_ms":row.try_get::<i64,_>("observed_ms")?,
            "target":command.target,"committed_at_ms":command.at_ms,"durable":true,
            "audit":match (command.external_required,delivered) {
                (true,true)=>"external_confirmed",
                (true,false)=>"external_pending",
                (false,true)=>"local_confirmed",
                (false,false)=>"local_pending"
            },
            "fleet_coverage":if confirmed==targets.len() {"confirmed"} else {"pending"},
            "confirmed":confirmed,"reclaimed":reclaimed,"target_count":targets.len(),"targets":targets,
        });
        if owner.is_none() {
            result["watermark"] = json!(watermark);
            result["position"] = json!(position);
        }
        Ok(Some(result))
    }
}
