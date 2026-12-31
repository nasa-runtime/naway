//! 集群撤权独占短事务容量，普通提案、外部审计和节点应答都不能占用撤权提交的保留连接。

mod audit;
mod read;
mod sync;

use crate::{
    admin::GatewaySnapshot,
    control::ownership::Owner,
    extensions::platform::revocation::{
        stream::{self, Entry},
        Command,
    },
};
use anyhow::{ensure, Context, Result};
use sqlx::{postgres::PgPoolOptions, PgPool, Row};
use std::time::Duration;

pub(in crate::admin) struct Authority {
    cluster: String,
    writer: PgPool,
    readers: PgPool,
    sync: PgPool,
}

pub(in crate::admin) enum Decision {
    Committed,
    Conflict,
    Unknown,
    Full,
}

/// 业务作用：为记录源和审计投递生成独立随机身份，不能以节点名或时间代替。
///
/// 参数说明: 无。
///
/// 返回：128 位随机值的十六进制表示，随机源不可用时拒绝开始操作。
fn nonce() -> Result<String> {
    let mut bytes = [0u8; 16];
    getrandom::getrandom(&mut bytes)
        .map_err(|_| anyhow::anyhow!("plugin authority entropy unavailable"))?;
    Ok(super::model::hex(&bytes))
}

/// 业务作用：沿用管理存储已验证的连接设置，保留撤权专用容量并约束等待时间。
///
/// 参数说明:
/// - `pool`：已验证结构、数据库和 schema 的管理连接池。
/// - `limit`：该类操作允许占用的最大连接数。
///
/// 返回：按需连接的独立池，未启用撤权时不创建额外数据库会话。
fn reserved(pool: &PgPool, limit: u32) -> PgPool {
    PgPoolOptions::new()
        .max_connections(limit)
        .min_connections(0)
        .acquire_timeout(Duration::from_secs(2))
        .idle_timeout(Duration::from_secs(60))
        .max_lifetime(Duration::from_secs(300))
        .connect_lazy_with(pool.connect_options().as_ref().clone())
}

impl Authority {
    /// 业务作用：把撤权读写固定到原管理集群，隔离长期占用的配置交付和工作流连接。
    ///
    /// 参数说明:
    /// - `pool`：同一数据库和 schema 的已验收连接。
    /// - `cluster`：管理存储绑定的集群。
    ///
    /// 返回：互不借用连接的紧急写入、回执与审计、节点同步通道。
    pub(super) fn new(pool: &PgPool, cluster: &str) -> Self {
        Self {
            cluster: cluster.into(),
            writer: reserved(pool, 2),
            readers: reserved(pool, 2),
            sync: reserved(pool, 4),
        }
    }

    /// 业务作用：管理存储退休时停止签发并排空专用数据库连接。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：写入、查询和同步通道均已关闭，不再取得新的数据库资格。
    pub(super) async fn close(&self) {
        tokio::join!(self.writer.close(), self.readers.close(), self.sync.close());
    }

    /// 业务作用：按当前管理成员和被冻结的项目归属求出整组确认目标，离线成员也要保留。
    ///
    /// 参数说明:
    /// - `snapshot`：完成主体鉴权的管理代。
    /// - `owner`：撤权作用的项目身份，平台动作覆盖全部受信成员。
    ///
    /// 返回：未启用当前集群、无可信目标或存在未登记的项目成员时拒绝发行。
    pub(in crate::admin) fn members<'a>(
        &self,
        snapshot: &'a GatewaySnapshot,
        owner: Option<&Owner>,
    ) -> Result<Vec<&'a str>> {
        let plan = snapshot
            .admin_management
            .as_ref()
            .filter(|plan| plan.plugin_revocations_enabled() && plan.can_issue(&self.cluster))
            .context("plugin revocation authority unavailable")?;
        let nodes = &plan
            .receiver
            .as_ref()
            .context("plugin receiver missing")?
            .nodes;
        let members: Vec<&str> = if let Some(owner) = owner {
            let (workspace, _) = snapshot
                .ownership
                .cluster_scope(&owner.workspace)
                .context("plugin revocation ownership missing")?;
            ensure!(
                workspace
                    .cluster_nodes
                    .iter()
                    .all(|id| nodes.contains_key(id)),
                "plugin revocation member unknown"
            );
            workspace.cluster_nodes.iter().map(String::as_str).collect()
        } else {
            nodes.keys().map(String::as_str).collect()
        };
        ensure!(
            !members.is_empty() && members.len() <= 4096,
            "plugin revocation target capacity"
        );
        Ok(members)
    }

    /// 业务作用：在唯一头行锁下保存操作、域水位、完整目标和审计意图。未知提交可用同一身份核实。
    ///
    /// 参数说明:
    /// - `command`：固定主体、原始对象身份与原因摘要的应急操作。
    /// - `nodes`：包括失联节点的原始确认范围。
    /// - `known`：当前签发目录是否认识新目标，不影响原操作按键核实。
    /// - `current`：取得锁后与提交前复验原管理配置及授权。
    ///
    /// 返回：明确提交或原意图重放时成立，换用不同意图、耗尽容量或失去权威时拒绝。
    pub(in crate::admin) async fn issue(
        &self,
        mut command: Command,
        nodes: &[&str],
        known: bool,
        current: impl Fn() -> bool,
    ) -> Result<Decision> {
        let cluster = &self.cluster;
        let mut tx = self.writer.begin().await?;
        // 记录源与集群同寿命。多个管理端同时接入时，只有首个已提交的身份有效。
        sqlx::query(
            "INSERT INTO naway_plugin_revocation_heads(cluster_id,source_id,watermark,digest)
            VALUES ($1,$2,0,$3) ON CONFLICT (cluster_id) DO NOTHING",
        )
        .bind(cluster)
        .bind(nonce()?)
        .bind(stream::INITIAL)
        .execute(&mut *tx)
        .await?;
        let head = sqlx::query("SELECT source_id,watermark,digest FROM naway_plugin_revocation_heads WHERE cluster_id=$1 FOR UPDATE")
            .bind(cluster).fetch_one(&mut *tx).await?;
        ensure!(current(), "plugin revocation authority changed");
        if let Some(bytes) = sqlx::query_scalar::<_, Vec<u8>>(
            "SELECT command FROM naway_plugin_revocations WHERE cluster_id=$1 AND operation_id=$2",
        )
        .bind(cluster)
        .bind(&command.id)
        .fetch_optional(&mut *tx)
        .await?
        {
            let original: Command = serde_json::from_slice(&bytes)?;
            // 重启或普通换代不能让同一请求再分配水位，也不能改变原操作的审计投递地址和目标。
            let same = original.principal == command.principal
                && original.target == command.target
                && original.reason_digest == command.reason_digest
                && original.binding.as_ref().map(|b| &b.owner)
                    == command.binding.as_ref().map(|b| &b.owner);
            tx.rollback().await?;
            return Ok(if same {
                Decision::Committed
            } else {
                Decision::Conflict
            });
        }
        if !known {
            tx.rollback().await?;
            return Ok(Decision::Unknown);
        }
        let watermark = head.try_get::<i64, _>("watermark")?;
        if watermark >= stream::LIMIT {
            tx.rollback().await?;
            return Ok(Decision::Full);
        }
        let position = watermark + 1;
        let domain = stream::domain(command.binding.as_ref().map(|b| &b.owner))?;
        let sequence: i64 = sqlx::query_scalar(
            "SELECT COALESCE(MAX(domain_sequence),0)+1 FROM naway_plugin_revocations
            WHERE cluster_id=$1 AND domain_digest=$2",
        )
        .bind(cluster)
        .bind(domain)
        .fetch_one(&mut *tx)
        .await?;
        let now: i64 =
            sqlx::query_scalar("SELECT floor(extract(epoch FROM clock_timestamp())*1000)::bigint")
                .fetch_one(&mut *tx)
                .await?;
        command.at_ms = now.try_into()?;
        let event = Entry::issue(
            &command,
            position,
            sequence,
            head.try_get("source_id")?,
            head.try_get("digest")?,
        )?;
        sqlx::query("INSERT INTO naway_plugin_revocations(cluster_id,position,domain_digest,domain_sequence,target_digest,digest,operation_id,command,committed_ms,target_count)
            VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)")
            .bind(cluster).bind(position).bind(&event.domain).bind(sequence).bind(&event.target)
            .bind(&event.digest).bind(&command.id).bind(serde_json::to_vec(&command)?)
            .bind(now).bind(i32::try_from(nodes.len())?).execute(&mut *tx).await?;
        // 在水位对外可见之前保存所有原目标，不根据当前观察列表缩减确认分母。
        let inserted = sqlx::query(
            "INSERT INTO naway_plugin_revocation_targets(cluster_id,position,node_id)
            SELECT $1,$2,id FROM unnest($3::text[]) AS member(id)",
        )
        .bind(cluster)
        .bind(position)
        .bind(nodes)
        .execute(&mut *tx)
        .await?;
        ensure!(
            inserted.rows_affected() == nodes.len() as u64,
            "incomplete plugin revocation targets"
        );
        sqlx::query("INSERT INTO naway_plugin_revocation_audit(cluster_id,position,destination) VALUES ($1,$2,$3)")
            .bind(cluster).bind(position).bind(&command.destination).execute(&mut *tx).await?;
        let changed = sqlx::query("UPDATE naway_plugin_revocation_heads SET watermark=$2,digest=$3 WHERE cluster_id=$1 AND watermark=$4")
            .bind(cluster).bind(position).bind(&event.digest).bind(watermark).execute(&mut *tx).await?;
        // 权威换代后旧请求不能扩大撤权范围。提交结果未知时只按原身份回读，不向节点提前发布。
        ensure!(
            changed.rows_affected() == 1 && current(),
            "plugin revocation authority superseded"
        );
        tx.commit().await?;
        Ok(Decision::Committed)
    }
}
