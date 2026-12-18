//! 父操作、固定全目标、排他占位、幂等收据和首个事件属于同一个 operations 命名事务。

use super::{
    model::{Assessment, Preview},
    queue,
};
use crate::{
    admin::operations::{
        model::{hex, Error},
        store::{Store, DATASOURCE},
    },
    control::runtime_actions::{
        input::{decimal, Action, Selector},
        inspection::Outcome,
    },
};
use nasa::idempotency::{
    ExecutionLease, IdempotencyKey, IdempotencyOutcome, IdempotencyStore, RequestFingerprint,
    StoredResponse,
};
use sha2::{Digest, Sha256};

impl Store {
    /// 业务作用：把操作者复核的完整运行态条件一次受理为永久父操作，不缩减缺席目标或重新计算重放期限。
    ///
    /// 参数说明：
    /// - `preview`：同一原主体和范围下实际收集的全目标独立检查。
    /// - `expected`：请求明确确认的条件摘要。
    /// - `client_key`：同主体、同范围的有界幂等键。
    /// - `authorize`：在等待、写入和提交前复验精确活动快照及原入口权限。
    ///
    /// 返回：明确提交或原键重放的唯一身份；容量、条件变化与未知提交不改换身份或重发效果。
    pub(super) async fn submit_runtime(
        &self,
        preview: Preview,
        expected: &str,
        client_key: &str,
        authorize: &(dyn Fn() -> Result<(), Error> + Send + Sync),
    ) -> Result<String, Error> {
        // 未安装共享运行 owner 或进程配额时不能退回不计数的 append 路径，避免绕过跨业务域总上限。
        if !self.runtime_installed
            || !self.outbox_accounting_installed
            || self.workflow.get().is_none()
            || self.stopping.is_cancelled()
            || nasa::outbox::pgsql::outbox_tenant_quota_of(&self.plan.config.cluster_id) != Some(16)
        {
            return Err(Error::Unavailable);
        }
        if preview.cluster != self.plan.config.cluster_id
            || !crate::control::runtime_actions::command::hex(expected, 64)
            || client_key.is_empty()
            || client_key.len() > 128
            || client_key.chars().any(char::is_control)
        {
            return Err(Error::Invalid);
        }
        authorize()?;
        let execution_store = super::super::schema::runtime_actions::identity(self).await?;
        let request = serde_json::to_vec(&(
            &preview.principal,
            &preview.scope,
            &preview.action,
            &preview.operation_ms,
            expected,
        ))
        .map_err(|_| Error::Invalid)?;
        let fingerprint = RequestFingerprint(Sha256::digest(request).into());
        let key = IdempotencyKey {
            tenant: self.plan.config.cluster_id.clone(),
            subject: preview.principal.clone(),
            route_id: format!("runtime-actions:{}", preview.scope),
            client_key: client_key.into(),
        };
        let mut random = [0_u8; 16];
        getrandom::getrandom(&mut random).map_err(|_| Error::Unavailable)?;
        let id = hex(&random);
        let lease = ExecutionLease(random);
        self.transaction(Box::pin(async {
            authorize()?;
            match self.idempotency.begin(&key, fingerprint, lease).await.map_err(|_| Error::Unavailable)? {
                IdempotencyOutcome::Replay(response) => {
                    let original = String::from_utf8(response.body).map_err(|_| Error::Unavailable)?;
                    if !crate::control::runtime_actions::command::hex(&original, 32) {
                        return Err(Error::Unavailable);
                    }
                    authorize()?;
                    return Ok(original);
                }
                IdempotencyOutcome::FirstExecution => {}
                _ => return Err(Error::Conflict),
            }
            let mut connection = nasa::tx::pgsql::mandatory_conn_for(DATASOURCE).await.map_err(|_| Error::Unavailable)?;
            let created: i64 = sqlx::query_scalar("SELECT floor(extract(epoch FROM clock_timestamp()) * 1000)::bigint")
                .fetch_one(connection.as_mut()).await.map_err(database_error)?;
            let frozen = preview.freeze(execution_store, id.clone(), created as u64, expected).map_err(|_| Error::Conflict)?;
            let bytes = frozen.encode().map_err(|_| Error::Invalid)?;
            let digest: [u8; 32] = Sha256::digest(&bytes).into();
            let deadline = decimal(&frozen.deadline_at_ms).map_err(|_| Error::Invalid)? as i64;
            let expiry = frozen.expires_at_ms.as_deref().map(decimal).transpose().map_err(|_| Error::Invalid)?.map(|value| value as i64);
            let execute_after = match &frozen.action {
                Action::Connections { selector: Selector::Stale { grace_ms, .. } } => created + decimal(grace_ms).map_err(|_| Error::Invalid)? as i64,
                _ => created,
            };
            let kind = match &frozen.action {
                Action::Connections { .. } => "connections",
                Action::Blacklist { .. } => "blacklist",
                Action::InterfaceDisable { .. } => "interface_disable",
                Action::CacheInvalidate { .. } => "cache_invalidate",
            };
            // 永久域行锁、全库容量和完整冻结元数据由 INSERT 触发器一起裁决，不能先提交在线子集。
            sqlx::query("INSERT INTO naway_runtime_parents(cluster_id, operation_id, store_id, scope, principal, client_key, request_digest, condition_sha256, ingress_authority, action_kind, frozen, frozen_digest, target_count, created_at_ms, deadline_at_ms, expires_at_ms, execute_after_ms, updated_at_ms, next_at_ms) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$14,$14)")
                .bind(&frozen.cluster).bind(&id).bind(&frozen.execution_store).bind(&frozen.scope).bind(&frozen.principal).bind(client_key)
                .bind(fingerprint.0.as_slice()).bind(expected).bind(frozen.ingress_authority.as_slice()).bind(kind)
                .bind(&bytes).bind(digest.as_slice()).bind(frozen.target_count as i16).bind(created).bind(deadline).bind(expiry).bind(execute_after)
                .execute(connection.as_mut()).await.map_err(database_error)?;
            for (index, target) in frozen.targets.iter().enumerate() {
                let intent = frozen.intent(index).map_err(|_| Error::Invalid)?;
                let intent_digest = intent.as_ref().map(|intent| intent.fingerprint()).transpose().map_err(|_| Error::Invalid)?;
                let outcome = match &target.member.assessment {
                    Assessment::Unavailable => "unavailable",
                    Assessment::Checked { evidence, .. } => match evidence.outcome {
                        Outcome::Available { .. } => "available",
                        Outcome::Unsupported => "unsupported",
                    },
                };
                sqlx::query("INSERT INTO naway_runtime_targets(cluster_id, operation_id, target_index, node_id, original_boot_id, initial_outcome, intent_digest, settled, released, next_at_ms, updated_at_ms) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$8,$9,$9)")
                    .bind(&frozen.cluster).bind(&id).bind(index as i16).bind(&target.member.node_id).bind(&target.member.boot_id)
                    .bind(outcome).bind(intent_digest.as_ref().map(|value| value.as_slice())).bind(intent.is_none()).bind(created)
                    .execute(connection.as_mut()).await.map_err(database_error)?;
            }
            // 节点和实际共享域占位与父操作共同提交；租约自然过期也不会删除这些未关闭责任。
            for exclusion in frozen.exclusions().map_err(|_| Error::Invalid)? {
                sqlx::query("INSERT INTO naway_runtime_exclusions(cluster_id, exclusion_key, operation_id) VALUES($1,$2,$3)")
                    .bind(&frozen.cluster).bind(exclusion).bind(&id).execute(connection.as_mut()).await.map_err(database_error)?;
            }
            drop(connection);
            queue::append(&frozen.cluster, &id, 1).await?;
            if !self.idempotency.complete(&key, fingerprint, lease, StoredResponse { status: 201, body: id.as_bytes().to_vec(), headers: Vec::new() })
                .await.map_err(|_| Error::Unavailable)? {
                return Err(Error::Conflict);
            }
            authorize()?;
            Ok(id)
        })).await
    }
}

/// 业务作用：把持久门拒绝转为稳定业务分类，不暴露 SQL、连接信息或冻结正文。
///
/// 参数说明：
/// - `error`：同一受管事务返回的数据库错误。
///
/// 返回：容量、竞争与不可用的封闭分类；提交未知由外层事务保持独立语义。
pub(super) fn database_error(error: sqlx::Error) -> Error {
    match error
        .as_database_error()
        .and_then(|error| error.code())
        .as_deref()
    {
        Some("PNR02") => Error::Capacity,
        Some("23505" | "PNR01" | "PNR03" | "PNR04") => Error::Conflict,
        _ => Error::Unavailable,
    }
}
