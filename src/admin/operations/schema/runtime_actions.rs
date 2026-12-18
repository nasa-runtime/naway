//! 运行态父操作追加独立永久域，旧持久合同在同一迁移事务内复验。

#[cfg(feature = "admin-operations-workflow-pgsql")]
use crate::admin::operations::{
    connection::Reading,
    model::{hex, Error},
    store::{Store, DATASOURCE},
};

pub(super) const MIGRATION: &str = concat!(
    "DO $$ BEGIN IF (SELECT shape FROM naway_operation_schema WHERE name = 'proposals') IS DISTINCT FROM (SELECT base.shape || jsonb_build_object('protocol', protocol.shape, 'capacity', capacity.shape, 'namespace', namespace.shape) FROM (",
    include_str!("../sql/shape.sql"),
    ") AS base CROSS JOIN (",
    include_str!("../sql/epoch_shape.sql"),
    ") AS protocol CROSS JOIN (",
    include_str!("../sql/capacity_shape.sql"),
    ") AS capacity CROSS JOIN (",
    include_str!("../sql/namespace_shape.sql"),
    ") AS namespace) OR (SELECT shape FROM naway_operation_workflow_schema WHERE singleton) IS DISTINCT FROM (SELECT shape FROM (",
    include_str!("../workflow/sql/shape.sql"),
    ") AS workflow) OR (SELECT shape FROM naway_delivery_schema WHERE singleton) IS DISTINCT FROM (SELECT shape FROM (",
    include_str!("../execution/sql/shape.sql"),
    ") AS delivery) OR (SELECT shape FROM naway_certificate_schema WHERE singleton) IS DISTINCT FROM (SELECT shape FROM (",
    include_str!("../certificates/sql/shape.sql"),
    ") AS certificates) OR (SELECT shape FROM naway_material_impact_schema WHERE singleton) IS DISTINCT FROM (SELECT shape FROM (",
    include_str!("../certificates/impact/sql/shape.sql"),
    ") AS impact) OR (SELECT shape FROM naway_material_execution_schema WHERE singleton) IS DISTINCT FROM (SELECT shape FROM (",
    include_str!("../certificates/execution/sql/shape.sql"),
    ") AS material_execution) THEN RAISE EXCEPTION 'operations schema structure differs before runtime initialization'; END IF; END $$;\n",
    "DO $$ BEGIN IF EXISTS (SELECT 1 FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = current_schema() AND left(c.relname, 14) = 'naway_runtime_') OR EXISTS (SELECT 1 FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace WHERE n.nspname = current_schema() AND left(p.proname, 14) = 'naway_runtime_') OR EXISTS (SELECT 1 FROM pg_catalog.pg_type t JOIN pg_catalog.pg_namespace n ON n.oid = t.typnamespace WHERE n.nspname = current_schema() AND left(t.typname, 14) = 'naway_runtime_') THEN RAISE EXCEPTION 'runtime namespace contains unmanaged objects'; END IF; END $$;\n",
    include_str!("../runtime_actions/sql/tables.sql"),
    include_str!("../runtime_actions/sql/fence.sql"),
    include_str!("../runtime_actions/sql/parents.sql"),
    include_str!("../runtime_actions/sql/exclusions.sql"),
    include_str!("../runtime_actions/sql/targets.sql"),
    include_str!("../runtime_actions/sql/acquire.sql"),
    "\nINSERT INTO naway_runtime_schema(singleton, shape) SELECT TRUE, shape FROM (",
    include_str!("../runtime_actions/sql/shape.sql"),
    ") AS initial_shape;\n"
);

pub(super) const SHAPE: &str = concat!(
    "SELECT shape::text FROM (",
    include_str!("../runtime_actions/sql/shape.sql"),
    ") AS runtime_shape"
);

/// 业务作用：仅在显式工作流维护中登记随机永久执行域，重复维护保留原身份和水位。
///
/// 参数说明：
/// - `store`：已复验旧集群绑定且本轮结构迁移明确完成的命名事务 owner。
///
/// 返回：明确提交的原或新永久身份；未知提交交由同集群下次维护回读，不生成替代身份。
#[cfg(feature = "admin-operations-workflow-pgsql")]
pub(in crate::admin::operations) async fn initialize(store: &Store) -> Result<String, Error> {
    let mut random = [0_u8; 32];
    getrandom::getrandom(&mut random).map_err(|_| Error::Unavailable)?;
    let candidate = hex(&random);
    store
        .transaction(Box::pin(async {
            let mut connection = nasa::tx::pgsql::mandatory_conn_for(DATASOURCE)
                .await
                .map_err(|_| Error::Unavailable)?;
            // 创建只允许一次；冲突回读既有域，不能以新随机值覆盖仍承载未知操作的永久水位。
            sqlx::query("INSERT INTO naway_runtime_fence(singleton, cluster_id, store_id) VALUES(TRUE, $1, $2) ON CONFLICT(singleton) DO NOTHING")
                .bind(&store.plan.config.cluster_id)
                .bind(&candidate)
                .execute(connection.as_mut())
                .await
                .map_err(|_| Error::Unavailable)?;
            let identity = sqlx::query_scalar("SELECT store_id FROM naway_runtime_fence WHERE singleton AND cluster_id = $1")
                .bind(&store.plan.config.cluster_id)
                .fetch_optional(connection.as_mut())
                .await
                .map_err(|_| Error::Unavailable)?
                .ok_or(Error::Conflict)?;
            Ok(identity)
        }))
        .await
}

/// 业务作用：只读确认已经显式建立的运行态执行身份，普通启动和状态查询不补写缺失权威。
///
/// 参数说明：
/// - `store`：当前集群与同一持久连接池。
///
/// 返回：精确绑定当前集群的规范永久身份；未安装、缺行、串集群或读取异常均拒绝。
#[cfg(feature = "admin-operations-workflow-pgsql")]
pub(in crate::admin::operations) async fn identity(store: &Store) -> Result<String, Error> {
    if !store.runtime_installed {
        return Err(Error::Unavailable);
    }
    let value: Option<String> = store
        .read_query(async {
            let mut connection = Reading::acquire(&store.pool).await?;
            let value = sqlx::query_scalar(
                "SELECT store_id FROM naway_runtime_fence WHERE singleton AND cluster_id = $1",
            )
            .bind(&store.plan.config.cluster_id)
            .fetch_optional(connection.as_mut())
            .await?;
            connection.release().await;
            Ok(value)
        })
        .await?;
    let value = value.ok_or(Error::Unavailable)?;
    if value.len() != 64
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(Error::Unavailable);
    }
    Ok(value)
}
