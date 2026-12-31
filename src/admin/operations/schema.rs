//! 显式迁移与只读结构复验；同一连接的锁和迁移生命周期由 NASA 管理。

use crate::config::operations::Plan;
use nasa::migration::pgsql::{MigrationMode, MigrationSettings, Migrator};
use sqlx::{postgres::PgPoolOptions, ConnectOptions, PgPool, SqlSafeStr};
use std::{str::FromStr, time::Duration};

mod aggregate;
mod certificates;
mod delivery;
mod material_execution;
mod material_impact;
mod outbox_accounting;
mod plugin_recovery;
mod plugin_reviews;
mod plugin_revocations;
mod plugin_rollouts;
pub(super) mod runtime_actions;
mod runtime_identity;
mod workflow;

pub(super) struct Installed {
    #[cfg(feature = "admin-grpc")]
    pub plugin_revocations: bool,
    #[cfg(all(feature = "node-actions", feature = "admin-operations-workflow-pgsql"))]
    pub plugin_reviews: bool,
    #[cfg(all(feature = "node-actions", feature = "admin-operations-workflow-pgsql"))]
    pub plugin_recovery: bool,
    #[cfg(all(feature = "node-actions", feature = "admin-operations-workflow-pgsql"))]
    pub plugin_restore: bool,
    #[cfg(all(feature = "node-actions", feature = "admin-operations-workflow-pgsql"))]
    pub plugin_rollouts: bool,
    pub workflow: bool,
    pub delivery: bool,
    pub certificates: bool,
    pub material_impact: bool,
    pub material_execution: bool,
    pub runtime_actions: bool,
    pub outbox_accounting: bool,
}

const MIGRATION: &str = concat!(
    include_str!("sql/proposals.sql"),
    "\nINSERT INTO naway_operation_schema(name, shape) SELECT 'proposals', shape FROM (\n",
    include_str!("sql/shape.sql"),
    "\n) AS initial_shape;\n"
);

// 追加结构前在迁移持有的 session 锁和事务内复验旧基线，不能将已有漂移登记为新权威。
const EPOCH_MIGRATION: &str = concat!(
    "DO $$ BEGIN IF (SELECT shape FROM naway_operation_schema WHERE name = 'proposals') IS DISTINCT FROM (SELECT shape FROM (",
    include_str!("sql/shape.sql"),
    ") AS previous_shape) THEN RAISE EXCEPTION 'operations schema structure differs from migration evidence'; END IF; END $$;\n",
    include_str!("sql/proposal_admission_epochs.sql"),
    "\nUPDATE naway_operation_schema SET shape = (SELECT base.shape || jsonb_build_object('protocol', protocol.shape) FROM (",
    include_str!("sql/shape.sql"),
    ") AS base CROSS JOIN (",
    include_str!("sql/epoch_shape.sql"),
    ") AS protocol) WHERE name = 'proposals';\n"
);

// 已交付迁移的输入保持不变；新合同先验证旧证据，再把容量函数纳入同一实际结构基线。
const CAPACITY_MIGRATION: &str = concat!(
    "DO $$ BEGIN IF (SELECT shape FROM naway_operation_schema WHERE name = 'proposals') IS DISTINCT FROM (SELECT base.shape || jsonb_build_object('protocol', protocol.shape) FROM (",
    include_str!("sql/shape.sql"),
    ") AS base CROSS JOIN (",
    include_str!("sql/epoch_shape.sql"),
    ") AS protocol) THEN RAISE EXCEPTION 'operations schema structure differs from migration evidence'; END IF; END $$;\n",
    include_str!("sql/proposal_capacity_contract.sql"),
    "\nUPDATE naway_operation_schema SET shape = (SELECT base.shape || jsonb_build_object('protocol', protocol.shape, 'capacity', capacity.shape) FROM (",
    include_str!("sql/shape.sql"),
    ") AS base CROSS JOIN (",
    include_str!("sql/epoch_shape.sql"),
    ") AS protocol CROSS JOIN (",
    include_str!("sql/capacity_shape.sql"),
    ") AS capacity) WHERE name = 'proposals';\n"
);

// 集群注册触发器与单行身份属于执行边界；先复验原合同，不能将任意旧结构纳入新证据。
const NAMESPACE_MIGRATION: &str = concat!(
    "DO $$ BEGIN IF (SELECT shape FROM naway_operation_schema WHERE name = 'proposals') IS DISTINCT FROM (SELECT base.shape || jsonb_build_object('protocol', protocol.shape, 'capacity', capacity.shape) FROM (",
    include_str!("sql/shape.sql"),
    ") AS base CROSS JOIN (",
    include_str!("sql/epoch_shape.sql"),
    ") AS protocol CROSS JOIN (",
    include_str!("sql/capacity_shape.sql"),
    ") AS capacity) THEN RAISE EXCEPTION 'operations schema structure differs from migration evidence'; END IF; END $$;\n",
    include_str!("sql/execution_namespace.sql"),
    "\nUPDATE naway_operation_schema SET shape = (SELECT base.shape || jsonb_build_object('protocol', protocol.shape, 'capacity', capacity.shape, 'namespace', namespace.shape) FROM (",
    include_str!("sql/shape.sql"),
    ") AS base CROSS JOIN (",
    include_str!("sql/epoch_shape.sql"),
    ") AS protocol CROSS JOIN (",
    include_str!("sql/capacity_shape.sql"),
    ") AS capacity CROSS JOIN (",
    include_str!("sql/namespace_shape.sql"),
    ") AS namespace) WHERE name = 'proposals';\n"
);

/// 业务作用：建立只承载持久管理操作的有界连接池，不使用全局数据面连接资源。
///
/// 参数说明：
/// - `plan`：已验证并冻结的数据库身份。
///
/// 返回：最多四条连接且获取、SQL和空闲事务均有限期的池；错误不包含 DSN。
pub(super) async fn connect(plan: &Plan) -> anyhow::Result<PgPool> {
    let options = sqlx::postgres::PgConnectOptions::from_str(&plan.database_url)
        .map_err(|_| anyhow::anyhow!("invalid operations database URL"))?
        .disable_statement_logging()
        .options([
            ("search_path", plan.config.schema.as_str()),
            ("statement_timeout", "3000"),
            ("lock_timeout", "2000"),
            ("idle_in_transaction_session_timeout", "5000"),
        ]);
    PgPoolOptions::new()
        .max_connections(4)
        .min_connections(0)
        .acquire_timeout(Duration::from_secs(2))
        .idle_timeout(Duration::from_secs(60))
        .max_lifetime(Duration::from_secs(300))
        .connect_with(options)
        .await
        .map_err(|_| anyhow::anyhow!("operations database connection unavailable"))
}

/// 业务作用：在开放管理请求前核对迁移摘要和实际数据库对象，显式初始化才允许 DDL。
///
/// 参数说明：
/// - `pool`：专用直连或 session pooling 连接池。
/// - `plan`：指定受管 schema 的冻结声明。
/// - `apply`：仅命令行显式初始化可置真。
/// - `with_workflow`：显式工作流初始化时补齐共享执行前置结构与聚合根索引；否则只验证已提交合同。
///
/// 返回：所有已安装结构匹配时返回工作流、交付、材料和影响合同的初始化事实；漂移或缺失阻断启动。
pub(super) async fn gate(
    pool: &PgPool,
    plan: &Plan,
    apply: bool,
    with_workflow: bool,
) -> anyhow::Result<Installed> {
    gate_inner(pool, plan, apply, with_workflow, false).await
}

/// 业务作用：为显式工作流升级只读复验旧结构，允许尚未追加聚合索引的受管合同进入维护路径。
///
/// 参数说明：
/// - `pool`：尚未安装后台任务的专用连接池。
/// - `plan`：当前完整配置选定的永久数据库身份。
///
/// 返回：旧账本与实际结构一致时返回安装事实；不执行 DDL，漂移与未知迁移仍拒绝。
pub(super) async fn inspect_workflow_migration(
    pool: &PgPool,
    plan: &Plan,
) -> anyhow::Result<Installed> {
    gate_inner(pool, plan, false, false, true).await
}

/// 业务作用：按启动或显式维护用途选择合同，并核对账本及实际数据库对象。
///
/// 参数说明：
/// - `pool`：专用受管连接池。
/// - `plan`：冻结的数据库身份与功能声明。
/// - `apply`：是否允许显式初始化写入结构。
/// - `with_workflow`：是否显式安装完整共享工作流。
/// - `allow_legacy_workflow`：仅显式工作流升级预检可接受缺少聚合索引的旧合同。
///
/// 返回：所选全部合同匹配时返回安装事实；缺失、漂移或越界用途拒绝后续动作。
async fn gate_inner(
    pool: &PgPool,
    plan: &Plan,
    apply: bool,
    with_workflow: bool,
    allow_legacy_workflow: bool,
) -> anyhow::Result<Installed> {
    let installed = installed_tail(pool).await?;
    let with_plugin_restore = installed >= 18 || (apply && with_workflow);
    let with_plugin_recovery = installed >= 17 || (apply && with_workflow);
    let with_plugin_revocations = installed >= 16 || (apply && with_workflow);
    // 仅显式工作流迁移可以扩展旧库。既有文档提案仍能使用原合同，插件审阅单独检查安装状态。
    let with_plugin_rollouts = installed >= 15 || (apply && with_workflow);
    let with_plugin_reviews = installed >= 14 || (apply && with_workflow);
    let with_identity = installed >= 13 || (apply && with_workflow);
    // 未升级的旧库只允许维护或关闭运行态执行后启动，不能受理无法持久保存的认证身份。
    anyhow::ensure!(
        allow_legacy_workflow || !plan.config.runtime_actions.enabled || with_identity,
        "runtime actions identity requires explicit workflow migration"
    );
    let with_accounting = installed >= 12 || (apply && with_workflow);
    // 开启任一共享执行域之前必须已有提交时计数门，旧结构只允许显式维护读取，不能热开后绕过。
    anyhow::ensure!(
        allow_legacy_workflow
            || with_accounting
            || (!plan.config.runtime_actions.enabled
                && !plan.config.execution.enabled
                && !plan.config.certificates.execution.enabled),
        "shared execution accounting requires explicit workflow migration"
    );
    let with_runtime = with_accounting || installed >= 11 || (apply && with_workflow);
    // 运行态开关不能隐式写入结构；显式工作流维护可以补齐，普通启动必须先已有合同。
    anyhow::ensure!(
        allow_legacy_workflow || !plan.config.runtime_actions.enabled || with_runtime,
        "runtime actions schema requires explicit workflow migration"
    );
    let with_aggregate = with_runtime || installed >= 10 || (apply && with_workflow);
    // 已有工作流的普通启动必须具备调度索引，避免先关闭执行启动后再热开启时绕过结构门。
    // 显式提案初始化仍可分步建立前置合同，只有工作流迁移会追加共享执行结构。
    anyhow::ensure!(
        apply
            || allow_legacy_workflow
            || (installed < 5
                && !plan.config.execution.enabled
                && !plan.config.certificates.execution.enabled)
            || with_aggregate,
        "aggregate dispatch schema requires explicit workflow migration"
    );
    // 显式共享执行初始化保留连续的永久前置合同；建立空表不授予材料业务权或装载密钥。
    let with_material_execution =
        with_aggregate || installed >= 9 || plan.config.certificates.execution.enabled;
    let with_material_impact = with_material_execution
        || installed >= 8
        || (plan.config.certificates.enabled && plan.config.certificates.impact_approvals.enabled);
    // 已安装材料合同不能随运行开关关闭而逃过结构复验；新启用则必须先由显式迁移建立完整前置结构。
    let with_certificates =
        installed >= 7 || plan.config.certificates.enabled || with_material_impact;
    let with_delivery = installed >= 6 || (apply && with_workflow) || with_certificates;
    let with_workflow = with_workflow || installed >= 5 || with_certificates;
    let mut migrations = vec![
        sqlx::migrate::Migration::new(
            1,
            "persistent operation proposals".into(),
            sqlx::migrate::MigrationType::Simple,
            MIGRATION.into_sql_str(),
            false,
        ),
        sqlx::migrate::Migration::new(
            2,
            "proposal admission epochs".into(),
            sqlx::migrate::MigrationType::Simple,
            EPOCH_MIGRATION.into_sql_str(),
            false,
        ),
        sqlx::migrate::Migration::new(
            3,
            "proposal capacity contract".into(),
            sqlx::migrate::MigrationType::Simple,
            CAPACITY_MIGRATION.into_sql_str(),
            false,
        ),
        sqlx::migrate::Migration::new(
            4,
            "execution cluster namespace".into(),
            sqlx::migrate::MigrationType::Simple,
            NAMESPACE_MIGRATION.into_sql_str(),
            false,
        ),
    ];
    if with_workflow {
        migrations.push(sqlx::migrate::Migration::new(
            5,
            "persistent operation workflow".into(),
            sqlx::migrate::MigrationType::Simple,
            workflow::MIGRATION.into_sql_str(),
            false,
        ));
    }
    if with_delivery {
        migrations.push(sqlx::migrate::Migration::new(
            6,
            "persistent target delivery".into(),
            sqlx::migrate::MigrationType::Simple,
            delivery::MIGRATION.into_sql_str(),
            false,
        ));
    }
    if with_certificates {
        migrations.push(sqlx::migrate::Migration::new(
            7,
            "encrypted certificate proposals".into(),
            sqlx::migrate::MigrationType::Simple,
            certificates::MIGRATION.into_sql_str(),
            false,
        ));
    }
    if with_material_impact {
        migrations.push(sqlx::migrate::Migration::new(
            8,
            "certificate impact approvals".into(),
            sqlx::migrate::MigrationType::Simple,
            material_impact::MIGRATION.into_sql_str(),
            false,
        ));
    }
    if with_material_execution {
        migrations.push(sqlx::migrate::Migration::new(
            9,
            "persistent material execution".into(),
            sqlx::migrate::MigrationType::Simple,
            material_execution::MIGRATION.into_sql_str(),
            false,
        ));
    }
    if with_aggregate {
        migrations.push(sqlx::migrate::Migration::new(
            10,
            "independent aggregate dispatch".into(),
            sqlx::migrate::MigrationType::Simple,
            aggregate::MIGRATION.into_sql_str(),
            false,
        ));
    }
    if with_runtime {
        migrations.push(sqlx::migrate::Migration::new(
            11,
            "persistent runtime actions".into(),
            sqlx::migrate::MigrationType::Simple,
            runtime_actions::MIGRATION.into_sql_str(),
            false,
        ));
    }
    if with_accounting {
        migrations.push(sqlx::migrate::Migration::new(
            12,
            "shared event quota accounting".into(),
            sqlx::migrate::MigrationType::Simple,
            outbox_accounting::MIGRATION.into_sql_str(),
            false,
        ));
    }
    if with_identity {
        migrations.push(sqlx::migrate::Migration::new(
            13,
            "runtime authenticated identity".into(),
            sqlx::migrate::MigrationType::Simple,
            runtime_identity::MIGRATION.into_sql_str(),
            false,
        ));
    }
    if with_plugin_reviews {
        migrations.push(sqlx::migrate::Migration::new(
            14,
            "plugin target reviews".into(),
            sqlx::migrate::MigrationType::Simple,
            plugin_reviews::MIGRATION.into_sql_str(),
            false,
        ));
    }
    if with_plugin_rollouts {
        migrations.push(sqlx::migrate::Migration::new(
            15,
            "plugin rollout controls".into(),
            sqlx::migrate::MigrationType::Simple,
            plugin_rollouts::MIGRATION.into_sql_str(),
            false,
        ));
    }
    if with_plugin_revocations {
        migrations.push(sqlx::migrate::Migration::new(
            16,
            "plugin revocation authority".into(),
            sqlx::migrate::MigrationType::Simple,
            plugin_revocations::MIGRATION.into_sql_str(),
            false,
        ));
    }
    if with_plugin_recovery {
        migrations.push(sqlx::migrate::Migration::new(
            17,
            "plugin recovery receipts".into(),
            sqlx::migrate::MigrationType::Simple,
            plugin_recovery::MIGRATION.into_sql_str(),
            false,
        ));
    }
    if with_plugin_restore {
        migrations.push(sqlx::migrate::Migration::new(
            18,
            "plugin recovery compensation".into(),
            sqlx::migrate::MigrationType::Simple,
            plugin_recovery::RESTORE.into_sql_str(),
            false,
        ));
    }
    let migrator = Migrator::with_migrations(migrations);
    let settings = MigrationSettings {
        mode: if apply {
            MigrationMode::Apply
        } else {
            MigrationMode::Validate
        },
        lock_timeout_ms: 5000,
        allow_dirty: false,
    };
    if let Err(error) =
        nasa::migration::pgsql::run_gate(pool, &plan.config.schema, &migrator, &settings).await
    {
        // 等待迁移锁期间另一入口可能已提交更长合同；只按已提交事实重新选择，未知尾部仍拒绝。
        let selected = if with_plugin_restore {
            18
        } else if with_plugin_recovery {
            17
        } else if with_plugin_revocations {
            16
        } else if with_plugin_rollouts {
            15
        } else if with_plugin_reviews {
            14
        } else if with_identity {
            13
        } else if with_accounting {
            12
        } else if with_runtime {
            11
        } else if with_aggregate {
            10
        } else if with_material_execution {
            9
        } else if with_material_impact {
            8
        } else if with_certificates {
            7
        } else if with_delivery {
            6
        } else if with_workflow {
            5
        } else {
            4
        };
        let committed = installed_tail(pool).await?;
        if committed > selected && committed <= 18 {
            return Box::pin(gate_inner(pool, plan, apply, false, allow_legacy_workflow)).await;
        }
        return Err(error.into());
    }
    // 迁移账本只证明曾应用的 SQL；结构基线还必须与当前 catalog 一致，避免丢失约束后继续受理。
    verify_shape(pool, "SELECT shape::text FROM naway_operation_schema WHERE name = 'proposals'", concat!(
        "SELECT (base.shape || jsonb_build_object('protocol', protocol.shape, 'capacity', capacity.shape, 'namespace', namespace.shape))::text FROM (",
        include_str!("sql/shape.sql"),
        ") AS base CROSS JOIN (",
        include_str!("sql/epoch_shape.sql"),
        ") AS protocol CROSS JOIN (",
        include_str!("sql/capacity_shape.sql"),
        ") AS capacity CROSS JOIN (",
        include_str!("sql/namespace_shape.sql"),
        ") AS namespace"
    )).await?;
    if with_workflow {
        verify_shape(
            pool,
            "SELECT shape::text FROM naway_operation_workflow_schema WHERE singleton",
            workflow::SHAPE,
        )
        .await?;
    }
    if with_delivery {
        verify_shape(
            pool,
            "SELECT shape::text FROM naway_delivery_schema WHERE singleton",
            delivery::SHAPE,
        )
        .await?;
    }
    if with_certificates {
        verify_shape(
            pool,
            "SELECT shape::text FROM naway_certificate_schema WHERE singleton",
            certificates::SHAPE,
        )
        .await?;
    }
    if with_material_impact {
        verify_shape(
            pool,
            "SELECT shape::text FROM naway_material_impact_schema WHERE singleton",
            material_impact::SHAPE,
        )
        .await?;
    }
    if with_material_execution {
        verify_shape(
            pool,
            "SELECT shape::text FROM naway_material_execution_schema WHERE singleton",
            material_execution::SHAPE,
        )
        .await?;
    }
    if with_runtime {
        verify_shape(
            pool,
            "SELECT shape::text FROM naway_runtime_schema WHERE singleton",
            runtime_actions::SHAPE,
        )
        .await?;
    }
    if with_accounting {
        verify_shape(
            pool,
            "SELECT shape::text FROM naway_outbox_accounting_schema WHERE singleton",
            outbox_accounting::SHAPE,
        )
        .await?;
    }
    if with_plugin_reviews {
        verify_shape(
            pool,
            "SELECT shape::text FROM naway_plugin_review_schema WHERE singleton",
            plugin_reviews::SHAPE,
        )
        .await?;
    }
    if with_plugin_rollouts {
        verify_shape(
            pool,
            "SELECT shape::text FROM naway_plugin_rollout_schema WHERE singleton",
            plugin_rollouts::SHAPE,
        )
        .await?;
    }
    if with_plugin_revocations {
        verify_shape(
            pool,
            "SELECT shape::text FROM naway_plugin_revocation_schema WHERE singleton",
            plugin_revocations::SHAPE,
        )
        .await?;
    }
    if with_plugin_recovery {
        verify_shape(
            pool,
            "SELECT shape::text FROM naway_plugin_recovery_schema WHERE singleton",
            plugin_recovery::SHAPE,
        )
        .await?;
    }
    Ok(Installed {
        #[cfg(feature = "admin-grpc")]
        plugin_revocations: with_plugin_revocations,
        #[cfg(all(feature = "node-actions", feature = "admin-operations-workflow-pgsql"))]
        plugin_rollouts: with_plugin_rollouts,
        #[cfg(all(feature = "node-actions", feature = "admin-operations-workflow-pgsql"))]
        plugin_reviews: with_plugin_reviews,
        #[cfg(all(feature = "node-actions", feature = "admin-operations-workflow-pgsql"))]
        plugin_recovery: with_plugin_recovery,
        #[cfg(all(feature = "node-actions", feature = "admin-operations-workflow-pgsql"))]
        plugin_restore: with_plugin_restore,
        workflow: with_workflow,
        delivery: with_delivery,
        certificates: with_certificates,
        material_impact: with_material_impact,
        material_execution: with_material_execution,
        runtime_actions: with_identity,
        outbox_accounting: with_accounting,
    })
}

/// 业务作用：只按已提交迁移账本选择需要验证的合同尾部，关闭运行开关不能回退数据库保护。
///
/// 参数说明：
/// - `pool`：已经固定 search_path 的独立管理连接池。
///
/// 返回：账本当前最大迁移编号；空库为零，未知尾部交给迁移器拒绝，读取失败不继续。
async fn installed_tail(pool: &PgPool) -> anyhow::Result<i64> {
    let read = async {
        let mut connection = super::connection::Reading::acquire(pool).await?;
        let exists: bool = sqlx::query_scalar("SELECT to_regclass('_sqlx_migrations') IS NOT NULL")
            .fetch_one(connection.as_mut())
            .await?;
        let installed = if exists {
            sqlx::query_scalar("SELECT coalesce(max(version), 0) FROM _sqlx_migrations")
                .fetch_one(connection.as_mut())
                .await?
        } else {
            0
        };
        connection.release().await;
        Ok::<_, sqlx::Error>(installed)
    };
    tokio::time::timeout(Duration::from_secs(6), read)
        .await
        .map_err(|_| anyhow::anyhow!("operations migration inspection timed out"))?
        .map_err(|_| anyhow::anyhow!("operations migration inspection unavailable"))
}

/// 业务作用：在同一有界物理连接中比对迁移证据与实际结构，取消时不遗留占池探测。
///
/// 参数说明：
/// - `pool`：当前持久权威的专用连接池。
/// - `expected`：读取唯一合同证据的编译期语句，不接受请求内容。
/// - `actual`：只查询 PostgreSQL catalog 的编译期语句。
///
/// 返回：两份结构完全相同才成功；缺证据、漂移、超时或传输异常都拒绝就绪。
async fn verify_shape(
    pool: &PgPool,
    expected: &'static str,
    actual: &'static str,
) -> anyhow::Result<()> {
    let read = async {
        let mut connection = super::connection::Reading::acquire(pool).await?;
        let expected: String = sqlx::query_scalar(expected)
            .fetch_one(connection.as_mut())
            .await?;
        let actual: String = sqlx::query_scalar(actual)
            .fetch_one(connection.as_mut())
            .await?;
        connection.release().await;
        Ok::<_, sqlx::Error>(expected == actual)
    };
    let same = tokio::time::timeout(Duration::from_secs(6), read)
        .await
        .map_err(|_| anyhow::anyhow!("operations schema inspection timed out"))?
        .map_err(|error| {
            if error
                .as_database_error()
                .and_then(sqlx::error::DatabaseError::code)
                .as_deref()
                == Some("57014")
            {
                // 取消的结构核对没有给出可信证据，保持就绪门关闭并区分缺表或断连。
                anyhow::anyhow!(
                    "operations schema inspection canceled by PostgreSQL (SQLSTATE 57014)"
                )
            } else {
                anyhow::anyhow!("operations schema evidence unavailable")
            }
        })?;
    anyhow::ensure!(
        same,
        "operations schema structure differs from migration evidence"
    );
    Ok(())
}
