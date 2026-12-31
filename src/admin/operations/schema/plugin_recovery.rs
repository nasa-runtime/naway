//! 封闭决议在原事务内冻结工作流与投递，安装前后都需校验三方的关系结构。

pub(super) const MIGRATION: &str = concat!(
    "DO $$ BEGIN IF (SELECT shape FROM naway_plugin_revocation_schema WHERE singleton) IS DISTINCT FROM (",
    include_str!("../sql/plugin_revocation_shape.sql"),
    ") OR (SELECT shape FROM naway_operation_workflow_schema WHERE singleton) IS DISTINCT FROM (",
    include_str!("../workflow/sql/shape.sql"),
    ") OR (SELECT shape FROM naway_delivery_schema WHERE singleton) IS DISTINCT FROM (",
    include_str!("../execution/sql/shape.sql"),
    ") THEN RAISE EXCEPTION 'operations schema differs before plugin recovery initialization'; END IF; END $$;\n",
    include_str!("../sql/plugin_recovery.sql"),
    "\nUPDATE naway_operation_workflow_schema SET shape = (",
    include_str!("../workflow/sql/shape.sql"),
    ") WHERE singleton;\nUPDATE naway_delivery_schema SET shape = (",
    include_str!("../execution/sql/shape.sql"),
    ") WHERE singleton;\nINSERT INTO naway_plugin_recovery_schema(singleton,shape) SELECT TRUE,shape FROM (",
    include_str!("../sql/plugin_recovery_shape.sql"),
    ") AS initial_shape;\n"
);

pub(super) const RESTORE: &str = concat!(
    "DO $$ BEGIN IF (SELECT shape FROM naway_plugin_recovery_schema WHERE singleton) IS DISTINCT FROM (",
    include_str!("../sql/plugin_recovery_shape.sql"),
    ") THEN RAISE EXCEPTION 'operations schema differs before plugin restoration'; END IF; END $$;\n",
    include_str!("../sql/plugin_restore.sql"),
    "\nUPDATE naway_plugin_recovery_schema SET shape = (",
    include_str!("../sql/plugin_recovery_shape.sql"),
    ") WHERE singleton;\n"
);

pub(super) const SHAPE: &str = concat!(
    "SELECT shape::text FROM (",
    include_str!("../sql/plugin_recovery_shape.sql"),
    ") AS recovery_shape"
);
