//! 运行态身份合同只追加自身约束，永久操作、围栏和共享队列保持原状态。

pub(super) const MIGRATION: &str = concat!(
    "DO $$ BEGIN IF (SELECT shape FROM naway_runtime_schema WHERE singleton) IS DISTINCT FROM (SELECT shape FROM (",
    include_str!("../runtime_actions/sql/shape.sql"),
    ") AS runtime) OR (SELECT shape FROM naway_operation_workflow_schema WHERE singleton) IS DISTINCT FROM (SELECT shape FROM (",
    include_str!("../workflow/sql/shape.sql"),
    ") AS workflow) OR (SELECT shape FROM naway_outbox_accounting_schema WHERE singleton) IS DISTINCT FROM (SELECT shape FROM (",
    include_str!("../workflow/sql/outbox_accounting_shape.sql"),
    ") AS accounting) THEN RAISE EXCEPTION 'operations schema differs before runtime identity alignment'; END IF; END $$;\n",
    include_str!("../runtime_actions/sql/identity.sql"),
    "\nUPDATE naway_runtime_schema SET shape=(SELECT shape FROM (",
    include_str!("../runtime_actions/sql/shape.sql"),
    ") AS current_shape) WHERE singleton;\n"
);
