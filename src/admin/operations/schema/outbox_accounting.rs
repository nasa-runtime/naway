//! 共享队列追加提交时计数门，旧工作流和运行态输入保持原摘要，不收编已有漂移。

pub(super) const MIGRATION: &str = concat!(
    "DO $$ BEGIN IF (SELECT shape FROM naway_operation_workflow_schema WHERE singleton) IS DISTINCT FROM (SELECT shape FROM (",
    include_str!("../workflow/sql/shape.sql"),
    ") AS workflow) OR (SELECT shape FROM naway_runtime_schema WHERE singleton) IS DISTINCT FROM (SELECT shape FROM (",
    include_str!("../runtime_actions/sql/shape.sql"),
    ") AS runtime) THEN RAISE EXCEPTION 'operations schema differs before shared queue accounting'; END IF; END $$;\n",
    "DO $$ DECLARE bound TEXT; BEGIN SELECT cluster_id INTO bound FROM naway_operation_namespace WHERE singleton; IF bound IS NULL OR (SELECT count(*) FROM outbox_tenant_quota) <> 1 OR NOT EXISTS (SELECT 1 FROM outbox_tenant_quota WHERE tenant_id = bound AND initialized AND in_flight BETWEEN 0 AND 16 AND in_flight = (SELECT count(*) FROM outbox_event WHERE tenant=bound AND NOT dispatched AND NOT dead)) OR EXISTS (SELECT 1 FROM outbox_event WHERE tenant<>bound OR aggregate_type NOT IN ('saga','naway.runtime-actions')) THEN RAISE EXCEPTION 'shared queue accounting differs; drain and stop previous writers before explicit workflow migration'; END IF; END $$;\n",
    "DO $$ BEGIN IF EXISTS (SELECT 1 FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname=current_schema() AND left(c.relname,24)='naway_outbox_accounting_') OR EXISTS (SELECT 1 FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname=current_schema() AND left(p.proname,24)='naway_outbox_accounting_') OR EXISTS (SELECT 1 FROM pg_catalog.pg_type t JOIN pg_catalog.pg_namespace n ON n.oid=t.typnamespace WHERE n.nspname=current_schema() AND left(t.typname,24)='naway_outbox_accounting_') THEN RAISE EXCEPTION 'shared queue accounting namespace contains unmanaged objects'; END IF; END $$;\n",
    include_str!("../workflow/sql/outbox_accounting.sql"),
    "\nUPDATE naway_operation_workflow_schema SET shape=(SELECT shape FROM (",
    include_str!("../workflow/sql/shape.sql"),
    ") AS current_shape) WHERE singleton;\nINSERT INTO naway_outbox_accounting_schema(singleton,shape) SELECT TRUE,shape FROM (",
    include_str!("../workflow/sql/outbox_accounting_shape.sql"),
    ") AS initial_shape;\n"
);

pub(super) const SHAPE: &str = concat!(
    "SELECT shape::text FROM (",
    include_str!("../workflow/sql/outbox_accounting_shape.sql"),
    ") AS accounting_shape"
);
