//! 插件审阅独立保存逐节点凭据，普通提案继续保留原始正文和既有幂等身份。

pub(super) const MIGRATION: &str = concat!(
    "DO $$ BEGIN IF (SELECT shape FROM naway_operation_schema WHERE name = 'proposals') IS DISTINCT FROM (SELECT base.shape || jsonb_build_object('protocol', protocol.shape, 'capacity', capacity.shape, 'namespace', namespace.shape) FROM (",
    include_str!("../sql/shape.sql"),
    ") AS base CROSS JOIN (",
    include_str!("../sql/epoch_shape.sql"),
    ") AS protocol CROSS JOIN (",
    include_str!("../sql/capacity_shape.sql"),
    ") AS capacity CROSS JOIN (",
    include_str!("../sql/namespace_shape.sql"),
    ") AS namespace) THEN RAISE EXCEPTION 'proposal schema differs before plugin review migration'; END IF; END $$;\n",
    include_str!("../sql/plugin_reviews.sql"),
    "\nINSERT INTO naway_plugin_review_schema(singleton,shape) SELECT TRUE,shape FROM (",
    include_str!("../sql/plugin_review_shape.sql"),
    ") AS initial_shape;\n"
);

pub(super) const SHAPE: &str = concat!(
    "SELECT shape::text FROM (",
    include_str!("../sql/plugin_review_shape.sql"),
    ") AS plugin_shape"
);
