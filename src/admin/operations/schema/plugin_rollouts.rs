//! 灰度事件使用独立的追加表，历史文档与单批批准不需要伪造空父操作。

pub(super) const MIGRATION: &str = concat!(
    "DO $$ BEGIN IF (SELECT shape FROM naway_plugin_review_schema WHERE singleton) IS DISTINCT FROM (",
    include_str!("../sql/plugin_review_shape.sql"),
    ") THEN RAISE EXCEPTION 'plugin review schema differs before rollout migration'; END IF; END $$;\n",
    include_str!("../sql/plugin_rollouts.sql"),
    "\nINSERT INTO naway_plugin_rollout_schema(singleton,shape) SELECT TRUE,shape FROM (",
    include_str!("../sql/plugin_rollout_shape.sql"),
    ") AS initial_shape;\n"
);

pub(super) const SHAPE: &str = concat!(
    "SELECT shape::text FROM (",
    include_str!("../sql/plugin_rollout_shape.sql"),
    ") AS plugin_shape"
);
