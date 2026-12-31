//! 撤权记录独立保留，业务提案删除或执行暂停不能消除对旧授权的阻断。

pub(super) const MIGRATION: &str = concat!(
    "DO $$ BEGIN IF (SELECT shape FROM naway_plugin_rollout_schema WHERE singleton) IS DISTINCT FROM (",
    include_str!("../sql/plugin_rollout_shape.sql"),
    ") THEN RAISE EXCEPTION 'plugin rollout schema differs before revocation migration'; END IF; END $$;\n",
    include_str!("../sql/plugin_revocations.sql"),
    "\nINSERT INTO naway_plugin_revocation_schema(singleton,shape) SELECT TRUE,shape FROM (",
    include_str!("../sql/plugin_revocation_shape.sql"),
    ") AS initial_shape;\n"
);

pub(super) const SHAPE: &str = concat!(
    "SELECT shape::text FROM (",
    include_str!("../sql/plugin_revocation_shape.sql"),
    ") AS revocation_shape"
);
