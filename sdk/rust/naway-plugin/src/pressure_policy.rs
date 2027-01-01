//! 压力策略只消费已封存本地窗口的聚合计数。

/// 逐路由封存的请求压力样本。
pub struct Sample {
    pub observed: u64,
    pub threshold: u64,
}

/// 宿主认可的下一窗口动作。
pub enum Action {
    Preserve,
    PauseNew,
}

/// 发行版登记的压力策略入口。
pub struct Descriptor {
    pub id: &'static str,
    pub api: u32,
    pub entry: &'static str,
    pub implementation: &'static [u8],
    pub decide: fn(Sample) -> Action,
}
