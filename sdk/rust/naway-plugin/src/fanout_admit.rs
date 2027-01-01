//! 一次本地散发只按冻结的受众和业务帧成本裁决。

/// 本地受众集合的独立资源边界。
#[derive(Clone, Copy)]
pub struct Limit {
    pub members: usize,
    pub payload_bytes: usize,
    pub delivery_bytes: usize,
}

/// 宿主已冻结的接收方数量和唯一帧大小。
pub struct Batch {
    pub members: usize,
    pub payload_bytes: usize,
    pub limit: Limit,
}

/// 发行版登记的散发批准。宿主持有实际受众与队列。
pub struct Descriptor {
    pub id: &'static str,
    pub api: u32,
    pub entry: &'static str,
    pub implementation: &'static [u8],
    pub admit: fn(Batch) -> bool,
}
