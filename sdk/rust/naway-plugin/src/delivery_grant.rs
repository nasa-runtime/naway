//! 每次数据交付轮次只可收紧宿主给出的剩余字节预算。

/// 当前方向已经交付的字节和下一段想要取得的预算。
pub struct Delivery {
    pub delivered_bytes: u64,
    pub remaining_bytes: u64,
    pub planned_bytes: u64,
    pub max_window_bytes: u64,
}

/// 发行版的分段交付授权入口。
pub struct Descriptor {
    pub id: &'static str,
    pub api: u32,
    pub entry: &'static str,
    pub implementation: &'static [u8],
    pub grant: fn(Delivery) -> Option<u64>,
}
