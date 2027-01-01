//! 用量结算只读取宿主已确认的累计实体字节及本次预留。

/// 一次结算使用的规范事实。
#[derive(Clone, Copy)]
pub struct Usage {
    pub delivered_bytes: u64,
    pub bytes_per_unit: u64,
    pub surcharge_units: u64,
    pub reserved_units: u64,
}

/// 发行版登记的结算策略。账本、退款和响应实体由宿主持有。
pub struct Descriptor {
    pub id: &'static str,
    pub api: u32,
    pub entry: &'static str,
    pub implementation: &'static [u8],
    pub settle: fn(Usage) -> Option<u64>,
}
