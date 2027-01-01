//! 新鲜公共表示未命中后，限定本次前台回源的批准范围。

/// 宿主已经完成缓存查找和可用的并发等待。
pub struct Miss {
    pub approved: bool,
}

/// 发行版登记的回填批准。缓存值和上游凭证仍由宿主持有。
pub struct Descriptor {
    pub id: &'static str,
    pub api: u32,
    pub entry: &'static str,
    pub implementation: &'static [u8],
    pub admit: fn(Miss) -> bool,
}
