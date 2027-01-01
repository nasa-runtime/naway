//! 已解析的协议操作在发布状态之前只暴露有限成本。

/// 一次已经完成 ACL 校验的 MQTT SUBSCRIBE 操作。
pub struct Subscribe {
    pub filters: usize,
    pub maximum: usize,
}

/// 发行版登记的 MQTT 操作批准入口。
pub struct Descriptor {
    pub id: &'static str,
    pub api: u32,
    pub entry: &'static str,
    pub implementation: &'static [u8],
    pub subscribe: fn(Subscribe) -> bool,
}
