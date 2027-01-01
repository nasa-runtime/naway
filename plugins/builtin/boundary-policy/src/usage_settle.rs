//! 以已确认的实体字节和批准的固定成本生成保守结算提议。

use naway_plugin::usage_settle::{Descriptor, Usage};

pub const USAGE: Descriptor = Descriptor {
    id: "naway.usage",
    api: 1,
    entry: "settle",
    implementation: include_bytes!("usage_settle.rs"),
    settle,
};

/// 业务作用: 把宿主确认的交付字节换算为额度，并保持原预留上界。
///
/// 参数说明:
/// - `usage`：宿主确认的累计字节、换算口径、固定成本和预留。
///
/// 返回: 用量与固定成本可完全纳入原预留时提出结算值，否则交给宿主保留原预留。
fn settle(usage: Usage) -> Option<u64> {
    if usage.bytes_per_unit == 0 {
        return None;
    }
    let units = usage
        .delivered_bytes
        .div_ceil(usage.bytes_per_unit)
        .checked_add(usage.surcharge_units)?;
    (units <= usage.reserved_units).then_some(units)
}
