//! 用原方向的有限余量分配新交付窗口。

use naway_plugin::delivery_grant::{Delivery, Descriptor};

pub const DELIVERY: Descriptor = Descriptor {
    id: "naway.delivery",
    api: 1,
    entry: "grant",
    implementation: include_bytes!("delivery_grant.rs"),
    grant,
};

/// 业务作用: 在宿主实际移交数据前，保证本段不会扩大原方向的交付许可。
///
/// 参数说明:
/// - `facts`：当前方向的已交付字节、剩余预算及下一段计划。
///
/// 返回: 返回可由宿主划给本段的非零字节数；无余量或累计溢出时停止。
fn grant(facts: Delivery) -> Option<u64> {
    let amount = facts
        .remaining_bytes
        .min(facts.planned_bytes)
        .min(facts.max_window_bytes);
    if amount == 0 || facts.delivered_bytes.checked_add(amount).is_none() {
        return None;
    }
    Some(amount)
}
