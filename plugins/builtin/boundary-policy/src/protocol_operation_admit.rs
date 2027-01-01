//! 对已验证订阅请求执行整批约束，不把协议确认权交给策略。

use naway_plugin::protocol_operation_admit::{Descriptor, Subscribe};

pub const PROTOCOL: Descriptor = Descriptor {
    id: "naway.protocol",
    api: 1,
    entry: "admit",
    implementation: include_bytes!("protocol_operation_admit.rs"),
    subscribe,
};

/// 业务作用: 对一个完整的合法订阅请求收紧批量预算，拒绝前不会修改会话状态。
///
/// 参数说明:
/// - `facts`：已校验的订阅过滤器个数及宿主批准的上限。
///
/// 返回: 真实请求的整批订阅均能纳入上限时放行。
fn subscribe(facts: Subscribe) -> bool {
    (1..=facts.maximum).contains(&facts.filters)
}
