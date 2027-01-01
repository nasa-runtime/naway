//! 本机业务防重选择器，固定采用客户端申请的合规 Idempotency-Key。

use naway_plugin::operation_claim::{valid_key, Descriptor};

pub const CLAIM: Descriptor = Descriptor {
    id: "naway.operation",
    api: 1,
    entry: "claim",
    implementation: include_bytes!("lib.rs"),
    select,
};

/// 业务作用: 保留同一客户重发时声明的稳定业务键。
///
/// 参数说明:
/// - `key`：宿主从单一 Idempotency-Key 取得的只读字段。
///
/// 返回: 合规时返回原值；格式非法时要求宿主停止受理。
fn select(key: &str) -> Option<&str> {
    valid_key(key).then_some(key)
}
