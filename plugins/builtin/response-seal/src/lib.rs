//! 有界业务响应采用绑定时固定的封存模板。

use naway_plugin::response_seal::Descriptor;

pub const SEAL: Descriptor = Descriptor {
    id: "naway.response",
    api: 1,
    entry: "seal",
    implementation: include_bytes!("lib.rs"),
    select,
};

/// 业务作用: 为需要签封的成功表示选择本路由预批准的唯一模板。
///
/// 参数说明:
/// - `status`：经过所有响应变更后的最终状态。
/// - `approved`：部署方批准的本路由模板标识。
///
/// 返回: 已进入待交付成功表示时返回模板，业务失败沿用原处理路径。
fn select(status: u16, approved: &str) -> Option<&str> {
    (200..=299).contains(&status).then_some(approved)
}
