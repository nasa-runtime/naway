//! 由宿主提供冻结事实的出口策略。

use naway_plugin::subrequest::{Descriptor, Target};

pub const SUBREQUEST: Descriptor = Descriptor {
    id: "naway.subrequest",
    api: 1,
    entry: "authorize",
    implementation: include_bytes!("lib.rs"),
    authorize: authorize_subrequest,
};

/// 业务作用: 只批准独立登记的只读子目标，避免父请求放行扩大受众。
///
/// 参数说明:
/// - `approved`：路由保护要求钉住的子目标。
/// - `candidate`：宿主冻结的派发目标。
///
/// 返回: 受众、地址和路径均一致时允许准备该分支。
fn authorize_subrequest(approved: &Target<'_>, candidate: &Target<'_>) -> bool {
    approved == candidate
}
