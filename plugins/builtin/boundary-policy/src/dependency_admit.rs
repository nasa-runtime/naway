//! 为已批准的依赖收紧一次真实尝试的期限。

use naway_plugin::dependency_admit::{Descriptor, Input};
use std::time::Duration;

pub const DEPENDENCY: Descriptor = Descriptor {
    id: "naway.dependency",
    api: 1,
    entry: "admit",
    implementation: include_bytes!("dependency_admit.rs"),
    admit,
};

/// 业务作用: 核对实际依赖受众并保持现有授权期限，禁止退化为备用地址或任意执行。
///
/// 参数说明:
/// - `facts`：宿主冻结的批准受众、实际受众、策略状态和时限。
///
/// 返回: 目标一致、策略放行且有剩余时间时给出更小的时限。
fn admit(facts: Input<'_>) -> Option<Duration> {
    if facts.denied
        || facts.approved_uri != facts.actual_uri
        || facts.approved_path != facts.actual_path
    {
        return None;
    }
    let limit = facts.approved_timeout.min(facts.remaining);
    (!limit.is_zero()).then_some(limit)
}
