//! 复核短期会话许可，裁决只可保持或收紧原寿命。

use naway_plugin::session_revalidate::{Descriptor, Session};
use std::time::Duration;

pub const SESSION: Descriptor = Descriptor {
    id: "naway.session",
    api: 1,
    entry: "revalidate",
    implementation: include_bytes!("session_revalidate.rs"),
    revalidate,
};

/// 业务作用: 仅在原授权有效时继续会话，复验周期不能把会话延长到绝对期限之后。
///
/// 参数说明:
/// - `facts`：宿主确认的权限、生命周期时长和经编译的期限。
///
/// 返回: 返回下次复验前的最大间隔，授权无效或寿命耗尽时关闭。
fn revalidate(facts: Session) -> Option<Duration> {
    if !facts.active_grant {
        return None;
    }
    let remaining = facts.max_age.checked_sub(facts.elapsed)?;
    let next = facts.interval.min(remaining);
    (!next.is_zero()).then_some(next)
}
