//! 定时会话检查只读取宿主确认的必要授权和单调时间。

use std::time::Duration;

/// 一次会话复验的宿主事实。
pub struct Session {
    pub active_grant: bool,
    pub elapsed: Duration,
    pub interval: Duration,
    pub max_age: Duration,
}

/// 发行版的会话复验入口。宿主持有期限、撤权和关闭传输的权限。
pub struct Descriptor {
    pub id: &'static str,
    pub api: u32,
    pub entry: &'static str,
    pub implementation: &'static [u8],
    pub revalidate: fn(Session) -> Option<Duration>,
}
