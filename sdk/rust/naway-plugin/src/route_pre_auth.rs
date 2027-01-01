//! 入口早期裁决只消费宿主已确认的连接来源和正文长度等级。

/// 已编译的路由早期保护与本次请求的最小事实。
pub struct Request {
    pub length: Option<u64>,
    pub max_body_bytes: Option<u64>,
    pub deny: bool,
    pub challenge: bool,
    pub verified_edge: bool,
}

/// 每次早期检查只能产生一种宿主动作。
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Continue,
    Deny,
    BodyLimit,
    RequireChallenge,
}

/// 发行版登记的匹配路由保护入口。
pub struct Descriptor {
    pub id: &'static str,
    pub api: u32,
    pub entry: &'static str,
    pub implementation: &'static [u8],
    pub decide: fn(Request) -> Verdict,
}
