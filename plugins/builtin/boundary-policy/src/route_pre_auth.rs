//! 认证和正文读取之前的有限路由保护表。

use naway_plugin::route_pre_auth::{Descriptor, Request, Verdict};

pub const PRE_AUTH: Descriptor = Descriptor {
    id: "naway.ingress",
    api: 1,
    entry: "pre_auth",
    implementation: include_bytes!("route_pre_auth.rs"),
    decide,
};

/// 业务作用: 先满足路由强制下限，再确定当前入口是否需要额外来源证明。
///
/// 参数说明:
/// - `facts`：宿主确认的长度等级及边缘证据，策略来自同一代配置。
///
/// 返回: 继续、固定拒绝、长度超界或要求已批准的来源挑战。
fn decide(facts: Request) -> Verdict {
    if facts.deny {
        return Verdict::Deny;
    }
    if facts
        .max_body_bytes
        .is_some_and(|max| facts.length.is_none_or(|length| length > max))
    {
        return Verdict::BodyLimit;
    }
    if facts.challenge && !facts.verified_edge {
        return Verdict::RequireChallenge;
    }
    Verdict::Continue
}
