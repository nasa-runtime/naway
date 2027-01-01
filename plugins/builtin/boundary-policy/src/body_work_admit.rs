//! 让解码工作使用正文保护与原路由限制的交集。

use naway_plugin::body_work_admit::{Budget, Decision, Descriptor, Input};

pub const BODY_WORK: Descriptor = Descriptor {
    id: "naway.body",
    api: 1,
    entry: "admit",
    implementation: include_bytes!("body_work_admit.rs"),
    admit,
};

/// 业务作用: 禁止超出批准预算的正文解码，并为未知长度设定同一累计上界。
///
/// 参数说明:
/// - `facts`：宿主确认的编码、已知长度、解码可用资源和独立批准。
///
/// 返回: 只允许更严格的工作预算，明确超限或未获准时拒绝启动解码。
fn admit(facts: Input) -> Decision {
    if !facts.allowed {
        return Decision::Deny;
    }
    let budget = Budget {
        encoded_bytes: facts.host.encoded_bytes.min(facts.approved.encoded_bytes),
        decoded_bytes: facts.host.decoded_bytes.min(facts.approved.decoded_bytes),
        timeout_ms: facts.host.timeout_ms.min(facts.approved.timeout_ms),
    };
    if facts
        .declared_bytes
        .is_some_and(|length| length > budget.encoded_bytes)
    {
        Decision::Limit
    } else {
        Decision::Grant(budget)
    }
}
