//! 已获准的账户视图作为唯一认证输入，原查询参数继续由宿主保留。

use super::Fault;
use naway_processor::v1::{lookup_input, LookupInput};
use serde_json::{json, Value};

/// 业务作用：转换本次认证的固定账户读取结果，保留命中、未命中及原有效期的区别。
///
/// 参数说明:
/// - `input`：宿主完成受管查询后已按入口和签发合同裁剪的结果。
///
/// 返回：可投递的独立账户凭据；主体、字段对象或保守期限无法确认时拒绝。
pub(super) fn encode(input: &LookupInput) -> Result<Value, Fault> {
    let result = match input.result.as_ref() {
        Some(lookup_input::Result::Miss(_)) => json!({"kind": "miss"}),
        Some(lookup_input::Result::Hit(hit)) => {
            let data =
                crate::extensions::json::decode(&hit.data_json).map_err(|_| Fault::InvalidReply)?;
            // 账户身份和期限作为协议元数据保留，业务对象中的同名字段不能替代它们。
            if hit.subject.is_empty() || hit.ttl_ms == 0 || !data.is_object() {
                return Err(Fault::InvalidReply);
            }
            json!({
                "kind": "hit",
                "subject": hit.subject,
                "ttl_ms": hit.ttl_ms,
                "data": data,
            })
        }
        None => return Err(Fault::InvalidReply),
    };
    Ok(json!({"credential": {
        "kind": "lookup",
        "alias": input.alias,
        "result": result,
    }}))
}
