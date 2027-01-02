//! HTTPS 身份入口的输入与候选主体使用独立的传输投影，宿主仍决定信任边界。

mod lookup;

use super::Fault;
use base64::{engine::general_purpose::STANDARD, Engine as _};
use naway_processor::v1;
use serde_json::{json, Value};

/// 业务作用：只转换认证入口已获准接收的一种凭据，禁止混入原始头部或另一依赖的投影。
///
/// 参数说明:
/// - `input`：宿主当前认证入口冻结的凭据输入。
///
/// 返回：可传输的最小凭据对象；未协商的类型或无效字节不会出站。
pub(super) fn encode(input: &v1::AuthenticateInput) -> Result<Value, Fault> {
    use v1::authenticate_input::Credential;
    match input.credential.as_ref() {
        Some(Credential::Bearer(token)) if (1..=8192).contains(&token.len()) => Ok(json!({
            "credential": {
                "kind": "bearer",
                "value_base64": STANDARD.encode(token)
            }
        })),
        Some(Credential::Lookup(input)) => lookup::encode(input),
        // 缺失和无效凭据先由宿主判定，未获准的输入类型不向处理器投递。
        _ => Err(Fault::InvalidReply),
    }
}

/// 业务作用：把 HTTPS 返回的主体候选移交现有认证管道，保持主体寿命和业务对象由宿主复核。
///
/// 参数说明:
/// - `kind`：回应声明的候选主体类别。
/// - `subject`：回应声明的候选主体标识。
/// - `valid_for_ms`：从调用开始计算的建议有效期。
/// - `data`：已完成结构和重复字段检查的业务投影。
///
/// 返回：只在候选业务值是 JSON 对象时提供待批准的原宿主消息。
pub(super) fn proposal(
    kind: String,
    subject: String,
    valid_for_ms: u64,
    data: &Value,
) -> Result<v1::PrincipalProposal, Fault> {
    if !data.is_object() {
        return Err(Fault::InvalidReply);
    }
    Ok(v1::PrincipalProposal {
        kind,
        subject,
        valid_for_ms,
        principal_json: serde_json::to_vec(data).map_err(|_| Fault::InvalidReply)?,
    })
}
