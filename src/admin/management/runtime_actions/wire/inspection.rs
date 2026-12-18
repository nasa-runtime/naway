//! 检查与持久动作使用不同wire合同，检查没有fence、执行角色或执行域字段。

#[cfg(feature = "admin-operations-workflow-pgsql")]
use super::number;
use super::{fields, input, invalid, protocol};
use crate::control::runtime_actions::inspection::{
    Command, EffectAuthority, Evidence, Outcome, Request, Target,
};
use nasa::grpc::{codegen::prost::Message as _, Status};

/// 业务作用：编码已经验证的完整只读条件，不借用执行投递中的fence或补偿控制位。
///
/// 参数说明：
/// - `command`：独立检查请求与短期会话。
/// - `signature`：对同一检查域出具的证明。
///
/// 返回：有界类型化检查；非法输入或证明形状拒绝。
#[cfg(feature = "admin-operations-workflow-pgsql")]
pub(in crate::admin::management) fn encode_inspection(
    command: Command,
    signature: String,
) -> Result<protocol::RuntimeInspectionOffer, Status> {
    command.message().map_err(|_| invalid())?;
    if signature.len() != 88 {
        return Err(invalid());
    }
    let request = command.request;
    let target = request.target;
    let offer = protocol::RuntimeInspectionOffer {
        request: Some(protocol::RuntimeInspectionRequest {
            schema: request.schema,
            inspection_id: request.inspection_id,
            principal: request.principal,
            scope: request.scope,
            action: Some(input::encode(request.action)?),
            target: Some(protocol::RuntimeInspectionTarget {
                node_id: target.node_id,
                boot_id: target.boot_id,
                config_version: number(&target.config_version)?,
                config_fingerprint: u64::from_str_radix(&target.config_fingerprint, 16)
                    .map_err(|_| invalid())?,
                baseline: Some(fields::encode_baseline(target.baseline)),
            }),
        }),
        issuer_node_id: command.issuer_node_id,
        session: command.session.to_vec(),
        issued_at_ms: number(&command.issued_at_ms)?,
        expires_at_ms: number(&command.expires_at_ms)?,
        signature,
    };
    if offer.encoded_len() > crate::admin::management::MAX_MESSAGE {
        return Err(invalid());
    }
    Ok(offer)
}

/// 业务作用：完整解码只读检查并拒绝缺失字段，不能用当前目录补齐签名原条件。
///
/// 参数说明：
/// - `offer`：当前认证响应中的有限检查消息。
///
/// 返回：待独立验签的原请求；非法形状、超界或不规范合同拒绝。
pub(in crate::admin::management) fn decode_inspection(
    offer: protocol::RuntimeInspectionOffer,
) -> Result<(Command, String), Status> {
    if offer.signature.len() != 88 || offer.encoded_len() > crate::admin::management::MAX_MESSAGE {
        return Err(invalid());
    }
    let request = offer.request.ok_or_else(invalid)?;
    let target = request.target.ok_or_else(invalid)?;
    let command = Command {
        request: Request {
            schema: request.schema,
            inspection_id: request.inspection_id,
            principal: request.principal,
            scope: request.scope,
            action: input::decode(request.action.ok_or_else(invalid)?)?,
            target: Target {
                node_id: target.node_id,
                boot_id: target.boot_id,
                config_version: target.config_version.to_string(),
                config_fingerprint: format!("{:016x}", target.config_fingerprint),
                baseline: fields::decode_baseline(target.baseline.ok_or_else(invalid)?)?,
            },
        },
        issuer_node_id: offer.issuer_node_id,
        session: fields::fixed(offer.session)?,
        issued_at_ms: offer.issued_at_ms.to_string(),
        expires_at_ms: offer.expires_at_ms.to_string(),
    };
    command.message().map_err(|_| invalid())?;
    Ok((command, offer.signature))
}

/// 业务作用：将实际节点条件编码为唯一结果用途，不附加执行成功或写者选择声明。
///
/// 参数说明：
/// - `evidence`：实际节点产生的严格条件结果。
/// - `request`：同次投递冻结的原请求。
///
/// 返回：原请求绑定的有界消息；身份不符拒绝。
pub(in crate::admin::management) fn encode_inspection_evidence(
    evidence: &Evidence,
    request: &Request,
) -> Result<protocol::RuntimeInspectionEvidence, Status> {
    use protocol::{
        runtime_inspection_available::Effect, runtime_inspection_evidence::Outcome as WireOutcome,
    };
    evidence.validate(request).map_err(|_| invalid())?;
    let outcome = match &evidence.outcome {
        Outcome::Unsupported => WireOutcome::Unsupported(true),
        Outcome::Available {
            authority_sha256,
            effect,
        } => WireOutcome::Available(protocol::RuntimeInspectionAvailable {
            authority_sha256: authority_sha256.to_vec(),
            effect: Some(match effect {
                EffectAuthority::Local => Effect::Local(true),
                EffectAuthority::Shared {
                    group,
                } => Effect::SharedGroup(group.clone()),
            }),
        }),
    };
    Ok(protocol::RuntimeInspectionEvidence {
        schema: evidence.schema,
        request_sha256: evidence.request_sha256.to_vec(),
        outcome: Some(outcome),
    })
}

/// 业务作用：接收检查结果时核对原请求与有限结果分支，空枚举不能被解释为本地可执行。
///
/// 参数说明：
/// - `value`：原认证会话返回的类型化条件结果。
/// - `request`：同一投递保存的完整请求。
///
/// 返回：严格绑定的当前证据；未知、矛盾或多余状态拒绝。
#[cfg(feature = "admin-operations-workflow-pgsql")]
pub(in crate::admin::management) fn decode_inspection_evidence(
    value: protocol::RuntimeInspectionEvidence,
    request: &Request,
) -> Result<Evidence, Status> {
    use protocol::{
        runtime_inspection_available::Effect, runtime_inspection_evidence::Outcome as WireOutcome,
    };
    let outcome = match value.outcome.ok_or_else(invalid)? {
        WireOutcome::Unsupported(true) => Outcome::Unsupported,
        WireOutcome::Available(value) => Outcome::Available {
            authority_sha256: fields::fixed(value.authority_sha256)?,
            effect: match value.effect.ok_or_else(invalid)? {
                Effect::Local(true) => EffectAuthority::Local,
                Effect::SharedGroup(group) => EffectAuthority::Shared {
                    group,
                },
                _ => return Err(invalid()),
            },
        },
        _ => return Err(invalid()),
    };
    let evidence = Evidence {
        schema: value.schema,
        request_sha256: fields::fixed(value.request_sha256)?,
        outcome,
    };
    evidence.validate(request).map_err(|_| invalid())?;
    Ok(evidence)
}
