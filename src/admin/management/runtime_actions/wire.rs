//! 运行态wire只承载有限oneof合同，不能把任意JSON、路径或补偿方向注入节点。

mod input;
mod inspection;
mod report;

pub(in crate::admin::management) use inspection::{decode_inspection, encode_inspection_evidence};
#[cfg(feature = "admin-operations-workflow-pgsql")]
pub(in crate::admin::management) use inspection::{decode_inspection_evidence, encode_inspection};

#[cfg(feature = "admin-operations-workflow-pgsql")]
pub(in crate::admin::management) use report::decode_report;
pub(in crate::admin::management) use report::encode_report;

use crate::{
    admin::management::{actions::fields, protocol},
    control::runtime_actions::{
        command::{Command, Delivery, EffectRole, Intent, Phase, Target},
        input::decimal,
    },
};
use nasa::grpc::codegen::prost::Message as _;
use nasa::grpc::Status;

/// 业务作用：将已确认原意图移动到固定运行态消息，不复制候选JSON或继承配置Saga的补偿字段。
///
/// 参数说明：
/// - `command`：已经取得共享租约并通过业务合同验证的完整命令。
/// - `signature`：当前发行者对同一运行态消息出具的证明。
///
/// 返回：可交给受管gRPC的有限消息；非法意图或证明形状拒绝，不授予发送资格。
#[cfg(feature = "admin-operations-workflow-pgsql")]
pub(in crate::admin::management) fn encode_offer(
    command: Command,
    signature: String,
) -> Result<protocol::RuntimeActionOffer, Status> {
    command.message().map_err(|_| invalid())?;
    if signature.len() != 88 {
        return Err(invalid());
    }
    let delivery = protocol::ActionDelivery {
        issuer_node_id: command.delivery.issuer_node_id,
        receiving_boot_id: command.delivery.receiving_boot_id,
        fence: command.delivery.fence,
        session: command.delivery.session.to_vec(),
        issued_at_ms: number(&command.delivery.issued_at_ms)?,
        expires_at_ms: number(&command.delivery.expires_at_ms)?,
        resolve_compensation: false,
    };
    let offer = protocol::RuntimeActionOffer {
        schema: command.schema,
        intent: Some(encode_intent(command.intent)?),
        phase: match command.phase {
            Phase::Prepare => protocol::RuntimeActionPhase::Prepare,
            Phase::Execute => protocol::RuntimeActionPhase::Execute,
            Phase::Query => protocol::RuntimeActionPhase::Query,
            Phase::Cancel => protocol::RuntimeActionPhase::Cancel,
            Phase::Release => protocol::RuntimeActionPhase::Release,
        } as i32,
        delivery: Some(delivery),
        signature,
    };
    if offer.encoded_len() > crate::admin::management::MAX_MESSAGE {
        return Err(invalid());
    }
    Ok(offer)
}

/// 业务作用：在验签前封闭运行态消息的枚举、固定字节和用途，未知phase不能成为默认执行。
///
/// 参数说明：
/// - `offer`：本次受管响应中的单个有界类型化消息。
///
/// 返回：待验证签名的完整命令与原证明；缺失、歧义、补偿标志或非法合同拒绝。
pub(in crate::admin::management) fn decode_offer(
    offer: protocol::RuntimeActionOffer,
) -> Result<(Command, String), Status> {
    if offer.schema != 1
        || offer.signature.len() != 88
        || offer.encoded_len() > crate::admin::management::MAX_MESSAGE
    {
        return Err(invalid());
    }
    let phase = match protocol::RuntimeActionPhase::try_from(offer.phase) {
        Ok(protocol::RuntimeActionPhase::Prepare) => Phase::Prepare,
        Ok(protocol::RuntimeActionPhase::Execute) => Phase::Execute,
        Ok(protocol::RuntimeActionPhase::Query) => Phase::Query,
        Ok(protocol::RuntimeActionPhase::Cancel) => Phase::Cancel,
        Ok(protocol::RuntimeActionPhase::Release) => Phase::Release,
        _ => return Err(invalid()),
    };
    let delivery = offer.delivery.ok_or_else(invalid)?;
    // 运行态没有配置补偿方向，即使共用投递字段也不能接受该用途的证明或控制位。
    if delivery.resolve_compensation {
        return Err(invalid());
    }
    let command = Command {
        schema: offer.schema,
        intent: decode_intent(offer.intent.ok_or_else(invalid)?)?,
        phase,
        delivery: Delivery {
            issuer_node_id: delivery.issuer_node_id,
            receiving_boot_id: delivery.receiving_boot_id,
            session: fields::fixed(delivery.session)?,
            fence: delivery.fence,
            issued_at_ms: delivery.issued_at_ms.to_string(),
            expires_at_ms: delivery.expires_at_ms.to_string(),
        },
    };
    command.message().map_err(|_| invalid())?;
    Ok((command, offer.signature))
}

/// 业务作用：移动原冻结目标与共享角色，宽整数只转类型化u64，不经过浮点或文本重编码。
///
/// 参数说明：
/// - `intent`：业务合同已经验证的完整原意图。
///
/// 返回：完整节点、永久基线与独立执行域；不读取当前目录或补选写者。
#[cfg(feature = "admin-operations-workflow-pgsql")]
fn encode_intent(intent: Intent) -> Result<protocol::RuntimeActionIntent, Status> {
    let effect = match intent.target.effect {
        EffectRole::Local => protocol::RuntimeActionEffect {
            kind: protocol::RuntimeActionEffectKind::Local as i32,
            group: String::new(),
            writer: String::new(),
        },
        EffectRole::SharedWriter {
            group,
        } => protocol::RuntimeActionEffect {
            kind: protocol::RuntimeActionEffectKind::SharedWriter as i32,
            group,
            writer: String::new(),
        },
        EffectRole::SharedObserver {
            group,
            writer,
        } => protocol::RuntimeActionEffect {
            kind: protocol::RuntimeActionEffectKind::SharedObserver as i32,
            group,
            writer,
        },
    };
    Ok(protocol::RuntimeActionIntent {
        schema: intent.schema,
        execution_store: intent.execution_store,
        operation_id: intent.operation_id,
        target_index: intent.target_index,
        target_count: intent.target_count,
        principal: intent.principal,
        scope: intent.scope,
        authority_sha256: intent.authority_sha256.to_vec(),
        created_at_ms: number(&intent.created_at_ms)?,
        deadline_at_ms: number(&intent.deadline_at_ms)?,
        expires_at_ms: intent.expires_at_ms.as_deref().map(number).transpose()?,
        action: Some(input::encode(intent.action)?),
        target: Some(protocol::RuntimeActionTarget {
            node_id: intent.target.node_id,
            boot_id: intent.target.boot_id,
            config_version: number(&intent.target.config_version)?,
            config_fingerprint: u64::from_str_radix(&intent.target.config_fingerprint, 16)
                .map_err(|_| invalid())?,
            baseline: Some(fields::encode_baseline(intent.target.baseline)),
            effect: Some(effect),
        }),
    })
}

/// 业务作用：在原生业务合同之前拒绝缺失目标和歧义角色，不用当前节点状态补齐消息字段。
///
/// 参数说明：
/// - `intent`：尚未验签的原始类型化字段。
///
/// 返回：有待完整验证的冻结意图；未知role、角色多余字段和固定长度错误均拒绝。
fn decode_intent(intent: protocol::RuntimeActionIntent) -> Result<Intent, Status> {
    let target = intent.target.ok_or_else(invalid)?;
    let effect = target.effect.ok_or_else(invalid)?;
    let effect = match protocol::RuntimeActionEffectKind::try_from(effect.kind) {
        Ok(protocol::RuntimeActionEffectKind::Local)
            if effect.group.is_empty() && effect.writer.is_empty() =>
        {
            EffectRole::Local
        }
        Ok(protocol::RuntimeActionEffectKind::SharedWriter) if effect.writer.is_empty() => {
            EffectRole::SharedWriter {
                group: effect.group,
            }
        }
        Ok(protocol::RuntimeActionEffectKind::SharedObserver) => EffectRole::SharedObserver {
            group: effect.group,
            writer: effect.writer,
        },
        _ => return Err(invalid()),
    };
    Ok(Intent {
        schema: intent.schema,
        execution_store: intent.execution_store,
        operation_id: intent.operation_id,
        target_index: intent.target_index,
        target_count: intent.target_count,
        principal: intent.principal,
        scope: intent.scope,
        authority_sha256: fields::fixed(intent.authority_sha256)?,
        created_at_ms: intent.created_at_ms.to_string(),
        deadline_at_ms: intent.deadline_at_ms.to_string(),
        expires_at_ms: intent.expires_at_ms.map(|value| value.to_string()),
        action: input::decode(intent.action.ok_or_else(invalid)?)?,
        target: Target {
            node_id: target.node_id,
            boot_id: target.boot_id,
            config_version: target.config_version.to_string(),
            config_fingerprint: format!("{:016x}", target.config_fingerprint),
            baseline: fields::decode_baseline(target.baseline.ok_or_else(invalid)?)?,
            effect,
        },
    })
}

/// 业务作用：把原生规范十进制转换为无损wire整数，禁止前导零或浮点形式进入另一身份编码。
///
/// 参数说明：
/// - `value`：原业务合同中的规范整数文本。
///
/// 返回：精确u64；非法编码拒绝转换。
fn number(value: &str) -> Result<u64, Status> {
    decimal(value).map_err(|_| invalid())
}

/// 业务作用：为非法管理字段生成固定低敏错误，不把选择器、正文或底层地址返回远端。
///
/// 参数说明: 无。
///
/// 返回：固定INVALID_ARGUMENT状态，不包含原输入。
fn invalid() -> Status {
    Status::invalid_argument("invalid runtime wire contract")
}
