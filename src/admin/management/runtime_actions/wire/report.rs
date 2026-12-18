//! 效果报告按原意图的种类和共享角色复验，网络ACK不能补齐缺失的业务事实。

#[cfg(feature = "admin-operations-workflow-pgsql")]
use super::fields;
use super::{invalid, number};
use crate::{
    admin::management::protocol,
    control::runtime_actions::{
        command::Intent,
        report::{Observation, Reason, Report, Stage},
    },
};
use nasa::grpc::codegen::prost::Message as _;
use nasa::grpc::Status;

const MAX_REPORT: usize = 4096;

/// 业务作用：编码节点实际保留的原报告，计数和代号使用u64保持完整精度。
///
/// 参数说明：
/// - `report`：原head已经确认的受理或实际结果。
/// - `intent`：本次投递与永久槽共用的完整原意图。
///
/// 返回：阶段、证据和共享写者一致的类型化消息；非法组合不外发。
pub(in crate::admin::management) fn encode_report(
    report: &Report,
    intent: &Intent,
) -> Result<protocol::RuntimeActionReport, Status> {
    use protocol::runtime_action_report::Observation as Wire;
    report.validate(intent).map_err(|_| invalid())?;
    let observation = report
        .observation
        .as_ref()
        .map(|observation| {
            Ok::<_, Status>(match observation {
                Observation::Connections {
                    matched,
                    signalled,
                    remaining,
                } => Wire::Connections(protocol::RuntimeActionConnectionObservation {
                    matched: number(matched)?,
                    signalled: number(signalled)?,
                    remaining: number(remaining)?,
                }),
                Observation::Fact {
                    authority_written,
                    local_observed,
                    close_signals,
                } => Wire::Fact(protocol::RuntimeActionFactObservation {
                    authority_written: *authority_written,
                    local_observed: *local_observed,
                    close_signals: number(close_signals)?,
                }),
                Observation::Cache {
                    l1_invalidated,
                    l2_advanced,
                    generation,
                    generation_epoch,
                } => Wire::Cache(protocol::RuntimeActionCacheObservation {
                    l1_invalidated: *l1_invalidated,
                    l2_advanced: *l2_advanced,
                    generation: generation.as_deref().map(number).transpose()?,
                    generation_epoch: generation_epoch.clone(),
                }),
            })
        })
        .transpose()?;
    let value = protocol::RuntimeActionReport {
        schema: report.schema,
        intent_sha256: report.intent_sha256.to_vec(),
        stage: match report.stage {
            Stage::Unseen => protocol::RuntimeActionStage::Unseen,
            Stage::Prepared => protocol::RuntimeActionStage::Prepared,
            Stage::Entered => protocol::RuntimeActionStage::Entered,
            Stage::Completed => protocol::RuntimeActionStage::Completed,
            Stage::Rejected => protocol::RuntimeActionStage::Rejected,
            Stage::Closed => protocol::RuntimeActionStage::Closed,
        } as i32,
        cohort_before: report.cohort_before.as_deref().map(number).transpose()?,
        observation,
        rejection: match report.rejection {
            None => protocol::RuntimeActionReason::Unspecified,
            Some(Reason::ConditionChanged) => protocol::RuntimeActionReason::ConditionChanged,
            Some(Reason::Expired) => protocol::RuntimeActionReason::Expired,
            Some(Reason::PermissionDenied) => protocol::RuntimeActionReason::PermissionDenied,
            Some(Reason::Unsupported) => protocol::RuntimeActionReason::Unsupported,
            Some(Reason::Capacity) => protocol::RuntimeActionReason::Capacity,
            Some(Reason::RuntimeUnavailable) => protocol::RuntimeActionReason::RuntimeUnavailable,
            Some(Reason::Cancelled) => protocol::RuntimeActionReason::Cancelled,
        } as i32,
    };
    if value.encoded_len() > MAX_REPORT {
        return Err(invalid());
    }
    Ok(value)
}

/// 业务作用：在共享结果事务之前验证同一原报告，未知阶段、伪成功或错动作证据不进入数据库。
///
/// 参数说明：
/// - `value`：当前受管节点传来的有界报告。
/// - `intent`：共享操作中永久冻结的同一目标意图。
///
/// 返回：完整报告；身份、阶段、共享写者或固定字段不符时拒绝，不产生稳定效果。
#[cfg(feature = "admin-operations-workflow-pgsql")]
pub(in crate::admin::management) fn decode_report(
    value: protocol::RuntimeActionReport,
    intent: &Intent,
) -> Result<Report, Status> {
    use protocol::runtime_action_report::Observation as Wire;
    if value.encoded_len() > MAX_REPORT {
        return Err(invalid());
    }
    let stage = match protocol::RuntimeActionStage::try_from(value.stage) {
        Ok(protocol::RuntimeActionStage::Unseen) => Stage::Unseen,
        Ok(protocol::RuntimeActionStage::Prepared) => Stage::Prepared,
        Ok(protocol::RuntimeActionStage::Entered) => Stage::Entered,
        Ok(protocol::RuntimeActionStage::Completed) => Stage::Completed,
        Ok(protocol::RuntimeActionStage::Rejected) => Stage::Rejected,
        Ok(protocol::RuntimeActionStage::Closed) => Stage::Closed,
        _ => return Err(invalid()),
    };
    let rejection = match protocol::RuntimeActionReason::try_from(value.rejection) {
        Ok(protocol::RuntimeActionReason::Unspecified) => None,
        Ok(protocol::RuntimeActionReason::ConditionChanged) => Some(Reason::ConditionChanged),
        Ok(protocol::RuntimeActionReason::Expired) => Some(Reason::Expired),
        Ok(protocol::RuntimeActionReason::PermissionDenied) => Some(Reason::PermissionDenied),
        Ok(protocol::RuntimeActionReason::Unsupported) => Some(Reason::Unsupported),
        Ok(protocol::RuntimeActionReason::Capacity) => Some(Reason::Capacity),
        Ok(protocol::RuntimeActionReason::RuntimeUnavailable) => Some(Reason::RuntimeUnavailable),
        Ok(protocol::RuntimeActionReason::Cancelled) => Some(Reason::Cancelled),
        _ => return Err(invalid()),
    };
    let observation = value.observation.map(|observation| match observation {
        Wire::Connections(value) => Observation::Connections {
            matched: value.matched.to_string(),
            signalled: value.signalled.to_string(),
            remaining: value.remaining.to_string(),
        },
        Wire::Fact(value) => Observation::Fact {
            authority_written: value.authority_written,
            local_observed: value.local_observed,
            close_signals: value.close_signals.to_string(),
        },
        Wire::Cache(value) => Observation::Cache {
            l1_invalidated: value.l1_invalidated,
            l2_advanced: value.l2_advanced,
            generation: value.generation.map(|value| value.to_string()),
            generation_epoch: value.generation_epoch,
        },
    });
    let report = Report {
        schema: value.schema,
        intent_sha256: fields::fixed(value.intent_sha256)?,
        stage,
        cohort_before: value.cohort_before.map(|value| value.to_string()),
        observation,
        rejection,
    };
    report.validate(intent).map_err(|_| invalid())?;
    Ok(report)
}
