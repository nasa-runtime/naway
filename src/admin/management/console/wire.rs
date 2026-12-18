//! 管理协议逐字段转换固定用途，正文只通过原长度、摘要和连续分片传递。

use super::model::{self, Command, Family, Purpose, SourceFormat, Target};
use crate::admin::management::protocol;
use nasa::grpc::Status;

/// 业务作用：向已认证节点交付闭合用途与原始整数，不以JSON或自由路径描述远端行为。
///
/// 参数说明：
/// - `command`：已经通过完整业务合同验证的原声明。
/// - `signature`：本发行节点对该声明出具的独立用途证明。
///
/// 返回：精确有界协议消息；结构、整数或签名形状不同均拒绝，不带候选正文或用户凭据。
pub(in crate::admin::management) fn encode(
    command: &Command,
    signature: String,
) -> Result<protocol::ConsoleCommand, Status> {
    use protocol::console_command::Purpose as Wire;
    command
        .validate()
        .map_err(|_| Status::invalid_argument("invalid console command"))?;
    if signature.len() != 88 {
        return Err(Status::invalid_argument("invalid console proof"));
    }
    let purpose = match &command.purpose {
        Purpose::Sources {} => Wire::Sources(true),
        Purpose::SourceStatus {
            source,
        } => Wire::SourceStatus(source.clone()),
        Purpose::SourceExplain {
            source,
            offset,
            limit,
            etag,
        } => Wire::SourceExplain(protocol::ConsoleSourceExplain {
            source: source.clone(),
            offset: *offset,
            limit: *limit,
            etag: etag.clone(),
        }),
        Purpose::SourceExport {
            source,
            etag,
        } => Wire::SourceExport(protocol::ConsoleSourceCondition {
            source: source.clone(),
            etag: etag.clone(),
        }),
        Purpose::SourceCandidate {
            source,
            etag,
            diff,
            format,
        } => Wire::SourceCandidate(protocol::ConsoleSourceCandidate {
            source: source.clone(),
            etag: etag.clone(),
            diff: *diff,
            format: match format {
                SourceFormat::Json => 1,
                SourceFormat::Yaml => 2,
            },
        }),
        Purpose::Diagnostics {} => Wire::Diagnostics(true),
        Purpose::DiagnosticsPropose {} => Wire::DiagnosticsPropose(true),
        Purpose::DiagnosticsApprove {
            task,
            digest,
        } => Wire::DiagnosticsApprove(protocol::ConsoleDiagnosticApprove {
            task: task.clone(),
            digest: digest.clone(),
        }),
        Purpose::DiagnosticsStop {
            task,
        } => Wire::DiagnosticsStop(task.clone()),
        Purpose::DiagnosticsDownload {
            task,
        } => Wire::DiagnosticsDownload(task.clone()),
        Purpose::Resolve {
            family,
            original_request,
        } => Wire::Resolve(protocol::ConsoleResolve {
            family: match family {
                Family::Sources => 1,
                Family::Diagnostics => 2,
            },
            original_request_id: original_request.clone(),
        }),
    };
    Ok(protocol::ConsoleCommand {
        schema: command.schema,
        cluster_id: command.cluster.clone(),
        issuer_node_id: command.issuer.clone(),
        session: command.session.to_vec(),
        request_id: command.request_id.clone(),
        principal: command.principal.clone(),
        scope: command.scope.clone(),
        scope_authority_sha256: command.scope_authority.map(|digest| digest.to_vec()),
        target: Some(protocol::ConsoleTarget {
            node_id: command.target.node_id.clone(),
            boot_id: command.target.boot_id.clone(),
            config_version: decimal(&command.target.config_version)?,
        }),
        body_bytes: command.body_bytes,
        body_sha256: command.body_sha256.to_vec(),
        issued_at_ms: decimal(&command.issued_at_ms)?,
        expires_at_ms: decimal(&command.expires_at_ms)?,
        signature,
        purpose: Some(purpose),
    })
}

/// 业务作用：协议声明只进入本地明确允许的业务用途，未知枚举、空用途与含糊标志不产生执行权。
///
/// 参数说明：
/// - `wire`：同一有限RPC响应中收到的原类型化命令。
///
/// 返回：完整声明及待验证证明；只完成结构验证，不代替mTLS、原会话、当前权限和期限门。
pub(in crate::admin::management) fn decode(
    wire: protocol::ConsoleCommand,
) -> Result<(Command, String), Status> {
    use protocol::console_command::Purpose as Wire;
    let target = wire
        .target
        .ok_or_else(|| Status::invalid_argument("console target absent"))?;
    let purpose = match wire.purpose {
        Some(Wire::Sources(true)) => Purpose::Sources {},
        Some(Wire::SourceStatus(source)) => Purpose::SourceStatus {
            source,
        },
        Some(Wire::SourceExplain(value)) => Purpose::SourceExplain {
            source: value.source,
            offset: value.offset,
            limit: value.limit,
            etag: value.etag,
        },
        Some(Wire::SourceExport(value)) => Purpose::SourceExport {
            source: value.source,
            etag: value.etag,
        },
        Some(Wire::SourceCandidate(value)) => Purpose::SourceCandidate {
            source: value.source,
            etag: value.etag,
            diff: value.diff,
            format: match value.format {
                1 => SourceFormat::Json,
                2 => SourceFormat::Yaml,
                _ => return Err(Status::invalid_argument("console source format differs")),
            },
        },
        Some(Wire::Diagnostics(true)) => Purpose::Diagnostics {},
        Some(Wire::DiagnosticsPropose(true)) => Purpose::DiagnosticsPropose {},
        Some(Wire::DiagnosticsApprove(value)) => Purpose::DiagnosticsApprove {
            task: value.task,
            digest: value.digest,
        },
        Some(Wire::DiagnosticsStop(task)) => Purpose::DiagnosticsStop {
            task,
        },
        Some(Wire::DiagnosticsDownload(task)) => Purpose::DiagnosticsDownload {
            task,
        },
        Some(Wire::Resolve(value)) => Purpose::Resolve {
            family: match value.family {
                1 => Family::Sources,
                2 => Family::Diagnostics,
                _ => return Err(Status::invalid_argument("console lookup family differs")),
            },
            original_request: value.original_request_id,
        },
        _ => {
            return Err(Status::invalid_argument(
                "console purpose absent or ambiguous",
            ))
        }
    };
    let command = Command {
        schema: wire.schema,
        cluster: wire.cluster_id,
        issuer: wire.issuer_node_id,
        session: wire
            .session
            .try_into()
            .map_err(|_| Status::invalid_argument("console session differs"))?,
        request_id: wire.request_id,
        principal: wire.principal,
        scope: wire.scope,
        scope_authority: wire
            .scope_authority_sha256
            .map(|digest| {
                digest
                    .try_into()
                    .map_err(|_| Status::invalid_argument("console scope digest differs"))
            })
            .transpose()?,
        target: Target {
            node_id: target.node_id,
            boot_id: target.boot_id,
            config_version: target.config_version.to_string(),
        },
        purpose,
        body_bytes: wire.body_bytes,
        body_sha256: wire
            .body_sha256
            .try_into()
            .map_err(|_| Status::invalid_argument("console body digest differs"))?,
        issued_at_ms: wire.issued_at_ms.to_string(),
        expires_at_ms: wire.expires_at_ms.to_string(),
    };
    command
        .validate()
        .map_err(|_| Status::invalid_argument("invalid console command"))?;
    if wire.signature.len() != 88 {
        return Err(Status::invalid_argument("invalid console proof"));
    }
    Ok((command, wire.signature))
}

/// 业务作用：所有协议整数由已验证的规范u64文本转换，禁止浮点近似进入原目标身份。
///
/// 参数说明：
/// - `value`：配置代或绝对时间的精确文本。
///
/// 返回：原整数；非法或溢出保持固定协议错误。
fn decimal(value: &str) -> Result<u64, Status> {
    model::decimal(value).map_err(|_| Status::invalid_argument("console decimal differs"))
}
