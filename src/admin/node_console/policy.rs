//! 接入端只冻结本次显式范围；节点继续独立复验自己的同名主体与原生资源权限。

use super::{model, Error};
use crate::{
    admin::{
        self,
        management::console::model::{Family, Purpose},
        AdminIdentity, AdminState,
    },
    config::{
        model::{AdminAction, AdminResource},
        GatewaySnapshot,
    },
    control::ownership::config::Action,
};
use std::sync::Arc;

/// 业务作用：让来源工作区读写与平台诊断使用各自精确权限，不因 Cluster/Read 或工作区角色扩大领域权力。
///
/// 参数说明：
/// - `snapshot`：当前入口完整认证与归属目录。
/// - `identity`：HTTP 认证结果中的真实主体和权限。
/// - `scope`：原请求显式选择的业务范围。
/// - `family`：固定来源或诊断领域。
/// - `purpose`：具体用途，目录读取为空。
///
/// 返回：工作区完整权限摘要或平台空摘要；不合法、匿名兼容、缺主体或精确权限不足均拒绝。
pub(super) fn authorize(
    snapshot: &GatewaySnapshot,
    identity: &AdminIdentity,
    scope: &str,
    family: Family,
    purpose: Option<&Purpose>,
) -> Result<Option<[u8; 32]>, Error> {
    if !model::scope(scope)
        || !snapshot.admin_auth.enabled
        || !snapshot.admin_auth.rbac_enabled
        || !snapshot.admin_auth.principals.iter().any(|value| {
            value.id == identity.principal_id
                && identity.permissions == Some(value.permission_bits())
        })
    {
        return Err(Error::Denied);
    }
    if let Some(workspace) = scope.strip_prefix("workspace.") {
        let candidate = matches!(purpose, Some(Purpose::SourceCandidate { .. }));
        if family != Family::Sources
            || !snapshot.ownership.allows(
                &identity.principal_id,
                workspace,
                if candidate {
                    Action::Write
                } else {
                    Action::Read
                },
            )
        {
            return Err(Error::Denied);
        }
        let (_, authority) = snapshot
            .ownership
            .cluster_scope(workspace)
            .ok_or(Error::Denied)?;
        return Ok(Some(*authority));
    }
    if !identity.allows(AdminResource::Cluster, AdminAction::Read) {
        return Err(Error::Denied);
    }
    let allowed = match family {
        Family::Sources => {
            identity.allows(AdminResource::Config, AdminAction::Read)
                && (!matches!(purpose, Some(Purpose::SourceCandidate { .. }))
                    || identity.allows(AdminResource::Config, AdminAction::DryRun))
        }
        Family::Diagnostics => match purpose {
            Some(
                Purpose::DiagnosticsPropose {}
                | Purpose::DiagnosticsApprove {
                    ..
                }
                | Purpose::DiagnosticsStop {
                    ..
                },
            ) => identity.allows(AdminResource::Diagnostics, AdminAction::Write),
            None
            | Some(Purpose::Resolve {
                ..
            }) => {
                identity.allows(AdminResource::Diagnostics, AdminAction::Read)
                    || identity.allows(AdminResource::Diagnostics, AdminAction::Write)
            }
            _ => identity.allows(AdminResource::Diagnostics, AdminAction::Read),
        },
    };
    if allowed {
        Ok(None)
    } else {
        Err(Error::Denied)
    }
}

/// 业务作用：在每次异步等待后重新认证原凭据，权限换代不能让旧节点正文交付给已撤权的调用者。
///
/// 参数说明：
/// - `state`：当前接入状态。
/// - `snapshot`：请求开始时冻结的完整实例。
/// - `parts`：同一个 HTTP 请求的认证与 Origin 上下文。
/// - `principal`：最初真实认证主体。
///
/// 返回：原实例和主体仍当前时成功；换代、撤权、退出或跨源拒绝旧响应。
pub(super) fn current(
    state: &AdminState,
    snapshot: &Arc<GatewaySnapshot>,
    parts: &http::request::Parts,
    principal: &str,
) -> Result<(), Error> {
    if !Arc::ptr_eq(&state.snap.load_full(), snapshot)
        || admin::reject_untrusted_admin_browser_origin(parts, state).is_some()
    {
        return Err(Error::Denied);
    }
    let identity = admin::authenticate_admin_request(parts, state).map_err(|_| Error::Denied)?;
    if identity.principal_id.as_ref() != principal {
        return Err(Error::Denied);
    }
    Ok(())
}
