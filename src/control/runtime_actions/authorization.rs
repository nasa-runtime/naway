//! 运行态动作始终检查精确风险权限，工作区配置角色不能单独取得紧急关闭权。

use super::{command::Intent, input::Action};
use crate::{
    config::{model::AdminAction, GatewaySnapshot},
    control::{actions::authorization::Scope, ownership::config::Action as WorkspaceAction},
};
use anyhow::{ensure, Result};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Access {
    Read,
    Execute,
    Release,
}

/// 业务作用：冻结与监听地址无关的主体及工作区权威，多个Admin只能延续同一原操作身份。
///
/// 参数说明：
/// - `snapshot`：当前已发布的认证和归属目录。
/// - `scope`：原请求明确选定的平台或工作区键。
///
/// 返回：同一配置动作合同的完整权限摘要；非法或不存在的工作区返回空。
pub(crate) fn authority(snapshot: &GatewaySnapshot, scope: &str) -> Option<[u8; 32]> {
    Scope::for_runtime(scope)?.authority(snapshot)
}

/// 业务作用：在节点实际动作前复验原主体及完整范围，配置写权和工作区角色不能代替紧急动作位。
///
/// 参数说明：
/// - `snapshot`：调用方已冻结并仍持有发布权的当前实例。
/// - `intent`：原操作签名及节点持久记录绑定的不可变意图。
/// - `access`：查询、执行或仅关闭原受理代际；关闭不取得再次执行的资格。
///
/// 返回：当前精确权限和范围均成立才成功；权限或归属变化后禁止新增原业务副作用。
pub(crate) fn check(snapshot: &GatewaySnapshot, intent: &Intent, access: Access) -> Result<()> {
    intent.validate()?;
    check_action(
        snapshot,
        &intent.principal,
        &intent.scope,
        &intent.action,
        access,
    )?;
    // 原操作仍须保有创建时的节点权威；只读检查取得当前摘要不能更新或替换已经冻结的意图。
    if access == Access::Execute {
        ensure!(
            authority(snapshot, &intent.scope) == Some(intent.authority_sha256),
            "runtime frozen authority changed"
        );
    }
    Ok(())
}

/// 业务作用：让独立条件检查与原操作复用精确风险权限，读取当前条件不能绕过实际执行所需授权。
///
/// 参数说明：
/// - `snapshot`：仍具当前资格的完整节点实例。
/// - `principal`：严格输入合同已验证的原主体。
/// - `scope`：平台或工作区的显式范围。
/// - `action`：同一严格合同中的类型化动作。
/// - `access`：读取、执行资格检查或原受理代际关闭。
///
/// 返回：主体及范围拥有当前精确权限才成功；不替调用者验证冻结权威摘要或授予副作用许可。
pub(crate) fn check_action(
    snapshot: &GatewaySnapshot,
    principal: &str,
    scope: &str,
    action: &Action,
    access: Access,
) -> Result<()> {
    ensure!(
        snapshot.admin_auth.enabled && snapshot.admin_auth.rbac_enabled,
        "runtime authenticated authority unavailable"
    );
    let identity = snapshot
        .admin_auth
        .principals
        .iter()
        .find(|entry| entry.id.as_ref() == principal)
        .ok_or_else(|| anyhow::anyhow!("runtime principal unavailable"))?;
    let (resource, mutation) = action.kind().permission();
    ensure!(
        identity.allows(
            resource,
            if access == Access::Read {
                AdminAction::Read
            } else {
                mutation
            },
        ),
        "runtime exact permission denied"
    );
    ensure!(
        scope_allows(snapshot, principal, scope, action, access),
        "runtime scope denied"
    );
    Ok(())
}

/// 业务作用：将工作区缓存动作限定到实际路由归属，缺少逐连接归属的关闭扫描不得取得委派权。
///
/// 参数说明：
/// - `snapshot`：同一当前归属及原生路由表。
/// - `principal`：已经验证精确资源动作的稳定主体。
/// - `scope`：原操作永久绑定的范围键。
/// - `action`：同一严格类型化动作，不从外部请求头推断范围。
/// - `access`：查询使用只读角色，其余要求明确工作区写入资格。
///
/// 返回：平台范围或完整工作区缓存约束成立时为真；全局事实与连接扫描不委派给工作区。
fn scope_allows(
    snapshot: &GatewaySnapshot,
    principal: &str,
    scope: &str,
    action: &Action,
    access: Access,
) -> bool {
    if scope == "platform" {
        return true;
    }
    let Some(workspace) = scope.strip_prefix("workspace.") else {
        return false;
    };
    if !snapshot.ownership.enabled()
        || !snapshot.ownership.allows(
            principal,
            workspace,
            if access == Access::Read {
                WorkspaceAction::Read
            } else {
                WorkspaceAction::Write
            },
        )
    {
        // 工作区缺席或角色被撤销后不能只靠原操作中的范围声明继续治理其连接与缓存。
        return false;
    }
    let owns = |proxy: &str, route: &str| {
        snapshot
            .ownership
            .route_owner(proxy, route)
            .is_some_and(|owner| owner.workspace == workspace)
    };
    match action {
        Action::CacheInvalidate {
            proxy,
            route,
        } => owns(proxy, route),
        // 原生连接索引只有route名和配置代，没有建连时的工作区归属；当前路由归属不能授权关闭旧租户连接。
        _ => false,
    }
}
