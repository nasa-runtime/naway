//! 管理调用方区分原生HTTP凭据和已验真的节点签名声明，两者均以当前节点权限交付结果。

use super::*;

pub(in crate::admin) enum Caller {
    Http,
    #[cfg(feature = "admin-grpc")]
    Issued {
        principal: String,
        scope: String,
        scope_authority: Option<[u8; 32]>,
        generation: u64,
    },
}

impl Caller {
    /// 业务作用：只让已完成mTLS、发行签名和原节点检查的内部调用进入独立授权路径。
    ///
    /// 参数说明：
    /// - `principal`：签名绑定的原始主体标识，不携带凭据或发行端权限位。
    /// - `scope`：签名绑定的平台或精确工作区。
    /// - `scope_authority`：工作区租户、环境、成员和节点范围的原生权限摘要，平台为空。
    /// - `generation`：目标节点已经核实的原配置代。
    ///
    /// 返回：仅内部可构造的调用声明；后续仍必须从当前目标快照重新认证和授权。
    #[cfg(feature = "admin-grpc")]
    pub(in crate::admin) fn issued(
        principal: String,
        scope: String,
        scope_authority: Option<[u8; 32]>,
        generation: u64,
    ) -> Self {
        Self::Issued {
            principal,
            scope,
            scope_authority,
            generation,
        }
    }

    /// 业务作用：保留公开HTTP部署面与Origin门禁，内部类型化调用不伪造Bearer请求。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：来自公开HTTP时为真；内部声明不会开放Data节点的公开HTTP管理路径。
    #[cfg(any(feature = "config-providers", feature = "telemetry-otlp"))]
    pub(in crate::admin) fn is_http(&self) -> bool {
        matches!(self, Self::Http)
    }

    /// 业务作用：完整来源聚合摘要只交付平台范围，工作区只能读取本域原生来源元信息。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：原生HTTP沿既有Config权限门，内部声明只有明确平台范围才能读取全局摘要。
    #[cfg(feature = "config-providers")]
    pub(in crate::admin) fn allows_federation(&self) -> bool {
        match self {
            Self::Http => true,
            #[cfg(feature = "admin-grpc")]
            Self::Issued {
                scope,
                ..
            } => scope == "platform",
        }
    }

    /// 业务作用：每次等待后重新取得当前节点的主体权限，发行端签名不能代替目标节点RBAC。
    ///
    /// 参数说明：
    /// - `parts`：原生请求头或固定类型用途生成的审计上下文。
    /// - `state`：目标节点的活动认证与配置快照。
    ///
    /// 返回：原生HTTP凭据或当前同代明确RBAC主体；配置变化、撤权、匿名兼容模式均拒绝内部调用。
    pub(in crate::admin) fn resolve(
        &self,
        parts: &AdminRequestParts,
        state: &AdminState,
    ) -> Result<AdminIdentity, Box<Response<BoxBody>>> {
        match self {
            Self::Http => authenticate_admin_request(parts, state),
            #[cfg(feature = "admin-grpc")]
            Self::Issued {
                principal,
                scope,
                scope_authority,
                generation,
            } => {
                let snapshot = state.snap.load();
                let auth = &snapshot.admin_auth;
                if snapshot.version != *generation || !auth.enabled || !auth.rbac_enabled {
                    // 旧配置或兼容匿名身份不能继承跨节点权威，拒绝时不交付旧快照的事实。
                    return Err(Box::new(plain(StatusCode::NOT_FOUND, "not found\n")));
                }
                if let Some(workspace) = scope.strip_prefix("workspace.") {
                    let valid = snapshot.ownership.cluster_scope(workspace).is_some_and(
                        |(current, digest)| {
                            Some(*digest) == *scope_authority
                                && snapshot.admin_management.as_ref().is_some_and(|plan| {
                                    current.cluster_nodes.contains(&plan.node_id)
                                })
                        },
                    );
                    // 同名工作区不能跨租户借权，原节点也必须仍在当前明确成员范围中。
                    if !valid {
                        return Err(Box::new(plain(StatusCode::NOT_FOUND, "not found\n")));
                    }
                } else if scope != "platform" || scope_authority.is_some() {
                    return Err(Box::new(plain(StatusCode::NOT_FOUND, "not found\n")));
                }
                let Some(current) = auth
                    .principals
                    .iter()
                    .find(|entry| entry.id.as_ref() == principal)
                else {
                    return Err(Box::new(plain(StatusCode::NOT_FOUND, "not found\n")));
                };
                let identity = AdminIdentity {
                    principal_id: current.id.clone(),
                    permissions: Some(current.permission_bits()),
                };
                if scope == "platform"
                    && !identity.allows(AdminResource::Cluster, AdminAction::Read)
                {
                    return Err(Box::new(plain(StatusCode::NOT_FOUND, "not found\n")));
                }
                Ok(identity)
            }
        }
    }

    /// 业务作用：来源读取和候选验证固定在签名范围内，平台权限不能把工作区请求扩展到其它归属。
    ///
    /// 参数说明：
    /// - `snapshot`：目标节点当前工作区成员权威。
    /// - `identity`：刚从当前节点重新取得的主体。
    /// - `owner`：本来源的原生归属。
    /// - `candidate`：是否需要候选构建权限。
    ///
    /// 返回：HTTP交由原生门禁；内部平台要求精确Config动作，内部工作区只接受同域成员权限。
    #[cfg(feature = "config-providers")]
    pub(in crate::admin) fn source_allowed(
        &self,
        snapshot: &GatewaySnapshot,
        identity: &AdminIdentity,
        owner: &crate::control::ownership::Owner,
        candidate: bool,
    ) -> bool {
        let _ = (snapshot, identity, owner, candidate);
        match self {
            Self::Http => true,
            #[cfg(feature = "admin-grpc")]
            Self::Issued {
                scope,
                ..
            } => {
                if scope == "platform" {
                    identity.allows(AdminResource::Config, AdminAction::Read)
                        && (!candidate
                            || identity.allows(AdminResource::Config, AdminAction::DryRun))
                } else {
                    scope.strip_prefix("workspace.") == Some(owner.workspace.as_str())
                        && snapshot.ownership.allows(
                            &identity.principal_id,
                            &owner.workspace,
                            if candidate {
                                crate::control::ownership::config::Action::Write
                            } else {
                                crate::control::ownership::config::Action::Read
                            },
                        )
                }
            }
        }
    }
}
