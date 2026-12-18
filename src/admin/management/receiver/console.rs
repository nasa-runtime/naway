//! 控制台RPC复验实际证书、原会话和同代目录；能力协商不刷新心跳或授予主体权限。

use super::{protocol, Entry, Service, Store};
use crate::{
    admin::management::{
        console::{
            delivery::Offer,
            model::{Command, Family, NodeView, Target},
            runtime::Capabilities,
        },
        Manager, Plan, FRESHNESS,
    },
    config::GatewaySnapshot,
};
use nasa::grpc::{PeerIdentity, Request, Response, Status};
use std::{sync::Arc, time::Instant};

impl Manager {
    /// 业务作用：只向固定 HTTP 适配器交付当前显式开启领域的发行标识，不暴露密钥或远端地址。
    ///
    /// 参数说明：
    /// - `snapshot`：已完成当前认证的入口实例。
    /// - `family`：本请求固定的来源或诊断领域。
    ///
    /// 返回：当前集群和本机发行身份；关闭、失权或证书过期时为空。
    pub(in crate::admin) fn console_issuance(
        &self,
        snapshot: &Arc<GatewaySnapshot>,
        family: Family,
    ) -> Option<(String, String)> {
        let _gate = self.publication.read();
        if self.stopping.is_cancelled() || !Arc::ptr_eq(&self.snapshots.load_full(), snapshot) {
            return None;
        }
        let plan = snapshot.admin_management.as_ref()?;
        let receiver = plan.receiver.as_ref()?;
        let enabled = match family {
            Family::Sources => receiver.sources,
            Family::Diagnostics => receiver.diagnostics,
        };
        if !enabled || super::super::runtime::unix_seconds() >= receiver.expires_at {
            return None;
        }
        Some((
            receiver.issuer.as_ref()?.cluster().into(),
            plan.node_id.clone(),
        ))
    }

    /// 业务作用：从既有接收槽读取单个受信节点的当前领域能力，工作区证明失败时不泄漏节点元数据。
    ///
    /// 参数说明：
    /// - `snapshot`：当前入口完成认证和工作区授权的原实例。
    /// - `node`：原完整成员分母中的稳定身份。
    /// - `family`：来源或诊断领域。
    /// - `scope`：精确平台或工作区范围。
    /// - `authority`：工作区原生完整权限摘要，平台为空。
    ///
    /// 返回：新鲜同代能力或保留原位置的未知行；不发RPC、不更新心跳或宣称主体已获节点业务权。
    pub(in crate::admin) fn console_node(
        &self,
        snapshot: &Arc<GatewaySnapshot>,
        node: &str,
        family: Family,
        scope: &str,
        authority: Option<[u8; 32]>,
    ) -> NodeView {
        let _gate = self.publication.read();
        if self.stopping.is_cancelled() || !Arc::ptr_eq(&self.snapshots.load_full(), snapshot) {
            return NodeView::unknown(node, "authority_changed");
        }
        let Some(plan) = &snapshot.admin_management else {
            return NodeView::unknown(node, "unconfigured");
        };
        if !plan
            .receiver
            .as_ref()
            .is_some_and(|receiver| receiver.nodes.contains_key(node))
        {
            return NodeView::unknown(node, "not_trusted_for_console");
        }
        let mut store = self.store.lock();
        store.reconcile(plan);
        let Some(entry) = store.entries.get(node) else {
            return NodeView::unknown(node, "unavailable");
        };
        let now = Instant::now();
        if now.saturating_duration_since(entry.at) >= FRESHNESS
            || entry
                .conflict
                .is_some_and(|at| now.saturating_duration_since(at) <= FRESHNESS)
        {
            return NodeView::unknown(node, "unavailable_or_conflicting");
        }
        if let Some(workspace) = scope.strip_prefix("workspace.") {
            let valid = entry.catalog.complete().is_some_and(|catalog| {
                catalog.scope_supported
                    && authority.is_some_and(|digest| {
                        catalog
                            .scopes
                            .iter()
                            .any(|proof| proof.workspace == workspace && proof.digest == digest)
                    })
            });
            // 相同工作区名称不代表相同租户、成员或节点范围，完整证明缺席时只保留未知分母。
            if !valid {
                return NodeView::unknown(node, "scope_proof_unavailable");
            }
        } else if scope != "platform" || authority.is_some() {
            return NodeView::unknown(node, "scope_proof_unavailable");
        }
        let Some(facts) = &entry.facts else {
            return NodeView::unknown(node, "pending");
        };
        let capabilities = entry
            .console
            .filter(|value| now.saturating_duration_since(value.at) < FRESHNESS);
        let allowed = capabilities.is_some_and(|value| value.allows(family));
        let availability = if !facts.ready {
            "not_ready"
        } else if let Some(value) = capabilities {
            let (supported, enabled, configured) = match family {
                Family::Sources => (
                    value.sources_supported,
                    value.sources_enabled,
                    value.sources_configured,
                ),
                Family::Diagnostics => (
                    value.diagnostics_supported,
                    value.diagnostics_enabled,
                    value.diagnostics_configured,
                ),
            };
            if !supported {
                "unsupported"
            } else if !enabled {
                "disabled"
            } else if !configured {
                "unconfigured"
            } else {
                "available"
            }
        } else {
            "not_negotiated"
        };
        let remaining = FRESHNESS.saturating_sub(now.saturating_duration_since(entry.at));
        let remaining = capabilities.map_or(remaining, |value| {
            remaining.min(FRESHNESS.saturating_sub(now.saturating_duration_since(value.at)))
        });
        NodeView {
            node_id: node.into(),
            availability,
            target: Some(Target {
                node_id: node.into(),
                boot_id: entry.boot.clone(),
                config_version: facts.config_version.to_string(),
            }),
            role: Some(facts.mode.clone()),
            valid_for_ms: remaining.as_millis().min(u128::from(u64::MAX)) as u64,
            discovery_enabled: (scope == "platform").then_some(facts.discovery_enabled),
            configuration_enabled: (scope == "platform").then_some(facts.configuration_enabled),
            config_fingerprint: if scope == "platform" {
                facts.config_fingerprint.clone()
            } else {
                None
            },
            center_observations: if scope == "platform" {
                capabilities.and_then(|value| {
                    value
                        .center_observations
                        .map(|overview| overview.aged(now.saturating_duration_since(value.at)))
                })
            } else {
                None
            },
            can_request: facts.ready && allowed,
        }
    }

    /// 业务作用：只为服务器已声明、当前同代且能力开启的原节点取得投递令牌，不接受浏览器管理地址。
    ///
    /// 参数说明：
    /// - `snapshot`：接入Admin完成当前主体授权的完整实例。
    /// - `target`：原目录中明确选定的节点、启动和配置代。
    /// - `family`：本次唯一来源或诊断领域。
    /// - `scope`：已授权的平台或精确工作区。
    /// - `authority`：工作区原权限摘要，平台为空。
    ///
    /// 返回：当前原节点会话；缺席、冲突、旧配置、未协商或权限目录不一致均拒绝。
    pub(in crate::admin) fn console_session(
        &self,
        snapshot: &Arc<GatewaySnapshot>,
        target: &Target,
        family: Family,
        scope: &str,
        authority: Option<[u8; 32]>,
    ) -> Result<[u8; 32], Status> {
        let _gate = self.publication.read();
        if self.stopping.is_cancelled() || !Arc::ptr_eq(&self.snapshots.load_full(), snapshot) {
            return Err(Status::failed_precondition("console issuer changed"));
        }
        let plan = snapshot
            .admin_management
            .as_ref()
            .ok_or_else(|| Status::failed_precondition("console management unavailable"))?;
        let mut store = self.store.lock();
        let (token, capabilities) = store.console_address(plan, target, scope, authority)?;
        if !capabilities.is_some_and(|value| value.allows(family)) {
            return Err(Status::failed_precondition(
                "console node capability unavailable",
            ));
        }
        Ok(token)
    }
}

impl Store {
    /// 业务作用：把节点心跳、固定证书目录、原启动、配置和工作区读取证明合并为一份当前接入地址。
    ///
    /// 参数说明：
    /// - `plan`：当前完整接收计划。
    /// - `target`：不可补选的原节点条件。
    /// - `scope`：接入端冻结的当前授权范围。
    /// - `authority`：工作区读取摘要，必须与节点完整目录一致。
    ///
    /// 返回：原随机令牌和同代协商能力；拒绝不改变心跳年龄或原目录。
    fn console_address(
        &mut self,
        plan: &Arc<Plan>,
        target: &Target,
        scope: &str,
        authority: Option<[u8; 32]>,
    ) -> Result<([u8; 32], Option<Capabilities>), Status> {
        self.reconcile(plan);
        if !plan
            .receiver
            .as_ref()
            .is_some_and(|receiver| receiver.nodes.contains_key(&target.node_id))
        {
            return Err(Status::permission_denied("console node not declared"));
        }
        let entry = self
            .entries
            .get(&target.node_id)
            .ok_or_else(|| Status::failed_precondition("console node unavailable"))?;
        let now = Instant::now();
        if entry.boot != target.boot_id
            || now.saturating_duration_since(entry.at) > FRESHNESS
            || entry
                .conflict
                .is_some_and(|at| now.saturating_duration_since(at) <= FRESHNESS)
            || !entry.facts.as_ref().is_some_and(|facts| {
                facts.ready && facts.config_version.to_string() == target.config_version
            })
        {
            // 不以在线子集或后来的启动代替原目标，也不把尚未就绪的节点当作可以执行。
            return Err(Status::failed_precondition("console original node changed"));
        }
        if let Some(workspace) = scope.strip_prefix("workspace.") {
            let catalog = entry.catalog.complete().ok_or_else(|| {
                Status::failed_precondition("console workspace proof unavailable")
            })?;
            let valid = catalog.scope_supported
                && authority.is_some_and(|expected| {
                    catalog
                        .scopes
                        .iter()
                        .any(|scope| scope.workspace == workspace && scope.digest == expected)
                });
            if !valid {
                return Err(Status::permission_denied(
                    "console workspace authority differs",
                ));
            }
        } else if scope != "platform" || authority.is_some() {
            return Err(Status::permission_denied("console scope differs"));
        }
        Ok((entry.session, entry.console))
    }

    /// 业务作用：每片交付复验同一个原命令，能力收回或会话更替不能沿用旧签名。
    ///
    /// 参数说明：
    /// - `plan`：原发行实例仍持有的当前接收计划。
    /// - `command`：原完整签名声明。
    ///
    /// 返回：原节点地址、会话和独立能力全部一致时成功，不延长请求或节点新鲜度。
    pub(in crate::admin::management) fn console_authority(
        &mut self,
        plan: &Arc<Plan>,
        command: &Command,
    ) -> Result<(), Status> {
        let (session, capabilities) = self.console_address(
            plan,
            &command.target,
            &command.scope,
            command.scope_authority,
        )?;
        if !crate::security::auth::constant_time_eq(&session, &command.session)
            || !capabilities.is_some_and(|value| value.allows(command.purpose.family()))
        {
            return Err(Status::failed_precondition(
                "console node consent or session changed",
            ));
        }
        Ok(())
    }

    /// 业务作用：协商能力只属于实际mTLS会话的当前事实，不能通过频繁轮询延长节点健康年龄。
    ///
    /// 参数说明：
    /// - `plan`：当前接收端计划。
    /// - `request`：已经由证书绑定的节点、启动、会话和配置代。
    ///
    /// 返回：唯一同代接收槽；不新建节点、不修改心跳时刻。
    fn console_connection(
        &mut self,
        plan: &Arc<Plan>,
        request: &protocol::ConsolePollRequest,
    ) -> Result<&mut Entry, Status> {
        self.reconcile(plan);
        let entry = self
            .entries
            .get_mut(&request.node_id)
            .ok_or_else(|| Status::failed_precondition("console session absent"))?;
        let now = Instant::now();
        if entry.boot != request.boot_id
            || !crate::security::auth::constant_time_eq(&entry.session, &request.session)
            || now.saturating_duration_since(entry.at) > FRESHNESS
            || entry
                .conflict
                .is_some_and(|at| now.saturating_duration_since(at) <= FRESHNESS)
            || entry
                .facts
                .as_ref()
                .is_none_or(|facts| facts.config_version != request.config_version)
        {
            return Err(Status::failed_precondition(
                "console current session differs",
            ));
        }
        Ok(entry)
    }
}

impl Service {
    /// 业务作用：从同代心跳会话接收领域同意，只有明确空闲的节点取得一份原用途。
    ///
    /// 参数说明：
    /// - `request`：包含实际mTLS身份的有限能力声明。
    ///
    /// 返回：零或一份原签名命令；繁忙、未同意或无待投递时不发工作，不刷新节点事实。
    pub(super) fn poll_console(
        &self,
        request: Request<protocol::ConsolePollRequest>,
    ) -> Result<Response<protocol::ConsolePollResponse>, Status> {
        let manager = self
            .manager
            .upgrade()
            .ok_or_else(|| Status::unavailable("console receiver stopped"))?;
        let _gate = manager.publication.read();
        let value = request.get_ref();
        let plan = self.authorize(
            &manager,
            &value.node_id,
            request.extensions().get::<PeerIdentity>(),
        )?;
        let mut store = manager.store.lock();
        let entry = store.console_connection(&plan, value)?;
        // 中心声明不是节点心跳；畸形或矛盾摘要必须整体拒绝，不能挑成功后端保留旧健康事实。
        let observations = if value.center_observations.is_empty() {
            None
        } else if value.center_observations.len() <= 4096 {
            let overview: crate::upstream::centers::Overview =
                serde_json::from_slice(&value.center_observations)
                    .map_err(|_| Status::invalid_argument("center observations invalid"))?;
            if !overview.valid() {
                return Err(Status::invalid_argument("center observations invalid"));
            }
            Some(overview)
        } else {
            return Err(Status::resource_exhausted("center observations too large"));
        };
        entry.console = Some(Capabilities {
            at: Instant::now(),
            sources_supported: value.sources_supported,
            sources_enabled: value.sources_supported && value.sources_enabled,
            sources_configured: value.sources_configured,
            diagnostics_supported: value.diagnostics_supported,
            diagnostics_enabled: value.diagnostics_supported && value.diagnostics_enabled,
            diagnostics_configured: value.diagnostics_configured,
            center_observations: observations,
        });
        drop(store);
        let offer = value
            .accept_work
            .then(|| {
                manager
                    .console
                    .deliveries
                    .lock()
                    .get(&value.node_id)
                    .cloned()
            })
            .flatten();
        let command = match offer {
            Some(offer) => {
                offer.authorize(
                    &manager,
                    &value.node_id,
                    &value.boot_id,
                    &value.session,
                    &offer.command.request_id,
                )?;
                Some(offer.wire())
            }
            None => None,
        };
        Ok(Response::new(protocol::ConsolePollResponse {
            command,
        }))
    }

    /// 业务作用：取得已经通过当前证书门的原投递引用，避免在帧处理期间持有共同槽锁。
    ///
    /// 参数说明：
    /// - `manager`：当前接收owner。
    /// - `node`：证书验证使用的原节点。
    /// - `boot`：当前RPC携带的原启动。
    /// - `session`：当前RPC携带的原会话。
    /// - `request`：原请求身份。
    ///
    /// 返回：仍有效的唯一投递引用；缺席或身份差异拒绝，不创建替代请求。
    fn console_offer(
        &self,
        manager: &Manager,
        node: &str,
        boot: &str,
        session: &[u8],
        request: &str,
    ) -> Result<Arc<Offer>, Status> {
        let offer = manager
            .console
            .deliveries
            .lock()
            .get(node)
            .cloned()
            .ok_or_else(|| Status::failed_precondition("console original delivery absent"))?;
        offer.authorize(manager, node, boot, session, request)?;
        Ok(offer)
    }

    /// 业务作用：只向当前原目标交付固定候选分片，不接受任何文件路径或额外来源URL。
    ///
    /// 参数说明：
    /// - `request`：原节点mTLS与精确正文偏移。
    ///
    /// 返回：原正文一片；旧启动、撤权、错请求或偏移越界均拒绝。
    pub(super) fn read_console_data(
        &self,
        request: Request<protocol::ConsoleDataRequest>,
    ) -> Result<Response<protocol::ConsoleDataResponse>, Status> {
        let manager = self
            .manager
            .upgrade()
            .ok_or_else(|| Status::unavailable("console receiver stopped"))?;
        let _gate = manager.publication.read();
        let value = request.get_ref();
        self.authorize(
            &manager,
            &value.node_id,
            request.extensions().get::<PeerIdentity>(),
        )?;
        let offer = self.console_offer(
            &manager,
            &value.node_id,
            &value.boot_id,
            &value.session,
            &value.request_id,
        )?;
        offer.data(value.offset).map(Response::new)
    }

    /// 业务作用：结果完整前不确认交付，原生动作状态与管理传输确认保持独立。
    ///
    /// 参数说明：
    /// - `request`：mTLS原会话和有限结果帧。
    ///
    /// 返回：当前完整帧的准确接收位置；任何拒绝不使目标获得再次执行权。
    pub(super) fn receive_console_result(
        &self,
        request: Request<protocol::ConsoleResultRequest>,
    ) -> Result<Response<protocol::ConsoleResultResponse>, Status> {
        let manager = self
            .manager
            .upgrade()
            .ok_or_else(|| Status::unavailable("console receiver stopped"))?;
        let _gate = manager.publication.read();
        let value = request.get_ref();
        self.authorize(
            &manager,
            &value.node_id,
            request.extensions().get::<PeerIdentity>(),
        )?;
        let offer = self.console_offer(
            &manager,
            &value.node_id,
            &value.boot_id,
            &value.session,
            &value.request_id,
        )?;
        offer.result(request.into_inner()).map(Response::new)
    }
}
