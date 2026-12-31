//! 跨节点诊断只使用已授权成员的现有管理会话。候选保留节点维度，不以同号推算全局身份。

mod page;
pub(in crate::admin) use page::Page;

use super::{
    json, plain, AdminAction, AdminIdentity, AdminResource, AdminState, Binding, BoxBody,
    GatewaySnapshot, Query, Response, StatusCode, Value,
};
use crate::{
    admin::management::{PluginReader, PluginTraceSelection, PluginView},
    control::ownership::{Owner, PLATFORM},
};
use futures::{stream::FuturesUnordered, StreamExt};
use std::sync::Arc;

#[derive(Clone, PartialEq)]
pub(in crate::admin) struct Request {
    pub(in crate::admin) selection: PluginTraceSelection,
    pub(in crate::admin) boot: Option<String>,
    owner: Option<Owner>,
}

pub(super) struct Context<'a> {
    pub(super) state: &'a AdminState,
    pub(super) active: &'a Arc<GatewaySnapshot>,
    pub(super) who: &'a AdminIdentity,
    pub(super) binding: Option<&'a Binding>,
    pub(super) cluster: &'a str,
    pub(super) query: &'a Query,
}

impl PluginTraceSelection {
    /// 业务作用：限制远端诊断只能按精确请求号与计划摘要查找，批量候选必须指定请求号。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：协议的空串表示未筛选，未知编码、缺少候选定位条件均拒绝。
    pub(in crate::admin) fn valid(&self) -> bool {
        (self.request_id.is_empty() && !self.candidates_only
            || super::internal_id(&self.request_id))
            && (self.plan_sha256.is_empty()
                || crate::extensions::platform::distribution::hex(&self.plan_sha256).is_ok())
    }

    /// 业务作用：在出具观察的节点按原选择范围投影，候选查询不向控制端发送逐步明细。
    ///
    /// 参数说明:
    /// - `active`：已复核发行者、授权和审计的当前快照。
    /// - `owner`：目标本地重建的项目归属，平台读取为空。
    ///
    /// 返回：未超过本机保留期和容量的匹配页面，没有匹配时返回空清单。
    pub(in crate::admin) fn project(
        &self,
        active: &GatewaySnapshot,
        owner: Option<&Owner>,
    ) -> Value {
        let mut page = active.plugins.traces(
            active,
            owner,
            (!self.request_id.is_empty()).then_some(self.request_id.as_str()),
            (!self.plan_sha256.is_empty()).then_some(self.plan_sha256.as_str()),
        );
        if self.candidates_only {
            if let Some(records) = page["records"].as_array_mut() {
                for record in records {
                    record["steps"] = json!([]);
                    record["disabled"] = Value::Null;
                    record["events"] = json!([]);
                }
            }
        }
        page
    }
}

impl Context<'_> {
    /// 业务作用：从控制端成员图与各项目显式目标的交集生成可查范围。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：允许取证的固定成员，未配置同一集群的签发端或平台缺少集群读取权时不列出任何节点。
    fn nodes(&self) -> Vec<&str> {
        let Some(plan) = self.active.admin_management.as_ref() else {
            return Vec::new();
        };
        let Some(receiver) = plan
            .receiver
            .as_ref()
            .filter(|receiver| receiver.plugins && plan.trace_cluster() == Some(self.cluster))
        else {
            return Vec::new();
        };
        // 不能因项目未明确配置成员而放宽为全平台，平台主体也不能借节点名试探未授权成员。
        receiver
            .nodes
            .keys()
            .filter(|node| {
                self.binding.map_or_else(
                    || self.who.allows(AdminResource::Cluster, AdminAction::Read),
                    |binding| {
                        self.active
                            .ownership
                            .cluster_scope(&binding.owner.workspace)
                            .is_some_and(|(scope, _)| scope.cluster_nodes.contains(node))
                    },
                )
            })
            .map(String::as_str)
            .collect()
    }

    /// 业务作用：复用节点主动上报的单次读取额度，以同一主体和工作区权威签发轨迹用途。
    ///
    /// 参数说明:
    /// - `node`：已在本端核对成员范围的单一节点。
    /// - `brief`：是否只请求候选定位信息。
    ///
    /// 返回：固定会话和启动代的单次观察；节点失联、拒绝和范围变动都返回明确的未知原因。
    async fn fetch(&self, node: &str, brief: bool) -> Result<Arc<PluginView>, &'static str> {
        let (workspace, authority) = if let Some(binding) = self.binding {
            let name = &binding.owner.workspace;
            let (_, scope) = self
                .active
                .ownership
                .cluster_scope(name)
                .ok_or("scope_changed")?;
            (name.as_str(), Some(*scope))
        } else {
            (PLATFORM, None)
        };
        let reader = PluginReader {
            node: node.to_owned(),
            principal: self.who.principal_id.to_string(),
            workspace: workspace.to_owned(),
            authority,
            filter: String::new(),
            local_generation: self.active.version,
            rollout_window_seconds: 0,
            trace: Some(Request {
                selection: PluginTraceSelection {
                    request_id: self.query.request_id.clone().unwrap_or_default(),
                    plan_sha256: self.query.plan_sha256.clone().unwrap_or_default(),
                    candidates_only: brief,
                },
                boot: self.query.boot_id.clone(),
                owner: self.binding.map(|binding| binding.owner.clone()),
            }),
        };
        let (view, _) = self
            .state
            .management
            .plugin_inventory(self.active, reader, None)
            .await?;
        Ok(view)
    }

    /// 业务作用：交付前重验观察是否属于原会话及原快照，并将节点身份附到该次查询的结果。
    ///
    /// 参数说明:
    /// - `view`：当前 HTTP 请求临时持有的单节点观察。
    ///
    /// 返回：当次可见的未过期轨迹，节点换代或证据消失时拒绝整页。
    fn render(&self, view: &Arc<PluginView>) -> Result<Value, &'static str> {
        let mut page = view
            .traces()
            .ok_or("observation_changed")?
            .project(crate::admin::approval_now_ms());
        let metadata = view.metadata();
        page["scope"] = json!("management");
        page["cluster_id"] = json!(self.cluster);
        page["node_id"] = metadata["node"].clone();
        for key in [
            "boot_id",
            "generation",
            "sequence",
            "as_of_ms",
            "expires_at_ms",
            "status",
        ] {
            page[key] = metadata[key].clone();
        }
        // 其它节点上报可能改变本次观察的有效性，不能仅在第一个节点答复时检查。
        if !self.state.management.current_plugin_view(self.active, view) {
            return Err("view_expired");
        }
        Ok(page)
    }

    /// 业务作用：向已明确指定的目标获取一页明细，不在目标不可用时自动切换节点。
    ///
    /// 参数说明:
    /// - `node`：路径或联合坐标所指定的管理成员。
    ///
    /// 返回：有效观察或无正文错误。范围外节点与不存在的节点使用相同响应。
    pub(super) async fn one(&self, node: &str) -> Response<BoxBody> {
        if !self.nodes().contains(&node) {
            return plain(StatusCode::NOT_FOUND, "plugin trace origin not found\n");
        }
        match self
            .fetch(node, false)
            .await
            .and_then(|view| self.render(&view))
        {
            Ok(value) => json(StatusCode::OK, value),
            Err("boot_changed") => plain(StatusCode::NOT_FOUND, "plugin trace origin not found\n"),
            Err("node_denied") => plain(StatusCode::FORBIDDEN, "plugin trace denied\n"),
            Err(reason) => json(
                StatusCode::SERVICE_UNAVAILABLE,
                json!({"status":"unknown","reason":reason}),
            ),
        }
    }

    /// 业务作用：仅凭请求号在有限成员集并行定位，逐节点报告结果和不可观察的原因。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：每个已授权节点独立的结果，不因同号、离线或过期合并或丢弃其它候选。
    pub(super) async fn candidates(&self) -> Vec<Value> {
        let mut calls = FuturesUnordered::new();
        for node in self.nodes() {
            calls.push(async move { (node, self.fetch(node, true).await) });
        }
        let mut replies = Vec::new();
        while let Some(row) = calls.next().await {
            replies.push(row);
        }
        replies.sort_unstable_by_key(|(node, _)| *node);
        replies
            .into_iter()
            .map(|(node, result)| {
                result.and_then(|view|self.render(&view)).unwrap_or_else(|reason| {
                json!({"cluster_id":self.cluster,"node_id":node,"status":"unknown","reason":reason})
            })
            })
            .collect()
    }
}
