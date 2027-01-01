//! 固定宿主操作的签发入口。内置代码获得受限执行槽，实际副作用仍由宿主提交。

use super::super::{compile, model, Bound, Catalog};
use crate::control::ownership::OwnershipCatalog;
use anyhow::{ensure, Context, Result};
use naway_plugin::digest;
use serde::Serialize;
use serde_json::json;
use std::sync::{Arc, OnceLock};

pub(super) struct Contract<'a> {
    pub id: &'static str,
    pub api: u32,
    pub entry: &'static str,
    pub implementation: &'static [u8],
    pub proxy: &'a str,
    pub route: &'a str,
    pub methods: &'a [String],
    pub max_in_flight: usize,
}

impl Contract<'_> {
    /// 业务作用: 用当前候选的归属权威为固定宿主操作签发一个工作区绑定。
    ///
    /// 参数说明:
    /// - `binding`：部署方启用的内置入口和调用期限。
    /// - `policy`：已完成范围与语义检查的独立策略。
    /// - `catalog`：为本候选保存许可和撤权的目录。
    /// - `ownership`：代理路由的当前工作区归属。
    ///
    /// 返回: 固定地址、方法和策略的权限凭据。无法证明归属或声明可绕过时拒绝候选。
    pub(super) fn issue(
        self,
        binding: &model::Binding,
        policy: &impl Serialize,
        catalog: &Catalog,
        ownership: &OwnershipCatalog,
    ) -> Result<Bound> {
        let source = binding.builtin.as_ref().context("host builtin missing")?;
        ensure!(
            source.id == self.id
                && source.api == self.api
                && binding.entry == self.entry
                && binding.installation.is_empty()
                && binding.grant.is_empty()
                && binding.config == json!({})
                && binding.inputs.is_empty()
                && binding.order == 0
                && binding.when.is_none()
                && binding.failure_mode == model::FailureMode::Closed
                && (1..=5000).contains(&binding.timeout_ms)
                && (binding.methods.is_empty() || binding.methods == self.methods)
                && compile::owner(ownership, self.proxy, self.route)? == binding.workspace,
            "invalid builtin host operation"
        );
        let artifact = digest(self.implementation);
        let grant = Arc::new(model::Grant {
            id: format!("@builtin.{}", binding.id),
            workspace: binding.workspace.clone(),
            artifact: artifact.clone(),
            phase: binding.phase.clone(),
            entry: binding.entry.clone(),
            scope: model::Scope {
                proxy: self.proxy.to_owned(),
                routes: vec![self.route.to_owned()],
                methods: self.methods.to_vec(),
            },
            limits: model::Limits {
                timeout_ms: binding.timeout_ms,
                max_in_flight: self.max_in_flight,
                ..Default::default()
            },
            ..Default::default()
        });
        let access = catalog.control.issue(
            grant.clone(),
            "naway",
            ownership
                .binding(&binding.workspace)
                .map(|entry| entry.owner),
        )?;
        let identity = digest(&serde_json::to_vec(&(binding, &*grant, policy))?);
        Ok(Bound {
            binding: binding.clone(),
            grant,
            access,
            slot: OnceLock::new(),
            plugin: source.id.clone(),
            artifact,
            methods: self.methods.iter().cloned().collect(),
            when: None,
            config: json!({}),
            contract: Default::default(),
            decision: None,
            remote_headers: None,
            rate: None,
            claim: false,
            response_seal: false,
            input_contracts: Default::default(),
            output_contracts: Default::default(),
            warn_on_err: binding.warn_on_err.unwrap_or_default(),
            revoked: false,
            identity,
        })
    }
}
