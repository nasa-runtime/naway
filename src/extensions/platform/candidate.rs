//! 候选目录采用完整修订。声明只在授信配置的有限集合内选择，旧代和拒绝候选不共享结果。
#[cfg(feature = "node-journal")]
pub(crate) mod durable;

use super::{model::PluginCatalog, Catalog, Plan};
use anyhow::{ensure, Result};
use serde_json::{json, Value};
use std::{collections::BTreeSet, sync::Arc};

/// 将已核对的候选字段拒绝保留到管理面，不需要展开其它内部错误链。
#[cfg(feature = "lua-scripts")]
#[derive(Debug)]
struct FieldRejection {
    fields: Vec<naway_plugin::headers::ConfigFieldError>,
}

#[cfg(feature = "lua-scripts")]
impl std::fmt::Display for FieldRejection {
    /// 业务作用：按已批准的字段和原因输出候选拒绝摘要，配置内容不进入日志。
    ///
    /// 参数说明：
    /// - `out`：接收管理诊断的格式化器。
    ///
    /// 返回：写入成功或传递格式化错误。
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.write_str("candidate configuration rejected: ")?;
        for (index, issue) in self.fields.iter().enumerate() {
            if index != 0 {
                out.write_str(", ")?;
            }
            write!(out, "{} ({})", issue.path, issue.code)?;
        }
        Ok(())
    }
}

#[cfg(feature = "lua-scripts")]
impl std::error::Error for FieldRejection {}

/// 业务作用：仅展示已经核验的候选拒绝信息，隔离内部错误链。
///
/// 参数说明：
/// - `error`：配置候选生成或准备返回的错误。
///
///
/// 返回：已获批准的字段诊断、只含已验证标识的绑定闭环，或原入口提供的错误摘要。
pub(crate) fn rejection_summary(error: &anyhow::Error) -> String {
    #[cfg(feature = "lua-scripts")]
    if let Some(fields) = error.downcast_ref::<FieldRejection>() {
        return fields.to_string();
    }
    if let Some(cycle) = error.downcast_ref::<super::compile::Cycle>() {
        return cycle.to_string();
    }
    error.to_string()
}

/// 业务作用：候选准备只接受通过的结果，拒绝时保留已经核验的字段诊断。
/// 参数说明：
/// - `action`：已通过 Lua 入口合同和输出预算检查的回复。
///
/// 返回：成功时提供可复验的方案标识。拒绝时中止候选，不返回任何选择。
#[cfg(feature = "lua-scripts")]
pub(super) fn accepted_choice(action: naway_plugin::headers::Action) -> Result<Option<String>> {
    if !action.field_errors.is_empty() {
        // 字段与原因已按独立合同校验，拒绝时不能提交回复中的任何其它选择。
        return Err(FieldRejection {
            fields: action.field_errors,
        }
        .into());
    }
    ensure!(!action.reject, "candidate policy rejected");
    Ok(action.choice)
}

pub(super) struct Release {
    #[cfg(feature = "node-journal")]
    durable: Option<durable::Scope>,
    plan: Arc<Plan>,
    source: PluginCatalog,
    members: BTreeSet<String>,
    active: BTreeSet<String>,
    discovered: Option<String>,
    selected: Option<String>,
}

impl Release {
    /// 冻结声明全集。尚未执行的预览没有任何运行资格。
    pub(super) fn new(
        plan: Arc<Plan>,
        source: &PluginCatalog,
        members: BTreeSet<String>,
        workspace: &str,
        proxy: &crate::config::model::ProxyCfg,
    ) -> Result<Self> {
        #[cfg(not(feature = "node-journal"))]
        {
            let _ = (workspace, proxy);
            ensure!(
                source.identity.is_none(),
                "durable catalogs require node-journal"
            );
        }
        Ok(Self {
            #[cfg(feature = "node-journal")]
            durable: source
                .identity
                .as_ref()
                .map(|identity| durable::Scope::compile(identity, workspace, proxy, &members))
                .transpose()?,
            plan,
            source: source.clone(),
            members,
            active: Default::default(),
            discovered: None,
            selected: None,
        })
    }

    /// 两个阶段各有一个独占槽，不和业务执行器复用。
    #[cfg(feature = "lua-scripts")]
    pub(super) fn capacity(&self) -> usize {
        self.plan.steps.len()
    }

    /// 仅回显修订、批准方案和路由标识，不输出配置值、服务地址或认证字段。
    pub(super) fn describe(&self) -> Value {
        let mut result = json!({"revision":self.source.revision,"discovered":self.discovered,"selected":self.selected,
            "declarations":self.active,"tombstones":self.members.difference(&self.active).collect::<Vec<_>>()});
        result["available"] = json!(!self.unavailable());
        #[cfg(feature = "node-journal")]
        if let Some(scope) = &self.durable {
            result["publication"] = scope.report();
        }
        result
    }

    fn unavailable(&self) -> bool {
        self.plan.steps.iter().any(|s| s.binding.blocked())
    }
}

impl Catalog {
    /// 同一活动进程只接受递增修订或同版幂等重建。仍在接流的代理不能丢弃撤回记录。
    ///
    /// old 是生效目录，proxy_retained 按候选的实际代理表检查入口是否保留。
    /// 返回错误时继续使用原快照，不让已撤回的声明变成普通路由。
    pub(crate) fn check_catalog_revision(
        &self,
        old: &Self,
        proxy_retained: impl Fn(&str) -> bool,
    ) -> Result<()> {
        for (id, prior) in &old.catalogs {
            if let Some(next) = self.catalogs.get(id) {
                // 不能从方案并集中漏掉一个成员就让它退回无条件转发。
                ensure!(
                    prior.members.is_subset(&next.members),
                    "catalog member lost its withdrawal guard"
                );
                ensure!(
                    next.source.revision > prior.source.revision
                        || (next.source.revision == prior.source.revision
                            && next.plan.digest == prior.plan.digest
                            && next.active == prior.active
                            && next.discovered == prior.discovered
                            && next.selected == prior.selected),
                    "stale or conflicting catalog revision"
                );
            } else if !prior.members.is_empty() && proxy_retained(id) {
                // 删除整个来源也不能让未发布、被撤回或失权的路由恢复转发。
                ensure!(
                    prior.members == prior.active
                        && !prior.plan.steps.iter().any(|step| step.binding.blocked()),
                    "cannot detach catalog with withdrawn or unavailable members"
                );
            }
        }
        Ok(())
    }

    /// 在宿主已经匹配的公开目标上做减法。撤回或撤权都不允许退回通配路由。
    pub(super) fn catalog_route(&self, proxy: &str, route: &str) -> Result<(), http::StatusCode> {
        let Some(release) = self.catalogs.get(proxy) else {
            return Ok(());
        };
        if !release.members.contains(route) {
            return Ok(());
        }
        if release.unavailable() {
            return Err(http::StatusCode::SERVICE_UNAVAILABLE);
        }
        if !release.active.contains(route) {
            return Err(http::StatusCode::NOT_FOUND);
        }
        Ok(())
    }

    /// 业务作用：试跑和解释遵守目录及路由选型的发布状态，候选代表分支没有运行资格。
    /// 参数说明：
    /// - `proxy`：本次试跑或解释的实际入口。
    /// - `route`：入口内匹配的路由。
    /// - `record`：同一归属和路由坐标下已匹配的计划记录。
    ///
    /// 返回：尚未选型、已撤回或目录失权时返回固定原因，其它情况可继续核对计划。
    pub(super) fn candidate_denial(
        &self,
        proxy: &str,
        route: &str,
        record: Option<&super::RouteRecord>,
    ) -> Option<&'static str> {
        #[cfg(not(feature = "lua-scripts"))]
        let _ = record;
        #[cfg(feature = "lua-scripts")]
        if record
            .and_then(|record| record.variants.as_ref())
            .is_some_and(|variants| variants.selected.is_none())
        {
            return Some("route_variant_unconfirmed");
        }
        let release = self.catalogs.get(proxy)?;
        if !release.members.contains(route) {
            return None;
        }
        if release.unavailable() {
            return Some("catalog_unavailable");
        }
        if !release.active.contains(route) {
            return Some("catalog_withdrawn");
        }
        #[cfg(feature = "node-journal")]
        if release
            .durable
            .as_ref()
            .is_some_and(|scope| scope.enter(route).is_err())
        {
            return Some("catalog_unavailable");
        }
        None
    }

    /// 持久目录先比对公开范围，再核实真正的匹配目标。读许可覆盖该请求的全部回源尝试。
    pub(crate) fn enter_catalog(
        &self,
        proxy: &str,
        route: &str,
        parts: &http::request::Parts,
    ) -> Result<Option<tokio::sync::OwnedRwLockReadGuard<bool>>, http::StatusCode> {
        #[cfg(feature = "node-journal")]
        if let Some(scope) = self
            .catalogs
            .get(proxy)
            .and_then(|release| release.durable.as_ref())
        {
            if let Some(expected) = scope.member(parts) {
                self.catalog_route(proxy, expected)?;
                if expected != route {
                    return Err(http::StatusCode::SERVICE_UNAVAILABLE);
                }
                return scope.enter(expected).map(Some);
            }
            if self.catalogs[proxy].members.contains(route) {
                return Err(http::StatusCode::SERVICE_UNAVAILABLE);
            }
            return Ok(None);
        }
        #[cfg(not(feature = "node-journal"))]
        let _ = parts;
        self.catalog_route(proxy, route)?;
        Ok(None)
    }

    /// 业务作用：正式准备时先取得目录声明，再按同代配置校验候选，失败不能发布部分状态。
    ///
    /// 参数说明：
    /// - `packages`：本候选引用且已核验的签名插件制品。
    ///
    /// 返回：所有目录和校验入口通过时冻结活动声明，结构化拒绝只回显获准字段和原因代码。
    #[cfg(feature = "lua-scripts")]
    pub(super) fn evaluate_catalogs(
        &mut self,
        packages: &std::collections::BTreeMap<String, naway_plugin::Package>,
    ) -> Result<()> {
        use anyhow::Context;
        use std::sync::atomic::Ordering::Relaxed;
        for release in self.catalogs.values_mut() {
            let source = &release.source;
            let discovery = source.plugins.contains_key("discover");
            let mut allowed = release.members.clone();
            for step in &release.plan.steps {
                let bound = &step.binding;
                let phase = bound.binding.phase.as_str();
                ensure!(!bound.blocked(), "catalog grant unavailable");
                let opening = bound.access.preparing()?;
                let package = &packages[&bound.artifact];
                let script = package.lua_source(&bound.binding.entry)?;
                let mut worker = super::worker::prepare(bound, script)?;
                // 修订零只安装来源并校验配置。首次正式刷新必须使用正修订。
                if phase == "discover" && source.revision == 0 {
                    allowed.clear();
                } else {
                    let candidates: Vec<_> = source
                        .variants
                        .iter()
                        .filter(|(_, routes)| routes.iter().all(|r| allowed.contains(r)))
                        .map(|(name, _)| name)
                        .collect();
                    let event = json!({"phase":phase,"revision":source.revision,"candidates":candidates,"declarations":allowed});
                    let input = step.encode(
                        None,
                        &http::HeaderMap::new(),
                        &[],
                        super::execute::InputFacts {
                            event: Some(event),
                            ..Default::default()
                        },
                    )?;
                    opening.validate()?;
                    step.metrics.calls.fetch_add(1, Relaxed);
                    let action = worker.evaluate(&input, bound.grant.limits.max_output_bytes)?;
                    // 执行等待可能跨越准备权限期限，失权后丢弃校验诊断和方案选择。
                    opening.validate()?;
                    if let Some(choice) = accepted_choice(action)? {
                        ensure!(candidates.contains(&&choice), "unapproved catalog variant");
                        allowed = source
                            .variants
                            .get(&choice)
                            .context("missing catalog variant")?
                            .iter()
                            .cloned()
                            .collect();
                        if phase == "discover" {
                            release.discovered = Some(choice);
                        } else {
                            release.selected = Some(choice);
                        }
                    } else {
                        ensure!(
                            phase != "discover" && (discovery || source.variants.is_empty()),
                            "missing catalog choice"
                        );
                    }
                    step.metrics.continued.fetch_add(1, Relaxed);
                }
                opening.validate()?;
                self.generation
                    .register(bound, super::lifecycle::Executor::Worker(worker))?;
            }
            release.active = allowed;
        }
        Ok(())
    }
}
