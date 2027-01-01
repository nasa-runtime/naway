//! 候选目录采用完整修订。声明只在授信配置的有限集合内选择，旧代和拒绝候选不共享结果。
use super::{model::PluginCatalog, Catalog, Plan};
use anyhow::{ensure, Result};
use serde_json::{json, Value};
use std::{collections::BTreeSet, sync::Arc};

pub(super) struct Release {
    plan: Arc<Plan>,
    source: PluginCatalog,
    members: BTreeSet<String>,
    active: BTreeSet<String>,
    discovered: Option<String>,
    selected: Option<String>,
}

impl Release {
    /// 冻结声明全集。尚未执行的预览没有任何运行资格。
    pub(super) fn new(plan: Arc<Plan>, source: &PluginCatalog, members: BTreeSet<String>) -> Self {
        Self {
            plan,
            source: source.clone(),
            members,
            active: Default::default(),
            discovered: None,
            selected: None,
        }
    }

    /// 两个阶段各有一个独占槽，不和业务执行器复用。
    #[cfg(feature = "lua-scripts")]
    pub(super) fn capacity(&self) -> usize {
        self.plan.steps.len()
    }

    /// 仅回显修订、批准方案和路由标识，不输出配置值、服务地址或认证字段。
    pub(super) fn describe(&self) -> Value {
        json!({"revision":self.source.revision,"discovered":self.discovered,"selected":self.selected,
            "declarations":self.active,"tombstones":self.members.difference(&self.active).collect::<Vec<_>>()})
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
    pub(crate) fn catalog_route(&self, proxy: &str, route: &str) -> Result<(), http::StatusCode> {
        let Some(release) = self.catalogs.get(proxy) else {
            return Ok(());
        };
        if !release.members.contains(route) {
            return Ok(());
        }
        if release.plan.steps.iter().any(|s| s.binding.blocked()) {
            return Err(http::StatusCode::SERVICE_UNAVAILABLE);
        }
        if !release.active.contains(route) {
            return Err(http::StatusCode::NOT_FOUND);
        }
        Ok(())
    }

    /// 正式准备许可已成立。先生成目录声明，再以其子集为候选校验参数；任何失败丢弃整代。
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
                let naway_plugin::Runtime::Lua {
                    file,
                    ..
                } = &package.manifest.runtime
                else {
                    anyhow::bail!("invalid catalog worker")
                };
                let mut worker = super::worker::prepare(bound, package.file(file)?)?;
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
                    ensure!(!action.reject, "candidate policy rejected");
                    if let Some(choice) = action.choice {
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
                    .register(bound, super::lifecycle::Executor::Lua(worker))?;
            }
            release.active = allowed;
        }
        Ok(())
    }
}
