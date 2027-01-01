//! 本地目录的公开范围与跨代接流资格。磁盘记录只由配置发布者读写。

use super::super::{model::CatalogIdentity, Catalog};
use crate::{
    config::model::ProxyCfg,
    routing::predicate::{parse_predicate, Predicate},
};
use anyhow::{ensure, Context, Result};
use http::StatusCode;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{Arc, OnceLock},
};
use tokio::sync::{OwnedRwLockReadGuard, OwnedRwLockWriteGuard, RwLock};

type Members = BTreeSet<String>;
type Gates = BTreeMap<String, Arc<RwLock<bool>>>;

/// 逐成员冻结方法和精确路径。限制单一公开归属，禁止用同名代理或另一条路由接管旧范围。
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Surface {
    identity: CatalogIdentity,
    workspace: String,
    listen: String,
    routes: BTreeMap<String, BTreeMap<String, String>>,
}

pub(super) struct Scope {
    surface: Surface,
    published: OnceLock<(Confirmation, Gates)>,
}

#[derive(Clone, Serialize)]
pub(crate) struct Confirmation {
    pub(crate) operation: String,
    pub(crate) sequence: u64,
    pub(crate) recovered: bool,
    pub(crate) confirmed_at_ms: u64,
}

#[derive(PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CatalogDecision {
    surface: Surface,
    revision: u64,
    plan: String,
    members: Members,
    active: Members,
    withdrawn: Members,
    discovered: Option<String>,
    selected: Option<String>,
}

impl Scope {
    pub(super) fn compile(
        identity: &CatalogIdentity,
        workspace: &str,
        proxy: &ProxyCfg,
        members: &Members,
    ) -> Result<Self> {
        for uid in [
            &identity.owner_uid,
            &identity.proxy_uid,
            &identity.source_uid,
        ] {
            naway_plugin::identifier(uid)?;
        }
        // 首批只为单一明文入口和无分组的公开精确路径提供可证明的持久交接。
        ensure!(
            !members.is_empty()
                && proxy.plain_enabled
                && proxy.tls.is_none()
                && !proxy.redirect_https
                && proxy.gateway_listeners.is_empty()
                && proxy.server_names.is_empty()
                && proxy.ingress_plugins.is_none(),
            "durable catalog requires a dedicated plain HTTP listener"
        );
        let mut routes = BTreeMap::<String, BTreeMap<String, String>>::new();
        for route in proxy.routes.iter().filter(|r| members.contains(&r.id)) {
            ensure!(
                route.entry_group.is_none()
                    && route.predicates.len() == 2
                    && route.filters.is_empty()
                    && route.hedge.is_none()
                    && route.bff_aggregation.is_none()
                    && route.forward_proxy.is_none()
                    && route.webtransport.is_none()
                    && route.llm.is_none()
                    && route.agent.is_none()
                    && (route.uri.starts_with("http://") || route.uri.starts_with("lb://")),
                "durable catalog requires an ordinary HTTP route"
            );
            let mut path = None;
            let mut methods = None;
            for raw in &route.predicates {
                match parse_predicate(raw)? {
                    Predicate::PathExact(p) if p.starts_with('/') && p.len() <= 4096 => {
                        path = Some(p)
                    }
                    Predicate::Method(ms) if ms.len() <= 16 => methods = Some(ms),
                    _ => anyhow::bail!("durable catalog requires Method and PathExact"),
                }
            }
            let index = routes
                .entry(path.context("missing catalog path")?)
                .or_default();
            for method in methods.context("missing catalog method")? {
                ensure!(
                    index.insert(method.to_string(), route.id.clone()).is_none(),
                    "overlapping durable catalog targets"
                );
            }
        }
        Ok(Self {
            surface: Surface {
                identity: identity.clone(),
                workspace: workspace.to_owned(),
                listen: proxy.listen.clone(),
                routes,
            },
            published: OnceLock::new(),
        })
    }

    pub(super) fn member(&self, parts: &http::request::Parts) -> Option<&str> {
        self.surface
            .routes
            .get(parts.uri.path())?
            .get(parts.method.as_str())
            .map(String::as_str)
    }

    pub(super) fn enter(&self, route: &str) -> Result<OwnedRwLockReadGuard<bool>, StatusCode> {
        let gate = self
            .published
            .get()
            .and_then(|(_, gates)| gates.get(route))
            .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
        let permit = gate
            .clone()
            .try_read_owned()
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        if !*permit {
            return Err(StatusCode::SERVICE_UNAVAILABLE);
        }
        Ok(permit)
    }

    pub(super) fn report(&self) -> Value {
        let unavailable = self.published.get().map(|(_, gates)| {
            gates
                .keys()
                .filter(|name| self.enter(name).is_err())
                .collect::<Vec<_>>()
        });
        json!({"identity":self.surface.identity,
            "decision":self.published.get().map(|(info,_)| info),
            "unavailable":unavailable})
    }
}

impl CatalogDecision {
    /// 受管预检仅编译计划，还没有执行插件，不能用空的预览结果覆盖已提交的选择。
    pub(crate) fn check_plan(&self, next: &Self) -> Result<()> {
        ensure!(
            self.surface == next.surface && self.members == next.members,
            "durable catalog ownership or public scope changed"
        );
        ensure!(
            next.revision > self.revision
                || (next.revision == self.revision && next.plan == self.plan),
            "stale or conflicting durable catalog revision"
        );
        Ok(())
    }

    pub(crate) fn check_successor(&self, next: &Self) -> Result<()> {
        self.check_plan(next)?;
        ensure!(
            next.revision != self.revision || next == self,
            "conflicting catalog selection"
        );
        Ok(())
    }
}

impl Catalog {
    pub(crate) fn requires_catalog_state(&self) -> bool {
        self.catalogs.values().any(|r| r.durable.is_some())
    }

    pub(crate) fn catalog_decisions(&self) -> Result<BTreeMap<String, CatalogDecision>> {
        ensure!(self.requires_catalog_state(), "missing durable catalog");
        let mut proxies = BTreeSet::new();
        let mut sources = BTreeSet::new();
        self.catalogs
            .iter()
            .map(|(id, release)| {
                let scope = release
                    .durable
                    .as_ref()
                    .context("missing catalog identity")?;
                let identity = &scope.surface.identity;
                ensure!(
                    proxies.insert(&identity.proxy_uid) && sources.insert(&identity.source_uid),
                    "duplicate durable catalog identity"
                );
                ensure!(!release.unavailable(), "catalog grant unavailable");
                Ok((
                    id.clone(),
                    CatalogDecision {
                        surface: scope.surface.clone(),
                        revision: release.source.revision,
                        plan: release.plan.digest.clone(),
                        members: release.members.clone(),
                        active: release.active.clone(),
                        withdrawn: release
                            .members
                            .difference(&release.active)
                            .cloned()
                            .collect(),
                        discovered: release.discovered.clone(),
                        selected: release.selected.clone(),
                    },
                ))
            })
            .collect()
    }

    /// 写者排队后新请求立即失败，现有分派完成后才能切换持久决定。超时取消等待，旧决定仍有效。
    pub(crate) async fn drain_withdrawals(
        &self,
        next: &Self,
    ) -> Result<Vec<OwnedRwLockWriteGuard<bool>>> {
        let mut held = Vec::new();
        for (id, old) in &self.catalogs {
            let Some(scope) = &old.durable else {
                continue;
            };
            let (_, gates) = scope
                .published
                .get()
                .context("catalog has no active decision")?;
            let candidate = next.catalogs.get(id).context("durable catalog removed")?;
            for route in old.active.difference(&candidate.active) {
                let gate = gates.get(route).context("missing catalog gate")?;
                held.push(gate.clone().write_owned().await);
            }
        }
        Ok(held)
    }

    /// 一直获准的成员共享读写门，跨过任意多代的旧请求仍受下一次撤回约束。
    pub(crate) fn confirm_catalogs(
        &self,
        previous: Option<&Self>,
        confirmation: Confirmation,
    ) -> Result<()> {
        for (id, release) in &self.catalogs {
            let scope = release.durable.as_ref().context("missing catalog scope")?;
            let prior = previous
                .and_then(|p| p.catalogs.get(id))
                .and_then(|r| r.durable.as_ref())
                .and_then(|s| s.published.get());
            let gates = release
                .active
                .iter()
                .map(|name| {
                    let gate = prior
                        .and_then(|(_, gates)| gates.get(name))
                        .cloned()
                        .unwrap_or_else(|| Arc::new(RwLock::new(true)));
                    (name.clone(), gate)
                })
                .collect();
            ensure!(
                scope.published.set((confirmation.clone(), gates)).is_ok(),
                "catalog already confirmed"
            );
        }
        Ok(())
    }
}
