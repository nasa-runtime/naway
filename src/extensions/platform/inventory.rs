//! 插件管理差异取自已物化的强类型对象。仅保存不可逆比较值，禁止向控制台转发参数原文。

use super::{model::Extensions, Catalog};
use anyhow::Result;
use naway_plugin::digest;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Kind {
    Publisher,
    Artifact,
    Installation,
    Grant,
    Binding,
    Route,
    Requirement,
    Revocation,
    Diagnostics,
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
pub(crate) struct Object {
    pub(crate) kind: Kind,
    pub(crate) workspace: String,
    #[serde(skip_serializing_if = "str::is_empty")]
    proxy: String,
    id: String,
}

#[derive(Default, PartialEq, Eq)]
pub(super) struct Inventory {
    hashes: BTreeMap<Object, String>,
    installations: BTreeMap<(String, String), (String, semver::Version)>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub(crate) struct Difference {
    #[serde(flatten)]
    pub(crate) object: Object,
    pub(crate) change: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) previous_plugin: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) next_plugin: Option<String>,
    #[serde(skip)]
    pub(crate) before: Option<String>,
    #[serde(skip)]
    pub(crate) after: Option<String>,
}

impl Inventory {
    /// 业务作用：按对象完整归属固定候选声明，即使没有路由引用也能识别安装、授权或保护要求变化。
    ///
    /// 参数说明:
    /// - `spec`：完成名称与引用唯一性校验的配置。
    ///
    /// 返回：写入按业务键稳定排序的比较值，序列化失败时整代候选拒绝。
    pub(super) fn collect(&mut self, spec: &Extensions) -> Result<()> {
        for (namespace, key) in &spec.publishers {
            // 包名前缀、来源或拒绝清单的变化也属于部署信任根变更，普通提案不得扩大导入权。
            self.record(
                Kind::Publisher,
                "platform",
                "",
                namespace,
                &(key, spec.imports.get(namespace)),
            )?;
        }
        for item in &spec.artifacts {
            self.record(
                Kind::Artifact,
                "platform",
                &item.namespace,
                &item.plugin,
                item,
            )?;
        }
        for item in &spec.installations {
            self.record(Kind::Installation, &item.workspace, "", &item.id, item)?;
            let (_, version) = item
                .plugin
                .rsplit_once('@')
                .ok_or_else(|| anyhow::anyhow!("missing plugin version"))?;
            self.installations.insert(
                (item.workspace.clone(), item.id.clone()),
                (item.plugin.clone(), semver::Version::parse(version)?),
            );
        }
        for item in &spec.grants {
            self.record(Kind::Grant, &item.workspace, "", &item.id, item)?;
        }
        for item in &spec.bindings {
            self.record(Kind::Binding, &item.workspace, "", &item.id, item)?;
        }
        for item in &spec.route_requirements {
            self.record(
                Kind::Requirement,
                &item.workspace,
                &item.target.proxy,
                &item.id,
                item,
            )?;
        }
        for item in &spec.revocations {
            self.record(Kind::Revocation, &item.workspace, "", &item.grant, item)?;
        }
        if spec.diagnostics.warn_on_err {
            self.record(
                Kind::Diagnostics,
                "platform",
                "",
                "warn_on_err",
                &spec.diagnostics,
            )?;
        }
        Ok(())
    }

    /// 业务作用：将单个对象的有效声明与稳定业务键关联，不用列表下标或显示名代表身份。
    ///
    /// 参数说明:
    /// - `kind`：变更所属管理职责。
    /// - `workspace`：对象的实际归属。
    /// - `proxy`：路由所属代理或制品发布命名空间，其他类型留空。
    /// - `id`：域内唯一的对象标识。
    /// - `value`：参与本次比较的强类型声明与派生语义。
    ///
    /// 返回：记入私有摘要，键冲突或编码错误时拒绝候选。
    pub(super) fn record(
        &mut self,
        kind: Kind,
        workspace: &str,
        proxy: &str,
        id: &str,
        value: &impl Serialize,
    ) -> Result<()> {
        let key = Object {
            kind,
            workspace: workspace.to_owned(),
            proxy: proxy.to_owned(),
            id: id.to_owned(),
        };
        let hash = digest(&serde_json::to_vec(value)?);
        anyhow::ensure!(
            self.hashes.insert(key, hash).is_none(),
            "ambiguous plugin identity"
        );
        Ok(())
    }
}

impl Catalog {
    /// 业务作用：在管理候选启动资源前确认版本内容不可替换、现行撤权不回退且原生授权已生效。
    ///
    /// 参数说明:
    /// - `active`：管理请求进入时的活动发布目录。
    ///
    /// 返回：同版制品和撤权事实一致、实际装载的原生入口均有批准时通过。未启用入口保留静态送审资格。
    pub(super) fn validate_preparation(&self, active: &Self) -> Result<()> {
        // 手写原文、历史候选与结构化表单使用同一版本约束。移动文件不改变签名内容身份。
        let versions = active
            .artifacts
            .iter()
            .map(|row| {
                (
                    (row["namespace"].as_str(), row["plugin"].as_str()),
                    &row["artifact"],
                )
            })
            .collect::<BTreeMap<_, _>>();
        for item in &self.artifacts {
            let key = (item["namespace"].as_str(), item["plugin"].as_str());
            anyhow::ensure!(
                versions
                    .get(&key)
                    .is_none_or(|old| **old == item["artifact"]),
                "artifact_version_conflict"
            );
        }
        let mut seen = BTreeSet::new();
        for step in self.routes.iter().flat_map(|route| &route.plan.steps) {
            let bound = &step.binding;
            let grant = &bound.grant;
            if bound.revoked
                || grant.native.is_none()
                || !seen.insert((&grant.workspace, &grant.id))
            {
                continue;
            }
            let mut key = Object {
                kind: Kind::Grant,
                workspace: grant.workspace.clone(),
                proxy: String::new(),
                id: grant.id.clone(),
            };
            // 完整授权同时固定制品摘要、入口、隔离档、握手资格、作用域与限额，不能仅按同名引用放行。
            let current = active.inventory.hashes.get(&key);
            anyhow::ensure!(
                current.is_some() && current == self.inventory.hashes.get(&key),
                "native_approval_required"
            );
            key.kind = Kind::Revocation;
            anyhow::ensure!(
                !active.inventory.hashes.contains_key(&key),
                "native_grant_revoked"
            );
        }
        // 恢复已失权的能力必须使用另行批准的新标识，回滚也不能顺带清除已有撤权。
        for key in active
            .inventory
            .hashes
            .keys()
            .filter(|key| key.kind == Kind::Revocation)
        {
            anyhow::ensure!(
                self.inventory.hashes.contains_key(key),
                "plugin_revocation_required"
            );
        }
        Ok(())
    }

    /// 业务作用：快速识别授权体系外的旧写入入口是否试图修改实际插件声明或计划。
    ///
    /// 参数说明:
    /// - `other`：从完整目标文档构建的目录。
    ///
    /// 返回：每个声明及其有效计划均相同才为真，活动计数不参与比较。
    pub(crate) fn same_inventory(&self, other: &Self) -> bool {
        self.inventory == other.inventory
    }

    /// 业务作用：把整组候选与当前生效事实按域、对象和路由做双向比较，覆盖删除和间接换版。
    ///
    /// 参数说明:
    /// - `next`：已验证的目标目录。
    ///
    /// 返回：仅包含发生变化的对象，内部前后摘要用于复核，序列化不带出摘要或参数值。
    pub(crate) fn differences(&self, next: &Self) -> Vec<Difference> {
        let prior = &self.inventory.hashes;
        let after = &next.inventory.hashes;
        prior
            .keys()
            .chain(after.keys())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .filter_map(|key| {
                let old = prior.get(key);
                let new = after.get(key);
                let mut change = match (old, new) {
                    (None, Some(_)) => "add",
                    (Some(_), None) => "remove",
                    (Some(left), Some(right)) if left != right => "update",
                    _ => return None,
                };
                let mut previous_plugin = None;
                let mut next_plugin = None;
                if key.kind == Kind::Installation {
                    let id = (key.workspace.clone(), key.id.clone());
                    let from = self.inventory.installations.get(&id);
                    let to = next.inventory.installations.get(&id);
                    previous_plugin = from.map(|item| item.0.clone());
                    next_plugin = to.map(|item| item.0.clone());
                    // 回退动作按实际版本优先级裁决，不能由客户端选择的表单名称决定所需权限。
                    if let (Some((_, left)), Some((_, right))) = (from, to) {
                        change = match right.cmp_precedence(left) {
                            std::cmp::Ordering::Less => "rollback",
                            std::cmp::Ordering::Greater => "upgrade",
                            std::cmp::Ordering::Equal => "update",
                        };
                    }
                }
                Some(Difference {
                    object: key.clone(),
                    change,
                    previous_plugin,
                    next_plugin,
                    before: old.cloned(),
                    after: new.cloned(),
                })
            })
            .collect()
    }
}
