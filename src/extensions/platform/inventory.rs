//! 插件管理差异取自已物化的强类型对象。仅保存不可逆比较值，禁止向控制台转发参数原文。

use super::{model::Extensions, Catalog};
use anyhow::Result;
use naway_plugin::digest;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, serde::Deserialize)]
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
    Template,
    TemplateLink,
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
pub(crate) struct Object {
    pub(crate) kind: Kind,
    pub(crate) workspace: String,
    #[serde(skip_serializing_if = "str::is_empty")]
    pub(crate) proxy: String,
    pub(crate) id: String,
}

#[derive(Default, PartialEq, Eq)]
pub(super) struct Inventory {
    pub(super) hashes: BTreeMap<Object, String>,
    installations: BTreeMap<(String, String), (String, semver::Version)>,
    template_links: BTreeMap<(String, String), (String, semver::Version)>,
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
            // 安装摘要已在选片、服务解析与默认配置合并后记录，此处保留换版方向所需的信息。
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
        for template in &spec.templates {
            self.record(
                Kind::Template,
                &template.workspace,
                "",
                &template.key(),
                template,
            )?;
        }
        for link in &spec.template_links {
            let targets = link
                .placements
                .iter()
                .map(|item| {
                    (
                        (&item.placement.target.proxy, &item.placement.target.route),
                        &item.route_fingerprint,
                    )
                })
                .collect::<BTreeMap<_, _>>();
            let fingerprint = digest(&serde_json::to_vec(&(
                &link.template,
                targets.into_iter().collect::<Vec<_>>(),
            ))?);
            self.template_links.insert(
                (link.workspace.clone(), link.id.clone()),
                (fingerprint, semver::Version::parse(&link.version)?),
            );
            self.record(Kind::TemplateLink, &link.workspace, "", &link.id, link)?;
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
    /// 业务作用：限制失权入口只能原位保留拒绝或由新许可接替，禁止借普通编辑扩大或绕开受保护的范围。
    ///
    /// 参数说明:
    /// - `active`：已发布的许可、路由及其固定依赖。
    ///
    /// 返回：原阻断关系得到保留或在同一候选中明确更换有效提供者才可继续。
    fn validate_blocked(&self, active: &Self) -> Result<()> {
        let unchanged = |kind, workspace: &str, id: &str| {
            let key = Object {
                kind,
                workspace: workspace.to_owned(),
                proxy: String::new(),
                id: id.to_owned(),
            };
            active.inventory.hashes.contains_key(&key)
                && active.inventory.hashes.get(&key) == self.inventory.hashes.get(&key)
        };
        if !active
            .accesses
            .values()
            .chain(self.accesses.values())
            .any(|access| access.blocked())
        {
            return Ok(());
        }
        let mut denied = BTreeSet::new();
        for ((workspace, id), access) in &self.accesses {
            if access.blocked() {
                // 已失权的授权 ID 不得指向新的制品或扩大任何可读取字段。
                anyhow::ensure!(
                    match id.strip_prefix("@builtin.") {
                        Some(binding) => unchanged(Kind::Binding, workspace, binding),
                        None => unchanged(Kind::Grant, workspace, id),
                    },
                    "blocked_plugin_change"
                );
                denied.insert((workspace.as_str(), id.as_str()));
            }
        }
        let mut bindings = BTreeSet::new();
        for row in &self.installations {
            let workspace = row["workspace"].as_str().unwrap_or_default();
            if row["grants"]
                .as_array()
                .into_iter()
                .flatten()
                .any(|grant| denied.contains(&(workspace, grant.as_str().unwrap_or_default())))
            {
                anyhow::ensure!(
                    unchanged(
                        Kind::Installation,
                        workspace,
                        row["id"].as_str().unwrap_or_default()
                    ),
                    "blocked_plugin_change"
                );
            }
        }
        for row in &self.bindings {
            let workspace = row["workspace"].as_str().unwrap_or_default();
            let id = row["id"].as_str().unwrap_or_default();
            if denied.contains(&(workspace, row["grant"].as_str().unwrap_or_default())) {
                anyhow::ensure!(
                    unchanged(Kind::Binding, workspace, id),
                    "blocked_plugin_change"
                );
                bindings.insert((workspace, id));
            }
        }
        // 旧代已启用的保护不能退化成无引用链。替换方必须覆盖同一阶段和方法，且自身不得失败开放。
        let candidate = self
            .routes
            .iter()
            .map(|item| ((&item.workspace, &item.proxy, &item.route), &item.plan))
            .collect::<BTreeMap<_, _>>();
        for old in &active.routes {
            for prior in old
                .plan
                .steps
                .iter()
                .filter(|step| step.binding.access.blocked())
            {
                let before = &prior.binding;
                let retained = candidate
                    .get(&(&old.workspace, &old.proxy, &old.route))
                    .is_some_and(|plan| {
                        plan.steps.iter().any(|step| {
                            let next = &step.binding;
                            if before.identity == next.identity {
                                return true;
                            }
                            !next.blocked()
                                && next.grant.id != before.grant.id
                                && next.binding.id == before.binding.id
                                && next.binding.phase == before.binding.phase
                                && next.binding.failure_mode == super::model::FailureMode::Closed
                                && next.when.is_none()
                                && before.methods.is_subset(&next.methods)
                        })
                    });
                anyhow::ensure!(retained, "blocked_route_requires_replacement");
            }
        }
        if !bindings.is_empty() {
            let previous = active
                .routes
                .iter()
                .map(|item| ((&item.workspace, &item.proxy, &item.route), &item.plan))
                .collect::<BTreeMap<_, _>>();
            for item in &self.routes {
                for record in &item.plan.references {
                    let binding = record["binding"].as_str().unwrap_or_default();
                    if bindings.contains(&(item.workspace.as_str(), binding)) {
                        // 停用引用也不能移到新路由；重新启用必须改用新批准的授权。
                        anyhow::ensure!(
                            previous
                                .get(&(&item.workspace, &item.proxy, &item.route))
                                .is_some_and(|plan| plan.references.contains(record)),
                            "blocked_plugin_change"
                        );
                    }
                }
            }
        }
        Ok(())
    }

    /// 业务作用：在管理候选启动资源前确认版本内容不可替换、现行撤权不回退且原生授权已生效。
    ///
    /// 参数说明:
    /// - `active`：管理请求进入时的活动发布目录。
    ///
    /// 返回：同版制品和撤权事实一致、实际装载的原生入口均有批准时通过。未启用入口保留静态送审资格。
    pub(super) fn validate_preparation(&self, active: &Self) -> Result<()> {
        self.validate_blocked(active)?;
        // 历史版本仍可能被关联路由引用。整份原文的送审和回退也不能借删除再登记改写版本。
        for (key, value) in &active.inventory.hashes {
            if key.kind == Kind::Template {
                anyhow::ensure!(
                    self.inventory.hashes.get(key) == Some(value),
                    "template_version_conflict"
                );
            }
        }
        // 同名关联的原目标和模板系列具有独立身份，整份原文编辑也不能静默转移。
        for (key, (targets, _)) in &self.inventory.template_links {
            anyhow::ensure!(
                active
                    .inventory
                    .template_links
                    .get(key)
                    .is_none_or(|(previous, _)| previous == targets),
                "template_target_conflict"
            );
        }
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
            if bound.blocked()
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

    /// 业务作用：冻结从当前安装到目标安装的完整语义，防止原文相同但依赖或撤权顺序已改变。
    ///
    /// 参数说明:
    /// - `next`：已解析配置、部署、授权、制品和路由计划的目标目录。
    ///
    /// 返回：按完整业务身份排序的两代承诺，不含进程号、运行计数或材料明文。
    pub(crate) fn transition_lock(&self, next: &Self) -> [u8; 32] {
        use sha2::{Digest, Sha256};

        let mut hash = Sha256::new();
        hash.update(b"naway.plugins.transition");
        for catalog in [self, next] {
            hash.update([u8::from(catalog.unified)]);
            hash.update(catalog.revocation_watermark().to_be_bytes());
            hash.update((catalog.inventory.hashes.len() as u64).to_be_bytes());
            for entry in &catalog.inventory.hashes {
                let material = serde_json::to_vec(&entry).expect("plugin object identity");
                hash.update((material.len() as u64).to_be_bytes());
                hash.update(material);
            }
        }
        hash.finalize().into()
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
                if key.kind == Kind::TemplateLink {
                    let id = (key.workspace.clone(), key.id.clone());
                    if let (Some((_, left)), Some((_, right))) = (
                        self.inventory.template_links.get(&id),
                        next.inventory.template_links.get(&id),
                    ) {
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

impl super::Catalog {
    /// 业务作用：将项目可选的目标版本限制在至少有一份本域有效批准的制品内。
    ///
    /// 参数说明:
    /// - `workspace`：路径上固定且已经认证的所属项目。
    /// - `artifact`：完整制品摘要。
    ///
    /// 返回：本域存在有效许可时可进入完整候选校验，具体安装仍需逐条核验入口和能力。
    pub(crate) fn workspace_version(&self, workspace: &str, artifact: &str) -> bool {
        self.grants
            .iter()
            .filter(|row| {
                row["workspace"] == workspace
                    && row["artifact"] == artifact
                    && row["revoked"] == false
            })
            .any(|row| {
                row["id"].as_str().is_some_and(|id| {
                    self.accesses
                        .get(&(workspace.to_owned(), id.to_owned()))
                        .is_some_and(|access| !access.blocked())
                })
            })
    }
}
