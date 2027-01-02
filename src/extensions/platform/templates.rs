//! 模板只在配置构建和管理草稿中展开。请求执行使用展开后编译的普通路由绑定。

use super::{compile::ordering::validate_declaration, model::FailureMode, selection::Condition};
use anyhow::{ensure, Context, Result};
use naway_plugin::{empty_object, identifier, schema, Hook, Package};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

mod link;
pub(super) use link::MAX_LINKS;
pub use link::{Link, Placement, RecordedPlacement, Selection};

pub(super) const MAX_TEMPLATES: usize = 128;

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Template {
    pub workspace: String,
    pub id: String,
    pub version: String,
    pub steps: BTreeMap<String, Step>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Step {
    pub package: PackageLock,
    pub phase: String,
    pub entry: String,
    pub timeout_ms: u64,
    pub failure_mode: FailureMode,
    #[serde(default)]
    pub order: i32,
    /// 需要在当前步骤完成后执行的同模板步骤。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub before: Vec<String>,
    /// 当前步骤依赖成功完成的同模板步骤。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub after: Vec<String>,
    #[serde(default)]
    pub methods: Vec<String>,
    #[serde(default = "empty_object")]
    pub config: Value,
    #[serde(default)]
    pub overridable_paths: Vec<String>,
    #[serde(default)]
    pub optional: bool,
    #[serde(
        default,
        deserialize_with = "crate::config::model::deserialize_plugin_when",
        skip_serializing_if = "Option::is_none"
    )]
    pub when: Option<Value>,
    #[serde(default)]
    pub inputs: BTreeMap<String, Input>,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PackageLock {
    pub namespace: String,
    pub plugin: String,
    pub artifact: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Input {
    pub step: String,
    pub output: String,
}

impl Template {
    /// 业务作用: 使用模板系列与精确版本定位不可替换的仓库记录。
    /// 参数说明: 无。
    /// 返回: 工作区内唯一的版本键。
    pub(crate) fn key(&self) -> String {
        format!("{}@{}", self.id, self.version)
    }

    /// 业务作用: 在候选读取签名制品后，核对稳定步骤、包锁、参数槽、连线与显式依赖。
    ///
    /// 参数说明:
    /// - `packages`：从本机受管目录验证过签名和内容身份的制品。
    ///
    /// 返回: 全部步骤可按同一合同展开时通过，依赖不可兑现时拒绝登记。
    pub(super) fn validate(&self, packages: &BTreeMap<String, Package>) -> Result<()> {
        identifier(&self.id)?;
        identifier(&self.workspace)?;
        ensure!(self.version.len() <= 128, "template version too long");
        semver::Version::parse(&self.version)?;
        ensure!(
            (1..=16).contains(&self.steps.len()),
            "invalid template step count"
        );
        let mut entries = BTreeMap::new();
        for (id, step) in &self.steps {
            identifier(id)?;
            let package = packages
                .get(&step.package.artifact)
                .context("template package missing")?;
            ensure!(
                package.namespace == step.package.namespace
                    && package.manifest.plugin() == step.package.plugin,
                "template package lock changed"
            );
            let entry = package
                .manifest
                .hooks
                .iter()
                .find(|entry| entry.entry == step.entry && entry.phase == step.phase)
                .context("template entry missing")?;
            ensure!(step.timeout_ms > 0, "template requires a deadline");
            naway_plugin::unique(&step.methods, 32)?;
            ensure!(
                step.methods
                    .iter()
                    .all(|method| { http::Method::from_bytes(method.as_bytes()).is_ok() }),
                "invalid template method"
            );
            schema::validate(&package.schema, &step.config, true)?;
            schema::override_fields(
                &empty_object(),
                &step.config,
                &package.manifest.overridable_paths,
            )?;
            schema::non_overlapping(&step.overridable_paths)?;
            ensure!(
                step.overridable_paths
                    .iter()
                    .all(|path| { package.manifest.overridable_paths.contains(path) }),
                "template override exceeds package permission"
            );
            entries.insert(id.as_str(), entry);
        }
        self.validate_connections(&entries)
    }

    /// 业务作用: 用同一个图验证属性生产与显式顺序，阻止无法编译执行的模板进入目录。
    ///
    /// 参数说明:
    /// - `entries`：按步骤标识索引的已验证合同。
    ///
    /// 返回: 所有输入具有同类型生产者，且包括显式依赖在内的完整图无环时通过。
    fn validate_connections(&self, entries: &BTreeMap<&str, &Hook>) -> Result<()> {
        let mut prerequisites = self.order_dependencies()?;
        for (id, step) in &self.steps {
            let entry = entries[id.as_str()];
            ensure!(
                entry.inputs.len() == step.inputs.len(),
                "template input mapping incomplete"
            );
            for (name, reference) in &step.inputs {
                let source = entries
                    .get(reference.step.as_str())
                    .context("missing template producer")?;
                let contract = entry.inputs.get(name).context("unknown template input")?;
                ensure!(
                    source.outputs.get(&reference.output) == Some(contract),
                    "template output contract differs"
                );
                ensure!(
                    step.optional || !self.steps[&reference.step].optional,
                    "template required step needs optional producer"
                );
                prerequisites.entry(id).or_default().insert(&reference.step);
            }
        }
        let mut resolved = BTreeSet::new();
        while resolved.len() != self.steps.len() {
            let count = resolved.len();
            for id in self.steps.keys() {
                if prerequisites
                    .get(id.as_str())
                    .is_none_or(|sources| sources.iter().all(|source| resolved.contains(source)))
                {
                    resolved.insert(id.as_str());
                }
            }
            ensure!(resolved.len() > count, "cyclic template connections");
        }
        Ok(())
    }

    /// 业务作用：把两种排序声明都解析为后继对前置的依赖，便于选择可选步骤时保留正确边界。
    /// 参数说明: 无。
    ///
    /// 返回：后继步骤到前置步骤的索引；未知目标或不能兑现的强依赖会拒绝候选。
    pub(crate) fn order_dependencies(&self) -> Result<BTreeMap<&str, BTreeSet<&str>>> {
        let mut conditions = BTreeMap::new();
        for (id, step) in &self.steps {
            validate_declaration(id, &step.phase, &step.before, &step.after)?;
            let condition = step
                .when
                .as_ref()
                .map(|raw| Condition::compile(&step.phase, raw))
                .transpose()?;
            conditions.insert(id.as_str(), condition);
        }
        let mut prerequisites = BTreeMap::<&str, BTreeSet<&str>>::new();
        for (id, step) in &self.steps {
            for next in &step.before {
                prerequisites.entry(next).or_default().insert(id);
            }
            for previous in &step.after {
                prerequisites.entry(id).or_default().insert(previous);
            }
        }
        for (later, sources) in &prerequisites {
            let successor = self
                .steps
                .get(*later)
                .context("unknown template successor")?;
            for earlier in sources {
                let predecessor = self
                    .steps
                    .get(*earlier)
                    .context("unknown template predecessor")?;
                // 模板缺省的方法由安装授权决定，展开后仍须按实际方法与路由重新证明覆盖。
                ensure!(
                    predecessor.phase == successor.phase
                        && predecessor.failure_mode == FailureMode::Closed
                        && (successor.optional || !predecessor.optional)
                        && (predecessor.methods.is_empty()
                            || successor
                                .methods
                                .iter()
                                .all(|method| predecessor.methods.contains(method)))
                        && Condition::covers(
                            conditions[earlier].as_ref(),
                            conditions[later].as_ref()
                        ),
                    "template step {earlier} cannot precede {later}"
                );
            }
        }
        Ok(prerequisites)
    }

    /// 业务作用: 向管理端提供可选的模板版本与步骤身份。
    /// 参数说明: 无。
    /// 返回: 可用于选择本地安装的目录摘要，省略参数值。
    pub(super) fn summary(&self) -> Value {
        let steps = self
            .steps
            .iter()
            .map(|(id, step)| {
                json!({
                    "id": id, "package": step.package, "phase": step.phase,
                    "entry": step.entry, "optional": step.optional,
                    "before": step.before, "after": step.after,
                    "overridable_paths": step.overridable_paths,
                })
            })
            .collect::<Vec<_>>();
        json!({
            "workspace": self.workspace, "id": self.id,
            "version": self.version, "steps": steps,
        })
    }
}
