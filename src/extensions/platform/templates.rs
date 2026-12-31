//! 模板只在配置构建和管理草稿中展开。请求执行使用展开后编译的普通路由绑定。

use super::{model::FailureMode, ResponseCondition};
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

    /// 业务作用: 在候选读取签名制品后，核对稳定步骤、包锁、参数槽和完整输入连线。
    ///
    /// 参数说明:
    /// - `packages`：从本机受管目录验证过签名和内容身份的制品。
    ///
    /// 返回: 全部步骤可按同一合同展开时通过，未知或类型不一致的输入在登记前拒绝。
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
            if let Some(condition) = &step.when {
                ensure!(
                    step.phase == "response_headers",
                    "template condition requires response phase"
                );
                ResponseCondition::compile(condition)?;
            }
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

    /// 业务作用: 验证步骤连线绑定到可达的生产者，防止循环依赖或可选步骤缺席时形成不完整候选。
    ///
    /// 参数说明:
    /// - `entries`：按步骤标识索引的已验证合同。
    ///
    /// 返回: 每个输入恰有一个同类型生产者，所有步骤都可按依赖顺序完成时通过。
    fn validate_connections(&self, entries: &BTreeMap<&str, &Hook>) -> Result<()> {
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
            }
        }
        let mut resolved = BTreeSet::new();
        while resolved.len() != self.steps.len() {
            let count = resolved.len();
            for (id, step) in &self.steps {
                if step
                    .inputs
                    .values()
                    .all(|input| resolved.contains(input.step.as_str()))
                {
                    resolved.insert(id.as_str());
                }
            }
            ensure!(resolved.len() > count, "cyclic template connections");
        }
        Ok(())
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
