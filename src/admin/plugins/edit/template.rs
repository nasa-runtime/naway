//! 在原文候选中展开固定模板。包身份、目标和本地权限都通过普通插件发布路径复核。

use super::{array, change_reference, define, resolve, route, Intent, Target};
use crate::extensions::platform::templates::Template;
use anyhow::{ensure, Context, Result};
use naway_plugin::{digest, empty_object, identifier, schema};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(in crate::admin::plugins) struct Placement {
    pub(super) target: Target,
    pub(super) steps: BTreeMap<String, Selection>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Selection {
    pub(super) installation: String,
    pub(super) grant: String,
    #[serde(default = "empty_object")]
    pub(super) overrides: Value,
}

/// 业务作用: 仅新增精确版本，避免已审阅的模板键被替换。
///
/// 参数说明:
/// - `ext`：本次候选的插件声明。
/// - `owner`：提案限定的工作区。
/// - `template`：待登记的模板。
///
/// 返回: 新版进入待编译候选；同一版本、跨域声明不会写入。
pub(super) fn publish(ext: &mut Value, owner: &str, template: &Template) -> Result<()> {
    ensure!(template.workspace == owner, "template outside workspace");
    let catalog = array(ext, "templates")?;
    ensure!(
        !catalog.iter().any(|item| {
            item["workspace"] == owner
                && item["id"] == template.id
                && item["version"] == template.version
        }),
        "template version already registered"
    );
    catalog.push(serde_json::to_value(template)?);
    Ok(())
}

/// 业务作用: 兑现明确选定的模板步骤和路由，复用安装与授权编译，禁止按标签动态扩大影响面。
///
/// 参数说明:
/// - `doc`：本次待预检的独立候选。
/// - `intent`：提交者选择的原基线和工作区。
/// - `index`：模板操作在有序意图中的位置。
/// - `template_id`：模板系列。
/// - `version`：要展开的精确版本。
/// - `copy`：本次复制的稳定标识。
/// - `placements`：每条目标路由选定的步骤和本地授权。
///
/// 返回: 新定义的绑定标识，任一目标或依赖无法兑现时废弃候选。
pub(super) fn materialize(
    doc: &mut Value,
    intent: &Intent,
    index: usize,
    template_id: &str,
    version: &str,
    copy: &str,
    placements: &[Placement],
) -> Result<Vec<String>> {
    identifier(copy)?;
    ensure!(
        (1..=32).contains(&placements.len()),
        "invalid template target count"
    );
    let template: Template = serde_json::from_value(
        doc["extensions"]["templates"]
            .as_array()
            .context("template catalog missing")?
            .iter()
            .find(|item| {
                item["workspace"] == intent.workspace
                    && item["id"] == template_id
                    && item["version"] == version
            })
            .context("unknown template version")?
            .clone(),
    )?;
    let mut ids = Vec::new();
    let mut targets = BTreeSet::new();
    for placement in placements {
        let target = &placement.target;
        ensure!(
            targets.insert((&target.proxy, &target.route)),
            "duplicate template target"
        );
        route(doc, target)?;
        let mut names = BTreeMap::new();
        for (step, specification) in &template.steps {
            if !placement.steps.contains_key(step) {
                ensure!(specification.optional, "required template step missing");
                continue;
            }
            let material = serde_json::to_vec(&(&intent.workspace, copy, target, step))?;
            let key = digest(&material);
            names.insert(step.as_str(), format!("template-{}", &key[7..39]));
        }
        ensure!(
            !names.is_empty() && placement.steps.len() == names.len(),
            "missing or unknown template step"
        );
        // 各路由使用自己的副本，已有共享定义及未显式点选的路由不受本次编辑影响。
        for (step, selected) in &placement.steps {
            let specification = &template.steps[step];
            let installation = resolve(
                &mut doc["extensions"],
                "installations",
                &intent.workspace,
                &selected.installation,
            )?;
            ensure!(
                installation["namespace"] == specification.package.namespace
                    && installation["plugin"] == specification.package.plugin
                    && installation["artifact"] == specification.package.artifact,
                "local installation differs from template package lock"
            );
            let config = schema::override_fields(
                &specification.config,
                &selected.overrides,
                &specification.overridable_paths,
            )?;
            let mut inputs = BTreeMap::new();
            for (name, input) in &specification.inputs {
                let producer = placement
                    .steps
                    .get(&input.step)
                    .context("selected producer missing")?;
                inputs.insert(
                    name,
                    json!({
                        "installation": producer.installation,
                        "entry": template.steps[&input.step].entry,
                        "output": input.output,
                        "binding": names[input.step.as_str()],
                    }),
                );
            }
            let mut binding = json!({
                "id": names[step.as_str()], "installation": selected.installation,
                "grant": selected.grant, "phase": specification.phase, "entry": specification.entry,
                "methods": specification.methods, "timeout_ms": specification.timeout_ms,
                "failure_mode": specification.failure_mode, "order": specification.order,
                "config": config, "inputs": inputs,
            });
            if let Some(condition) = &specification.when {
                binding["when"] = condition.clone();
            }
            let id = define(&mut doc["extensions"], intent, index, &binding)?;
            change_reference(doc, &intent.workspace, target, &id, Some(true), true)?;
            ids.push(id);
        }
    }
    Ok(ids)
}
