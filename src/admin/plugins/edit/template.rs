//! 在原文候选中展开固定模板。包身份、目标和本地权限都通过普通插件发布路径复核。

use super::{array, change_reference, define, resolve, route, Intent, Target};
use crate::extensions::platform::templates::{Placement, Template};
use anyhow::{ensure, Context, Result};
use naway_plugin::{digest, identifier, schema};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

mod merge;
pub(super) mod upgrade;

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

/// 业务作用: 按意图选定的工作区和精确版本获得原模板，禁止隐式选择最新定义。
///
/// 参数说明:
/// - `ext`：本次候选的插件声明。
/// - `owner`：提案限定的工作区。
/// - `id`：模板系列。
/// - `version`：明确选中的版本。
///
/// 返回: 完整原始定义，版本或归属不符时拒绝。
fn get(ext: &Value, owner: &str, id: &str, version: &str) -> Result<Template> {
    let template = ext["templates"]
        .as_array()
        .context("template catalog missing")?
        .iter()
        .find(|item| item["workspace"] == owner && item["id"] == id && item["version"] == version)
        .context("unknown template version")?;
    Ok(serde_json::from_value(template.clone())?)
}

/// 业务作用: 用原目标与步骤的业务键分配稳定的绑定 ID，允许换版后继续引用同一条定义。
///
/// 参数说明:
/// - `owner`：模板与绑定工作区。
/// - `copy`：本次复制或关联的稳定标识。
/// - `target`：明确选中的路由。
/// - `step`：模板的稳定步骤 ID。
///
/// 返回: 由完整业务键确定的绑定 ID。
fn binding_id(owner: &str, copy: &str, target: &Target, step: &str) -> Result<String> {
    let material = serde_json::to_vec(&(owner, copy, target, step))?;
    let key = digest(&material);
    Ok(format!("template-{}", &key[7..39]))
}

/// 业务作用: 将单路由选定的步骤兑现为普通业务绑定，验证安装锁并连接属性生产者和顺序前置。
///
/// 参数说明:
/// - `ext`：本次候选的本地安装及授权声明。
/// - `template`：要展开的完整版本。
/// - `copy`：本次复制或关联的稳定标识。
/// - `placement`：单条路由上选定的本地安装与覆盖。
///
/// 返回: 按稳定步骤 ID 索引的声明。缺少必选步骤、依赖或精确安装时拒绝。
fn definitions(
    ext: &mut Value,
    template: &Template,
    copy: &str,
    placement: &Placement,
) -> Result<BTreeMap<String, Value>> {
    ensure!(
        !placement.steps.is_empty()
            && template
                .steps
                .iter()
                .all(|(id, step)| { step.optional || placement.steps.contains_key(id) }),
        "required template step missing"
    );
    let prerequisites = template.order_dependencies()?;
    let mut definitions = BTreeMap::new();
    for (id, selected) in &placement.steps {
        let step = template.steps.get(id).context("unknown template step")?;
        let installation = resolve(
            ext,
            "installations",
            &template.workspace,
            &selected.installation,
        )?;
        ensure!(
            installation["namespace"] == step.package.namespace
                && installation["plugin"] == step.package.plugin
                && installation["artifact"] == step.package.artifact,
            "local installation differs from template package lock"
        );
        let config =
            schema::override_fields(&step.config, &selected.overrides, &step.overridable_paths)?;
        let mut inputs = BTreeMap::new();
        for (name, input) in &step.inputs {
            let producer = placement
                .steps
                .get(&input.step)
                .context("selected producer missing")?;
            let source = template
                .steps
                .get(&input.step)
                .context("unknown template producer")?;
            inputs.insert(name, json!({
                "installation": producer.installation,
                "entry": source.entry,
                "output": input.output,
                "binding": binding_id(&template.workspace, copy, &placement.target, &input.step)?,
            }));
        }
        let mut binding = json!({
            "id": binding_id(&template.workspace, copy, &placement.target, id)?,
            "installation": selected.installation, "grant": selected.grant,
            "phase": step.phase, "entry": step.entry, "methods": step.methods,
            "timeout_ms": step.timeout_ms, "failure_mode": step.failure_mode,
            "order": step.order, "config": config, "inputs": inputs,
        });
        if let Some(condition) = &step.when {
            binding["when"] = condition.clone();
        }
        if let Some(sources) = prerequisites.get(id.as_str()) {
            // 只有被选中的后继承担前置义务，必选步骤仍可与省略的可选后继共用模板。
            let after = sources
                .iter()
                .map(|source| {
                    ensure!(
                        placement.steps.contains_key(*source),
                        "selected template step {id} requires {source}"
                    );
                    binding_id(&template.workspace, copy, &placement.target, source)
                })
                .collect::<Result<Vec<_>>>()?;
            binding["after"] = json!(after);
        }
        definitions.insert(id.clone(), binding);
    }
    Ok(definitions)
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
    let template = get(&doc["extensions"], &intent.workspace, template_id, version)?;
    let mut ids = Vec::new();
    let mut targets = BTreeSet::new();
    for placement in placements {
        let target = &placement.target;
        ensure!(
            targets.insert((&target.proxy, &target.route)),
            "duplicate template target"
        );
        route(doc, target)?;
        // 各路由使用自己的副本，已有共享定义及未显式点选的路由不受本次编辑影响。
        for binding in
            definitions(&mut doc["extensions"], &template, copy, placement)?.into_values()
        {
            let id = define(&mut doc["extensions"], intent, index, &binding)?;
            change_reference(doc, &intent.workspace, target, &id, Some(true), true)?;
            ids.push(id);
        }
    }
    Ok(ids)
}
