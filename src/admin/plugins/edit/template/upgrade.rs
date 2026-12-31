//! 关联升级只操作原目标上的模板副本，并在形成候选前确认局部变更与仍在使用的依赖。

use super::merge::{rebase, FieldConflict, Parameters};
use super::{definitions, get, materialize};
use crate::admin::plugins::edit::{
    array, change_reference, define, remove, resolve, route, Intent,
};
use crate::extensions::platform::model::Target;
use crate::extensions::platform::templates::{
    Link, Placement, RecordedPlacement, Selection, Template,
};
use anyhow::{ensure, Context, Result};
use naway_plugin::{digest, empty_object};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Serialize)]
pub(in crate::admin::plugins) struct Conflict {
    reason: &'static str,
    target: Target,
    #[serde(skip_serializing_if = "Option::is_none")]
    step: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    parameters: Vec<FieldConflict>,
}

impl std::fmt::Display for Conflict {
    /// 业务作用: 在通用错误链中只描述冲突类别，详细值由获准的独立管理响应交付。
    ///
    /// 参数说明:
    /// - `out`：错误描述接收端。
    ///
    /// 返回: 固定类别写入成功，或传播格式化故障。
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.write_str("template upgrade conflict")
    }
}

impl std::error::Error for Conflict {}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(in crate::admin::plugins) struct Edit {
    pub(super) target: Target,
    pub(super) steps: BTreeMap<String, StepEdit>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct StepEdit {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    installation: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    grant: Option<String>,
    #[serde(default)]
    accept_contract_change: bool,
    #[serde(default)]
    omit: bool,
    #[serde(default)]
    parameters: Parameters,
}

/// 业务作用: 将固定路由匹配与行为纳入关联基线，单独保留本路由插件状态供差异比较。
///
/// 参数说明:
/// - `route`：配置原文中的实际路由对象。
///
/// 返回: 不含插件引用的稳定摘要。
fn fingerprint(route: &Value) -> Result<String> {
    let mut value = route.clone();
    value
        .as_object_mut()
        .context("template route must be a mapping")?
        .remove("plugins");
    value.sort_all_objects();
    Ok(digest(&serde_json::to_vec(&value)?))
}

/// 业务作用: 为明确选中的路由生成并保存关联，同时复用复制路径的锁、权限和依赖校验。
///
/// 参数说明:
/// - `doc`：尚未写出的插件候选。
/// - `intent`：本次审批意图。
/// - `index`：当前操作在意图中的位置。
/// - `link`：要保存的关联身份、精确版本与实际目标。
/// - `placements`：原始选择及显式覆盖。
///
/// 返回: 已生成的普通绑定标识和完整的同文档关联记录。
pub(in crate::admin::plugins) fn attach(
    doc: &mut Value,
    intent: &Intent,
    index: usize,
    mut link: Link,
    placements: &[Placement],
) -> Result<Vec<String>> {
    // 关联 ID 在工作区内唯一，防止复用旧目标或覆盖已有版本基线。
    ensure!(
        !array(&mut doc["extensions"], "template_links")?
            .iter()
            .any(|row| row["workspace"] == link.workspace && row["id"] == link.id),
        "template link already exists"
    );
    for placement in placements {
        link.placements.push(RecordedPlacement {
            placement: placement.clone(),
            route_fingerprint: fingerprint(route(doc, &placement.target)?)?,
        });
    }
    let ids = materialize(
        doc,
        intent,
        index,
        &link.template,
        &link.version,
        &link.id,
        placements,
    )?;
    array(&mut doc["extensions"], "template_links")?.push(serde_json::to_value(&link)?);
    Ok(ids)
}

/// 业务作用: 分开统计当前目标与全部路由对绑定的引用，确保没有其它路由借用需要覆盖的定义。
///
/// 参数说明:
/// - `route`：候选中的直接声明路由。
/// - `id`：模板步骤对应的绑定。
///
/// 返回: 目标路由到该绑定的引用数和原启用标记。
fn references(route: &Value, id: &str) -> (usize, bool) {
    let entries = route["plugins"]
        .as_object()
        .into_iter()
        .flat_map(|phases| phases.values())
        .filter_map(Value::as_array)
        .flatten()
        .filter(|item| item["binding"] == id);
    entries.fold((0, false), |(count, _), item| {
        (count + 1, item["enabled"].as_bool().unwrap_or_default())
    })
}

/// 业务作用: 确认关联的副本仍属于原目标，跨路由共享或被分叉后必须重新确认。
///
/// 参数说明:
/// - `doc`：待预检的原文。
/// - `target`：最初明确选中的目标。
/// - `id`：稳定步骤对应的绑定标识。
///
/// 返回: 唯一原引用的启用状态，漂移时拒绝改写潜在的其它使用者。
fn current_reference(doc: &mut Value, target: &Target, id: &str) -> Result<bool> {
    let (count, enabled) = references(route(doc, target)?, id);
    let all = doc["routes"].as_array().into_iter().flatten().chain(
        doc["proxies"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|proxy| proxy["routes"].as_array())
            .flatten(),
    );
    ensure!(
        count == 1 && all.map(|route| references(route, id).0).sum::<usize>() == 1,
        "template reference changed or shared"
    );
    Ok(enabled)
}

/// 业务作用: 将关联固定在原目标集合，逐路由复验实际声明并按新旧模板和本地值生成更新。
///
/// 参数说明:
/// - `doc`：完整候选原文。
/// - `intent`：审批上下文和工作区。
/// - `index`：本次动作在意图中的位置。
/// - `id`：要继续跟随的关联。
/// - `version`：明确选定的目标版本。
/// - `edits`：针对原目标的显式选择、冲突处置和覆盖变化。
///
/// 返回: 改动涉及的绑定及是否需要回退权限，任一目标失败时废弃整组更新。
pub(in crate::admin::plugins) fn apply(
    doc: &mut Value,
    intent: &Intent,
    index: usize,
    id: &str,
    version: &str,
    edits: &[Edit],
) -> Result<(Vec<String>, bool)> {
    let mut link: Link = serde_json::from_value(
        resolve(
            &mut doc["extensions"],
            "template_links",
            &intent.workspace,
            id,
        )?
        .clone(),
    )?;
    let previous = get(
        &doc["extensions"],
        &intent.workspace,
        &link.template,
        &link.version,
    )?;
    let next = get(
        &doc["extensions"],
        &intent.workspace,
        &link.template,
        version,
    )?;
    let rollback = semver::Version::parse(version)?
        .cmp_precedence(&semver::Version::parse(&link.version)?)
        .is_lt();
    let mut changes = BTreeMap::new();
    for change in edits {
        ensure!(
            changes
                .insert(
                    (change.target.proxy.clone(), change.target.route.clone()),
                    &change.steps,
                )
                .is_none(),
            "duplicate template upgrade target"
        );
    }
    let empty = BTreeMap::new();
    let mut ids = Vec::new();
    for recorded in &mut link.placements {
        let target = &recorded.placement.target;
        let same_target = route(doc, target)
            .and_then(|route| fingerprint(route))
            .is_ok_and(|current| current == recorded.route_fingerprint);
        if !same_target {
            // 同名路由的匹配或去向已经变化，旧关联不足以授权这次升级。
            return Err(Conflict {
                reason: "target_changed",
                target: target.clone(),
                step: None,
                parameters: Vec::new(),
            }
            .into());
        }
        let changes = changes
            .remove(&(target.proxy.clone(), target.route.clone()))
            .unwrap_or(&empty);
        let revision = Revision {
            id,
            previous: &previous,
            next: &next,
            placement: &recorded.placement,
            changes,
        };
        let (placement, bindings) = revision.apply(doc, intent, index)?;
        recorded.placement = placement;
        ids.extend(bindings);
    }
    ensure!(
        changes.is_empty(),
        "cannot add targets during template upgrade"
    );
    link.version = version.to_owned();
    *resolve(
        &mut doc["extensions"],
        "template_links",
        &intent.workspace,
        id,
    )? = serde_json::to_value(&link)?;
    Ok((ids, rollback))
}

struct Revision<'a> {
    id: &'a str,
    previous: &'a Template,
    next: &'a Template,
    placement: &'a Placement,
    changes: &'a BTreeMap<String, StepEdit>,
}

impl Revision<'_> {
    /// 业务作用: 把单路由的原配置和新版本合成为候选，完成全链复验前不对外发布。
    ///
    /// 参数说明:
    /// - `doc`：隔离中的候选原文。
    /// - `intent`：本次编辑的归属和基线。
    /// - `index`：可分配新绑定 ID 的原子操作位置。
    ///
    /// 返回: 重建的映射和变动绑定集合。
    fn apply(
        &self,
        doc: &mut Value,
        intent: &Intent,
        index: usize,
    ) -> Result<(Placement, Vec<String>)> {
        let target = &self.placement.target;
        let old = definitions(
            &mut doc["extensions"],
            self.previous,
            self.id,
            self.placement,
        )?;
        let mut selected = Placement {
            target: target.clone(),
            steps: BTreeMap::new(),
        };
        let mut state = BTreeMap::new();
        let default = StepEdit::default();
        let names = old
            .keys()
            .chain(self.changes.keys())
            .collect::<BTreeSet<_>>();
        for step in names {
            let edit = self.changes.get(step).unwrap_or(&default);
            let previous = self.placement.steps.get(step);
            let mut local = None;
            if let Some(prior) = old.get(step) {
                let id = prior["id"]
                    .as_str()
                    .context("template binding id missing")?;
                let enabled = current_reference(doc, target, id)?;
                let mut binding =
                    resolve(&mut doc["extensions"], "bindings", &intent.workspace, id)?.clone();
                let mut expected = prior.clone();
                let config = binding
                    .as_object_mut()
                    .context("binding must be a mapping")?
                    .remove("config")
                    .unwrap_or_else(empty_object);
                binding
                    .as_object_mut()
                    .context("binding must be a mapping")?
                    .remove("workspace");
                expected
                    .as_object_mut()
                    .context("binding must be a mapping")?
                    .remove("config");
                // 手工修改步骤身份、条件或连线会影响调用契约，必须先重新确认原目标。
                ensure!(
                    binding == expected,
                    "template binding changed outside parameters"
                );
                local = Some(config);
                state.insert(step.clone(), enabled);
            }
            if edit.omit {
                ensure!(
                    previous.is_some()
                        && self.next.steps.get(step).is_none_or(|item| item.optional),
                    "cannot omit a required or absent template step"
                );
                continue;
            }
            let next = self
                .next
                .steps
                .get(step)
                .ok_or_else(|| self.conflict(step, "step_removed", Vec::new()))?;
            let (fallback, overrides) = if let Some(previous) = previous {
                let definition = &self.previous.steps[step];
                if !edit.accept_contract_change
                    && (definition.package != next.package
                        || definition.phase != next.phase
                        || definition.entry != next.entry
                        || definition.inputs != next.inputs)
                {
                    return Err(self
                        .conflict(step, "step_contract_changed", Vec::new())
                        .into());
                }
                let (overrides, conflicts) = rebase(
                    definition,
                    next,
                    &previous.overrides,
                    &local.context("local template configuration missing")?,
                    &edit.parameters,
                )?;
                if !conflicts.is_empty() {
                    return Err(self.conflict(step, "parameter_conflict", conflicts).into());
                }
                (Some(previous), overrides)
            } else {
                ensure!(
                    edit.parameters.inherit.is_empty(),
                    "cannot restore an absent template step"
                );
                (
                    None,
                    edit.parameters
                        .overrides
                        .clone()
                        .unwrap_or_else(empty_object),
                )
            };
            selected.steps.insert(
                step.clone(),
                Selection {
                    installation: edit
                        .installation
                        .as_ref()
                        .or(fallback.map(|item| &item.installation))
                        .context("template step requires a local installation")?
                        .clone(),
                    grant: edit
                        .grant
                        .as_ref()
                        .or(fallback.map(|item| &item.grant))
                        .context("template step requires a local grant")?
                        .clone(),
                    overrides,
                },
            );
        }
        let desired = definitions(&mut doc["extensions"], self.next, self.id, &selected)?;
        let ids = self.replace(doc, intent, index, old, desired, &state)?;
        Ok((selected, ids))
    }

    /// 业务作用: 精确替换原目标的定义与引用，独立保护引用和外部消费者仍须满足编译校验。
    ///
    /// 参数说明:
    /// - `doc`：隔离中的原文候选。
    /// - `intent`：审批归属。
    /// - `index`：新增绑定所属操作位置。
    /// - `old`：按原版重建的绑定。
    /// - `pending`：按新版本计算完成的绑定。
    /// - `states`：实际原引用的启用状态。
    ///
    /// 返回: 涉及的绑定 ID；仍受外部引用的步骤拒绝删除。
    fn replace(
        &self,
        doc: &mut Value,
        intent: &Intent,
        index: usize,
        old: BTreeMap<String, Value>,
        mut pending: BTreeMap<String, Value>,
        states: &BTreeMap<String, bool>,
    ) -> Result<Vec<String>> {
        let mut ids = Vec::new();
        let owned = old
            .values()
            .filter_map(|row| row["id"].as_str())
            .collect::<BTreeSet<_>>();
        let target = &self.placement.target;
        let owner = &intent.workspace;
        for (step, before) in &old {
            let id = before["id"]
                .as_str()
                .context("template binding id missing")?;
            if let Some(mut after) = pending.remove(step) {
                let moved = before["phase"] != after["phase"];
                if moved {
                    change_reference(doc, owner, target, id, None, false)?;
                }
                after["workspace"] = json!(owner);
                *resolve(&mut doc["extensions"], "bindings", owner, id)? = after;
                if moved {
                    change_reference(doc, owner, target, id, Some(states[step]), true)?;
                }
            } else {
                // 暂停的绑定也可能保留显式依赖。删除前确认其它定义不再读取这个输出。
                let outside = array(&mut doc["extensions"], "bindings")?
                    .iter()
                    .any(|row| {
                        row["workspace"] == *owner
                            && !row["id"].as_str().is_some_and(|name| owned.contains(name))
                            && row["inputs"].as_object().is_some_and(|inputs| {
                                inputs.values().any(|input| input["binding"] == id)
                            })
                    });
                if outside {
                    return Err(self.conflict(step, "output_still_used", Vec::new()).into());
                }
                change_reference(doc, owner, target, id, None, false)?;
                remove(&mut doc["extensions"], "bindings", owner, id)?;
            }
            ids.push(id.to_owned());
        }
        for binding in pending.into_values() {
            let id = define(&mut doc["extensions"], intent, index, &binding)?;
            change_reference(doc, owner, target, &id, Some(true), true)?;
            ids.push(id);
        }
        Ok(ids)
    }

    /// 业务作用: 将冲突定位到原路由和稳定步骤，提交者可在同一位置明确处置。
    ///
    /// 参数说明:
    /// - `step`：有冲突的稳定步骤。
    /// - `reason`：固定的拒绝类别。
    /// - `parameters`：该步骤内未解决的字段。
    ///
    /// 返回: 绑定本次原目标的结构化冲突回执。
    fn conflict(
        &self,
        step: &str,
        reason: &'static str,
        parameters: Vec<FieldConflict>,
    ) -> Conflict {
        Conflict {
            reason,
            target: self.placement.target.clone(),
            step: Some(step.to_owned()),
            parameters,
        }
    }
}
