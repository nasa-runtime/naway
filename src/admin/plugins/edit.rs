//! 在未求值的部署原文上修改明确的插件对象。草稿不接受任意 JSON 路径或整份主配置替换。

use crate::config::document;
use crate::extensions::platform::model::{NativeInstallation, Target};
use crate::extensions::platform::templates::{Link, Placement, Template};
use anyhow::{ensure, Context, Result};
use naway_plugin::{digest, empty_object, identifier, schema};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::BTreeMap;

mod fork;
mod template;
pub(super) use template::upgrade::Conflict as TemplateConflict;

#[derive(Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Intent {
    pub(super) context_id: String,
    pub(super) workspace: String,
    pub(super) actions: Vec<Action>,
    #[serde(default)]
    pub(super) preview_digest: Option<String>,
}

#[derive(Deserialize, serde::Serialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum Action {
    PublishTemplate {
        template: Template,
    },
    CopyTemplate {
        template: String,
        version: String,
        id: String,
        placements: Vec<Placement>,
    },
    LinkTemplate {
        template: String,
        version: String,
        id: String,
        placements: Vec<Placement>,
    },
    UpdateTemplateLink {
        id: String,
        version: String,
        #[serde(default)]
        edits: Vec<template::upgrade::Edit>,
    },
    RegisterArtifact {
        namespace: String,
        plugin: String,
        artifact: String,
    },
    RequestGrant {
        grant: Value,
    },
    SetRequirement {
        requirement: Value,
    },
    RequireBindings {
        target: Target,
        required_bindings: Vec<String>,
    },
    Install {
        id: String,
        artifact: String,
        #[serde(default)]
        grants: Vec<String>,
        #[serde(default = "empty_object")]
        config: Value,
        #[serde(default)]
        service_ref: Option<String>,
        #[serde(default)]
        native: Option<NativeInstallation>,
    },
    Configure {
        installation: String,
        config: Value,
    },
    Upgrade {
        installation: String,
        artifact: String,
        grants: BTreeMap<String, String>,
        #[serde(default)]
        service_ref: Option<String>,
        #[serde(default)]
        native: Option<NativeInstallation>,
    },
    Rollback {
        installation: String,
        artifact: String,
        grants: BTreeMap<String, String>,
        #[serde(default)]
        service_ref: Option<String>,
        #[serde(default)]
        native: Option<NativeInstallation>,
    },
    Uninstall {
        installation: String,
    },
    DefineBinding {
        binding: Value,
    },
    ConfigureBinding {
        binding_id: String,
        #[serde(default = "empty_object")]
        config: Value,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        inherit: Vec<String>,
    },
    ForkBinding {
        target: Target,
        binding_id: String,
        id: String,
        #[serde(default = "empty_object")]
        config: Value,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        inherit: Vec<String>,
        #[serde(
            default,
            deserialize_with = "crate::config::model::deserialize_plugin_when",
            skip_serializing_if = "Option::is_none"
        )]
        when: Option<Value>,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        clear_when: bool,
    },
    ForkInstallation {
        target: Target,
        installation: String,
        id: String,
        artifact: String,
        grants: BTreeMap<String, String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        service_ref: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        native: Option<NativeInstallation>,
    },
    RemoveBinding {
        binding_id: String,
    },
    Bind {
        target: Target,
        #[serde(default)]
        binding_id: Option<String>,
        #[serde(default)]
        binding: Option<Value>,
        enabled: bool,
    },
    Unbind {
        target: Target,
        binding_id: String,
    },
    Enable {
        target: Target,
        binding_id: String,
    },
    Disable {
        target: Target,
        binding_id: String,
    },
    Revoke {
        grant: String,
    },
}

pub(super) struct Edited {
    pub(super) source: String,
    pub(super) binding_ids: Vec<String>,
    pub(super) rollback: bool,
}

/// 业务作用：以同一原文基线逐条物化意图，任何一条失败就废弃整组候选。
///
/// 参数说明:
/// - `baseline`：当前同代归档的主配置原文。
/// - `intent`：同一工作区内显式指定的顺序操作。
/// - `limit`：本机主文档读写上限。
///
/// 返回：只含已定位插件变更的完整 YAML、分配的稳定绑定 ID 和回滚权限要求。
pub(super) fn apply(baseline: &str, intent: &Intent, limit: usize) -> Result<Edited> {
    identifier(&intent.workspace)?;
    ensure!(
        (1..=64).contains(&intent.actions.len()),
        "invalid action count"
    );
    let mut doc = document::parse(baseline.as_bytes(), limit)?;
    ensure!(
        doc["schema_version"] == 5 && doc["extensions"].is_object(),
        "direct plugin document required"
    );
    let mut ids = Vec::new();
    let mut rollback = false;
    let owner = intent.workspace.as_str();
    for (index, action) in intent.actions.iter().enumerate() {
        let ext = &mut doc["extensions"];
        match action {
            Action::PublishTemplate {
                template: definition,
            } => template::publish(ext, owner, definition)?,
            Action::CopyTemplate {
                template,
                version,
                id,
                placements,
            }
            | Action::LinkTemplate {
                template,
                version,
                id,
                placements,
            } => {
                let created = if matches!(action, Action::LinkTemplate { .. }) {
                    template::upgrade::attach(
                        &mut doc,
                        intent,
                        index,
                        Link {
                            id: id.clone(),
                            workspace: owner.to_owned(),
                            template: template.clone(),
                            version: version.clone(),
                            placements: Vec::new(),
                        },
                        placements,
                    )?
                } else {
                    template::materialize(
                        &mut doc, intent, index, template, version, id, placements,
                    )?
                };
                ids.extend(created);
                ensure!(
                    serde_json::to_vec(&doc)?.len() <= limit,
                    "template expansion exceeds document capacity"
                );
            }
            Action::UpdateTemplateLink {
                id,
                version,
                edits,
            } => {
                let (bindings, downgrade) =
                    template::upgrade::apply(&mut doc, intent, index, id, version, edits)?;
                rollback |= downgrade;
                ids.extend(bindings);
                ensure!(
                    serde_json::to_vec(&doc)?.len() <= limit,
                    "template upgrade exceeds document capacity"
                );
            }
            Action::RegisterArtifact {
                namespace,
                plugin,
                artifact,
            } => {
                // 只能引用由内容身份决定的受管包，文件位置和执行入口由部署方及签名清单控制。
                ensure!(
                    owner == "platform",
                    "artifact registration requires platform scope"
                );
                identifier(namespace)?;
                let file = crate::extensions::platform::distribution::managed_path(artifact)?;
                let versions = array(ext, "artifacts")?;
                ensure!(
                    !versions.iter().any(|item| item["artifact"] == *artifact
                        || (item["namespace"] == *namespace && item["plugin"] == *plugin)),
                    "artifact already registered"
                );
                versions.push(json!({
                    "namespace":namespace,"plugin":plugin,"artifact":artifact,"file":file,
                }));
            }
            Action::RequestGrant {
                grant,
            } => {
                // 新增授权必须使用新的工作区标识，不能借重名覆盖已审批范围或清除撤权。
                let record: crate::extensions::platform::model::Grant =
                    serde_json::from_value(grant.clone())?;
                let grants = array(ext, "grants")?;
                ensure!(
                    record.workspace == owner
                        && !grants.iter().any(|row| same(row, owner, &record.id)),
                    "grant outside workspace or already registered"
                );
                grants.push(grant.clone());
            }
            Action::SetRequirement {
                requirement,
            } => {
                let rule: crate::extensions::platform::model::RouteRequirement =
                    serde_json::from_value(requirement.clone())?;
                ensure!(rule.workspace == owner, "requirement outside workspace");
                let policies = array(ext, "route_requirements")?;
                if let Some(current) = policies.iter_mut().find(|row| same(row, owner, &rule.id)) {
                    // 保护要求不得借同一名称迁移到其他路由，原路径必须保留独立的保护边界。
                    ensure!(
                        current["target"] == requirement["target"],
                        "requirement target changed"
                    );
                    *current = requirement.clone();
                } else {
                    policies.push(requirement.clone());
                }
            }
            Action::RequireBindings {
                target,
                required_bindings,
            } => {
                let selected = json!(target);
                let rules = array(ext, "route_requirements")?;
                if let Some(existing) = rules
                    .iter_mut()
                    .find(|row| row["workspace"] == owner && row["target"] == selected)
                {
                    // 页面只编辑必需入口。既有认证、授权、额度和签名下限不得由表单投影重建。
                    existing["required_bindings"] = json!(required_bindings);
                } else {
                    let key = digest(&serde_json::to_vec(&(owner, target))?);
                    rules.push(json!({
                        "id":format!("require-{}",&key[7..31]),
                        "workspace":owner,"target":selected,"required_bindings":required_bindings,
                    }));
                }
            }
            Action::Install {
                id,
                artifact,
                grants,
                config,
                service_ref,
                native,
            } => {
                identifier(id)?;
                let version = package(ext, artifact)?;
                let mut installed = json!({
                    "workspace":owner,"id":id,"namespace":version["namespace"],
                    "plugin":version["plugin"],"artifact":artifact,"grants":grants,"config":config
                });
                if let Some(reference) = service_ref {
                    installed["service_ref"] = json!(reference);
                }
                if let Some(settings) = native {
                    installed["native"] = json!(settings);
                }
                let items = array(ext, "installations")?;
                ensure!(
                    !items.iter().any(|row| same(row, owner, id)),
                    "installation already exists"
                );
                items.push(installed);
            }
            Action::Configure {
                installation,
                config,
            } => {
                let row = resolve(ext, "installations", owner, installation)?;
                configure(row, config)?;
            }
            Action::ConfigureBinding {
                binding_id,
                config,
                inherit,
            } => {
                let row = resolve(ext, "bindings", owner, binding_id)?;
                fork::parameters(row, config, inherit)?;
            }
            Action::Upgrade {
                installation,
                artifact,
                grants,
                service_ref,
                native,
            }
            | Action::Rollback {
                installation,
                artifact,
                grants,
                service_ref,
                native,
            } => {
                rollback |= matches!(action, Action::Rollback { .. });
                ensure!(
                    resolve(ext, "installations", owner, installation)?["artifact"] != *artifact,
                    "version unchanged"
                );
                switch(
                    ext,
                    owner,
                    installation,
                    artifact,
                    grants,
                    service_ref.as_deref(),
                    native.as_ref(),
                )?;
            }
            Action::Uninstall {
                installation,
            } => {
                remove(ext, "installations", owner, installation)?;
            }
            Action::RemoveBinding {
                binding_id,
            } => {
                remove(ext, "bindings", owner, binding_id)?;
            }
            Action::DefineBinding {
                binding,
            } => {
                ids.push(define(ext, intent, index, binding)?);
            }
            Action::ForkBinding {
                ..
            }
            | Action::ForkInstallation {
                ..
            } => {
                let (created, downgrade) = fork::apply(&mut doc, intent, index, action)?;
                rollback |= downgrade;
                ids.extend(created);
                // 连续分叉可能放大共享参数，不能等到全部动作结束才核对文档容量。
                ensure!(
                    serde_json::to_vec(&doc)?.len() <= limit,
                    "fork exceeds document capacity"
                );
            }
            Action::Bind {
                target,
                binding_id,
                binding,
                enabled,
            } => {
                let id = match (binding_id, binding) {
                    (Some(id), None) => id.clone(),
                    (None, Some(spec)) => {
                        let id = define(ext, intent, index, spec)?;
                        ids.push(id.clone());
                        id
                    }
                    _ => anyhow::bail!("select one binding source"),
                };
                change_reference(&mut doc, owner, target, &id, Some(*enabled), true)?;
            }
            Action::Enable {
                target,
                binding_id,
            }
            | Action::Disable {
                target,
                binding_id,
            } => {
                let enabled = matches!(action, Action::Enable { .. });
                change_reference(&mut doc, owner, target, binding_id, Some(enabled), false)?;
            }
            Action::Unbind {
                target,
                binding_id,
            } => {
                change_reference(&mut doc, owner, target, binding_id, None, false)?;
            }
            Action::Revoke {
                grant,
            } => {
                resolve(ext, "grants", owner, grant)?;
                array(ext, "revocations")?.push(json!({"workspace":owner,"grant":grant}));
            }
        }
    }
    let source = document::encode(&doc, limit)?;
    // 编码不能把数字、占位符、布尔值或其他未编辑字段变成具有不同含义的文本。
    ensure!(
        document::parse(source.as_bytes(), limit)? == doc,
        "plugin document roundtrip changed"
    );
    Ok(Edited {
        source,
        binding_ids: ids,
        rollback,
    })
}

/// 业务作用：从同一工作区内查找确定的业务对象，避免通过不同域的同名 ID 操作错误实例。
///
/// 参数说明:
/// - `row`：待核对的单个声明。
/// - `owner`：本次意图限定的工作区。
/// - `id`：对象稳定标识。
///
/// 返回：归属及名称均相同才为真。
fn same(row: &Value, owner: &str, id: &str) -> bool {
    row["workspace"] == owner && row["id"] == id
}

/// 业务作用：定位受支持的声明列表，只在原字段缺席时允许创建空列表。
///
/// 参数说明:
/// - `parent`：待修改的上级对象。
/// - `key`：代码选定的声明键，不能来自自由路径。
///
/// 返回：现有或新建数组的可变引用，已有值类型不匹配时拒绝。
fn array<'a>(parent: &'a mut Value, key: &str) -> Result<&'a mut Vec<Value>> {
    parent
        .as_object_mut()
        .context("mapping required")?
        .entry(key)
        .or_insert_with(|| json!([]))
        .as_array_mut()
        .context("list required")
}

/// 业务作用：限定在当前归属内查找已经声明且可以修改的对象。
///
/// 参数说明:
/// - `ext`：配置中的扩展声明。
/// - `kind`：固定列表名称。
/// - `owner`：已选择的归属。
/// - `id`：未展开的业务 ID。
///
/// 返回：精确命中的声明，不能在完整原文中找到时拒绝。
fn resolve<'a>(ext: &'a mut Value, kind: &str, owner: &str, id: &str) -> Result<&'a mut Value> {
    identifier(id)?;
    array(ext, kind)?
        .iter_mut()
        .find(|row| same(row, owner, id))
        .context("unknown plugin object")
}

/// 业务作用：仅移除给定对象本身，依赖它的引用不得被级联删除。
///
/// 参数说明:
/// - `ext`：待修改的扩展声明。
/// - `kind`：安装或绑定列表。
/// - `owner`：本次操作归属。
/// - `id`：被移除的稳定标识。
///
/// 返回：只删除唯一命中项，剩余依赖将交由完整预检拒绝。
fn remove(ext: &mut Value, kind: &str, owner: &str, id: &str) -> Result<()> {
    let items = array(ext, kind)?;
    let index = items
        .iter()
        .position(|row| same(row, owner, id))
        .context("object missing")?;
    items.remove(index);
    Ok(())
}

/// 业务作用：按对象字段覆盖已有设置，未提交的值继续留在原始配置中。
///
/// 参数说明:
/// - `row`：已定位的安装或绑定。
/// - `config`：用户选择的部分参数。
///
/// 返回：仅更新参数对象，完整字段权限与类型在候选构建时复验。
fn configure(row: &mut Value, config: &Value) -> Result<()> {
    ensure!(config.is_object(), "configuration must be an object");
    let base = row
        .as_object_mut()
        .context("object required")?
        .entry("config")
        .or_insert_with(empty_object);
    schema::merge(base, config);
    Ok(())
}

/// 业务作用：按精确制品摘要选择已登记的发布版本，草稿不能传入可执行文件路径。
///
/// 参数说明:
/// - `ext`：同一基线中的制品登记表。
/// - `artifact`：不可变内容摘要。
///
/// 返回：已登记版本的原始锁，摘要不存在时拒绝。
fn package<'a>(ext: &'a Value, artifact: &str) -> Result<&'a Value> {
    ext["artifacts"]
        .as_array()
        .context("catalog missing")?
        .iter()
        .find(|item| item["artifact"] == artifact)
        .context("unregistered artifact")
}

/// 业务作用：换版时保持发布命名空间与插件名，要求逐个选择新版本已签发的授权。
///
/// 参数说明:
/// - `ext`：当前原文中的声明和全部引用。
/// - `owner`：本次变更限定的工作区。
/// - `id`：已安装实例的稳定标识。
/// - `artifact`：已登记的目标包摘要。
/// - `grants`：由旧授权到新授权的完整显式映射。
/// - `service_ref`：目标制品获准使用的具名部署，远端版本必须重新指定。
/// - `native`：新制品对应的固定隔离档与进程上限，不能继承旧版本的执行许可。
///
/// 返回：实例与本域绑定同步切换，跨插件、部分授权或重复映射由本步骤或完整预检拒绝。
fn switch(
    ext: &mut Value,
    owner: &str,
    id: &str,
    artifact: &str,
    grants: &BTreeMap<String, String>,
    service_ref: Option<&str>,
    native: Option<&NativeInstallation>,
) -> Result<()> {
    let target = package(ext, artifact)?.clone();
    let installed = resolve(ext, "installations", owner, id)?;
    let current = installed["plugin"]
        .as_str()
        .and_then(|name| name.split_once('@'));
    let next = target["plugin"]
        .as_str()
        .and_then(|name| name.split_once('@'));
    ensure!(
        matches!((current,next), (Some((a,_)),Some((b,_))) if a == b)
            && installed["namespace"] == target["namespace"],
        "invalid version transition"
    );
    let ids = installed["grants"]
        .as_array_mut()
        .context("grant list missing")?;
    ensure!(ids.len() == grants.len(), "complete grant map required");
    for grant in ids {
        let old = grant.as_str().context("grant name required")?;
        *grant = json!(grants.get(old).context("grant mapping missing")?);
    }
    installed["artifact"] = json!(artifact);
    installed["plugin"] = target["plugin"].clone();
    // 换版不能沿用上一摘要的服务。远端安装在整份预检时重新核对部署锁和服务授权。
    if let Some(service) = service_ref {
        identifier(service)?;
        installed["service_ref"] = json!(service);
    } else if let Some(object) = installed.as_object_mut() {
        object.remove("service_ref");
    }
    // 原生执行资格和制品摘要一同变更，未明确选择的执行方式不能从旧代残留。
    if let Some(settings) = native {
        installed["native"] = json!(settings);
    } else if let Some(object) = installed.as_object_mut() {
        object.remove("native");
    }
    if let Some(bindings) = ext.get_mut("bindings").and_then(Value::as_array_mut) {
        for row in bindings
            .iter_mut()
            .filter(|row| row["workspace"] == owner && row["installation"] == id)
        {
            let key = row["grant"].as_str().context("binding grant required")?;
            row["grant"] = json!(grants.get(key).context("binding grant mapping missing")?);
        }
    }
    Ok(())
}

/// 业务作用：新增可复用的绑定定义，固定归属及服务端分配的 ID，禁止隐式覆盖。
///
/// 参数说明:
/// - `ext`：本次候选上已物化的安装和绑定。
/// - `intent`：经校验的操作上下文和工作区。
/// - `index`：操作在不可变请求中的序号。
/// - `binding`：仅包含绑定模型已定义字段的声明。
///
/// 返回：已写入的稳定 ID；重放同一上下文、序号和声明得到相同的结果。
fn define(ext: &mut Value, intent: &Intent, index: usize, binding: &Value) -> Result<String> {
    let mut spec = binding.clone();
    let object = spec.as_object_mut().context("binding mapping required")?;
    ensure!(
        !object.contains_key("workspace"),
        "workspace is selected by the intent"
    );
    let id = match object.get("id") {
        Some(value) => value.as_str().context("binding id required")?.to_owned(),
        None => {
            let hash = digest(&serde_json::to_vec(&(
                &intent.context_id,
                &intent.workspace,
                index,
                binding,
            ))?);
            format!("binding-{}", &hash.trim_start_matches("sha256:")[..24])
        }
    };
    identifier(&id)?;
    object.insert("id".into(), json!(id));
    object.insert("workspace".into(), json!(intent.workspace));
    let items = array(ext, "bindings")?;
    ensure!(
        !items.iter().any(|row| same(row, &intent.workspace, &id)),
        "binding already exists"
    );
    items.push(spec);
    Ok(id)
}

/// 业务作用：仅定位直接声明的目标路由，拒绝猜测派生入口或修改另一个代理的同名路由。
///
/// 参数说明:
/// - `doc`：原始完整主文档。
/// - `target`：代理和路由的稳定业务 ID。
///
/// 返回：明确定义的路由对象，缺失或来源不明确时拒绝。
fn route<'a>(doc: &'a mut Value, target: &Target) -> Result<&'a mut Value> {
    let proxy = if doc
        .get("proxies")
        .and_then(Value::as_array)
        .is_some_and(|items| !items.is_empty())
    {
        doc["proxies"]
            .as_array_mut()
            .context("proxy list required")?
            .iter_mut()
            .find(|item| item["id"] == target.proxy)
            .context("unknown proxy")?
    } else {
        ensure!(target.proxy == "default", "invalid root proxy");
        doc
    };
    proxy["routes"]
        .as_array_mut()
        .context("route list required")?
        .iter_mut()
        .find(|item| item["id"] == target.route)
        .context("unknown route")
}

/// 业务作用：只更改指定路由和绑定的引用，不允许客户端通过另传阶段改变入口语义。
///
/// 参数说明:
/// - `doc`：同一候选主文档。
/// - `owner`：绑定归属。
/// - `target`：明确选中的业务路由。
/// - `id`：已解析的绑定标识。
/// - `enabled`：预期启用状态，空值只移除引用。
/// - `insert`：仅新挂载时允许创建引用。
///
/// 返回：原值与动作匹配才接受，实际路由归属和独立保护要求在候选编译中复验。
fn change_reference(
    doc: &mut Value,
    owner: &str,
    target: &Target,
    id: &str,
    enabled: Option<bool>,
    insert: bool,
) -> Result<()> {
    let definition = resolve(&mut doc["extensions"], "bindings", owner, id)?;
    let phase = definition["phase"]
        .as_str()
        .context("phase required")?
        .to_owned();
    let item = route(doc, target)?
        .as_object_mut()
        .context("route mapping required")?;
    let plugins = item.entry("plugins").or_insert_with(empty_object);
    let list = array(plugins, &phase)?;
    let index = list.iter().position(|entry| entry["binding"] == id);
    match (index, enabled, insert) {
        (None, Some(on), true) => {
            list.push(json!({"binding":id,"enabled":on}));
        }
        (Some(position), Some(on), false) => {
            ensure!(
                list[position]["enabled"] == !on,
                "reference already in requested state"
            );
            list[position]["enabled"] = json!(on);
        }
        (Some(position), None, false) => {
            list.remove(position);
            if list.is_empty() {
                plugins
                    .as_object_mut()
                    .context("phase mapping required")?
                    .remove(&phase);
            }
            if plugins.as_object().is_some_and(serde_json::Map::is_empty) {
                item.remove("plugins");
            }
        }
        _ => anyhow::bail!("reference state differs"),
    }
    Ok(())
}

impl Intent {
    /// 业务作用：在触发候选构建前只允许项目使用已获准的制品、安装和路由，平台声明不属于委派范围。
    ///
    /// 参数说明:
    /// - `active`：本次申请所依据的活动归属和已批准制品。
    /// - `who`：项目成员在本域的明确委派权限。
    ///
    /// 返回：全部动作可由项目提交时为真，目标、保护范围、平台签发或实际动作越界即拒绝整组。
    pub(super) fn delegated(
        &self,
        active: &super::GatewaySnapshot,
        who: &super::AdminIdentity,
    ) -> bool {
        use super::{AdminAction as Operation, AdminResource as Resource};
        let version = |artifact: &str| {
            who.allows(Resource::PluginArtifacts, Operation::Read)
                && who.allows(Resource::PluginGrants, Operation::Read)
                && active.plugins.workspace_version(&self.workspace, artifact)
        };
        self.actions.iter().all(|action| match action {
            Action::Install {
                artifact,
                ..
            }
            | Action::Upgrade {
                artifact,
                ..
            } => version(artifact),
            Action::Rollback {
                artifact,
                ..
            } => who.allows(Resource::Plugins, Operation::Rollback) && version(artifact),
            Action::ForkInstallation {
                target,
                artifact,
                ..
            } => {
                // 单路由拆分同时创建新安装和替换路由引用，两类权限必须在同一活动代成立。
                version(artifact)
                    && who.allows(Resource::Routes, Operation::Write)
                    && active
                        .ownership
                        .route_owner(&target.proxy, &target.route)
                        .is_some_and(|owner| owner.workspace == self.workspace)
            }
            Action::Bind {
                target,
                ..
            }
            | Action::ForkBinding {
                target,
                ..
            }
            | Action::Unbind {
                target,
                ..
            }
            | Action::Enable {
                target,
                ..
            }
            | Action::Disable {
                target,
                ..
            } => {
                who.allows(Resource::Routes, Operation::Write)
                    && active
                        .ownership
                        .route_owner(&target.proxy, &target.route)
                        .is_some_and(|owner| owner.workspace == self.workspace)
            }
            Action::Configure {
                ..
            }
            | Action::Uninstall {
                ..
            }
            | Action::DefineBinding {
                ..
            }
            | Action::ConfigureBinding {
                ..
            }
            | Action::RemoveBinding {
                ..
            } => true,
            Action::RegisterArtifact {
                ..
            }
            | Action::PublishTemplate {
                ..
            }
            | Action::CopyTemplate {
                ..
            }
            | Action::LinkTemplate {
                ..
            }
            | Action::UpdateTemplateLink {
                ..
            }
            | Action::RequestGrant {
                ..
            }
            | Action::SetRequirement {
                ..
            }
            | Action::RequireBindings {
                ..
            }
            | Action::Revoke {
                ..
            } => false,
        })
    }
}

#[cfg(feature = "node-actions")]
impl Intent {
    /// 业务作用：给整组操作分配不依赖数组位置的变更目标，禁止用先删再建或多次覆盖掩盖原修订。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：每个安装、授权、绑定或逐路由引用最多被写入一次，目标标识缺失时拒绝。
    pub(super) fn check_writes(&self) -> Result<()> {
        use std::collections::BTreeSet;

        ensure!(
            (1..=64).contains(&self.actions.len()),
            "invalid action count"
        );
        let mut keys = BTreeSet::new();
        for action in &self.actions {
            let object = match action {
                Action::PublishTemplate {
                    template,
                } => json!(["template", template.key()]),
                Action::CopyTemplate {
                    id,
                    ..
                } => json!(["template_copy", id]),
                Action::LinkTemplate {
                    id,
                    ..
                }
                | Action::UpdateTemplateLink {
                    id,
                    ..
                } => json!(["template_link", id]),
                Action::Install {
                    id,
                    ..
                }
                | Action::ForkInstallation {
                    id,
                    ..
                } => json!(["installation", id]),
                Action::Configure {
                    installation,
                    ..
                }
                | Action::Upgrade {
                    installation,
                    ..
                }
                | Action::Rollback {
                    installation,
                    ..
                }
                | Action::Uninstall {
                    installation,
                } => json!(["installation", installation]),
                Action::ConfigureBinding {
                    binding_id,
                    ..
                }
                | Action::RemoveBinding {
                    binding_id,
                } => json!(["binding", binding_id]),
                Action::DefineBinding {
                    binding,
                } => json!(["binding", binding.get("id").unwrap_or(binding)]),
                Action::ForkBinding {
                    target,
                    binding_id,
                    id,
                    ..
                } => {
                    // 同一动作占用新定义与新旧两条引用，防止通过紧随的覆盖掩盖复核对象。
                    for key in [json!(["binding", id]), json!(["reference", target, id])] {
                        ensure!(
                            keys.insert(serde_json::to_vec(&key)?),
                            "duplicate plugin change"
                        );
                    }
                    json!(["reference", target, binding_id])
                }
                Action::Bind {
                    target,
                    binding_id,
                    binding,
                    ..
                } => {
                    let selected = binding_id
                        .as_ref()
                        .map(|id| json!(id))
                        .or_else(|| {
                            binding
                                .as_ref()
                                .map(|spec| spec.get("id").unwrap_or(spec).clone())
                        })
                        .context("binding missing")?;
                    json!(["reference", target, selected])
                }
                Action::Enable {
                    target,
                    binding_id,
                }
                | Action::Disable {
                    target,
                    binding_id,
                }
                | Action::Unbind {
                    target,
                    binding_id,
                } => json!(["reference", target, binding_id]),
                Action::SetRequirement {
                    requirement,
                } => json!([
                    "requirement",
                    requirement.get("target").context("target missing")?
                ]),
                Action::RequireBindings {
                    target,
                    ..
                } => json!(["requirement", target]),
                Action::RequestGrant {
                    grant,
                } => json!(["grant", grant.get("id").context("grant missing")?]),
                Action::Revoke {
                    grant,
                } => json!(["grant", grant]),
                Action::RegisterArtifact {
                    artifact,
                    ..
                } => json!(["artifact", artifact]),
            };
            ensure!(
                keys.insert(serde_json::to_vec(&object)?),
                "duplicate plugin change"
            );
        }
        Ok(())
    }
}
