//! 只替换一条路由上的引用。共享定义、别的路由和独立保护要求都保留原身份。

use super::{array, configure, define, resolve, route, same, switch, Action, Intent, Target};
use anyhow::{bail, ensure, Context, Result};
use naway_plugin::{digest, identifier, schema};
use serde_json::{json, Value};
use std::collections::BTreeMap;

const ORDER_FIELDS: [&str; 2] = ["before", "after"];

/// 业务作用：在绑定的显式参数中移除一个完整字段，恢复对安装层和默认值的继承。
///
/// 参数说明:
/// - `base`：目标参数所在的对象。
/// - `patch`：本次还要覆盖的同层参数。
/// - `path`：已经验证的路径分段。
///
/// 返回：删除成功时说明父对象是否为空。目标缺席、穿越数组或同路径同时指定覆盖时拒绝。
fn remove(base: &mut Value, patch: Option<&Value>, path: &[String]) -> Result<bool> {
    let (name, rest) = path.split_first().context("empty inheritance path")?;
    let fields = base.as_object_mut().context("object config required")?;
    let incoming = patch
        .map(|item| item.as_object().context("conflicting override"))
        .transpose()?
        .and_then(|object| object.get(name));
    if rest.is_empty() {
        ensure!(
            incoming.is_none() && fields.remove(name).is_some(),
            "conflicting or missing override"
        );
    } else if remove(
        fields.get_mut(name).context("parent missing")?,
        incoming,
        rest,
    )? {
        fields.remove(name);
    }
    Ok(fields.is_empty())
}

/// 业务作用：把恢复继承与赋值分开，避免把与默认值相等的显式选择当成未填写。
///
/// 参数说明:
/// - `row`：本工作区的绑定定义或独立副本。
/// - `config`：本次显式覆盖，数组整体替换。
/// - `inherit`：需要清除的已有覆盖路径。
///
/// 返回：完整更新候选参数，冲突或不存在的路径使整个候选失效。
pub(super) fn parameters(row: &mut Value, config: &Value, inherit: &[String]) -> Result<()> {
    schema::non_overlapping(inherit)?;
    for pointer in inherit {
        remove(
            &mut row["config"],
            Some(config),
            &schema::segments(pointer)?,
        )?;
    }
    configure(row, config)
}

/// 业务作用：从原始引用定位本路由使用的定义，连同关闭的引用一起处理以保留将来启用语义。
///
/// 参数说明:
/// - `doc`：本次编辑的独立候选。
/// - `workspace`：调用方已确认的工作区。
/// - `target`：固定的监听与路由标识。
///
/// 返回：只包含目标路由明示引用的本域定义，缺失或歧义时拒绝复制。
fn definitions(
    doc: &mut Value,
    workspace: &str,
    target: &Target,
) -> Result<BTreeMap<String, Value>> {
    let phases = route(doc, target)?["plugins"]
        .as_object()
        .context("route bindings missing")?;
    let mut ids = Vec::new();
    for phase in phases.values() {
        for reference in phase.as_array().context("invalid route phase")? {
            ids.push(
                reference["binding"]
                    .as_str()
                    .context("binding required")?
                    .to_owned(),
            );
        }
    }
    let mut selected = BTreeMap::new();
    for id in ids {
        let source = resolve(&mut doc["extensions"], "bindings", workspace, &id)?.clone();
        ensure!(
            selected.insert(id, source).is_none(),
            "duplicate route binding"
        );
    }
    Ok(selected)
}

/// 业务作用：识别引用了待替换身份的绑定，避免改写其他路由共用的输入或顺序声明。
///
/// 参数说明:
/// - `row`：目标路由中待判断的绑定。
/// - `names`：本次已决定复制的旧绑定到新绑定的映射。
/// - `installation`：拆分安装时需要替换的原安装名。
///
/// 返回：输入使用被拆分的安装，或输入及顺序声明指向被替换绑定时为真。
fn affected(row: &Value, names: &BTreeMap<String, String>, installation: Option<&str>) -> bool {
    row["inputs"].as_object().is_some_and(|inputs| {
        inputs.values().any(|input| {
            input["binding"]
                .as_str()
                .is_some_and(|id| names.contains_key(id))
                || installation.is_some_and(|old| input["installation"] == old)
        })
    }) || ORDER_FIELDS
        .iter()
        .flat_map(|field| row[field].as_array().into_iter().flatten())
        .filter_map(Value::as_str)
        .any(|target| names.contains_key(target))
}

/// 业务作用：沿显式依赖扩展本次分叉范围，为每个受影响步骤生成稳定且可复验的名称。
///
/// 参数说明:
/// - `rows`：目标路由引用的定义集合。
/// - `action`：指定原绑定或原安装与新名称的变更。
///
/// 返回：原绑定到新名称的完整映射。目标路由上没有待替换对象时拒绝。
fn replacements(
    rows: &BTreeMap<String, Value>,
    action: &Action,
) -> Result<BTreeMap<String, String>> {
    let mut names = BTreeMap::new();
    let (target, seed, installation) = match action {
        Action::ForkBinding {
            binding_id,
            id,
            target,
            ..
        } => {
            ensure!(rows.contains_key(binding_id), "missing binding reference");
            names.insert(binding_id.clone(), id.clone());
            (target, id, None)
        }
        Action::ForkInstallation {
            installation,
            id,
            target,
            ..
        } => {
            ensure!(
                rows.values()
                    .any(|row| row["installation"] == *installation),
                "missing installation reference"
            );
            (target, id, Some(installation.as_str()))
        }
        _ => bail!("fork required"),
    };
    identifier(seed)?;
    // 每轮至少加入一个新定义，步骤数由路由引用上限限制。自动选取的同安装输入交给计划编译器重解。
    loop {
        let before = names.len();
        for (source, row) in rows {
            if names.contains_key(source) {
                continue;
            }
            if installation.is_some_and(|old| row["installation"] == old)
                || affected(row, &names, installation)
            {
                let key = digest(&serde_json::to_vec(&(target, installation, seed, source))?);
                names.insert(source.clone(), format!("fork-{}", &key[7..31]));
            }
        }
        if names.len() == before {
            return Ok(names);
        }
    }
}

/// 业务作用：在新副本内重连具名输入和顺序声明，沿用原有许可。
///
/// 参数说明:
/// - `row`：待安装的新定义。
/// - `names`：闭包中所有旧、新绑定名。
/// - `action`：区分同安装分叉和安装拆分。
///
/// 返回：调整引用身份，原字段、契约与顺序仍由完整候选复验。
fn rewire(row: &mut Value, names: &BTreeMap<String, String>, action: &Action) {
    if let Action::ForkInstallation {
        installation,
        id,
        ..
    } = action
    {
        if row["installation"] == *installation {
            row["installation"] = json!(id);
        }
    }
    if let Some(inputs) = row.get_mut("inputs").and_then(Value::as_object_mut) {
        for input in inputs.values_mut() {
            if let Some(next) = input["binding"].as_str().and_then(|old| names.get(old)) {
                input["binding"] = json!(next);
            }
            if let Action::ForkInstallation {
                installation,
                id,
                ..
            } = action
            {
                if input["installation"] == *installation {
                    input["installation"] = json!(id);
                }
            }
        }
    }
    for field in ORDER_FIELDS {
        if let Some(targets) = row.get_mut(field).and_then(Value::as_array_mut) {
            for target in targets {
                if let Some(next) = target.as_str().and_then(|old| names.get(old)) {
                    *target = json!(next);
                }
            }
        }
    }
}

/// 业务作用：在同一候选内创建独立绑定或安装，重连全部消费者并替换单条路由的引用。
///
/// 参数说明:
/// - `doc`：仍需整体验证和审批的部署原文。
/// - `intent`：已固定工作区的变更意图。
/// - `index`：当前动作在意图中的位置。
/// - `action`：单路由的参数、响应条件或版本变更。
///
/// 返回：新建的绑定名称和是否涉及版本回退。任何重名、越界或不完整授权都使候选整体失效。
pub(super) fn apply(
    doc: &mut Value,
    intent: &Intent,
    index: usize,
    action: &Action,
) -> Result<(Vec<String>, bool)> {
    let owner = &intent.workspace;
    let target = match action {
        Action::ForkBinding {
            target,
            ..
        }
        | Action::ForkInstallation {
            target,
            ..
        } => target,
        _ => bail!("fork required"),
    };
    let mut rows = definitions(doc, owner, target)?;
    let names = replacements(&rows, action)?;
    let ext = &mut doc["extensions"];
    if let Action::ForkBinding {
        binding_id,
        config,
        inherit,
        when,
        clear_when,
        ..
    } = action
    {
        let source = rows.get_mut(binding_id).context("binding missing")?;
        parameters(source, config, inherit)?;
        if when.is_some() || *clear_when {
            // 复制的绑定仍由同一条件编译器核对字段及必需依赖。
            ensure!(
                matches!(
                    source["phase"].as_str(),
                    Some("request_headers" | "response_headers")
                ) && !(when.is_some() && *clear_when)
                    && (!*clear_when
                        || source["phase"] == "response_headers"
                        || !source["when"].is_null()),
                "invalid header condition"
            );
            if let Some(condition) = when {
                source["when"] = condition.clone();
            } else {
                source
                    .as_object_mut()
                    .context("binding missing")?
                    .remove("when");
            }
        }
    }
    let mut created = Vec::new();
    let mut rollback = false;
    for (old, next) in &names {
        let mut copy = rows.remove(old).context("unknown binding")?;
        let fields = copy.as_object_mut().context("binding mapping required")?;
        fields.remove("workspace");
        fields.insert("id".into(), json!(next));
        rewire(&mut copy, &names, action);
        created.push(define(ext, intent, index, &copy)?);
    }
    if let Action::ForkInstallation {
        installation,
        id,
        artifact,
        grants,
        service_ref,
        native,
        ..
    } = action
    {
        let mut copy = resolve(ext, "installations", owner, installation)?.clone();
        // 对新身份的目录差异只显示新增。还要根据原安装核对优先级，避免遗漏回退所需的权限。
        let version = |row: &Value| -> Result<semver::Version> {
            let (_, value) = row["plugin"]
                .as_str()
                .and_then(|name| name.split_once('@'))
                .context("plugin version required")?;
            Ok(value.parse()?)
        };
        rollback = version(super::package(ext, artifact)?)?
            .cmp_precedence(&version(&copy)?)
            .is_lt();
        copy["id"] = json!(id);
        let items = array(ext, "installations")?;
        ensure!(
            !items.iter().any(|item| same(item, owner, id)),
            "installation exists"
        );
        items.push(copy);
        // 新安装必须选择当前获准的完整授权集合。部署、进程和运行状态不得从旧实例直接接续。
        switch(
            ext,
            owner,
            id,
            artifact,
            grants,
            service_ref.as_deref(),
            native.as_ref(),
        )?;
    }
    let phases = route(doc, target)?["plugins"]
        .as_object_mut()
        .context("route phases missing")?;
    // 只替换原位置，保留关闭状态和顺序。独立保护要求继续约束原身份，不能随引用自动放宽。
    for phase in phases.values_mut() {
        for reference in phase.as_array_mut().context("invalid phase")? {
            if let Some(next) = reference["binding"].as_str().and_then(|old| names.get(old)) {
                reference["binding"] = json!(next);
            }
        }
    }
    Ok((created, rollback))
}
