//! 模板升级保留显式参数选择，只有当前安装者才能解决同一字段的冲突。

use anyhow::{ensure, Context, Result};
use naway_plugin::{empty_object, schema};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::extensions::platform::templates::Step;

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(in crate::admin::plugins) struct Parameters {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(super) inherit: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) overrides: Option<Value>,
}

#[derive(Debug, Serialize)]
pub(super) struct FieldConflict {
    pub(super) reason: &'static str,
    pub(super) path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) original: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) local: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) candidate: Option<Value>,
}

/// 业务作用: 从 JSON 对象原位删除某个已知路径，比较时保留相邻声明和整段数组。
///
/// 参数说明:
/// - `object`：待排除受管参数的树。
/// - `path`：已解码的完整路径。
///
/// 返回: 目标路径缺失时维持原状，未跨越非对象。
fn erase(object: &mut Value, path: &[String]) {
    let Some((name, rest)) = path.split_first() else {
        return;
    };
    let Some(fields) = object.as_object_mut() else {
        return;
    };
    if rest.is_empty() {
        fields.remove(name);
    } else if let Some(child) = fields.get_mut(name) {
        erase(child, rest);
        if child.as_object().is_some_and(serde_json::Map::is_empty) {
            fields.remove(name);
        }
    }
}

/// 业务作用: 以路径记录显式本地值，即使该值与模板默认值相同。
///
/// 参数说明:
/// - `object`：重新计算的覆盖对象。
/// - `path`：由包与模板共同允许的完整路径。
/// - `value`：明确选择的值，数组作为整体存入。
///
/// 返回: 保留其它覆盖字段，结构冲突时拒绝候选。
fn put(object: &mut Value, path: &str, value: &Value) -> Result<()> {
    let mut field = object;
    for part in schema::segments(path)? {
        field = field
            .as_object_mut()
            .context("template override parent is not an object")?
            .entry(part)
            .or_insert_with(empty_object);
    }
    *field = value.clone();
    Ok(())
}

/// 业务作用: 按原模板、上次物化、本地声明和目标模板比较参数，保存覆盖权及真正的恢复继承。
///
/// 参数说明:
/// - `previous`：上次采用的模板步骤。
/// - `next`：目标模板的同一稳定步骤。
/// - `saved`：上次物化时保存的显式本地覆盖。
/// - `local`：当前原文中本路由的绑定参数。
/// - `edits`：调用者本次明确作出的冲突处置。
///
/// 返回: 无冲突的完整覆盖对象和未解决冲突清单。未获授权的配置变化拒绝物化。
pub(super) fn rebase(
    previous: &Step,
    next: &Step,
    saved: &Value,
    local: &Value,
    edits: &Parameters,
) -> Result<(Value, Vec<FieldConflict>)> {
    let last = schema::override_fields(&previous.config, saved, &previous.overridable_paths)?;
    let patch = edits.overrides.clone().unwrap_or_else(empty_object);
    schema::override_fields(&empty_object(), &patch, &next.overridable_paths)?;
    schema::non_overlapping(&edits.inherit)?;
    ensure!(
        edits.inherit.iter().all(|path| {
            (previous.overridable_paths.contains(path) || next.overridable_paths.contains(path))
                && patch.pointer(path).is_none()
        }),
        "invalid template inheritance path"
    );

    // 只接续原来由模板与本地共同管理的路径。外部编辑了其它参数时需要先确认原声明。
    let mut expected = last.clone();
    let mut actual = local.clone();
    for path in &previous.overridable_paths {
        let segments = schema::segments(path)?;
        erase(&mut expected, &segments);
        erase(&mut actual, &segments);
    }
    ensure!(
        actual == expected,
        "unmanaged template configuration changed"
    );

    let mut overrides = patch.clone();
    let mut conflicts = Vec::new();
    for path in &previous.overridable_paths {
        if edits.inherit.contains(path) || patch.pointer(path).is_some() {
            continue;
        }
        let local_value = local.pointer(path);
        let changed = last.pointer(path) != local_value;
        let selected = if changed {
            local_value
        } else {
            saved.pointer(path)
        };
        let Some(value) = selected else {
            continue;
        };
        let original = previous.config.pointer(path);
        let candidate = next.config.pointer(path);
        let reason = if !next.overridable_paths.contains(path) {
            Some("override_removed")
        } else if candidate
            .is_some_and(|target| std::mem::discriminant(target) != std::mem::discriminant(value))
        {
            Some("field_type_changed")
        } else if changed && original != candidate && Some(value) != candidate {
            Some("concurrent_edit")
        } else {
            None
        };
        if let Some(reason) = reason {
            conflicts.push(FieldConflict {
                reason,
                path: path.clone(),
                original: original.cloned(),
                local: Some(value.clone()),
                candidate: candidate.cloned(),
            });
        } else {
            put(&mut overrides, path, value)?;
        }
    }
    Ok((overrides, conflicts))
}
