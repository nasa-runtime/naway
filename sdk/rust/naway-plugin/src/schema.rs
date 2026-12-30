//! 参数、业务主体与文本属性的有界声明和路径授权。不解析外部引用，不执行表达式。

use crate::{empty_object, unique, Projection};
use anyhow::{bail, ensure, Context, Result};
use serde_json::Value;

/// 业务作用：检查闭合的业务对象合同，阻止未受约束的附加字段进入运行时。
///
/// 参数说明:
/// - `schema`：发布者随包锁定的参数或主体 Schema。
///
/// 返回：对象及所有子节点均能在固定资源上限内校验时成功。
pub fn check(schema: &Value) -> Result<()> {
    ensure!(schema["type"] == "object", "root schema must be an object");
    check_node(schema, 0)
}

/// 业务作用：将声明限定在有界的 JSON Schema 子集，未使用的分支也执行同样的检查。
///
/// 参数说明:
/// - `schema`：当前字段或元素的约束。
/// - `depth`：嵌套深度，根为零。
///
/// 返回：声明的关键字、值域与类型全部匹配时成功。
fn check_node(schema: &Value, depth: usize) -> Result<()> {
    ensure!(depth <= 8, "schema too deep");
    let keys = schema
        .as_object()
        .context("schema node must be an object")?;
    let kind = schema["type"].as_str().context("schema type required")?;
    let allowed: &[&str] = match kind {
        "object" => {
            let fields = schema["properties"]
                .as_object()
                .context("properties required")?;
            ensure!(
                fields.len() <= 128 && schema["additionalProperties"] == false,
                "closed object required"
            );
            if let Some(required) = keys.get("required") {
                let list: Vec<String> = serde_json::from_value(required.clone())?;
                unique(&list, fields.len())?;
                ensure!(
                    list.iter().all(|name| fields.contains_key(name)),
                    "required field undefined"
                );
            }
            for (name, field) in fields {
                ensure!(
                    !name.is_empty() && name.len() <= 128 && !name.chars().any(char::is_control),
                    "invalid property name"
                );
                check_node(field, depth + 1).with_context(|| format!("invalid property {name}"))?;
            }
            &["properties", "required", "additionalProperties"]
        }
        "string" => {
            let max = if let Some(bound) = keys.get("maxLength") {
                bound.as_u64().context("invalid maxLength")?
            } else {
                ensure!(
                    keys.contains_key("enum"),
                    "string requires maxLength or enum"
                );
                8192
            };
            ensure!(
                max <= 8192 && lower(schema, "minLength")? <= max,
                "invalid string bounds"
            );
            &["minLength", "maxLength", "enum"]
        }
        "integer" => {
            let min = schema["minimum"]
                .as_i64()
                .context("integer minimum required")?;
            let max = schema["maximum"]
                .as_i64()
                .context("integer maximum required")?;
            ensure!(min <= max, "invalid integer bounds");
            &["minimum", "maximum", "enum"]
        }
        "array" => {
            let max = schema["maxItems"]
                .as_u64()
                .context("array maxItems required")?;
            ensure!(
                max <= 256 && lower(schema, "minItems")? <= max,
                "invalid array bounds"
            );
            check_node(&schema["items"], depth + 1)?;
            &["items", "minItems", "maxItems"]
        }
        "boolean" | "null" => &["enum"],
        _ => bail!("unsupported schema type"),
    };
    for (key, value) in keys {
        if matches!(key.as_str(), "title" | "description") {
            ensure!(
                value.as_str().is_some_and(|s| s.len() <= 1024),
                "invalid schema label"
            );
        } else {
            ensure!(
                key == "type" || allowed.contains(&key.as_str()),
                "unsupported schema keyword {key}"
            );
        }
    }
    if let Some(values) = keys.get("enum") {
        let values = values.as_array().context("invalid enum")?;
        ensure!((1..=128).contains(&values.len()), "invalid enum size");
        for (index, value) in values.iter().enumerate() {
            ensure!(!values[..index].contains(value), "duplicate enum member");
            validate(schema, value, false)?;
        }
    }
    Ok(())
}

/// 业务作用：只为缺省的长度下限使用零，防止把错误类型当作无限制。
///
/// 参数说明:
/// - `schema`：当前 Schema 节点。
/// - `name`：长度下限的关键字。
///
/// 返回：合法下限或未指定时的零；负值、浮点和字符串均被拒绝。
fn lower(schema: &Value, name: &str) -> Result<u64> {
    schema.get(name).map_or(Ok(0), |bound| {
        bound.as_u64().context("invalid minimum size")
    })
}

/// 业务作用：按已检查的合同验证参数和主体；部分覆盖允许尚未填写的必填项，不能引入隐式转换。
///
/// 参数说明:
/// - `schema`：已通过声明检查的节点。
/// - `value`：待采用的原始数据。
/// - `partial`：仅用于递归合并前的部分对象，列表始终整体替换。
///
/// 返回：所有实际字段合法，且完整模式下必填项齐全时成功；错误不包含业务值。
pub fn validate(schema: &Value, value: &Value, partial: bool) -> Result<()> {
    match schema["type"].as_str() {
        Some("object") => {
            let object = value.as_object().context("object expected")?;
            if !partial {
                if let Some(required) = schema["required"].as_array() {
                    for key in required {
                        let key = key.as_str().context("invalid field name")?;
                        ensure!(object.contains_key(key), "required field {key} missing");
                    }
                }
            }
            for (name, value) in object {
                let property = schema["properties"]
                    .get(name)
                    .context("undeclared property")?;
                validate(property, value, partial)
                    .with_context(|| format!("invalid field {name}"))?;
            }
        }
        Some("string") => {
            let count = value.as_str().context("string expected")?.chars().count() as u64;
            ensure!(
                (lower(schema, "minLength")?..=schema["maxLength"].as_u64().unwrap_or(8192))
                    .contains(&count),
                "string outside bounds"
            );
        }
        Some("integer") => {
            let n = value.as_i64().context("integer expected")?;
            let min = schema["minimum"].as_i64().context("minimum required")?;
            let max = schema["maximum"].as_i64().context("maximum required")?;
            ensure!((min..=max).contains(&n), "integer outside bounds");
        }
        Some("array") => {
            let list = value.as_array().context("array expected")?;
            let max = schema["maxItems"].as_u64().context("maxItems required")?;
            ensure!(
                (lower(schema, "minItems")?..=max).contains(&(list.len() as u64)),
                "array outside bounds"
            );
            for item in list {
                validate(&schema["items"], item, false)?;
            }
        }
        Some("boolean") if value.is_boolean() => {}
        Some("null") if value.is_null() => {}
        _ => bail!("invalid data type"),
    }
    if let Some(list) = schema["enum"].as_array() {
        ensure!(list.contains(value), "not an allowed value");
    }
    Ok(())
}

/// 业务作用：按对象逐层合并配置，数组、标量和显式空值整体覆盖。
///
/// 参数说明:
/// - `base`：较低优先级的可写有效参数。
/// - `update`：已通过本层写权和类型检查的配置。
///
/// 返回：在原位置采用覆盖内容，不将 null 解释为移除键。
pub fn merge(base: &mut Value, update: &Value) {
    if let (Some(previous), Some(incoming)) = (base.as_object_mut(), update.as_object()) {
        for (field, value) in incoming {
            merge(previous.entry(field.clone()).or_insert(Value::Null), value);
        }
    } else {
        *base = update.clone();
    }
}

/// 业务作用：按 JSON Pointer 逐段解码授权目标，斜线转义只能代表键的一部分。
///
/// 参数说明:
/// - `path`：不含根选择器的绝对路径。
///
/// 返回：规范的键序列；非法转义、空段和过深路径均被拒绝。
pub fn segments(path: &str) -> Result<Vec<String>> {
    ensure!(
        path.starts_with('/') && path.len() <= 1024,
        "absolute JSON Pointer required"
    );
    let mut parts = Vec::new();
    for raw in path[1..].split('/') {
        let mut segment = String::new();
        let mut chars = raw.chars();
        while let Some(ch) = chars.next() {
            if ch != '~' {
                segment.push(ch);
                continue;
            }
            segment.push(match chars.next() {
                Some('0') => '~',
                Some('1') => '/',
                _ => bail!("invalid JSON Pointer escape"),
            });
        }
        ensure!(
            !segment.is_empty()
                && segment.len() <= 128
                && !segment.chars().any(char::is_control)
                && parts.len() < 8,
            "invalid JSON Pointer segment"
        );
        parts.push(segment);
    }
    Ok(parts)
}

/// 业务作用：拒绝重复或祖先重叠的选择器，避免同一字段同时具有两种授权语义。
///
/// 参数说明:
/// - `paths`：已合并的叶子与子树路径。
///
/// 返回：所有选择器均规范且彼此独立时成功。
pub fn non_overlapping(paths: &[String]) -> Result<()> {
    unique(paths, 64)?;
    let mut keys = paths
        .iter()
        .map(|path| segments(path))
        .collect::<Result<Vec<_>>>()?;
    keys.sort_unstable();
    ensure!(
        !keys.windows(2).any(|pair| pair[1].starts_with(&pair[0])),
        "overlapping selectors"
    );
    Ok(())
}

/// 业务作用：沿 Schema 定位完整的对象属性，不允许穿过数组并只投影其中一个元素。
///
/// 参数说明:
/// - `schema`：已校验的业务合同。
/// - `path`：属性选择器。
///
/// 返回：目标的精确 Schema；任意父节点未声明该键时拒绝。
pub fn at<'a>(schema: &'a Value, path: &str) -> Result<&'a Value> {
    let mut node = schema;
    for key in segments(path)? {
        node = node["properties"]
            .get(key)
            .context("field outside schema")?;
    }
    Ok(node)
}

/// 业务作用：对比授权路径与真实字段类型，防止叶子声明隐式开放对象未来新增的所有键。
///
/// 参数说明:
/// - `schema`：所有者批准的字段合同。
/// - `projection`：入口需要的读取或产出范围。
///
/// 返回：所有叶子和子树均符合合同才可采用。
pub fn check_projection(schema: &Value, projection: &Projection) -> Result<()> {
    projection.validate()?;
    for path in &projection.paths {
        ensure!(
            at(schema, path)?["type"] != "object",
            "object must be granted as a subtree"
        );
    }
    for path in &projection.subtrees {
        ensure!(
            at(schema, path)?["type"] == "object",
            "subtree must be an object"
        );
    }
    Ok(())
}

impl Projection {
    /// 业务作用：检查声明需要的所有字段是否落在单份批准内，不能汇总不同授权。
    ///
    /// 参数说明:
    /// - `limit`：安装方已批准的最大可见范围。
    ///
    /// 返回：声明逐段包含于上限时成功，缺失或越权拒绝。
    pub fn covered_by(&self, limit: Option<&Self>) -> Result<()> {
        let limit = limit.context("projection grant required")?;
        self.validate()?;
        limit.validate()?;
        if limit.mode == "full" {
            return Ok(());
        }
        ensure!(self.mode == "paths", "full access not granted");
        let prefixes = limit
            .subtrees
            .iter()
            .map(|p| segments(p))
            .collect::<Result<Vec<_>>>()?;
        for path in self.paths.iter().chain(&self.subtrees) {
            if self.paths.contains(path) && limit.paths.contains(path) {
                continue;
            }
            let keys = segments(path)?;
            ensure!(
                prefixes.iter().any(|prefix| keys.starts_with(prefix)),
                "projection outside granted fields"
            );
        }
        Ok(())
    }

    /// 业务作用：构造入口专属的只读副本，保留显式空值和嵌套路径，不投递未授权的兄弟键。
    ///
    /// 参数说明:
    /// - `data`：按生产者合同校验过的完整对象。
    ///
    /// 返回：只含获准数据的对象；根或路径类型不匹配时拒绝交付。
    pub fn project(&self, data: &Value) -> Result<Value> {
        self.validate()?;
        ensure!(data.is_object(), "projection requires an object");
        if self.mode == "full" {
            return Ok(data.clone());
        }
        let mut view = empty_object();
        for path in self.paths.iter().chain(&self.subtrees) {
            let Some(value) = data.pointer(path) else {
                continue;
            };
            ensure!(
                value.is_object() == self.subtrees.contains(path),
                "projection value has unexpected shape"
            );
            let keys = segments(path)?;
            let (last, parents) = keys.split_last().context("root projection requires full")?;
            let mut target = &mut view;
            for key in parents {
                target = target
                    .as_object_mut()
                    .context("invalid projection ancestor")?
                    .entry(key.clone())
                    .or_insert_with(empty_object);
            }
            target
                .as_object_mut()
                .context("expected projection parent")?
                .insert(last.clone(), value.clone());
        }
        Ok(view)
    }
}

/// 业务作用：按配置层计算可核对的来源，绑定只可改动双方明确批准的字段。
///
/// 参数说明:
/// - `base`：已验证的实例有效参数。
/// - `update`：绑定原文，调用方在本函数前验证部分对象类型。
/// - `allowed`：包与授权共同允许的完整覆盖路径。
///
/// 返回：合并后的参数；任意未授权写入都使整次覆盖失败。
pub fn override_fields(base: &Value, update: &Value, allowed: &[String]) -> Result<Value> {
    non_overlapping(allowed)?;
    let mut fields = empty_object();
    for path in allowed {
        if let Some(value) = update.pointer(path) {
            let mut target = &mut fields;
            for key in segments(path)? {
                target = target
                    .as_object_mut()
                    .context("overlapping override")?
                    .entry(key)
                    .or_insert_with(empty_object);
            }
            *target = value.clone();
        }
    }
    // 逐值核对，显式写入与当前值相同的字段也必须获得覆盖权。
    ensure!(
        &fields == update,
        "binding updates a field outside overridable paths"
    );
    let mut result = base.clone();
    merge(&mut result, update);
    Ok(result)
}
