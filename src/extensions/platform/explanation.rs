//! 解释只使用当前编译结果。参数来源在部署时冻结，查询不会重读文件或执行入口。

use super::{Bound, Catalog, Plan};
use serde_json::{json, Value};
use std::collections::BTreeMap;

#[derive(Default)]
pub(super) struct Layers {
    pub(super) defaults: BTreeMap<String, (String, Value)>,
    pub(super) installations: BTreeMap<(String, String), Value>,
    pub(super) parameters: BTreeMap<(String, String), Value>,
}

/// 业务作用：限制解释页只列出实际向该入口投影的业务字段，数组作为一个覆盖单元展示。
///
/// 参数说明:
/// - `value`：获准投影中的当前子树。
/// - `prefix`：已经转义的父级 JSON Pointer。
/// - `leaves`：有界的路径与最终值，额外的一项用来标记未完全展示。
///
/// 返回：按对象键的稳定顺序追加叶子，超过展示容量时停止遍历。
fn collect<'a>(value: &'a Value, prefix: &str, leaves: &mut Vec<(String, &'a Value)>) {
    if let Some(object) = value.as_object() {
        for (key, node) in object {
            if leaves.len() > 256 {
                return;
            }
            let path = format!("{prefix}/{}", key.replace('~', "~0").replace('/', "~1"));
            collect(node, &path, leaves);
        }
    } else {
        leaves.push((prefix.to_owned(), value));
    }
}

/// 业务作用：限制参数预览中的可见常量，连接信息、凭据样式字段和结构化对象不进入页面。
///
/// 参数说明:
/// - `path`：该值在配置投影中的规范路径。
/// - `value`：已通过 Schema 校验的单层参数。
///
/// 返回：可以直接显示的短业务标量或标量数组为真，未知或受限内容一律保留来源而隐藏值。
pub(super) fn displayable(path: &str, value: &Value) -> bool {
    let key = path.to_ascii_lowercase();
    if [
        "password",
        "passwd",
        "secret",
        "private",
        "credential",
        "token",
        "key",
        "cookie",
        "authorization",
        "endpoint",
        "dsn",
        "signature",
        "session",
    ]
    .iter()
    .any(|word| key.contains(word))
    {
        return false;
    }
    let scalar = |item: &Value| match item {
        Value::Bool(_) | Value::Number(_) => true,
        Value::String(text) => {
            text.len() <= 256
                && !text.contains("://")
                && !text.contains("-----BEGIN")
                && !text.chars().any(char::is_control)
        }
        _ => false,
    };
    scalar(value)
        || value
            .as_array()
            .is_some_and(|items| items.len() <= 16 && items.iter().all(scalar))
}

impl Layers {
    /// 业务作用：以实际出现过的配置层判定来源，同值覆盖也必须显示为显式配置。
    ///
    /// 参数说明:
    /// - `entry`：已经完成 Schema、覆盖许可和入口投影检查的绑定。
    /// - `values`：操作者是否额外获准查看本次业务参数。
    ///
    /// 返回：只读路径、提供层以及可公开的覆盖值，未获权或受限时不返回任何层的值。
    fn describe(&self, entry: &Bound, values: bool) -> Value {
        let defaults = self.defaults.get(&entry.artifact).map(|(_, value)| value);
        let key = (
            entry.binding.workspace.clone(),
            entry.binding.installation.clone(),
        );
        let installation = self.installations.get(&key);
        let parameters = self.parameters.get(&key);
        let mut leaves = Vec::new();
        collect(&entry.config, "", &mut leaves);
        let truncated = leaves.len() > 256;
        let mut remaining = 32 * 1024;
        let fields: Vec<_> = leaves
            .into_iter()
            .take(256)
            .map(|(path, effective)| {
                let layers = [
                    ("package", defaults.and_then(|value| value.pointer(&path))),
                    (
                        "installation",
                        installation.and_then(|value| value.pointer(&path)),
                    ),
                    (
                        "parameter_source",
                        parameters.and_then(|value| value.pointer(&path)),
                    ),
                    ("binding", entry.binding.config.pointer(&path)),
                ];
                let sources: Vec<_> = layers
                    .iter()
                    .filter_map(|(name, item)| item.map(|_| *name))
                    .collect();
                let mut row =
                    json!({"path":path,"source":sources.last(),"sources":sources,"visible":false});
                // 若任何一层敏感或超限则整组隐藏，避免通过继承值、前一层或部分数组重新取得内容。
                if values
                    && displayable(&path, effective)
                    && layers
                        .iter()
                        .all(|(_, item)| item.is_none_or(|v| displayable(&path, v)))
                {
                    let mut data = json!({"effective":effective});
                    for (name, item) in layers {
                        if let Some(value) = item {
                            data[name] = value.clone();
                        }
                    }
                    if let Ok(bytes) = serde_json::to_vec(&data) {
                        if bytes.len() <= remaining {
                            remaining -= bytes.len();
                            row["values"] = data;
                            row["visible"] = Value::Bool(true);
                        }
                    }
                }
                row
            })
            .collect();
        json!({"fields":fields,"truncated":truncated})
    }
}

impl Catalog {
    /// 业务作用：按编译器已经排定的生产者位置解释依赖，避免按引用书写顺序猜测调用链。
    ///
    /// 参数说明:
    /// - `plan`：匹配路由使用的确定执行计划。
    /// - `position`：从零开始的实际步骤下标。
    /// - `values`：已获准读取有限业务参数。
    /// - `result`：对这组模拟条件的静态判定。
    ///
    /// 返回：绑定、入口、条件、执行限制、直接依赖与参数投影来源，不返回授权对象全文。
    pub(super) fn explain_step(
        &self,
        plan: &Plan,
        position: usize,
        values: bool,
        result: &str,
    ) -> Value {
        let step = &plan.steps[position];
        let entry = &step.binding;
        let binding = &entry.binding;
        let inputs: Vec<_> = step
            .inputs
            .iter()
            .map(|(name, (index, output))| {
                json!({
                    "input":name,"position":index,"binding":plan.steps[*index].binding.binding.id,
                    "output":output,"contract":entry.input_contracts.get(name)
                })
            })
            .collect();
        json!({
            "position":position,"binding":binding.id,"phase":binding.phase,"entry":binding.entry,
            "installation":binding.installation,"plugin":entry.plugin,"artifact":entry.artifact,
            "namespace":self.layers.defaults.get(&entry.artifact).map(|(namespace,_)|namespace),
            "result":result,"methods":entry.methods,"when":binding.when,
            "grant":entry.grant.id,"write_headers":entry.contract.write_headers,
            "read_headers":entry.contract.read_headers,"read_status":entry.contract.read_status,
            "target_fields":entry.contract.read_target,
            "order":binding.order,"before":binding.before,"after":binding.after,
            "inputs":inputs,"required":plan.required.contains(&binding.id),
            "timeout_ms":binding.timeout_ms,"failure_mode":binding.failure_mode,
            "parameters":self.layers.describe(entry,values)
        })
    }
}

impl Catalog {
    /// 业务作用：解释指定绑定在目标路由上为何未出现，并列出同一工作区的可见引用。
    ///
    /// 参数说明:
    /// - `plan`：本目录生成且已限定作用域的静态解释。
    /// - `binding`：要定位的稳定绑定名。
    ///
    /// 返回：已挂载、关闭或未绑定的原因及有界引用列表，未登记或跨域的定义不交付。
    pub(crate) fn binding_explanation(&self, plan: &Value, binding: &str) -> Option<Value> {
        let workspace = plan["workspace"].as_str()?;
        self.bindings
            .iter()
            .find(|row| row["workspace"] == workspace && row["id"] == binding)?;
        let step = plan["steps"]
            .as_array()?
            .iter()
            .find(|row| row["binding"] == binding);
        let reason = if let Some(step) = step {
            step["result"].as_str()?
        } else if plan["references"]
            .as_array()?
            .iter()
            .any(|row| row["binding"] == binding && row["enabled"] == false)
        {
            "disabled"
        } else {
            "not_bound"
        };
        let mut references=self.routes.iter().filter(|route| route.workspace==workspace).filter_map(|route| {
            let reference=route.plan.references.iter().find(|row|row["binding"]==binding)?;
            Some(json!({"proxy":route.proxy,"route":route.route,"phase":reference["phase"],"enabled":reference["enabled"]}))
        });
        let rows: Vec<_> = references.by_ref().take(256).collect();
        Some(json!({
            "binding":binding,"reason":reason,"position":step.map(|row|&row["position"]),
            "references":rows,"more":references.next().is_some(),
        }))
    }
}
