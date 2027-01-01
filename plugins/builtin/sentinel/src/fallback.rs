//! 按已经证实的开路或最终失败选择预批准的本机响应。

use anyhow::{ensure, Context, Result};
use naway_plugin::fallback::{Descriptor, Policy, Reason};
use serde_json::{json, Value};
use std::collections::BTreeMap;

pub const FALLBACK: Descriptor = Descriptor {
    id: "naway.sentinel",
    api: 1,
    entry: "fallback",
    implementation: include_bytes!("fallback.rs"),
    schema: || {
        json!({
            "type":"object",
            "additionalProperties":false,
            "properties":{
                "open":{"type":"string","minLength":1,"maxLength":64},
                "failures":{
                    "type":"array","maxItems":32,
                    "items":{
                        "type":"object","additionalProperties":false,"required":["status","template"],
                        "properties":{
                            "status":{"type":"integer","minimum":500,"maximum":599},
                            "template":{"type":"string","minLength":1,"maxLength":64}
                        }
                    }
                }
            }
        })
    },
    prepare,
};

struct Rules {
    open: Option<String>,
    failures: BTreeMap<u16, String>,
}

/// 业务作用: 编译对开路及真实上游状态的响应选择规则。
///
/// 参数说明:
/// - `config`：经宿主投影的批准规则，所选模板正文由宿主持有。
///
/// 返回: 形成独立选择器。没有场景、状态越界或模板标识无效时拒绝。
fn prepare(config: &Value) -> Result<Box<dyn Policy>> {
    let open = config
        .get("open")
        .map(|value| {
            value
                .as_str()
                .map(str::to_owned)
                .context("invalid open template")
        })
        .transpose()?;
    let entries = config["failures"]
        .as_array()
        .context("missing fallback failures")?;
    ensure!(
        (open.is_some() || !entries.is_empty()) && entries.len() <= 32,
        "invalid fallback reasons"
    );
    let mut failures = BTreeMap::new();
    for entry in entries {
        let status = entry["status"]
            .as_u64()
            .filter(|status| (500..=599).contains(status))
            .context("invalid fallback status")? as u16;
        let name = entry["template"]
            .as_str()
            .context("missing failure template")?;
        ensure!(
            failures.insert(status, name.to_owned()).is_none(),
            "duplicate fallback status"
        );
    }
    let rules = Rules {
        open,
        failures,
    };
    for id in rules.open.iter().chain(rules.failures.values()) {
        naway_plugin::identifier(id)?;
    }
    Ok(Box::new(rules))
}

impl Policy for Rules {
    /// 业务作用: 为宿主已分类的最终故障匹配当前配置中的降级标识。
    ///
    /// 参数说明:
    /// - `reason`：本次请求对应的确定性保护事实。
    ///
    /// 返回: 对该事实单独配置的标识。省略某种原因时交由宿主保留原结果。
    fn select(&self, reason: Reason) -> Option<&str> {
        match reason {
            Reason::CircuitOpen => self.open.as_deref(),
            Reason::UpstreamStatus(status) => self.failures.get(&status).map(String::as_str),
        }
    }
}
