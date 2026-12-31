//! 只允许带有稳定名称、显式时钟和可复核上游应答的合成样本集。

use super::super::explanation::displayable;
use anyhow::{ensure, Result};
use http::{HeaderMap, HeaderName, HeaderValue, Method};
use naway_plugin::{headers::protected, identifier};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub(super) type Fields = BTreeMap<String, String>;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Suite {
    pub(crate) revision: String,
    pub(crate) now_ms: u64,
    pub(crate) binding: Option<String>,
    pub(crate) samples: Vec<Sample>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Sample {
    pub(crate) id: String,
    pub(crate) route: Option<String>,
    pub(super) method: String,
    #[serde(default)]
    pub(super) request_headers: Fields,
    #[serde(default)]
    pub(super) response_headers: Fields,
    #[serde(default)]
    pub(super) inputs: Fields,
    #[serde(default)]
    pub(super) upstream: Vec<u16>,
    #[serde(default)]
    pub(super) expect: Expected,
}

#[derive(Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Expected {
    pub(super) status: Option<u16>,
    pub(super) terminal: Option<String>,
    pub(super) calls: Option<usize>,
    #[serde(default)]
    pub(super) request_headers: Fields,
    #[serde(default)]
    pub(super) response_headers: Fields,
    #[serde(default)]
    pub(super) outputs: BTreeMap<String, Fields>,
}

/// 业务作用：只把可公开的合成字段放入头部视图，拒绝真实身份、代理控制字段和重复别名。
///
/// 参数说明:
/// - `fields`：样本或预期声明的单值头部。
///
/// 返回：可用于独立执行的规范头部，非法名称、不可见值或受保护字段均拒绝。
pub(super) fn headers(fields: &Fields) -> Result<HeaderMap> {
    ensure!(fields.len() <= 32, "too many headers");
    let mut headers = HeaderMap::new();
    for (key, value) in fields {
        let name = HeaderName::from_bytes(key.as_bytes())?;
        ensure!(
            name.as_str() == key && !protected(key) && displayable(key, &serde_json::json!(value)),
            "invalid sample header"
        );
        headers.try_insert(name, HeaderValue::from_str(value)?)?;
    }
    Ok(headers)
}

impl Suite {
    /// 业务作用：在占用执行额度前限制样本数量、模拟时钟、入口输入和预期断言的范围。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：所有样本都可独立定位且不包含受限字段时成功。缺少模拟应答留给执行阶段标为未覆盖。
    pub(crate) fn validate(&self) -> Result<()> {
        identifier(&self.revision)?;
        if let Some(binding) = &self.binding {
            identifier(binding)?;
        }
        ensure!(
            (1..=32).contains(&self.samples.len())
                && (1..=9_007_199_254_740_991).contains(&self.now_ms),
            "invalid sample set"
        );
        let mut ids = BTreeSet::new();
        for sample in &self.samples {
            identifier(&sample.id)?;
            ensure!(ids.insert(&sample.id), "duplicate sample");
            let method = sample.method.parse::<Method>()?;
            ensure!(
                method.as_str().len() <= 32
                    && method
                        .as_str()
                        .bytes()
                        .all(|c| c.is_ascii_uppercase() || c == b'-'),
                "invalid method"
            );
            for fields in [
                &sample.request_headers,
                &sample.response_headers,
                &sample.expect.request_headers,
                &sample.expect.response_headers,
            ] {
                headers(fields)?;
            }
            ensure!(
                sample.upstream.len() <= 8
                    && sample
                        .upstream
                        .iter()
                        .chain(&sample.expect.status)
                        .all(|code| (100..=599).contains(code)),
                "invalid upstream fixture"
            );
            ensure!(
                self.binding.is_some() || sample.inputs.is_empty(),
                "chain inputs must come from producers"
            );
            if let Some(terminal) = &sample.expect.terminal {
                ensure!(
                    matches!(
                        terminal.as_str(),
                        "completed" | "denied" | "failed" | "skipped"
                    ),
                    "unknown expected terminal"
                );
            }
            for binding in sample.expect.outputs.keys() {
                identifier(binding)?;
            }
            for fields in sample.expect.outputs.values().chain([&sample.inputs]) {
                ensure!(fields.len() <= 32, "too many fields");
                for (name, value) in fields {
                    identifier(name)?;
                    ensure!(
                        displayable(name, &serde_json::json!(value)),
                        "invalid sample field"
                    );
                }
            }
        }
        Ok(())
    }
}
