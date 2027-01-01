//! 配置、执行路径和可观察行为各自比较。缺失事实不能被等价为相同结果。

use super::{Suite, Trial};
use crate::extensions::platform::simulation::{Control, Ledger};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

pub(super) struct Plans {
    pub(super) main: Pair,
    pub(super) others: BTreeMap<String, Pair>,
    pub(super) expiry: Option<u128>,
}

pub(super) struct Pair {
    pub(super) baseline: Trial,
    pub(super) candidate: Option<Trial>,
}

/// 业务作用：用稳定绑定名或参数指针定位两份声明，避免把插入一步误判为所有后续步骤改变。
///
/// 参数说明:
/// - `rows`：已经按权限投影的步骤或字段列表。
/// - `key`：列表内的唯一身份字段。
///
/// 返回：按身份排序的声明索引，缺少字段的声明不参与索引。
fn index<'a>(rows: &'a Value, key: &str) -> BTreeMap<&'a str, &'a Value> {
    rows.as_array()
        .into_iter()
        .flatten()
        .filter_map(|row| Some((row[key].as_str()?, row)))
        .collect()
}

/// 业务作用：标记每个样本第一次不同的阶段和实际动作，避免把尚未执行的参数差异当成行为差异。
///
/// 参数说明:
/// - `before`：基线样本的事件序列。
/// - `after`：候选样本的事件序列。
///
/// 返回：第一处可观察差异的下标及上下文，两条路径完全相同则为空。
fn first_difference(before: &Value, after: &Value) -> Option<Value> {
    let left = before.as_array()?;
    let right = after.as_array()?;
    for position in 0..left.len().max(right.len()) {
        let a = left.get(position).unwrap_or(&Value::Null);
        let b = right.get(position).unwrap_or(&Value::Null);
        for field in [
            "phase",
            "binding",
            "entry",
            "reason",
            "source",
            "result",
            "outputs",
            "set_headers",
            "set_trailers",
            "cache",
            "local_response",
            "selection",
            "projection",
            "events",
            "dropped_events",
        ] {
            if a[field] != b[field] {
                let event = if b.is_null() {
                    a
                } else {
                    b
                };
                return Some(json!({
                    "event":position,"phase":event["phase"],"binding":event["binding"],"field":field,
                }));
            }
        }
    }
    None
}

/// 业务作用：比较同一输入的终态、提交字段和执行次数，将不可比较与无变化分开。
///
/// 参数说明:
/// - `before`：基线独立执行的结果。
/// - `after`：候选独立执行的结果。
///
/// 返回：可比较性、首次不同的事件、观察字段变化及两侧的预期不符信息。
fn difference(before: &Value, after: &Value) -> Value {
    let comparable = [before, after]
        .iter()
        .all(|row| row["verdict"] != "uncovered" && row["partially_hidden"] != true);
    let changed: Vec<_> = [
        "status",
        "terminal",
        "request_headers",
        "response_headers",
        "request_trailers",
        "response_trailers",
        "cache_hit",
        "cache_skipped",
        "outputs",
        "attempts",
    ]
    .into_iter()
    .filter(|field| before[*field] != after[*field])
    .collect();
    json!({
        "comparable":comparable,"behavior_changed":comparable.then_some(!changed.is_empty()),
        "changed_fields":changed,"calls_changed":before["calls"]!=after["calls"] || before["simulated_calls"]!=after["simulated_calls"],
        "first_difference":first_difference(&before["events"],&after["events"]),
        "expectation_misses":{"baseline":before["expectation_misses"],"candidate":after["expectation_misses"]},
    })
}

impl Pair {
    /// 业务作用：独立列出静态参数来源、步骤属性和引用状态的变化，仅使用可展示的值。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：有候选时给出按绑定名和字段排序的差异，单计划运行不产生对比结论。
    pub(super) fn configuration(&self) -> Value {
        let Some(candidate) = &self.candidate else {
            return Value::Null;
        };
        let before = &self.baseline.manifest;
        let after = &candidate.manifest;
        let left = index(&before["steps"], "binding");
        let right = index(&after["steps"], "binding");
        let mut changes = Vec::new();
        for name in left
            .keys()
            .chain(right.keys())
            .copied()
            .collect::<BTreeSet<_>>()
        {
            let (Some(a), Some(b)) = (left.get(name), right.get(name)) else {
                changes.push(json!({"binding":name,"kind":if left.contains_key(name){"removed"}else{"added"}}));
                continue;
            };
            let old = index(&a["parameters"]["fields"], "path");
            let new = index(&b["parameters"]["fields"], "path");
            for path in old
                .keys()
                .chain(new.keys())
                .copied()
                .collect::<BTreeSet<_>>()
            {
                if old.get(path) != new.get(path) {
                    changes.push(json!({
                        "binding":name,"kind":"config","path":path,
                        "before":old.get(path).map(|row|&row["values"]["effective"]),
                        "after":new.get(path).map(|row|&row["values"]["effective"]),
                    }));
                }
            }
            for key in [
                "position",
                "phase",
                "installation",
                "entry",
                "artifact",
                "order",
                "methods",
                "inputs",
                "when",
                "required",
                "timeout_ms",
                "failure_mode",
            ] {
                if a[key] != b[key] {
                    changes.push(json!({"binding":name,"kind":key}));
                }
            }
        }
        if before["references"] != after["references"] {
            changes.push(json!({"kind":"references"}));
        }
        if changes.is_empty() && before["plan_sha256"] != after["plan_sha256"] {
            changes.push(json!({"kind":"non_projected"}));
        }
        json!(changes)
    }

    /// 业务作用：同一对计划严格使用相同样本和时钟，在彼此独立的执行域得到结果后才形成结论。
    ///
    /// 参数说明:
    /// - `suite`：已经锁定依赖修订和输入的完整集合。
    /// - `position`：样本在集合中的位置。
    /// - `control`：在两侧执行前后均复验的试算许可。
    /// - `ledgers`：基线和候选独立的本次计量域。
    ///
    /// 返回：单样本的完整基线和可选的候选对比，两侧未全部完成时不发布部分对比。
    pub(super) async fn run(
        &self,
        suite: &Suite,
        position: usize,
        control: &Control,
        ledgers: &mut [Ledger; 2],
    ) -> Result<Value, &'static str> {
        let before = self
            .baseline
            .run(suite, position, control, &mut ledgers[0])
            .await?;
        let mut row = json!({"id":suite.samples[position].id,"state":"completed","baseline":before,"route":self.baseline.manifest["route"]});
        if let Some(candidate) = &self.candidate {
            let after = candidate
                .run(suite, position, control, &mut ledgers[1])
                .await?;
            // 两次执行之间任一侧的授权都可能失效，不能再把其输出标为有效证据。
            if !self.baseline.available() || !candidate.available() {
                return Err("grant_unavailable");
            }
            row["comparison"] = difference(&before, &after);
            row["candidate"] = after;
        }
        Ok(row)
    }
}
