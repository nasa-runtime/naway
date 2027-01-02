//! 将响应阶段的受限条件预编译为状态集合。请求路径不解释表达式，也不访问业务数据。

use anyhow::{bail, ensure, Context, Result};
use http::StatusCode;
use serde_json::Value;

const MAX_DEPTH: usize = 8;
const MAX_NODES: usize = 64;
const MAX_SET: usize = 64;
const MIN_STATUS: u16 = 100;
const MAX_STATUS: u16 = 599;

/// 未登记的状态没有可见值，否定操作也不得将其变成命中。
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub(crate) struct ResponseCondition([u64; 8]);

impl ResponseCondition {
    /// 业务作用：在发布前检查完整的条件树，所有分支均需在当前阶段可求值。
    ///
    /// 参数说明:
    /// - `expression`：绑定的 when 对象，只允许读取 response.status。
    ///
    /// 返回：合法条件对应的只读状态集合；越界、未知字段或不支持的算子阻断候选。
    pub(crate) fn compile(expression: &Value) -> Result<Self> {
        let mut remaining = MAX_NODES;
        Self::compile_node(expression, 1, &mut remaining)
    }

    /// 按升序找出两个条件共同接受的最小状态，供候选冲突定位。
    pub(crate) fn first_overlap(&self, other: &Self) -> Option<u16> {
        self.0
            .iter()
            .zip(other.0)
            .enumerate()
            .find_map(|(index, (left, right))| {
                let common = left & right;
                (common != 0)
                    .then(|| MIN_STATUS + (index * 64 + common.trailing_zeros() as usize) as u16)
            })
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.0.iter().all(|word| *word == 0)
    }

    /// 业务作用：证明另一绑定接受的所有状态也会选中当前绑定。
    /// 参数说明:
    /// - `other`：排序后继的响应状态集合。
    ///
    /// 返回：`other` 不存在当前绑定拒绝的状态时为真，可据此要求当前绑定先执行。
    pub(super) fn covers(&self, other: &Self) -> bool {
        self.0
            .iter()
            .zip(other.0)
            .all(|(accepted, needed)| needed & !accepted == 0)
    }

    /// 业务作用：按共享的深度和节点预算合并各分支，限制候选构建成本。
    ///
    /// 参数说明:
    /// - `node`：只含一个算子的当前子树。
    /// - `depth`：从根节点起的嵌套层数。
    /// - `remaining`：整棵树的剩余节点数，兄弟节点不能重置预算。
    ///
    /// 返回：已校验子树的状态集合；任一分支非法时拒绝整个条件。
    fn compile_node(node: &Value, depth: usize, remaining: &mut usize) -> Result<Self> {
        ensure!(
            depth <= MAX_DEPTH && *remaining > 0,
            "when exceeds condition budget"
        );
        *remaining -= 1;
        let object = node
            .as_object()
            .context("when requires an operator object")?;
        ensure!(object.len() == 1, "when requires exactly one operator");
        let (operator, args) = object.iter().next().context("empty when")?;
        if operator == "not" {
            let mut result = Self::compile_node(args, depth + 1, remaining)?;
            for word in &mut result.0 {
                *word = !*word;
            }
            // 最后一字只覆盖 52 个合法状态，使等价条件具有一致的快照身份。
            result.0[7] &= (1_u64 << 52) - 1;
            return Ok(result);
        }
        let args = args.as_array().context("when operator requires an array")?;
        if matches!(operator.as_str(), "all" | "any") {
            let (first, rest) = args.split_first().context("empty when group")?;
            let mut result = Self::compile_node(first, depth + 1, remaining)?;
            for other in rest {
                // 即使前面的分支已确定结果，仍校验后续表达式，避免非法条件被短路隐藏。
                let next = Self::compile_node(other, depth + 1, remaining)?;
                for (word, rhs) in result.0.iter_mut().zip(next.0) {
                    if operator == "all" {
                        *word &= rhs;
                    } else {
                        *word |= rhs;
                    }
                }
            }
            return Ok(result);
        }
        ensure!(
            args.first().and_then(Value::as_str) == Some("response.status"),
            "when requires response.status"
        );
        let mut result = Self([0; 8]);
        match (operator.as_str(), args.as_slice()) {
            ("eq", [_, value]) => result.insert(status(value)?),
            ("in", [_, Value::Array(values)]) => {
                ensure!(
                    (1..=MAX_SET).contains(&values.len()),
                    "when.in requires 1..={MAX_SET} statuses"
                );
                for value in values {
                    result.insert(status(value)?);
                }
            }
            ("range", [_, start, end]) => {
                let (start, end) = (status(start)?, status(end)?);
                ensure!(start <= end, "when.range requires ascending bounds");
                for code in start..=end {
                    result.insert(code);
                }
            }
            _ => bail!("unsupported when operator or arguments: {operator}"),
        }
        Ok(result)
    }

    /// 业务作用：按已校验的 HTTP 状态归并重复值，保持配置顺序无关。
    ///
    /// 参数说明:
    /// - `code`：已确认位于 100 至 599 的状态码。
    ///
    /// 返回：原地登记该状态，重复登记不改变集合。
    fn insert(&mut self, code: u16) {
        let bit = usize::from(code - MIN_STATUS);
        self.0[bit / 64] |= 1_u64 << (bit % 64);
    }

    /// 业务作用：在序列化或调度插件前检查当前响应是否满足绑定条件。
    ///
    /// 参数说明:
    /// - `code`：实际要交给响应插件的状态码。
    ///
    /// 返回：已登记且命中的状态为真，超出已知状态域时始终为假。
    pub(crate) fn matches(&self, code: StatusCode) -> bool {
        let code = code.as_u16();
        if !(MIN_STATUS..=MAX_STATUS).contains(&code) {
            return false;
        }
        let bit = usize::from(code - MIN_STATUS);
        self.0[bit / 64] & (1_u64 << (bit % 64)) != 0
    }
}

/// 业务作用：限定可比较的状态域，避免字符串和浮点数的隐式转换。
///
/// 参数说明:
/// - `value`：条件中的单个状态常量。
///
/// 返回：合法整数状态码，其他输入在发布前报错。
fn status(value: &Value) -> Result<u16> {
    value
        .as_u64()
        .and_then(|value| u16::try_from(value).ok())
        .filter(|value| (MIN_STATUS..=MAX_STATUS).contains(value))
        .context("when requires integer HTTP statuses in 100..=599")
}
