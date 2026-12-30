//! 原生JSON治理在有限工作席位执行；同链复用一棵有界文档，只有修改后的内容需要重新编码。

use super::Failure;
use crate::config::schema::CompiledSchema;
use anyhow::{ensure, Result};
use bytes::Bytes;
use serde_json::Value;
use std::{io::Write, sync::Arc};

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Plan {
    Schema(Arc<CompiledSchema>),
    Redact(Arc<[String]>),
}

pub(super) struct Document {
    body: Bytes,
    json: Option<Value>,
    dirty: bool,
    maximum: usize,
    resident: Arc<crate::runtime::traffic_limit::resources::Retained>,
    workspace: Option<Arc<crate::extensions::resources::Lease>>,
}

impl Plan {
    /// 业务作用：编译有界Schema并关闭递归引用和回溯正则，校验不能产生远端读取或无界CPU。
    ///
    /// 参数说明：
    /// - `schema`：配置候选中的完整JSON Schema。
    ///
    /// 返回：可共享的不可变校验器；复杂度、引用或正则不符合消息预算时拒绝候选。
    pub(super) fn schema(schema: &Value) -> Result<Self> {
        validate_schema(schema, 0, &mut 0)?;
        let validator = CompiledSchema::build_linear(schema)?;
        Ok(Self::Schema(Arc::new(validator)))
    }

    /// 业务作用：冻结明确的JSON字段修改权限，消息不能临时指定新的脱敏目标。
    ///
    /// 参数说明：
    /// - `pointers`：需要遮蔽的RFC6901指针列表。
    ///
    /// 返回：最多32个非根指针；非法转义、超长或重复指针拒绝候选。
    pub(super) fn redact(pointers: &[String]) -> Result<Self> {
        ensure!(
            !pointers.is_empty() && pointers.len() <= 32,
            "invalid WebSocket redaction field count"
        );
        let mut seen = std::collections::HashSet::new();
        for pointer in pointers {
            ensure!(
                pointer.starts_with('/') && pointer.len() <= 512 && seen.insert(pointer),
                "invalid WebSocket redaction pointer"
            );
            let mut chars = pointer.chars();
            while let Some(ch) = chars.next() {
                if ch == '~' {
                    ensure!(
                        matches!(chars.next(), Some('0' | '1')),
                        "invalid JSON pointer escape"
                    );
                }
            }
        }
        Ok(Self::Redact(Arc::from(pointers)))
    }

    /// 业务作用：在原消息容量凭证与有限工作席位下校验或遮蔽，取消等待不提前归还实际工作集。
    ///
    /// 参数说明：
    /// - `document`：当前链唯一文档，保留原始Bytes及此前已经解析的JSON。
    /// - `budget`：不能超过整条消息期限的插件子预算。
    ///
    /// 返回：同一文档及修改标记；拒绝、超时、资源不足或执行失败均不发布半完成内容。
    pub(super) async fn apply(
        &self,
        mut document: Document,
        budget: &nabudget::RequestBudget,
    ) -> Result<Document, Failure> {
        document.reserve()?;
        let plan = self.clone();
        let wall = budget.clone();
        let work = tokio::task::spawn_blocking(move || {
            let _worker =
                crate::extensions::resources::Worker::acquire().map_err(|_| Failure::Capacity)?;
            wall.check().map_err(|_| Failure::Deadline)?;
            document.parse()?;
            let value = document.json.as_mut().expect("parsed message JSON");
            match plan {
                Self::Schema(validator) => {
                    if !validator.is_valid(value) {
                        return Err(Failure::Denied);
                    }
                }
                Self::Redact(pointers) => {
                    for pointer in pointers.iter() {
                        if let Some(field) = value.pointer_mut(pointer) {
                            if field.as_str() != Some("[REDACTED]") {
                                *field = Value::String("[REDACTED]".to_owned());
                                document.dirty = true;
                            }
                        }
                    }
                }
            }
            wall.check().map_err(|_| Failure::Deadline)?;
            Ok(document)
        });
        budget
            .run(work)
            .await
            .map_err(|_| Failure::Deadline)?
            .map_err(|_| Failure::Dependency)?
    }
}

impl Document {
    /// 业务作用：沿消息链移交原始载荷，不为未声明的内容处理解析JSON。
    ///
    /// 参数说明：
    /// - `body`：已完成协议校验的完整载荷。
    /// - `maximum`：该消息相位的字节上限。
    /// - `resident`：原始载荷的进程容量，阻塞任务必须共同持有至真实退出。
    ///
    /// 返回：尚未分配文档树的唯一处理上下文。
    pub(super) fn new(
        body: Bytes,
        maximum: usize,
        resident: Arc<crate::runtime::traffic_limit::resources::Retained>,
    ) -> Self {
        Self {
            body,
            json: None,
            dirty: false,
            maximum,
            resident,
            workspace: None,
        }
    }

    /// 业务作用：在建立文档树前取得保守运行工作集预算，原始正文大小不能替代解析后的内存占用。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：保留原名额或取得有限工作集；不足立即失败，不排入无界执行队列。
    fn reserve(&mut self) -> Result<(), Failure> {
        if self.body.len() > self.maximum {
            return Err(Failure::Capacity);
        }
        if self.workspace.is_none() {
            let bytes = self.body.len().saturating_mul(64).saturating_add(64 * 1024);
            self.workspace = Some(Arc::new(
                crate::extensions::resources::Lease::acquire(bytes)
                    .map_err(|_| Failure::Capacity)?,
            ));
        }
        Ok(())
    }

    /// 业务作用：只解析一次完整JSON，同时拒绝重复键，防止原始载荷在对端产生不同字段解释。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：最多4096个值、32层的唯一JSON树；畸形或重复键视为消息策略拒绝。
    fn parse(&mut self) -> Result<(), Failure> {
        if self.json.is_none() {
            let value = crate::extensions::json::decode(&self.body).map_err(|_| Failure::Denied)?;
            self.json = Some(value);
        }
        Ok(())
    }

    /// 业务作用：在外部调用或最终发送前一次性编码修改后的文档，未修改载荷保持原始Bytes。
    ///
    /// 参数说明：
    /// - `budget`：当前消息剩余的绝对预算。
    ///
    /// 返回：原始或唯一新编码载荷；超时与输出超界不发布部分JSON。
    pub(super) async fn finish(self, budget: &nabudget::RequestBudget) -> Result<Bytes, Failure> {
        if !self.dirty {
            return Ok(self.body);
        }
        let wall = budget.clone();
        let work = tokio::task::spawn_blocking(move || {
            let _resident = self.resident;
            let _workspace = self.workspace;
            let _worker =
                crate::extensions::resources::Worker::acquire().map_err(|_| Failure::Capacity)?;
            wall.check().map_err(|_| Failure::Deadline)?;
            let mut output = Writer {
                bytes: Vec::new(),
                maximum: self.maximum,
            };
            serde_json::to_writer(&mut output, self.json.as_ref().expect("modified JSON"))
                .map_err(|_| Failure::Capacity)?;
            wall.check().map_err(|_| Failure::Deadline)?;
            Ok(Bytes::from(output.bytes))
        });
        budget
            .run(work)
            .await
            .map_err(|_| Failure::Deadline)?
            .map_err(|_| Failure::Dependency)?
    }
}

/// 业务作用：限制消息Schema的展开复杂度，引用不能将有限配置转成循环执行或外部读取。
///
/// 参数说明：
/// - `value`：当前Schema子树。
/// - `depth`：配置嵌套深度。
/// - `nodes`：本次累计节点预算。
///
/// 返回：16层、1024节点以内的无引用配置成功，否则拒绝候选。
fn validate_schema(value: &Value, depth: usize, nodes: &mut usize) -> Result<()> {
    *nodes += 1;
    ensure!(
        depth <= 16 && *nodes <= 1024,
        "WebSocket schema exceeds complexity budget"
    );
    match value {
        Value::Object(values) => {
            for (key, value) in values {
                ensure!(
                    !matches!(key.as_str(), "$ref" | "$dynamicRef" | "$recursiveRef"),
                    "WebSocket schema references are not allowed"
                );
                validate_schema(value, depth + 1, nodes)?;
            }
        }
        Value::Array(values) => {
            for value in values {
                validate_schema(value, depth + 1, nodes)?;
            }
        }
        Value::String(value) => ensure!(
            value.len() <= 4096,
            "WebSocket schema string exceeds budget"
        ),
        _ => {}
    }
    Ok(())
}

struct Writer {
    bytes: Vec<u8>,
    maximum: usize,
}

impl Write for Writer {
    /// 业务作用：在脱敏JSON写入前检查最终消息大小，不能先分配超界输出再回头裁剪。
    ///
    /// 参数说明：
    /// - `bytes`：序列化器下一块完整输出。
    ///
    /// 返回：整块写入或固定超界错误，不部分提交输出。
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        if bytes.len() > self.maximum.saturating_sub(self.bytes.len()) {
            return Err(std::io::Error::other("message output exceeds limit"));
        }
        self.bytes.extend_from_slice(bytes);
        Ok(bytes.len())
    }
    /// 业务作用：完成内存编码的Writer合同，发布仍由完整消息发送门负责。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：无需额外I/O，不在刷新阶段发送部分消息。
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}
