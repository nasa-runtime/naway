//! Wasm 客体只能提交本次调用批准的结构化诊断，实际日志由网关交付。

use naway_plugin::headers::{Contract, Event};
use std::sync::Arc;
use wasmtime::{Caller, Extern, StoreLimits};

pub(super) const MODULE: &str = "naway_v2";
pub(super) const EMIT: &str = "emit_log";
const MAX_ATTEMPTS: u8 = 8;
const MAX_RECORD_BYTES: usize = 1024;
const MAX_BATCH_BYTES: usize = 8192;

pub(super) struct State {
    pub(super) limits: StoreLimits,
    pub(super) diagnostics: Option<Diagnostics>,
}

pub(super) struct Diagnostics {
    contract: Arc<Contract>,
    attempts: u8,
    bytes: usize,
    pub(super) events: Vec<Event>,
    pub(super) dropped: u32,
}

impl Diagnostics {
    /// 业务作用：为进入业务回调的实例建立独立诊断预算。
    /// 参数说明:
    /// - `contract`：本绑定冻结的模板和字段权限。
    ///
    /// 返回：新的空诊断批次，可在回调成功后随动作单独交付。
    pub(super) fn new(contract: Arc<Contract>) -> Self {
        Self {
            contract,
            attempts: 0,
            bytes: 2,
            events: Vec::new(),
            dropped: 0,
        }
    }

    /// 业务作用：在读取客体内存之前预留解析次数，避免借非法记录反复消耗宿主资源。
    /// 参数说明: 无。
    ///
    /// 返回：仍在本次预算内时允许解析，超额只记抑制次数。
    fn reserve(&mut self) -> bool {
        if self.attempts >= MAX_ATTEMPTS {
            self.dropped = self.dropped.saturating_add(1);
            return false;
        }
        self.attempts += 1;
        true
    }

    /// 业务作用：将通过模板复验的记录纳入本次批次，单项失败不影响后续动作。
    /// 参数说明:
    /// - `event`：从受限客体内存读取并解析的记录。
    ///
    /// 返回：收录返回 1；格式、权限或容量不符合时记一次丢弃并返回 0。
    fn collect(&mut self, event: Option<Event>) -> i32 {
        if event.is_some_and(|event| self.push(event)) {
            return 1;
        }
        self.dropped = self.dropped.saturating_add(1);
        0
    }

    /// 业务作用：把单项的模板限制和批次字节预算合并为一项收录条件。
    /// 参数说明:
    /// - `event`：已解析的待收录记录。
    ///
    /// 返回：只有模板、参数和追加后的总字节数全部允许时才修改批次。
    fn push(&mut self, event: Event) -> bool {
        if self.contract.event(&event).is_err() {
            return false;
        }
        let Ok(encoded) = serde_json::to_vec(&event) else {
            return false;
        };
        let next = self.bytes + encoded.len() + 1;
        if next > MAX_BATCH_BYTES {
            return false;
        }
        self.bytes = next;
        self.events.push(event);
        true
    }
}

/// 业务作用：从当前调用的线性内存读取一条诊断，只返回受控的本地收录结果。
/// 参数说明:
/// - `caller`：当前 Wasm 实例的访问范围。
/// - `offset`：客体给出的记录起始偏移。
/// - `length`：客体给出的 UTF-8 JSON 字节数。
///
/// 返回：记录通过当前调用的解析、模板和预算检查时返回 1，其余返回 0。
pub(super) fn emit(mut caller: Caller<'_, State>, offset: i32, length: i32) -> i32 {
    // 启动段和输入分配尚未进入业务回调，不能借用这个请求的模板或诊断预算。
    let Some(diagnostics) = caller.data_mut().diagnostics.as_mut() else {
        return 0;
    };
    if !diagnostics.reserve() {
        return 0;
    }
    let event = read(&mut caller, offset, length);
    caller
        .data_mut()
        .diagnostics
        .as_mut()
        .map_or(0, |diagnostics| diagnostics.collect(event))
}

/// 业务作用：按客体内存与消息的双重边界解码记录，防止越界和重复字段绕过模板校验。
/// 参数说明:
/// - `caller`：持有当前实例导出内存的调用。
/// - `offset`：待核对的记录偏移。
/// - `length`：待核对的记录长度。
///
/// 返回：范围及 JSON 结构均合法时取得候选诊断，否则丢弃。
fn read(caller: &mut Caller<'_, State>, offset: i32, length: i32) -> Option<Event> {
    let offset = usize::try_from(offset).ok()?;
    let length = usize::try_from(length).ok()?;
    if !(1..=MAX_RECORD_BYTES).contains(&length) {
        return None;
    }
    let memory = caller.get_export("memory").and_then(Extern::into_memory)?;
    let end = offset.checked_add(length)?;
    let bytes = memory.data(&*caller).get(offset..end)?;
    let value = crate::extensions::json::decode(bytes).ok()?;
    serde_json::from_value(value).ok()
}
