//! 准备入口只接收安装方批准的参数，由隔离进程验证候选。

use super::super::Bound;
use anyhow::{ensure, Result};
use naway_plugin::headers::View;

/// 业务作用: 在网关已确认候选准备许可后构造一次配置检查，冻结本入口的投影和输入预算。
///
/// 参数说明:
/// - `bound`：已经由候选编译器核对作用域与参数的安装绑定。
///
/// 返回: 准备入口得到只含批准配置的视图。常规工作入口不在启动时调用业务函数。
pub(super) fn startup_input(bound: &Bound) -> Result<Option<View>> {
    if bound.binding.phase != "prepare" {
        return Ok(None);
    }
    let view = View {
        principal: None,
        config: bound.config.clone(),
        headers: Default::default(),
        trailers_base64: Default::default(),
        inputs: Default::default(),
        target: Default::default(),
        status: None,
        attempt: None,
        candidates: Vec::new(),
        rpc: None,
        event: None,
        udp: None,
        edge: None,
        sse: None,
        ws: None,
        terminal: None,
        result: None,
        error: None,
        lifecycle: None,
        body_base64: None,
        frame: None,
    };
    // 准备前重新检查输入合同和容量，失败的候选不能接替活动版本。
    bound.contract.validate_input(&view)?;
    ensure!(
        serde_json::to_vec(&view)?.len() <= bound.grant.limits.max_input_bytes,
        "prepare input exceeds grant"
    );
    Ok(Some(view))
}
