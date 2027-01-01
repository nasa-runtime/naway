//! 只在压力窗口超过部署方界限时建议收紧下一窗口。

use naway_plugin::pressure_policy::{Action, Descriptor, Sample};

pub const PRESSURE: Descriptor = Descriptor {
    id: "naway.pressure",
    api: 1,
    entry: "evaluate",
    implementation: include_bytes!("pressure_policy.rs"),
    decide,
};

/// 业务作用: 用已封存样本决定下一窗口是否暂停新增工作。
///
/// 参数说明:
/// - `sample`：同一路由的聚合请求数与批准触发界限。
///
/// 返回: 超过界限时提议暂停新增请求，否则沿用宿主原有准入状态。
fn decide(sample: Sample) -> Action {
    if sample.observed > sample.threshold {
        Action::PauseNew
    } else {
        Action::Preserve
    }
}
