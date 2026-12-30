//! 路由插件的签名安装、逐入口授权与不可变执行计划。

mod compile;
mod execute;
pub mod model;
#[cfg(feature = "lua-scripts")]
mod worker;

use super::condition::ResponseCondition;
use anyhow::{ensure, Result};
pub(crate) use compile::compile;
pub(crate) use execute::Call;
use model::{Binding, Grant};
use naway_plugin::headers::Contract;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

const MAX_REFERENCES: usize = 16;
const MAX_HEADER_BYTES: usize = 64 * 1024;

/// 管理目录只持有脱敏展示材料、计数和运行关系，原包与服务凭据不进入响应。
#[derive(Default)]
pub(crate) struct Catalog {
    artifacts: Vec<Value>,
    installations: Vec<Value>,
    grants: Vec<Value>,
    bindings: Vec<Value>,
    routes: Vec<RouteRecord>,
}

struct RouteRecord {
    proxy: String,
    route: String,
    workspace: String,
    plan: Arc<Plan>,
}

/// 已验证且按数据依赖顺序排列的入口。未启用引用只保留来源关系。
pub(crate) struct Plan {
    pub(crate) digest: String,
    references: Vec<Value>,
    steps: Vec<Step>,
    required: BTreeSet<String>,
}

struct Step {
    binding: Arc<Bound>,
    inputs: BTreeMap<String, (usize, String)>,
    metrics: Stats,
}

#[derive(Default)]
struct Stats {
    calls: AtomicU64,
    continued: AtomicU64,
    errors: AtomicU64,
    skipped: AtomicU64,
    denied: AtomicU64,
    logs: AtomicU64,
    dropped_logs: AtomicU64,
    last_log: AtomicU64,
}

struct Bound {
    binding: Binding,
    grant: Arc<Grant>,
    capacity: Arc<tokio::sync::Semaphore>,
    plugin: String,
    artifact: String,
    methods: BTreeSet<String>,
    when: Option<ResponseCondition>,
    config: Value,
    contract: Contract,
    input_contracts: BTreeMap<String, String>,
    output_contracts: BTreeMap<String, String>,
    warn_on_err: bool,
    revoked: bool,
    identity: String,
    #[cfg(feature = "lua-scripts")]
    worker: std::sync::OnceLock<worker::Pool>,
}

impl std::fmt::Debug for Plan {
    /// 业务作用：路由配置诊断只输出计划身份，避免泄露参数、源码和进程信息。
    ///
    /// 参数说明:
    /// - `out`：诊断输出目标。
    ///
    /// 返回：只含脱敏身份的格式化结果。
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.debug_struct("Plan")
            .field("digest", &self.digest)
            .finish()
    }
}

impl Plan {
    /// 业务作用：区分保留关闭引用的声明与真实参与流量的执行链。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：存在明确启用的入口时为真，包含需拒绝的撤权入口。
    pub(crate) fn enabled(&self) -> bool {
        !self.steps.is_empty()
    }
}

impl Catalog {
    /// 业务作用：按实际工作区和路由展示同代计划、调用统计与未执行的声明，禁止返回参数原文。
    ///
    /// 参数说明:
    /// - `generation`：调用方持有的同代网关版本。
    ///
    /// 返回：本机已发布事实与执行计数，不推断其他节点状态。
    pub(crate) fn describe(&self, generation: u64) -> Value {
        let routes = self
            .routes
            .iter()
            .map(|route| {
                let steps = route
                    .plan
                    .steps
                    .iter()
                    .map(|step| {
                        let counts = &step.metrics;
                        let entry = &step.binding;
                        json!({
                            "binding":entry.binding.id,
                            "installation":entry.binding.installation,
                            "entry":entry.binding.entry,
                            "phase":entry.binding.phase,
                            "plugin":entry.plugin,
                            "artifact":entry.artifact,
                            "methods":entry.methods,
                            "revoked":entry.revoked,
                            "required":route.plan.required.contains(&entry.binding.id),
                            "calls":counts.calls.load(Ordering::Relaxed),
                            "continued":counts.continued.load(Ordering::Relaxed),
                            "errors":counts.errors.load(Ordering::Relaxed),
                            "skipped":counts.skipped.load(Ordering::Relaxed),
                            "denied":counts.denied.load(Ordering::Relaxed),
                            "logs":counts.logs.load(Ordering::Relaxed),
                            "dropped_logs":counts.dropped_logs.load(Ordering::Relaxed),
                        })
                    })
                    .collect::<Vec<_>>();
                json!({
                    "workspace":route.workspace,
                    "proxy":route.proxy,
                    "route":route.route,
                    "plan_digest":route.plan.digest,
                    "references":route.plan.references,
                    "steps":steps
                })
            })
            .collect::<Vec<_>>();
        json!({
            "generation":generation,
            "scope":"local",
            "capabilities":{"lua":cfg!(feature="lua-scripts")},
            "artifacts":self.artifacts,
            "installations":self.installations,
            "grants":self.grants,
            "bindings":self.bindings,
            "routes":routes,
        })
    }
}

/// 业务作用：在配置解码丢失缺省信息前排除旧分派入口，包括显式空数组和空值。
///
/// 参数说明:
/// - `tree`：已合并本地模块且尚未转成强类型的网关主文档。
///
/// 返回：统一合同不混用旧插件键且低版本不能携带新声明时成功。
pub(crate) fn validate_tree(tree: &Value) -> Result<()> {
    let unified = tree.get("schema_version").and_then(Value::as_u64) == Some(5);
    ensure!(
        unified || tree.get("extensions").is_none(),
        "extensions require explicit schema_version: 5"
    );
    let proxies = tree
        .get("proxies")
        .and_then(Value::as_array)
        .into_iter()
        .flatten();
    let routes = std::iter::once(tree).chain(proxies).flat_map(|value| {
        value
            .get("routes")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
    });
    for route in routes {
        if !unified {
            ensure!(
                route.get("plugins").is_none(),
                "route plugins require explicit schema_version: 5"
            );
            continue;
        }
        // 旧键即使为空也表示操作了另一套执行语义，不能被解码为默认空链。
        for key in [
            "external_plugins",
            "script_plugins",
            "wasm_plugins",
            "ext_proc",
        ] {
            ensure!(
                route.get(key).is_none(),
                "schema_version: 5 does not accept {key}"
            );
        }
        if let Some(ws) = route.get("ws_frame") {
            ensure!(
                ws.get("client_plugins").is_none() && ws.get("server_plugins").is_none(),
                "legacy WebSocket plugin chains are unavailable"
            );
        }
    }
    Ok(())
}
