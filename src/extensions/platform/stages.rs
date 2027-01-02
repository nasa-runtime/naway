//! 可装配范围和管理视图共用 SDK 阶段目录。编译开关只证明有相应代码，具体合同仍须逐项审批。
use anyhow::{ensure, Context, Result};
use naway_plugin::stages::{find, Scope, Stage, Support, STAGES};
use serde_json::{json, Value};

/// 业务作用: 向管理端区分节点已编译能力、预留阶段与由父阶段执行的动作。
///
/// 参数说明:
/// - `stage`：SDK 中的稳定阶段和执行器要求。
///
/// 返回: 返回节点可装配范围的标记，具体路由和授权仍需候选校验。
fn availability(stage: &Stage) -> &'static str {
    let lua = cfg!(feature = "lua-scripts");
    let processor = cfg!(feature = "plugin-processor");
    let wasm = cfg!(all(unix, feature = "wasm-plugins"));
    let compiled = match stage.support {
        Support::Planned => return "planned",
        Support::IncludedIn(_) => return "included",
        Support::Builtin if stage.name == "session_revalidate" => lua && processor,
        Support::Builtin if stage.name == "tunnel_stream_admit" => {
            processor && cfg!(feature = "http3")
        }
        Support::Builtin if stage.name == "fanout_admit" => {
            processor && lua && cfg!(feature = "grpc-edge")
        }
        Support::Builtin if stage.name == "protocol_operation_admit" => {
            processor && cfg!(feature = "mqtt-governance")
        }
        Support::Processor | Support::Builtin => processor,
        Support::LuaOrHeaderProcessor => lua || processor || wasm,
        Support::LuaOrWasm => lua || wasm,
        Support::LuaWithProcessor => lua && processor,
        Support::LuaWithEdge => lua && cfg!(feature = "grpc-edge"),
        Support::Lua => lua,
    };
    if compiled {
        "compiled"
    } else {
        "not_compiled"
    }
}

/// 业务作用: 拒绝未编译的阶段，操作阶段仅允许关联宿主已支持的路由资源。
///
/// 参数说明:
/// - `name`：配置声明的稳定阶段名。
///
/// 返回: 可用的路由阶段或具备路由装配入口的操作阶段通过，具体资源仍需独立核验。
pub(super) fn require_route(name: &str) -> Result<()> {
    let stage = find(name).with_context(|| format!("unsupported phase {name}"))?;
    let state = availability(stage);
    ensure!(
        state == "compiled",
        "phase {} {name} cannot be bound ({state})",
        stage.id
    );
    ensure!(
        stage.scope == Scope::Route
            || matches!(
                name,
                "authorize_subrequest"
                    | "usage_settle"
                    | "session_revalidate"
                    | "dependency_admit"
                    | "body_work_admit"
                    | "tunnel_stream_admit"
                    | "fanout_admit"
                    | "delivery_grant"
                    | "pressure_policy"
            ),
        "phase {name} cannot be bound on routes"
    );
    Ok(())
}

pub(super) fn describe() -> Vec<Value> {
    STAGES
        .iter()
        .map(|stage| {
            let mut record = json!(stage);
            record["availability"] = json!(availability(stage));
            record
        })
        .collect()
}
