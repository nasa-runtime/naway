//! 可装配范围和管理视图共用 SDK 阶段目录。编译开关只证明有相应代码，具体合同仍须逐项审批。
use anyhow::{ensure, Context, Result};
use naway_plugin::stages::{find, Scope, Stage, Support, STAGES};
use serde_json::{json, Value};

fn availability(stage: &Stage) -> &'static str {
    let lua = cfg!(feature = "lua-scripts");
    let processor = cfg!(feature = "plugin-processor");
    let compiled = match stage.support {
        Support::Planned => return "planned",
        Support::IncludedIn(_) => return "included",
        Support::Processor => processor,
        Support::LuaOrHeaderProcessor => lua || processor,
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

pub(super) fn require_route(name: &str) -> Result<()> {
    let stage = find(name).with_context(|| format!("unsupported phase {name}"))?;
    let state = availability(stage);
    ensure!(
        state == "compiled",
        "phase {} {name} cannot be bound ({state})",
        stage.id
    );
    ensure!(
        stage.scope == Scope::Route,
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
