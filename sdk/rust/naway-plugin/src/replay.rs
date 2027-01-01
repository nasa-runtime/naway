//! 本地业务样本在独立进程执行，只接受工程内的显式输入。

use anyhow::{ensure, Context, Result};
use naway_plugin::headers::{Action, Contract, Reply, View};
use naway_plugin::lua::{read_frame, write_frame, Outcome, Program, FRAME_LIMIT, PREPARE_LIMIT};
use naway_plugin::{document, empty_object, identifier, schema, Hook, Package};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Duration;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Sample {
    id: String,
    entry: Option<String>,
    input: View,
    expected: Action,
    #[serde(default = "empty_object")]
    config: Value,
}

/// 业务作用：选择可在本机独立试跑的 Lua 入口，其他运行方式不允许被当作 Lua 执行。
///
/// 参数说明:
/// - `package`：已固定清单和源码的项目。
/// - `selected`：多入口时必须指定的名称。
/// - `config`：模拟安装方提供的完整或部分参数。
///
/// 返回：已校验的程序和可见配置，未声明读取权的入口仅获得空对象。
fn program<'a>(
    package: &'a Package,
    selected: Option<&str>,
    config: &Value,
) -> Result<(Program, Value, &'a Hook)> {
    let entry = match selected {
        Some(name) => package
            .manifest
            .hooks
            .iter()
            .find(|hook| hook.entry == name)
            .context("unknown Lua entry")?,
        None if package.manifest.hooks.len() == 1 => &package.manifest.hooks[0],
        None => anyhow::bail!("select one Lua entry for a multi-entry package"),
    };
    let mut effective = package.manifest.config_defaults.clone();
    schema::validate(&package.schema, config, true)?;
    schema::merge(&mut effective, config);
    schema::validate(&package.schema, &effective, false)?;
    let view = match &entry.reads.config {
        Some(projection) => projection.project(&effective)?,
        None => empty_object(),
    };
    let templates = if entry.requires.iter().any(|cap| cap == "log.emit") {
        package.manifest.diagnostics.keys().cloned().collect()
    } else {
        Vec::new()
    };
    let contract = Contract::compile(&package.manifest, entry, &templates)?;
    Ok((
        Program {
            source: std::str::from_utf8(package.lua_source(&entry.entry)?)?.to_owned(),
            contract,
            max_memory_bytes: 2 * 1024 * 1024,
            max_instructions: 100_000,
            timeout_ms: 100,
            startup_input: None,
        },
        view,
        entry,
    ))
}

/// 业务作用：按开发时相同的字段投影解释包默认值与输出范围，不执行脚本。
///
/// 参数说明:
/// - `directory`：本地业务项目根。
///
/// 返回：包含入口、默认参数与声明读写范围的描述；缺少必要配置时拒绝试跑。
pub(super) fn explain(directory: &Path, selected: Option<&str>) -> Result<Value> {
    let package = super::load(directory, "local")?;
    let (program, visible, entry) = program(&package, selected, &empty_object())?;
    Ok(json!({
        "plugin":package.manifest.plugin(),
        "entry":entry.entry,
        "phase":entry.phase,
        "source":"config_defaults",
        "config":visible,
        "contract":program.contract,
        "overridable_paths":package.manifest.overridable_paths,
    }))
}

/// 业务作用：在专属子进程中执行一个样本，限定准备与回调时间，退出前必须收回进程。
///
/// 参数说明:
/// - `program`：已校验的脚本和入口约束。
/// - `view`：只含模拟输入的调用快照。
///
/// 返回：通过宿主二次核验的业务结果；异常退出、超时和非法动作不返回成功。
fn invoke(program: Program, view: View) -> Result<Reply> {
    program.contract.validate_input(&view)?;
    let mut child = Command::new(std::env::current_exe()?)
        .arg("--lua-worker")
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let mut input = child.stdin.take().context("worker input unavailable")?;
    let mut output = child.stdout.take().context("worker output unavailable")?;
    let (tx, rx) = std::sync::mpsc::sync_channel(1);
    let task = std::thread::spawn(move || {
        let result = (|| -> Result<Reply> {
            write_frame(&mut input, &program, PREPARE_LIMIT)?;
            ensure!(
                read_frame::<bool>(&mut output, 16)?,
                "script preparation failed"
            );
            write_frame(&mut input, &view, FRAME_LIMIT)?;
            drop(input);
            let outcome: Outcome = read_frame(&mut output, FRAME_LIMIT)?;
            ensure!(outcome.failure.is_none(), "script execution failed");
            let reply = outcome.reply.context("missing reply")?;
            program.contract.validate_action(&reply.action)?;
            Ok(reply)
        })();
        let _ = tx.send(result);
    });
    let result = rx.recv_timeout(Duration::from_secs(3));
    // 故障、卡顿和结果返回后均终止本次进程，不能让样本持有者遗留后台脚本。
    let _ = child.kill();
    child.wait()?;
    task.join()
        .map_err(|_| anyhow::anyhow!("worker channel failed"))?;
    result.context("worker unavailable or timed out")?
}

/// 业务作用：固定同一份样本输入与安装参数，对两个独立项目执行相同入口检查。
///
/// 参数说明:
/// - `package`：本次选择的项目版本。
/// - `sample`：基线工程固定的调用视图和模拟安装配置。
///
/// 返回：通过输入和动作校验的单次结果。
fn evaluate(package: &Package, sample: &Sample) -> Result<Reply> {
    ensure!(
        sample.input.config == empty_object(),
        "put simulated config on sample, not input"
    );
    let (program, visible, _) = program(package, sample.entry.as_deref(), &sample.config)?;
    let mut view = sample.input.clone();
    view.config = visible;
    invoke(program, view)
}

/// 业务作用：逐项复用基线输入执行、核对或比较真实入口，避免只比较两个项目各自的预期文本。
///
/// 参数说明:
/// - `directory`：提供基线版本及样本的独立目录。
/// - `selected`：只执行指定样本时的稳定标识。
/// - `candidate`：待比较的另一项目路径。
///
/// 返回：执行记录与变更样本；样本缺失、重名、回调失败或 test 预期不一致时以错误退出。
pub(super) fn samples(
    directory: &Path,
    selected: Option<&str>,
    candidate: Option<&Path>,
) -> Result<Value> {
    let bytes = super::read(&directory.join("samples.json"), 256 * 1024)?;
    let raw = document(&bytes)?;
    ensure!(
        serde_json::from_slice::<Value>(&bytes)? == raw,
        "samples must be JSON"
    );
    let cases: Vec<Sample> = serde_json::from_value(raw)?;
    ensure!((1..=128).contains(&cases.len()), "invalid sample count");
    let baseline = super::load(directory, "local")?;
    let candidate_package = candidate
        .map(|path| super::load(path, "local"))
        .transpose()?;
    let mut ids = BTreeSet::new();
    let mut details = Vec::new();
    let mut changed = Vec::new();
    for sample in &cases {
        identifier(&sample.id)?;
        ensure!(ids.insert(&sample.id), "duplicate sample id");
        if selected.is_some_and(|id| id != sample.id) {
            continue;
        }
        let current =
            evaluate(&baseline, sample).with_context(|| format!("sample {}", sample.id))?;
        let mut row = json!({"id":sample.id,"result":current});
        if let Some(entry) = &sample.entry {
            row["entry"] = json!(entry);
        }
        if let Some(next_version) = &candidate_package {
            let next = evaluate(next_version, sample)
                .with_context(|| format!("candidate sample {}", sample.id))?;
            if next.action != current.action {
                changed.push(&sample.id);
            }
            row["candidate"] = json!(next);
        } else if selected.is_none() {
            ensure!(
                sample.expected == current.action,
                "sample {} differs from expected action",
                sample.id
            );
        }
        details.push(row);
    }
    ensure!(!details.is_empty(), "unknown sample");
    Ok(json!({"samples":details,"changed":changed}))
}
