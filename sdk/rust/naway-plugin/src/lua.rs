//! 在独立工作进程内创建没有外部 I/O 能力的 Lua 环境，每次调用使用全新的状态。

use crate::headers::{decode_body, Action, ConfigFieldError, Contract, Event, Reply, View};
use anyhow::{bail, ensure, Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use mlua::{
    chunk::ChunkMode, Function, HookTriggers, Lua, LuaOptions, StdLib, Table, Value, VmState,
};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::Value as Json;
use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::rc::Rc;
use std::time::{Duration, Instant};

/// 业务作用：把校验入口的诊断解析为固定字段，阻止用额外属性回显业务原值或自由文本。
///
/// 参数说明：
/// - `value`：Lua 返回的字段错误列表。
///
/// 返回：至多十六项按路径排序的原因。稀疏列表、形状错误或额外属性会丢弃整组动作。
fn parse_config_field_errors(value: Value) -> Result<Vec<ConfigFieldError>> {
    let items = value.as_table().context("field_errors must be an array")?;
    let count = items.raw_len();
    ensure!(
        (1..=16).contains(&count),
        "invalid config field error count"
    );
    let mut field_errors = Vec::with_capacity(count);
    for entry in items.clone().pairs::<Value, Table>() {
        let (index, fields) = entry?;
        ensure!(
            matches!(index, Value::Integer(index) if (1..=count as i64).contains(&index)),
            "invalid config field error index"
        );
        for field in fields.clone().pairs::<Value, Value>() {
            let (key, _) = field?;
            ensure!(
                matches!(&key, Value::String(key) if matches!(key.as_bytes().as_ref(), b"path" | b"code")),
                "unexpected config field error property"
            );
        }
        let path: Value = fields.raw_get("path")?;
        let code: Value = fields.raw_get("code")?;
        field_errors.push(ConfigFieldError {
            path: path
                .as_string()
                .context("invalid config field path")?
                .to_str()?
                .to_owned(),
            code: code
                .as_string()
                .context("invalid config field reason")?
                .to_str()?
                .to_owned(),
        });
    }
    ensure!(
        field_errors.len() == count,
        "incomplete config field errors"
    );
    field_errors.sort_unstable_by(|left, right| left.path.cmp(&right.path));
    Ok(field_errors)
}

/// 工作进程准备帧的硬上限，包含源码转义和单入口能力表。
pub const PREPARE_LIMIT: usize = 2 * 1024 * 1024;
pub const FRAME_LIMIT: usize = 256 * 1024;

/// 将调用方选定的过滤级别与业务字段隔开，不能通过构造业务参数扩大模板授权。
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScopedInvocation {
    pub view: View,
    pub levels: Vec<String>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Input {
    Scoped(ScopedInvocation),
    Direct(View),
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Program {
    pub source: String,
    pub contract: Contract,
    pub max_memory_bytes: usize,
    pub max_instructions: u32,
    pub timeout_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub startup_input: Option<View>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Outcome {
    pub reply: Option<Reply>,
    pub failure: Option<String>,
}

/// 业务作用：读取一个完整的有界工作进程消息，长度与正文不同步时立即结束当前通道。
///
/// 参数说明:
/// - `reader`：单个受控进程的专属输入。
/// - `max`：此类消息最大编码字节数。
///
/// 返回：解码后的单个消息；部分消息、非法长度或无效结构均报错。
pub fn read_frame<T: DeserializeOwned>(reader: &mut impl Read, max: usize) -> Result<T> {
    let mut header = [0; 4];
    reader.read_exact(&mut header)?;
    let len = u32::from_be_bytes(header) as usize;
    ensure!((1..=max).contains(&len), "invalid worker frame length");
    let mut bytes = vec![0; len];
    reader.read_exact(&mut bytes)?;
    Ok(serde_json::from_slice(&bytes)?)
}

/// 业务作用：将一次准备或执行结果封成单帧，避免无边界的 stdout 文本影响下一次调用。
///
/// 参数说明:
/// - `writer`：工作进程的专属输出通道。
/// - `value`：待发送的结构化消息。
/// - `max`：当前消息的编码上限。
///
/// 返回：完整帧写入且已刷新时成功，超限时不写入任何字节。
pub fn write_frame(writer: &mut impl Write, value: &impl Serialize, max: usize) -> Result<()> {
    let bytes = serde_json::to_vec(value)?;
    ensure!(bytes.len() <= max, "worker frame exceeds budget");
    writer.write_all(&u32::try_from(bytes.len())?.to_be_bytes())?;
    writer.write_all(&bytes)?;
    writer.flush()?;
    Ok(())
}

impl Program {
    /// 业务作用：在执行任何脚本工厂之前装配内存、指令与时间预算，拒绝外部 I/O 和动态装载能力。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：全新的解释器及唯一回调；工厂错误、超限或返回非函数均失败。
    fn prepare(&self) -> Result<(Lua, Function)> {
        ensure!(
            (1..=256 * 1024).contains(&self.source.len())
                && (256 * 1024..=16 * 1024 * 1024).contains(&self.max_memory_bytes)
                && (100..=10_000_000).contains(&self.max_instructions)
                && (1..=5000).contains(&self.timeout_ms),
            "invalid program budget"
        );
        let start = Instant::now();
        let timeout = Duration::from_millis(self.timeout_ms);
        let lua = Lua::new_with(StdLib::MATH, LuaOptions::default())?;
        lua.set_memory_limit(self.max_memory_bytes)?;
        let remaining = Cell::new(self.max_instructions / 100);
        // 不提供 pcall、调试库或协程，脚本无法截获预算中断再继续执行。
        lua.set_hook(
            HookTriggers::new().every_nth_instruction(100),
            move |_, _| {
                if remaining.get() == 0 || start.elapsed() >= timeout {
                    return Err(mlua::Error::runtime("execution budget exceeded"));
                }
                remaining.set(remaining.get() - 1);
                Ok(VmState::Continue)
            },
        )?;
        let env = lua.create_table()?;
        let globals = lua.globals();
        for name in [
            "assert", "error", "ipairs", "pairs", "next", "select", "tonumber", "type",
        ] {
            env.raw_set(name, globals.raw_get::<Value>(name)?)?;
        }
        let math = lua.create_table()?;
        let original: Table = globals.raw_get("math")?;
        for name in [
            "abs",
            "ceil",
            "floor",
            "min",
            "max",
            "sqrt",
            "fmod",
            "tointeger",
        ] {
            math.raw_set(name, original.raw_get::<Value>(name)?)?;
        }
        env.raw_set("math", math)?;
        let function = lua
            .load(&self.source)
            .set_mode(ChunkMode::Text)
            .set_name("plugin")
            .set_environment(env)
            .eval::<Function>()
            .context("Lua factory rejected")?;
        ensure!(start.elapsed() < timeout, "factory timeout");
        Ok((lua, function))
    }

    /// 业务作用：在工作进程中按合同构造入口视图并检查完整返回值，不复用上次回调的可变状态。
    ///
    /// 参数说明:
    /// - `view`：单次调用有权读取的状态、字段、参数和输入。
    ///
    /// 返回：整组有效变更及独立诊断；运行错误、超限或动作非法不产生任何业务变更。
    pub fn invoke(&self, view: &View) -> Result<Reply> {
        self.invoke_scoped(view, None)
    }

    /// 业务作用：将监听日志的过滤提示收窄到本入口获准的模板，禁用日志时仍提供可查询的接口。
    ///
    /// 参数说明:
    /// - `view`：隔离的本次业务输入。
    /// - `levels`：宿主为当前调用启用的输出级别，独立调用只依据本地模板。
    ///
    /// 返回：通过合同校验的业务结果和单独限量的诊断，调用失败时不提交任何动作。
    fn invoke_scoped(&self, view: &View, levels: Option<&[String]>) -> Result<Reply> {
        self.contract.validate_input(view)?;
        let (lua, function) = self.prepare()?;
        let ctx = lua.create_table()?;
        ctx.raw_set("status", view.status)?;
        if !view.candidates.is_empty() {
            ctx.raw_set(
                "candidates",
                json_value(&lua, &serde_json::to_value(&view.candidates)?, 0)?,
            )?;
        }
        if let Some(attempt) = view.attempt {
            ctx.raw_set("attempt", attempt)?;
        }
        if let Some(event) = &view.event {
            ctx.raw_set("event", json_value(&lua, event, 0)?)?;
        }
        if let Some(udp) = &view.udp {
            ctx.raw_set("udp", json_value(&lua, &serde_json::to_value(udp)?, 0)?)?;
        }
        if let Some(edge) = &view.edge {
            ctx.raw_set("edge", json_value(&lua, &serde_json::to_value(edge)?, 0)?)?;
        }
        if let Some(sse) = &view.sse {
            ctx.raw_set("sse", json_value(&lua, &serde_json::to_value(sse)?, 0)?)?;
        }
        if let Some(ws) = &view.ws {
            ctx.raw_set("ws", json_value(&lua, &serde_json::to_value(ws)?, 0)?)?;
        }
        if let Some(rpc) = &view.rpc {
            ctx.raw_set("rpc", json_value(&lua, &serde_json::to_value(rpc)?, 0)?)?;
        }
        if let Some(terminal) = &view.terminal {
            ctx.raw_set(
                "terminal",
                json_value(&lua, &serde_json::to_value(terminal)?, 0)?,
            )?;
        }
        if let Some(error) = view.error {
            ctx.raw_set("error", json_value(&lua, &serde_json::to_value(error)?, 0)?)?;
        }
        if let Some(result) = view.result {
            ctx.raw_set(
                "result",
                json_value(&lua, &serde_json::to_value(result)?, 0)?,
            )?;
        }
        if let Some(lifecycle) = view.lifecycle {
            ctx.raw_set(
                "lifecycle",
                json_value(&lua, &serde_json::to_value(lifecycle)?, 0)?,
            )?;
        }
        if let Some(frame) = view.frame {
            ctx.raw_set("frame", json_value(&lua, &serde_json::to_value(frame)?, 0)?)?;
        }
        if let Some(body) = &view.body_base64 {
            ctx.raw_set("body", lua.create_string(decode_body(body)?)?)?;
        }
        ctx.raw_set("config", json_value(&lua, &view.config, 0)?)?;
        if let Some(data) = &view.principal {
            // 每次读取均构造新的 Lua 表。即使本地修改，也不能改变下一次读取或其它绑定的视图。
            let projected = data.clone();
            ctx.raw_set(
                "principal",
                lua.create_function(move |lua, (): ()| {
                    json_value(lua, &projected, 0).map_err(mlua::Error::external)
                })?,
            )?;
        }
        if !view.target.is_empty() {
            ctx.raw_set(
                "target",
                lua.create_table_from(
                    view.target
                        .iter()
                        .map(|(key, value)| (key.as_str(), value.as_str())),
                )?,
            )?;
        }
        ctx.raw_set(
            "inputs",
            lua.create_table_from(
                view.inputs
                    .iter()
                    .map(|(key, value)| (key.as_str(), value.as_str())),
            )?,
        )?;
        ctx.raw_set("null", Value::NULL)?;
        let single = lua.create_table()?;
        let groups = lua.create_table()?;
        for (name, values) in &view.headers {
            if let [value] = values.as_slice() {
                single.raw_set(name.as_str(), value.as_str())?;
            }
            groups.raw_set(
                name.as_str(),
                lua.create_sequence_from(values.iter().map(String::as_str))?,
            )?;
        }
        ctx.raw_set("headers", single)?;
        ctx.raw_set("values", groups)?;
        if !self.contract.read_trailers.is_empty() {
            // 多值尾部不选择首项，避免把歧义声明当作唯一值。
            let single = lua.create_table()?;
            let groups = lua.create_table()?;
            for (name, values) in &view.trailers_base64 {
                let group = lua.create_table()?;
                for (index, encoded) in values.iter().enumerate() {
                    let bytes = lua.create_string(decode_body(encoded)?)?;
                    if values.len() == 1 {
                        single.raw_set(name.as_str(), bytes.clone())?;
                    }
                    group.raw_set(index + 1, bytes)?;
                }
                groups.raw_set(name.as_str(), group)?;
            }
            ctx.raw_set("trailers", single)?;
            ctx.raw_set("trailer_values", groups)?;
        }
        let events = Rc::new(RefCell::new(Vec::new()));
        let dropped = Rc::new(Cell::new(0_u32));
        {
            let templates = Rc::new(self.contract.diagnostics.clone());
            let log = lua.create_table()?;
            // 提示只用于节省插件准备参数的开销。显式提交的诊断仍由宿主做最后过滤和计数。
            let enabled = templates
                .values()
                .filter(|item| levels.is_none_or(|levels| levels.contains(&item.level)))
                .map(|item| item.level.clone())
                .collect::<std::collections::BTreeSet<_>>();
            log.raw_set(
                "enabled",
                lua.create_function(move |_, level: String| Ok(enabled.contains(&level)))?,
            )?;
            for level in ["trace", "debug", "info", "warn", "error"] {
                let templates = templates.clone();
                let output = events.clone();
                let rejected = dropped.clone();
                log.raw_set(
                    level,
                    lua.create_function(move |_, args: mlua::MultiValue| {
                        // 无效模板、参数或日志超额只影响诊断。业务函数仍可正常提交合法结果。
                        if output.borrow().len() < 8 {
                            if let Ok(event) = diagnostic(level, &args, &templates) {
                                output.borrow_mut().push(event);
                                return Ok(true);
                            }
                        }
                        rejected.set(rejected.get().saturating_add(1));
                        Ok(false)
                    })?,
                )?;
            }
            ctx.raw_set("log", log)?;
        }
        let returns: mlua::MultiValue = function.call(ctx).context("Lua callback failed")?;
        ensure!(returns.len() <= 1, "expected one result");
        let mut action = Action::default();
        match returns.front() {
            None | Some(Value::Nil) => {}
            Some(Value::Table(table)) => {
                for pair in table.clone().pairs::<Value, Value>() {
                    let (key, value) = pair?;
                    let key = key.as_string().context("result key must be a string")?;
                    match key.to_str()?.as_ref() {
                        "set_headers" => {
                            action.set_headers = string_map(value, 32)?;
                        }
                        "set_trailers" => {
                            action.set_trailers = string_map(value, 32)?;
                        }
                        "outputs" => {
                            action.outputs = string_map(value, 16)?;
                        }
                        "choice" => {
                            action.choice = Some(
                                value
                                    .as_string()
                                    .context("choice must be a string")?
                                    .to_str()?
                                    .to_string(),
                            );
                        }
                        "reject" => {
                            action.reject =
                                value.as_boolean().context("reject must be a boolean")?;
                            ensure!(self.contract.reject, "reject field outside grant");
                        }
                        "field_errors" => {
                            action.field_errors = parse_config_field_errors(value)?;
                        }
                        "retry" => {
                            use crate::headers::RetryVote;
                            action.retry = Some(match value {
                                Value::String(ref s) if s.as_bytes().as_ref() == b"stop" => {
                                    RetryVote::Stop
                                }
                                Value::String(ref s) if s.as_bytes().as_ref() == b"continue" => {
                                    RetryVote::Continue
                                }
                                Value::Integer(n) => RetryVote::Delay(u32::try_from(n)?),
                                _ => bail!("invalid retry vote"),
                            });
                        }
                        "stop_retry" => {
                            action.stop_retry =
                                value.as_boolean().context("stop_retry must be a boolean")?;
                            ensure!(self.contract.stop_retry, "stop retry field outside grant");
                        }
                        "selected_upstream" => {
                            action.selected_upstream = Some(
                                value
                                    .as_string()
                                    .context("expected candidate handle")?
                                    .to_str()?
                                    .to_string(),
                            );
                        }
                        "local_response" => {
                            let fields =
                                value.as_table().context("local_response must be a table")?;
                            for pair in fields.clone().pairs::<String, Value>() {
                                let (name, _) = pair?;
                                ensure!(
                                    matches!(name.as_str(), "status" | "content_type" | "body"),
                                    "unsupported local response field"
                                );
                            }
                            let status: Value = fields.raw_get("status")?;
                            let body: Value = fields.raw_get("body")?;
                            let content_type: Value = fields.raw_get("content_type")?;
                            action.local_response = Some(crate::headers::LocalResponse {
                                status: u16::try_from(
                                    status.as_integer().context("expected local HTTP status")?,
                                )?,
                                content_type: content_type
                                    .as_string()
                                    .context("expected local media type")?
                                    .to_str()?
                                    .to_string(),
                                body: body
                                    .as_string()
                                    .context("expected local text")?
                                    .to_str()?
                                    .to_string(),
                            });
                        }
                        "skip_cache" => {
                            ensure!(self.contract.skip_cache, "cache skip outside grant");
                            action.skip_cache =
                                value.as_boolean().context("skip_cache must be a boolean")?;
                        }
                        "cache_partition" => {
                            let name = value
                                .as_string()
                                .context("cache_partition must be a string")?;
                            action.cache_partition = Some(name.to_str()?.to_string());
                        }
                        "cache_ttl_ms" => {
                            let ms = value
                                .as_integer()
                                .context("cache_ttl_ms must be an integer")?;
                            action.cache_ttl_ms = Some(u64::try_from(ms)?);
                        }
                        "error_code" => {
                            let code = value.as_string().context("error_code must be a string")?;
                            action.error_code = Some(code.to_str()?.to_string());
                        }
                        "body" => {
                            let body = value.as_string().context("body must be a byte string")?;
                            ensure!(
                                body.as_bytes().len() <= 96 * 1024,
                                "body exceeds frame budget"
                            );
                            action.body_base64 = Some(STANDARD.encode(body.as_bytes()));
                        }
                        _ => bail!("unsupported result field"),
                    }
                }
            }
            _ => bail!("invalid Lua result"),
        }
        self.contract.validate_action(&action)?;
        if let Some(handle) = &action.selected_upstream {
            // 与不可变输入核对，插件对 Lua 表的改动不能扩展宿主的候选集合。
            ensure!(
                view.candidates.iter().any(|node| &node.handle == handle),
                "unknown candidate handle"
            );
        }
        let mut reply = Reply {
            action,
            events: events.take(),
            dropped_events: dropped.get(),
        };
        // 诊断容量单独计量，不允许诊断过大使合法业务返回失效。
        if serde_json::to_vec(&reply.events)?.len() > 8192 {
            reply.dropped_events = reply
                .dropped_events
                .saturating_add(reply.events.len() as u32);
            reply.events.clear();
        }
        Ok(reply)
    }
}

/// 业务作用：将已检查的参数树转换为隔离表，整数保持精度，显式空值保留独立表示。
///
/// 参数说明:
/// - `lua`：当前调用独占的解释器。
/// - `value`：入口获准的参数节点。
/// - `depth`：当前层级，用于限制递归开销。
///
/// 返回：独立 Lua 值；未获准的数据类型或过深输入直接拒绝。
fn json_value(lua: &Lua, value: &Json, depth: usize) -> Result<Value> {
    ensure!(depth <= 8, "configuration too deep");
    Ok(match value {
        Json::Null => Value::NULL,
        Json::Bool(flag) => Value::Boolean(*flag),
        Json::Number(n) => Value::Integer(n.as_i64().context("integer expected")?),
        Json::String(text) => Value::String(lua.create_string(text)?),
        Json::Array(items) => {
            let list = lua.create_table()?;
            for (index, item) in items.iter().enumerate() {
                list.raw_set(index + 1, json_value(lua, item, depth + 1)?)?;
            }
            Value::Table(list)
        }
        Json::Object(fields) => {
            let table = lua.create_table()?;
            for (key, item) in fields {
                table.raw_set(key.as_str(), json_value(lua, item, depth + 1)?)?;
            }
            Value::Table(table)
        }
    })
}

/// 业务作用：只接受有界字符串映射，避免将 Lua 数字和布尔值隐式转成线上头值。
///
/// 参数说明:
/// - `value`：入口返回的完整头部或输出表。
/// - `max`：该类结果允许的最大条目数。
///
/// 返回：严格 UTF-8 文本集合；任何非文本键值或超限都拒绝整个结果。
fn string_map(value: Value, max: usize) -> Result<BTreeMap<String, String>> {
    let table = value.as_table().context("expected a table")?;
    let mut fields = BTreeMap::new();
    for pair in table.clone().pairs::<Value, Value>() {
        let (key, value) = pair?;
        let key = key.as_string().context("expected string key")?;
        let value = value.as_string().context("expected string value")?;
        ensure!(
            fields.len() < max && key.as_bytes().len() <= 128 && value.as_bytes().len() <= 8192,
            "field budget exceeded"
        );
        fields.insert(key.to_str()?.to_string(), value.to_str()?.to_string());
    }
    Ok(fields)
}

/// 业务作用：把插件主动日志约束为登记过的有限模板，不把任意文本当成宿主日志。
///
/// 参数说明:
/// - `level`：实际调用的日志级别。
/// - `args`：模板名和可选字段表。
/// - `templates`：当前调用可用的模板集合。
///
/// 返回：级别和全部字段匹配时生成一个事件，否则只丢弃该事件。
fn diagnostic(
    level: &str,
    args: &mlua::MultiValue,
    templates: &BTreeMap<String, crate::Diagnostic>,
) -> Result<Event> {
    ensure!(args.len() == 1 || args.len() == 2, "invalid log arguments");
    let name = args[0].as_string().context("missing template id")?;
    ensure!(name.as_bytes().len() <= 128, "invalid log template");
    let name = name.to_str()?.to_string();
    let template = templates.get(&name).context("unknown template")?;
    ensure!(template.level == level, "mismatched log level");
    let mut fields = BTreeMap::new();
    if let Some(value) = args.get(1) {
        let table = value.as_table().context("invalid log fields")?;
        for pair in table.clone().pairs::<Value, Value>() {
            let (key, value) = pair?;
            let key = key.as_string().context("invalid log field")?;
            ensure!(
                key.as_bytes().len() <= 128 && fields.len() < 8,
                "invalid log field count"
            );
            let key = key.to_str()?.to_string();
            let rule = template.fields.get(&key).context("undeclared log field")?;
            let value = match value {
                Value::Boolean(flag) => Json::Bool(flag),
                Value::Integer(n) => Json::from(n),
                Value::String(text) if text.as_bytes().len() <= 128 => {
                    Json::String(text.to_str()?.to_string())
                }
                _ => bail!("invalid log field"),
            };
            crate::schema::validate(rule, &value, false)?;
            fields.insert(key, value);
        }
    }
    ensure!(
        fields.len() == template.fields.len(),
        "missing log parameter"
    );
    Ok(Event {
        template: name,
        fields,
    })
}

/// 业务作用：在专属工作进程先准备并确认脚本，再顺序处理同一安装的有界消息。
///
/// 参数说明: 无。
///
/// 返回：正常关闭输入后退出；准备、帧或传输错误立即停止，业务执行异常只返回固定故障类别。
pub fn serve() -> Result<()> {
    let mut reader = std::io::stdin().lock();
    let mut writer = std::io::stdout().lock();
    let program: Program = read_frame(&mut reader, PREPARE_LIMIT)?;
    // 启动段和回调编译都在进程边界内完成。未就绪前禁止宿主向本进程投递业务数据。
    let prepared = match &program.startup_input {
        // 显式准备入口必须执行回调并通过合同检查，工厂返回可调用函数只是准备业务入口的条件。
        Some(view) => program.invoke(view).is_ok(),
        None => program.prepare().is_ok(),
    };
    write_frame(&mut writer, &prepared, 16)?;
    ensure!(prepared, "worker preparation failed");
    loop {
        use std::io::BufRead;
        if reader.fill_buf()?.is_empty() {
            return Ok(());
        }
        let input: Input = read_frame(&mut reader, FRAME_LIMIT)?;
        let output = match input {
            Input::Direct(view) => program.invoke(&view),
            Input::Scoped(call) => {
                ensure!(call.levels.len() <= 5, "invalid diagnostic levels");
                program.invoke_scoped(&call.view, Some(&call.levels))
            }
        };
        let result = match output {
            Ok(reply) => Outcome {
                reply: Some(reply),
                failure: None,
            },
            Err(_) => Outcome {
                reply: None,
                failure: Some("callback_failed".to_owned()),
            },
        };
        write_frame(&mut writer, &result, FRAME_LIMIT)?;
    }
}
