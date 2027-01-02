//! 独立 Wasm 进程仅接收本入口的投影，新实例按签名协议取得固定导入。

mod diagnostics;

use anyhow::{ensure, Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use diagnostics::{Diagnostics, State};
use naway_plugin::{
    headers::{Action, Contract, Reply, View},
    worker_wire::{read_frame, write_frame, Outcome, ScopedInvocation, FRAME_LIMIT, PREPARE_LIMIT},
};
use serde::{Deserialize, Serialize};
use std::{io::BufRead, sync::Arc};
use wasmtime::{Engine, InstancePre, Linker, Memory, Module, Store, StoreLimitsBuilder, TypedFunc};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::extensions::platform) struct Program {
    pub(super) module_base64: String,
    pub(super) diagnostics: bool,
    pub(super) contract: Contract,
    pub(super) max_memory_bytes: usize,
    pub(super) max_instructions: u32,
    pub(super) max_output_bytes: usize,
    pub(super) timeout_ms: u64,
}

struct Guest {
    instance: InstancePre<State>,
    contract: Arc<Contract>,
    diagnostics: bool,
    memory: usize,
    fuel: u64,
    output_limit: usize,
}

struct Invocation {
    store: Store<State>,
    memory: Memory,
    allocate: TypedFunc<i32, i32>,
    execute: TypedFunc<(i32, i32), i64>,
}

impl Guest {
    /// 业务作用：只在工作进程内编译签名模块，按已授权协议冻结导入及资源预算。
    /// 参数说明:
    /// - `program`：由已授权绑定传入的模块字节和预算。
    ///
    /// 返回：可按请求启动的核心模块，非法字节、导入或预算会停止整个候选。
    fn prepare(program: &Program) -> Result<Self> {
        ensure!(
            (256 * 1024..=16 * 1024 * 1024).contains(&program.max_memory_bytes)
                && (100..=10_000_000).contains(&program.max_instructions)
                && (2..=128 * 1024).contains(&program.max_output_bytes)
                && (1..=5000).contains(&program.timeout_ms),
            "invalid Wasm budgets"
        );
        let bytes = STANDARD.decode(&program.module_base64)?;
        ensure!(
            (8..=256 * 1024).contains(&bytes.len()) && bytes.starts_with(b"\0asm\x01\0\0\0"),
            "invalid core Wasm module"
        );
        let mut configuration = wasmtime::Config::new();
        configuration.consume_fuel(true);
        configuration.wasm_multi_memory(false);
        configuration.wasm_memory64(false);
        let engine = Engine::new(&configuration)?;
        let module = Module::new(&engine, bytes)?;
        let mut imports = module.imports();
        let mut linker = Linker::new(&engine);
        // 必需诊断独立锁定到签名协议和已批准模板，旧模块或多余导入不能借链接器取得宿主访问。
        if program.diagnostics {
            ensure!(
                !program.contract.diagnostics.is_empty(),
                "Wasm log grant absent"
            );
            ensure!(
                imports.len() == 1
                    && imports.next().is_some_and(|import| {
                        import.module() == diagnostics::MODULE && import.name() == diagnostics::EMIT
                    }),
                "Wasm requires exactly one approved log import"
            );
            linker.func_wrap(diagnostics::MODULE, diagnostics::EMIT, diagnostics::emit)?;
        } else {
            ensure!(
                program.contract.diagnostics.is_empty() && imports.len() == 0,
                "Wasm imports are unavailable"
            );
        }
        let guest = Self {
            instance: linker.instantiate_pre(&module)?,
            contract: Arc::new(program.contract.clone()),
            diagnostics: program.diagnostics,
            memory: program.max_memory_bytes,
            fuel: u64::from(program.max_instructions),
            output_limit: program.max_output_bytes,
        };
        guest.instance()?;
        Ok(guest)
    }

    /// 业务作用：为一次调用建立新的线性内存与额度，阻止上一请求的客体状态进入下一请求。
    /// 参数说明: 无。
    ///
    /// 返回：三项 ABI 均满足时交付该次调用实例，初始化或导出无效时拒绝。
    fn instance(&self) -> Result<Invocation> {
        let limits = StoreLimitsBuilder::new()
            .instances(1)
            .memories(1)
            .memory_size(self.memory)
            .tables(1)
            .table_elements(4096)
            .trap_on_grow_failure(true)
            .build();
        let mut store = Store::new(
            self.instance.module().engine(),
            State {
                limits,
                diagnostics: None,
            },
        );
        // 先设资源门再实例化，模块的初始化函数也不能在额度之外执行。
        store.limiter(|state| &mut state.limits);
        store.set_fuel(self.fuel)?;
        let instance = self.instance.instantiate(&mut store)?;
        let memory = instance
            .get_memory(&mut store, "memory")
            .context("Wasm memory export absent")?;
        let allocate = instance.get_typed_func(&mut store, "naway_allocate")?;
        let execute = instance.get_typed_func(&mut store, "naway_invoke")?;
        Ok(Invocation {
            store,
            memory,
            allocate,
            execute,
        })
    }

    /// 业务作用：只把当前普通 HTTP 阶段允许的视图交给客体，并核对完整动作后再交付宿主。
    /// 参数说明:
    /// - `view`：宿主已经限额的当前调用视图。
    ///
    /// 返回：一个经过核验的确定动作，超预算、trap 或非法输出丢弃整个回复。
    fn invoke(&self, view: &View) -> Result<Reply> {
        self.contract.validate_input(view)?;
        let mut call = self.instance()?;
        let input = serde_json::to_vec(view)?;
        let size = i32::try_from(input.len())?;
        let pointer = call.allocate.call(&mut call.store, size)?;
        call.memory
            .write(&mut call.store, usize::try_from(pointer)?, &input)?;
        // 输入投影完整写入后才开启诊断。模块初始化与分配阶段没有可交付的业务上下文。
        if self.diagnostics {
            call.store.data_mut().diagnostics = Some(Diagnostics::new(self.contract.clone()));
        }
        let output = call.execute.call(&mut call.store, (pointer, size))? as u64;
        let diagnostics = call.store.data_mut().diagnostics.take();
        let offset = (output >> 32) as usize;
        let length = (output as u32) as usize;
        // 先检查客体给出的范围再借用字节，禁止溢出、越界和无预算的大块复制。
        ensure!(
            (1..=self.output_limit).contains(&length),
            "invalid Wasm output length"
        );
        let end = offset
            .checked_add(length)
            .context("Wasm output range overflow")?;
        let bytes = call
            .memory
            .data(&call.store)
            .get(offset..end)
            .context("Wasm output exceeds memory")?;
        // 动作里的字段映射也必须保持唯一，不能用后出现的同名字段覆盖先前动作。
        let action: Action = serde_json::from_value(crate::extensions::json::decode(bytes)?)?;
        self.contract.validate_action(&action)?;
        let (events, dropped_events) =
            diagnostics.map_or_else(|| (Vec::new(), 0), |batch| (batch.events, batch.dropped));
        Ok(Reply {
            action,
            events,
            dropped_events,
        })
    }
}

/// 业务作用：只在当前受控进程读取模块和业务消息，按同一匿名通道交付准备状态与调用结果。
/// 参数说明: 无。
///
/// 返回：宿主关闭输入时退出，准备、帧或通信错误终止当前进程，单次客体故障交付固定分类。
pub(super) fn serve() -> Result<()> {
    // 客体进程可能接收已批准的业务字段，禁止生成会保留请求内存的崩溃转储。
    let limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    anyhow::ensure!(
        unsafe { libc::setrlimit(libc::RLIMIT_CORE, &limit) } == 0,
        "could not disable Wasm worker core dumps"
    );
    let mut reader = std::io::stdin().lock();
    let mut writer = std::io::stdout().lock();
    let program: Program = read_frame(&mut reader, PREPARE_LIMIT)?;
    let guest = Guest::prepare(&program);
    write_frame(&mut writer, &guest.is_ok(), 16)?;
    let guest = guest?;
    while !reader.fill_buf()?.is_empty() {
        let view = if program.diagnostics {
            read_frame::<ScopedInvocation>(&mut reader, FRAME_LIMIT)?.view
        } else {
            read_frame(&mut reader, FRAME_LIMIT)?
        };
        let outcome = match guest.invoke(&view) {
            Ok(reply) => Outcome {
                reply: Some(reply),
                failure: None,
            },
            Err(_) => Outcome {
                reply: None,
                failure: Some("callback_failed".to_owned()),
            },
        };
        write_frame(&mut writer, &outcome, FRAME_LIMIT)?;
    }
    Ok(())
}
