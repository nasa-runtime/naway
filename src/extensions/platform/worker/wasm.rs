//! 独立 Wasm 进程仅接收本入口的投影。核心模块不取得 WASI 或其它宿主导入。

use anyhow::{ensure, Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use naway_plugin::{
    headers::{Action, Contract, Reply, View},
    worker_wire::{read_frame, write_frame, Outcome, FRAME_LIMIT, PREPARE_LIMIT},
};
use serde::{Deserialize, Serialize};
use std::io::BufRead;
use wasmtime::{
    Engine, Instance, Memory, Module, Store, StoreLimits, StoreLimitsBuilder, TypedFunc,
};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::extensions::platform) struct Program {
    pub(super) module_base64: String,
    pub(super) contract: Contract,
    pub(super) max_memory_bytes: usize,
    pub(super) max_instructions: u32,
    pub(super) max_output_bytes: usize,
    pub(super) timeout_ms: u64,
}

struct Guest {
    module: Module,
    memory: usize,
    fuel: u64,
    output_limit: usize,
}

struct Invocation {
    store: Store<StoreLimits>,
    memory: Memory,
    allocate: TypedFunc<i32, i32>,
    execute: TypedFunc<(i32, i32), i64>,
}

impl Guest {
    /// 业务作用：只在工作进程内编译无宿主导入的签名模块，冻结其运行内存和指令上限。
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
        // 模块只能通过导出的内存交换数据，不能打开文件、网络或越过本入口投影视图。
        ensure!(
            module.imports().next().is_none(),
            "Wasm imports are unavailable"
        );
        let guest = Self {
            module,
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
        let mut store = Store::new(self.module.engine(), limits);
        // 先设资源门再实例化，模块的初始化函数也不能在额度之外执行。
        store.limiter(|state| state);
        store.set_fuel(self.fuel)?;
        let instance = Instance::new(&mut store, &self.module, &[])?;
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

    /// 业务作用：只把当前入口允许的头部视图交给客体，并核对完整动作后再提供给宿主。
    /// 参数说明:
    /// - `view`：宿主已经限额的当前调用视图。
    /// - `contract`：该入口固定的数据读取和动作许可。
    ///
    /// 返回：一个经过核验的确定动作，超预算、trap 或非法输出丢弃整个回复。
    fn invoke(&self, view: &View, contract: &Contract) -> Result<Reply> {
        contract.validate_input(view)?;
        let mut call = self.instance()?;
        let input = serde_json::to_vec(view)?;
        let size = i32::try_from(input.len())?;
        let pointer = call.allocate.call(&mut call.store, size)?;
        call.memory
            .write(&mut call.store, usize::try_from(pointer)?, &input)?;
        let output = call.execute.call(&mut call.store, (pointer, size))? as u64;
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
        let action: Action = serde_json::from_slice(bytes)?;
        contract.validate_action(&action)?;
        Ok(Reply {
            action,
            events: Vec::new(),
            dropped_events: 0,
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
        let view: View = read_frame(&mut reader, FRAME_LIMIT)?;
        let outcome = match guest.invoke(&view, &program.contract) {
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
