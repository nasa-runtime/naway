//! 每份本地执行绑定拥有独立的进程池。租约独占通道，取消和超时直接退役进程。

use super::{supervision::Fault, Bound};
use anyhow::{ensure, Context, Result};
use naway_plugin::headers::{Contract, Reply};
use naway_plugin::worker_wire::{read_frame, write_frame, Outcome, FRAME_LIMIT, PREPARE_LIMIT};
use parking_lot::Mutex;
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[cfg(feature = "lua-scripts")]
mod preparation;
#[cfg(feature = "wasm-plugins")]
mod wasm;

#[derive(Clone)]
pub(super) enum Source {
    #[cfg(feature = "lua-scripts")]
    Lua(Arc<[u8]>),
    #[cfg(feature = "wasm-plugins")]
    Wasm {
        module: Arc<[u8]>,
        diagnostics: bool,
    },
}

#[derive(Clone)]
pub(super) enum Program {
    #[cfg(feature = "lua-scripts")]
    Lua(Arc<naway_plugin::lua::Program>),
    #[cfg(feature = "wasm-plugins")]
    Wasm(Arc<wasm::Program>),
}

impl Source {
    /// 业务作用：从已核验的签名包取得本机执行入口，独立保留语言与原字节的对应关系。
    /// 参数说明:
    /// - `package`：已经核对发布身份和完整内容的插件包。
    /// - `entry`：当前入口已批准的精确名称。
    ///
    /// 返回：可由已编入执行器处理的入口材料，远端入口无需创建本机程序。
    pub(super) fn from_package(
        package: &naway_plugin::Package,
        entry: &str,
    ) -> Result<Option<Self>> {
        match &package.manifest.runtime {
            #[cfg(feature = "lua-scripts")]
            naway_plugin::Runtime::Lua {
                ..
            } => Ok(Some(Self::Lua(Arc::from(package.lua_source(entry)?)))),
            #[cfg(feature = "wasm-plugins")]
            naway_plugin::Runtime::Wasm {
                protocol,
                ..
            } => Ok(Some(Self::Wasm {
                module: Arc::from(package.wasm_source(entry)?),
                diagnostics: protocol == naway_plugin::WASM_DIAGNOSTICS_PROTOCOL,
            })),
            _ => Ok(None),
        }
    }

    /// 业务作用：将同一份冻结的入口和合同用于实际工作池或隔离试跑。
    /// 参数说明:
    /// - `contract`：当前入口允许的读取与动作范围。
    /// - `limits`：工作进程和实际运行的额度。
    /// - `timeout_ms`：绑定允许使用的单次期限。
    ///
    /// 返回：能够向对应执行器投递的程序描述，无法解释该入口材料时拒绝。
    pub(super) fn program(
        &self,
        contract: &Contract,
        limits: &super::model::Limits,
        timeout_ms: u64,
    ) -> Result<Program> {
        match self {
            #[cfg(feature = "lua-scripts")]
            Self::Lua(source) => program(source, contract, limits, timeout_ms)
                .map(|program| Program::Lua(Arc::new(program))),
            #[cfg(feature = "wasm-plugins")]
            Self::Wasm {
                module,
                diagnostics,
            } => {
                use base64::{engine::general_purpose::STANDARD, Engine as _};
                Ok(Program::Wasm(Arc::new(wasm::Program {
                    module_base64: STANDARD.encode(module),
                    diagnostics: *diagnostics,
                    contract: contract.clone(),
                    max_memory_bytes: limits.max_memory_bytes.unwrap_or(2 * 1024 * 1024),
                    max_instructions: limits.max_instructions.unwrap_or(100_000),
                    max_output_bytes: limits.max_output_bytes,
                    timeout_ms,
                })))
            }
        }
    }
}

impl Program {
    /// 业务作用：为宿主复验返回动作时提供本次执行器原始的绑定权限。
    /// 参数说明: 无。
    ///
    /// 返回：签发进程前冻结的入口权限。
    fn contract(&self) -> &Contract {
        match self {
            #[cfg(feature = "lua-scripts")]
            Self::Lua(program) => &program.contract,
            #[cfg(feature = "wasm-plugins")]
            Self::Wasm(program) => &program.contract,
        }
    }

    /// 业务作用：为同步控制入口取得与实际工作进程一致的等待期限。
    /// 参数说明: 无。
    ///
    /// 返回：本绑定批准的毫秒预算。
    #[cfg(feature = "lua-scripts")]
    fn timeout_ms(&self) -> u64 {
        match self {
            Self::Lua(program) => program.timeout_ms,
            #[cfg(feature = "wasm-plugins")]
            Self::Wasm(program) => program.timeout_ms,
        }
    }
}

/// 业务作用：进入仅处理匿名管道消息的 Wasm 工作进程入口。
/// 参数说明: 无。
///
/// 返回：输入结束时成功退出，无权限、无效工件或通信中断时拒绝启动业务执行。
#[cfg(feature = "wasm-plugins")]
pub(super) fn serve_wasm() -> Result<()> {
    wasm::serve()
}

pub(super) struct Pool {
    program: Program,
    capacity: Arc<tokio::sync::Semaphore>,
    idle: Mutex<Vec<Worker>>,
    supervision: Arc<Mutex<Supervisor>>,
    calls: AtomicU64,
}

#[derive(Default)]
struct Supervisor {
    starting: bool,
    failures: u32,
    retry_at: Option<Instant>,
    created: u64,
}

struct Worker {
    process: Option<Child>,
    channel: Option<UnixStream>,
    reservation: Option<tokio::sync::OwnedSemaphorePermit>,
}

struct Exchange<'a> {
    supervision: &'a Mutex<Supervisor>,
    complete: bool,
}

impl Drop for Exchange<'_> {
    /// 业务作用：未收到完整可信回包的通道进入重建退避，覆盖超时和调用方取消。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：每个未完成交换只记录一次冷却，不把主动取消误报成进程崩溃。
    fn drop(&mut self) {
        if !self.complete {
            self.supervision.lock().failed();
        }
    }
}

impl Supervisor {
    /// 业务作用：对连续失败的进程池逐步延长重建间隔，允许同池已有的健康进程继续工作。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：第一次失败后等待四分之一秒，连续失败进入最长八秒的冷却期。
    fn failed(&mut self) {
        self.failures = self.failures.saturating_add(1);
        let delay = 250u64 << self.failures.saturating_sub(1).min(5);
        self.retry_at = Some(Instant::now() + Duration::from_millis(delay));
    }
}

impl Pool {
    /// 业务作用：采集会改变 Lua 依赖状态的进程创建与连续失败信息，避免普通调用使清单失效。
    /// 参数说明: 无。
    /// 返回：进程创建序号及当前是否没有未恢复的调用故障。
    #[cfg(feature = "admin-grpc")]
    pub(super) fn evidence(&self) -> (u64, bool) {
        let state = self.supervision.lock();
        (state.created, state.failures == 0)
    }

    /// 业务作用：在候选阶段启动受控工作进程并检查脚本工厂，未确认成功的程序不得发布。
    ///
    /// 参数说明:
    /// - `access`：预热和进程回收所属的唯一许可。
    /// - `program`：仅含本绑定获准的代码、合同和预算。
    /// - `capacity`：允许的最大在途数，每个进程同一时刻只处理一条消息。
    ///
    /// 返回：至少有一个就绪进程的独立池；准备失败时回收新建进程。
    pub(super) fn prepare(
        access: &super::revocation::Access,
        program: Program,
        capacity: usize,
    ) -> Result<Self> {
        let capacity = Arc::new(tokio::sync::Semaphore::new(capacity));
        // 先关联实际进程额度，撤权必须等待子进程退出而不能只等待池对象被释放。
        access.watch(&capacity)?;
        Self::start(program, capacity)
    }

    /// 业务作用：按调用方预留的独立进程额度打开执行通道，试算和业务流量不能共用容量。
    ///
    /// 参数说明:
    /// - `program`：冻结的入口源码、授权范围和计算预算。
    /// - `capacity`：当前执行域持有的许可，直到子进程被回收才释放。
    ///
    /// 返回：握手通过的工作池，无法取得许可或启动失败时不提供执行器。
    pub(super) fn start(program: Program, capacity: Arc<tokio::sync::Semaphore>) -> Result<Self> {
        let first = Worker::spawn(&program, capacity.clone().try_acquire_owned()?)?;
        Ok(Self {
            program,
            capacity,
            idle: Mutex::new(vec![first]),
            supervision: Arc::new(Mutex::new(Supervisor {
                created: 1,
                ..Default::default()
            })),
            calls: AtomicU64::new(0),
        })
    }

    /// 业务作用：将已确认的握手数量与可用通道分开展示，冷却期间不把空池解释为就绪。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：本池的实时槽位、累计创建次数和重试窗口，不含进程号。
    pub(super) fn describe(&self) -> serde_json::Value {
        let idle = self.idle.lock().len();
        let state = self.supervision.lock();
        let backoff = state.retry_at.map_or(0, |when| {
            when.saturating_duration_since(Instant::now()).as_millis()
        });
        serde_json::json!({
            "created":state.created,"idle_channels":idle,
            "unallocated":self.capacity.available_permits(),"starting":state.starting,
            "consecutive_failures":state.failures,"backoff_ms":backoff,
            "calls":self.calls.load(Ordering::Relaxed),
        })
    }

    /// 业务作用：向同一授权范围的空闲进程投递有界视图，在异常后限制补充进程的频率。
    ///
    /// 参数说明:
    /// - `bytes`：本次入口独占的已验证请求。
    /// - `max_output`：业务动作可占用的编码字节数，诊断另行计费。
    ///
    /// 返回：完整回包通过通道和预算检查后复用进程；取消、超时及断帧都不能复用旧通道。
    pub(super) async fn invoke(&self, bytes: &[u8], max_output: usize) -> Result<Reply, Fault> {
        let idle = self.idle.lock().pop();
        let mut worker = if let Some(worker) = idle {
            worker
        } else {
            // 创建前预留到进程退出为止的名额。外层超时时阻塞任务仍持有许可，不能再次超配。
            let reservation = self
                .capacity
                .clone()
                .try_acquire_owned()
                .map_err(|_| Fault::Capacity)?;
            {
                let mut state = self.supervision.lock();
                if state
                    .retry_at
                    .is_some_and(|deadline| Instant::now() < deadline)
                {
                    return Err(Fault::Backoff);
                }
                if state.starting {
                    return Err(Fault::Capacity);
                }
                state.starting = true;
            }
            let program = self.program.clone();
            let supervisor = self.supervision.clone();
            tokio::task::spawn_blocking(move || {
                let result = Worker::spawn(&program, reservation);
                let mut state = supervisor.lock();
                state.starting = false;
                if result.is_ok() {
                    state.created += 1;
                } else {
                    state.failed();
                }
                result
            })
            .await
            .map_err(|_| Fault::Restart)?
            .map_err(|_| Fault::Restart)?
        };
        self.calls.fetch_add(1, Ordering::Relaxed);
        let mut exchange = Exchange {
            supervision: &self.supervision,
            complete: false,
        };
        let outcome = match worker.exchange(bytes, max_output).await {
            Ok(outcome) => outcome,
            Err(_) => {
                // 只有系统确认退出时才归为进程退出，其他通道错误一律隔离且不推测语言异常。
                return Err(
                    if worker
                        .process
                        .as_mut()
                        .is_some_and(|child| child.try_wait().ok().flatten().is_some())
                    {
                        Fault::WorkerExit
                    } else {
                        Fault::Channel
                    },
                );
            }
        };
        let result = match (outcome.reply, outcome.failure.as_deref()) {
            (Some(reply), None)
                if self
                    .program
                    .contract()
                    .validate_action(&reply.action)
                    .is_ok()
                    && serde_json::to_vec(&reply.action)
                        .is_ok_and(|value| value.len() <= max_output) =>
            {
                Ok(reply)
            }
            (None, Some("callback_failed")) => Err(Fault::Callback),
            _ => {
                // 未经确认的动作和未知故障信号都不得归还通道，也不能当成普通脚本错误。
                return Err(Fault::Channel);
            }
        };
        exchange.complete = true;
        {
            let mut state = self.supervision.lock();
            state.failures = 0;
            state.retry_at = None;
        }
        self.idle.lock().push(worker);
        result
    }
}

/// 业务作用：只在脚本特性已装配的工作进程中生成程序描述，宿主不编译或解析脚本源码。
///
/// 参数说明:
/// - `bound`：负责该工作池的授权、配置投影与绑定预算。
/// - `source`：已验签的 Lua 原始字节。
///
/// 返回：成功的准备检查和可用的工作进程。配置检查不通过时释放候选进程。
#[cfg(feature = "lua-scripts")]
pub(super) fn prepare(bound: &Bound, source: &[u8]) -> Result<Pool> {
    let limits = &bound.grant.limits;
    let mut program = program(source, &bound.contract, limits, bound.binding.timeout_ms)?;
    program.startup_input = preparation::startup_input(bound)?;
    Pool::prepare(
        &bound.access,
        Program::Lua(Arc::new(program)),
        limits.max_in_flight,
    )
}

/// 业务作用：按签名包实际声明启动独立工作进程，等待它确认可执行后才提供运行通道。
/// 参数说明:
/// - `bound`：已冻结权限和资源边界的路由绑定。
/// - `source`：包声明的唯一执行方式和入口原文。
///
/// 返回：按边界准备完成的工作池，收不到确认时关闭候选进程。
pub(super) fn prepare_source(bound: &Bound, source: &Source) -> Result<Pool> {
    match source {
        #[cfg(feature = "lua-scripts")]
        Source::Lua(script) => prepare(bound, script),
        #[cfg(feature = "wasm-plugins")]
        Source::Wasm {
            ..
        } => {
            let limits = &bound.grant.limits;
            let program = source.program(&bound.contract, limits, bound.binding.timeout_ms)?;
            Pool::prepare(&bound.access, program, limits.max_in_flight)
        }
    }
}

/// 业务作用：给独立进程传递同一份最小入口合同，保持试算和请求使用相同限制。
///
/// 参数说明:
/// - `source`：冻结且已验签的入口字节。
/// - `contract`：当前阶段允许读取和修改的字段。
/// - `limits`：授权允许的内存和指令上限。
/// - `timeout_ms`：绑定收紧后的执行期限。
///
/// 返回：可提交给独立执行器的程序，非 UTF-8 源码不能执行。
#[cfg(feature = "lua-scripts")]
fn program(
    source: &[u8],
    contract: &Contract,
    limits: &super::model::Limits,
    timeout_ms: u64,
) -> Result<naway_plugin::lua::Program> {
    Ok(naway_plugin::lua::Program {
        source: std::str::from_utf8(source)?.to_owned(),
        contract: contract.clone(),
        max_memory_bytes: limits.max_memory_bytes.unwrap_or(2 * 1024 * 1024),
        max_instructions: limits.max_instructions.unwrap_or(100_000),
        timeout_ms,
        startup_input: None,
    })
}

impl Worker {
    /// 业务作用：只运行当前宿主的受限工作入口，通过匿名套接字传递冻结代码，拒绝包指定命令行或工作目录。
    ///
    /// 参数说明:
    /// - `program`：一次进程生命周期内固定不变的入口和预算。
    /// - `reservation`：从准备到进程退出均不可重用的容量许可。
    ///
    /// 返回：工厂已成功执行的独占通道；未确认、退出或超时均中止准备。
    fn spawn(program: &Program, reservation: tokio::sync::OwnedSemaphorePermit) -> Result<Self> {
        let (mut local, remote) = UnixStream::pair()?;
        let deadline = Some(Duration::from_secs(2));
        local.set_read_timeout(deadline)?;
        local.set_write_timeout(deadline)?;
        let input = OwnedFd::from(remote.try_clone()?);
        let output = OwnedFd::from(remote);
        let argument = match program {
            #[cfg(feature = "lua-scripts")]
            Program::Lua(_) => "--naway-lua-worker",
            #[cfg(feature = "wasm-plugins")]
            Program::Wasm(_) => "--naway-wasm-worker",
        };
        let process = Command::new(std::env::current_exe()?)
            .arg(argument)
            .stdin(Stdio::from(input))
            .stdout(Stdio::from(output))
            .stderr(Stdio::null())
            .env_clear()
            .current_dir("/")
            .spawn()?;
        // 从创建成功起立即托管子进程。写入失败或工厂超时也必须结束并等待回收。
        let mut worker = Self {
            process: Some(process),
            channel: None,
            reservation: Some(reservation),
        };
        match program {
            #[cfg(feature = "lua-scripts")]
            Program::Lua(program) => write_frame(&mut local, program.as_ref(), PREPARE_LIMIT)?,
            #[cfg(feature = "wasm-plugins")]
            Program::Wasm(program) => write_frame(&mut local, program.as_ref(), PREPARE_LIMIT)?,
        }
        ensure!(
            read_frame::<bool>(&mut local, 16)?,
            "plugin factory rejected"
        );
        local.set_nonblocking(true)?;
        worker.channel = Some(local);
        Ok(worker)
    }

    /// 业务作用：为一个在途请求独占工作通道，完整收帧后才恢复空闲资格。
    ///
    /// 参数说明:
    /// - `payload`：已按投影和输入上限编码的消息。
    /// - `max_output`：本次业务返回上限。
    ///
    /// 返回：恰好一个完整回复；截断、超限或传输错误时旧进程随租约销毁。
    async fn exchange(&mut self, payload: &[u8], max_output: usize) -> Result<Outcome> {
        let channel = self.channel.take().context("worker busy")?;
        let mut channel = tokio::net::UnixStream::from_std(channel)?;
        channel.write_u32(u32::try_from(payload.len())?).await?;
        channel.write_all(payload).await?;
        let size = channel.read_u32().await? as usize;
        ensure!(
            size > 0 && size <= FRAME_LIMIT.min(max_output + 9216),
            "worker reply exceeds frame budget"
        );
        let mut bytes = vec![0; size];
        channel.read_exact(&mut bytes).await?;
        let outcome: Outcome = serde_json::from_slice(&bytes)?;
        self.channel = Some(channel.into_std()?);
        Ok(outcome)
    }
}

impl Drop for Worker {
    /// 业务作用：使取消、通道失败与旧代排空共用同一条进程回收路径。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：立即关闭通道并终止本租约的进程，确认退出后才归还名额，不触及其他绑定。
    fn drop(&mut self) {
        self.channel.take();
        let Some(mut process) = self.process.take() else {
            return;
        };
        let reservation = self.reservation.take();
        let _ = process.kill();
        // 内核回收可能晚于业务期限，不能让等待退出阻塞异步转发线程，未确认前也不能归还容量。
        let reap = move || {
            if process.wait().is_err() {
                if let Some(permit) = reservation {
                    permit.forget();
                }
                tracing::error!("plugin worker exit unconfirmed");
            }
        };
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn_blocking(reap);
        } else {
            reap();
        }
    }
}

impl Pool {
    /// 业务作用：在独占的候选首进程上执行一次控制面入口。
    ///
    /// 参数说明:
    /// - `input`：候选控制入口获准的投影。
    /// - `max_output`：本次控制动作的批准上限。
    ///
    /// 返回：期限内收到符合入口合同的完整动作时成功，否则拒绝候选。
    #[cfg(feature = "lua-scripts")]
    pub(super) fn evaluate(
        &mut self,
        input: &[u8],
        max_output: usize,
    ) -> Result<naway_plugin::headers::Action> {
        use std::io::Write;
        let channel = self
            .idle
            .get_mut()
            .first_mut()
            .and_then(|w| w.channel.as_mut())
            .context("missing candidate worker")?;
        let timeout = Duration::from_millis(self.program.timeout_ms());
        let started = Instant::now();
        channel.set_nonblocking(false)?;
        channel.set_read_timeout(Some(timeout))?;
        channel.set_write_timeout(Some(timeout))?;
        ensure!(input.len() <= FRAME_LIMIT, "candidate request too large");
        channel.write_all(&u32::try_from(input.len())?.to_be_bytes())?;
        channel.write_all(input)?;
        let outcome: Outcome = read_frame(channel, FRAME_LIMIT.min(max_output + 9216))?;
        channel.set_nonblocking(true)?;
        ensure!(
            started.elapsed() <= timeout && outcome.failure.is_none(),
            "candidate check failed"
        );
        let reply = outcome.reply.context("missing candidate response")?;
        ensure!(
            reply.events.is_empty() && serde_json::to_vec(&reply.action)?.len() <= max_output,
            "invalid candidate response"
        );
        self.program.contract().validate_action(&reply.action)?;
        self.calls.fetch_add(1, Ordering::Relaxed);
        Ok(reply.action)
    }
}
