//! 每份 Lua 绑定拥有独立的进程池。租约独占通道，取消和超时直接退役进程。

use anyhow::{ensure, Context, Result};
use naway_plugin::headers::{Contract, Reply};
use naway_plugin::lua::{read_frame, write_frame, Outcome, Program, FRAME_LIMIT, PREPARE_LIMIT};
use parking_lot::Mutex;
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub(super) struct Pool {
    program: Arc<Program>,
    capacity: tokio::sync::Semaphore,
    idle: Mutex<Vec<Worker>>,
    retry: Mutex<Option<Instant>>,
}

struct Worker {
    process: Child,
    channel: Option<UnixStream>,
}

impl Pool {
    /// 业务作用：在候选阶段启动受控工作进程并检查脚本工厂，未确认成功的程序不得发布。
    ///
    /// 参数说明:
    /// - `program`：仅含本绑定获准的代码、合同和预算。
    /// - `capacity`：允许的最大在途数，每个进程同一时刻只处理一条消息。
    ///
    /// 返回：至少有一个就绪进程的独立池；准备失败时回收新建进程。
    pub(super) fn prepare(program: Program, capacity: usize) -> Result<Self> {
        let first = Worker::spawn(&program)?;
        Ok(Self {
            program: Arc::new(program),
            capacity: tokio::sync::Semaphore::new(capacity),
            idle: Mutex::new(vec![first]),
            retry: Mutex::new(None),
        })
    }

    /// 业务作用：向同一授权范围的空闲进程投递有界视图，在异常后限制补充进程的频率。
    ///
    /// 参数说明:
    /// - `bytes`：本次入口独占的已验证请求。
    /// - `max_output`：业务动作可占用的编码字节数，诊断另行计费。
    ///
    /// 返回：完整回包通过通道和预算检查后复用进程；取消、超时及断帧都不能复用旧通道。
    pub(super) async fn invoke(&self, bytes: &[u8], max_output: usize) -> Result<Reply> {
        let _permit = self.capacity.try_acquire().context("plugin capacity")?;
        let idle = self.idle.lock().pop();
        let mut worker = if let Some(worker) = idle {
            worker
        } else {
            // 失效后仅允许一个请求尝试重建，持续故障不能转化为无限制进程创建。
            {
                let mut retry = self.retry.lock();
                ensure!(
                    retry.is_none_or(|deadline| Instant::now() >= deadline),
                    "plugin restart backoff"
                );
                *retry = Some(Instant::now() + Duration::from_millis(250));
            }
            let program = self.program.clone();
            let created = tokio::task::spawn_blocking(move || Worker::spawn(&program)).await??;
            *self.retry.lock() = None;
            created
        };
        let outcome = worker.exchange(bytes, max_output).await?;
        ensure!(
            outcome.failure.is_none() != outcome.reply.is_none(),
            "ambiguous plugin result"
        );
        self.idle.lock().push(worker);
        let reply = outcome.reply.context("plugin callback failed")?;
        ensure!(
            serde_json::to_vec(&reply.action)?.len() <= max_output,
            "plugin action too large"
        );
        Ok(reply)
    }
}

/// 业务作用：只在脚本特性已装配的工作进程中生成程序描述，宿主不编译或解析脚本源码。
///
/// 参数说明:
/// - `source`：已验签的 Lua 原始字节。
/// - `contract`：本入口独有的可读写范围。
/// - `limits`：安装方批准的计算与内存上限。
/// - `timeout_ms`：绑定进一步收窄的单次期限。
///
/// 返回：使用冻结源码和授权初始化的工作进程池。
pub(super) fn prepare(
    source: &[u8],
    contract: &Contract,
    limits: &super::model::Limits,
    timeout_ms: u64,
) -> Result<Pool> {
    Pool::prepare(
        Program {
            source: std::str::from_utf8(source)?.to_owned(),
            contract: contract.clone(),
            max_memory_bytes: limits.max_memory_bytes.unwrap_or(2 * 1024 * 1024),
            max_instructions: limits.max_instructions.unwrap_or(100_000),
            timeout_ms,
        },
        limits.max_in_flight,
    )
}

impl Worker {
    /// 业务作用：只运行当前宿主的受限工作入口，通过匿名套接字传递冻结代码，拒绝包指定命令行或工作目录。
    ///
    /// 参数说明:
    /// - `program`：一次进程生命周期内固定不变的入口和预算。
    ///
    /// 返回：工厂已成功执行的独占通道；未确认、退出或超时均中止准备。
    fn spawn(program: &Program) -> Result<Self> {
        let (mut local, remote) = UnixStream::pair()?;
        let deadline = Some(Duration::from_secs(2));
        local.set_read_timeout(deadline)?;
        local.set_write_timeout(deadline)?;
        let input = OwnedFd::from(remote.try_clone()?);
        let output = OwnedFd::from(remote);
        let process = Command::new(std::env::current_exe()?)
            .arg("--naway-lua-worker")
            .stdin(Stdio::from(input))
            .stdout(Stdio::from(output))
            .stderr(Stdio::null())
            .env_clear()
            .current_dir("/")
            .spawn()?;
        // 从创建成功起立即托管子进程。写入失败或工厂超时也必须结束并等待回收。
        let mut worker = Self {
            process,
            channel: None,
        };
        write_frame(&mut local, program, PREPARE_LIMIT)?;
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
    /// 返回：关闭通道，终止并等待本租约创建的进程，不触及其他绑定。
    fn drop(&mut self) {
        self.channel.take();
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}
