//! 原生授权只在受控进程中完成。按绑定划分安装名额，进程回收前不允许超配。

mod node;

use super::super::{model::NativeInstallation, supervision::Fault};
use super::{Bound, Grant, Provider};
use anyhow::{ensure, Context, Result};
use futures::{stream, StreamExt, TryStreamExt};
use naway_plugin::native::{self, Limits, Plan, Process};
use naway_processor::v1::{InvokeReply, InvokeRequest};
pub(in crate::extensions::platform) use node::{selection, Cache, Material};
use parking_lot::Mutex;
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;

const GENERATION_LIMIT: usize = 32;
static PROCESSES: Semaphore = Semaphore::const_new(2 * GENERATION_LIMIT);

pub(in crate::extensions::platform) struct Program {
    plan: Arc<Plan>,
    material: Material,
    workers: usize,
    release: String,
}

pub(in crate::extensions::platform) struct Pool {
    core: Arc<Core>,
    stop: CancellationToken,
}

struct Core {
    plan: Arc<Plan>,
    material: Material,
    capacity: Arc<Semaphore>,
    size: usize,
    release: String,
    negotiated: (Limits, usize),
    state: Mutex<State>,
}

struct State {
    idle: Vec<Process>,
    busy: usize,
    created: u64,
    retired: u64,
    exits: u64,
    rebuilding: bool,
    failures: u32,
    retry_at: Option<Instant>,
    confirmed: SystemTime,
}

struct Checkout<'a> {
    core: &'a Core,
    worker: Option<Process>,
}

impl Program {
    /// 业务作用：把一份授权和一份安装固化为专用进程计划，禁止跨入口复用日志能力。
    ///
    /// 参数说明:
    /// - `material`：节点批准的程序、制品切片与工作区预算。
    /// - `settings`：安装的进程总额度。
    /// - `grant`：单一入口的能力和字节上限。
    /// - `release`：签名声明中要求的业务发布标识。
    ///
    /// 返回：仅有已授权诊断操作和材料的执行计划，不隐式启动加载。
    pub(in crate::extensions::platform) fn new(
        material: Material,
        settings: &NativeInstallation,
        grant: &Grant,
        release: &str,
    ) -> Result<Self> {
        let limits = Limits {
            input: grant.limits.max_input_bytes,
            output: grant.limits.max_output_bytes,
            diagnostics: !grant.log_templates.is_empty(),
        };
        Ok(Self {
            plan: Plan::new(
                material.runner.clone(),
                material.image.clone(),
                &grant.entry,
                limits,
                grant.log_templates.clone(),
            )?,
            material,
            workers: settings.workers,
            release: release.to_owned(),
        })
    }
}

/// 业务作用：在启动任何子进程前按不同信任范围划分安装总额度，同一绑定被多条路由引用只分配一次。
///
/// 参数说明:
/// - `pending`：按工作区与绑定标识排序、去重且未撤权的裁决列表。
///
/// 返回：与列表同序的进程数，不能为所有授权范围各留独立通道或超过节点预算时拒绝整代。
pub(super) fn allocate(pending: &[Arc<Bound>]) -> Result<Vec<usize>> {
    let mut allocation = vec![0; pending.len()];
    let mut groups = BTreeMap::<_, (usize, usize, Vec<usize>)>::new();
    for (index, bound) in pending.iter().enumerate() {
        let Some(decision) = &bound.decision else {
            continue;
        };
        if let Provider::Native(program) = &decision.provider {
            groups
                .entry((&bound.binding.workspace, &bound.binding.installation))
                .or_insert_with(|| (program.workers, program.material.budget.limit, Vec::new()))
                .2
                .push(index);
        }
    }
    let mut approvals = BTreeMap::new();
    let mut workspaces = BTreeMap::new();
    let mut total = 0;
    for ((workspace, _), (workers, limit, indices)) in groups {
        // 预热前按工作区累计不同安装，不能通过拆分安装绕过本代上限。
        let reserved = workspaces.entry(workspace).or_insert(0);
        *reserved += workers;
        ensure!(*reserved <= limit, "native_workspace_capacity");
        total += workers;
        ensure!(workers >= indices.len(), "native_pool_capacity");
        ensure!(total <= GENERATION_LIMIT, "native_node_capacity");
        let count = indices.len();
        for (offset, index) in indices.into_iter().enumerate() {
            let grant = &pending[index].grant;
            let approval = grant.native.as_ref().context("native grant missing")?;
            let share = workers / count + usize::from(offset < workers % count);
            let used = approvals.entry((&grant.workspace, &grant.id)).or_insert(0);
            *used += share;
            // 同一授权可被多个实例选用，累计名额仍然受该授权的单一上限约束。
            ensure!(*used <= approval.max_workers, "native_grant_capacity");
            allocation[index] = share;
        }
    }
    Ok(allocation)
}

/// 业务作用：同时持有节点、工作区和当前池的名额，实际进程退出后才由监督线程释放。
///
/// 参数说明:
/// - `plan`：本次唯一允许加载的切片和入口。
/// - `capacity`：绑定在本代取得的池容量。
/// - `budget`：工作区获批的单代上限。
///
/// 返回：已经握手的进程，名额不足、隔离失败或握手不符合要求时不接流。
async fn launch(
    plan: Arc<Plan>,
    capacity: Arc<Semaphore>,
    budget: &node::Budget,
) -> Result<Process> {
    let local = capacity
        .try_acquire_owned()
        .context("native pool occupied")?;
    let node = PROCESSES.try_acquire().context("native_node_capacity")?;
    let workspace = budget.acquire()?;
    Process::start(plan, (local, node, workspace)).await
}

impl State {
    /// 业务作用：连续失效时指数延迟重建，防止持续异常把节点变成反复启动的进程队列。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：只限制补充进程，已有健康通道继续独立接收业务。
    fn failed(&mut self) {
        self.failures = self.failures.saturating_add(1);
        let delay = 250_u64 << self.failures.saturating_sub(1).min(5);
        self.retry_at = Some(Instant::now() + Duration::from_millis(delay));
    }

    /// 业务作用：剔除已经退出、断流或积压未请求响应的空闲进程，不等待下一次业务请求来探测。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：不可再用的进程交给各自的监督线程回收，可验证的退出单独累加。
    fn reconcile(&mut self) {
        let before = self.idle.len();
        self.idle.retain(|worker| {
            if worker.exited() {
                self.exits += 1;
                return false;
            }
            worker.ready()
        });
        let lost = before - self.idle.len();
        if lost > 0 {
            self.retired += lost as u64;
            self.failed();
        }
    }
}

impl Core {
    /// 业务作用：在独立驱动上按退避时间补足失效进程，不让首个业务请求承担重建开销。
    ///
    /// 参数说明:
    /// - `stop`：池退役或撤权后立即终止准备的信号。
    ///
    /// 返回：失去该池时结束监督，重建进程的协商结果不一致则继续隔离并退避。
    async fn maintain(self: Arc<Self>, stop: CancellationToken) {
        loop {
            tokio::select! {
                biased;
                _ = stop.cancelled() => return,
                _ = tokio::time::sleep(Duration::from_millis(100)) => {}
            }
            {
                let mut state = self.state.lock();
                state.reconcile();
                if self.capacity.available_permits() == 0
                    || state.retry_at.is_some_and(|at| Instant::now() < at)
                {
                    continue;
                }
                state.rebuilding = true;
            }
            // 期间只传递无凭据握手。撤权到达时丢弃在途准备，不能为旧池重新引入进程。
            let result = tokio::select! {
                biased;
                _ = stop.cancelled()=>return,
                result = launch(self.plan.clone(),self.capacity.clone(), &self.material.budget)=>result,
            };
            let mut state = self.state.lock();
            state.rebuilding = false;
            match result {
                Ok(worker) if worker.negotiated() == self.negotiated && worker.ready() => {
                    state.created += 1;
                    state.confirmed = SystemTime::now();
                    state.retry_at = None;
                    state.idle.push(worker);
                }
                _ => {
                    state.failed();
                }
            }
        }
    }
}

impl Pool {
    /// 业务作用：区分已有工作进程正常忙碌和进程退出后正在补充容量。
    /// 参数说明: 无。
    /// 返回：进程创建序号、退出槽位序号及整个池当前是否具备接流能力。
    pub(in crate::extensions::platform) fn evidence(&self) -> (u64, u64, bool) {
        let state = self.core.state.lock();
        // 只有完整握手且补足所有进程后才恢复广告。摘流期间没有业务可用于清零历史失败计数。
        let ready = !state.rebuilding
            && state.retry_at.is_none()
            && state.busy + state.idle.iter().filter(|worker| worker.ready()).count()
                == self.core.size;
        (state.created, state.retired, ready)
    }

    /// 业务作用：在候选接流前实际预热所需进程，所有通道必须就同一个入口预算达成一致。
    ///
    /// 参数说明:
    /// - `access`：当前准备的授权与回收记录。
    /// - `program`：受信的原生入口及批准的进程计划。
    /// - `size`：对安装额度分配后的专属名额数。
    /// - `minimum`：路由和配置投影所需的最小业务输入字节数。
    ///
    /// 返回：所有进程已经握手且可复用的池，部分准备或不一致都不能发布。
    pub(super) async fn prepare(
        access: &super::super::revocation::Access,
        program: &Program,
        size: usize,
        minimum: usize,
    ) -> Result<Self> {
        let capacity = Arc::new(Semaphore::new(size));
        // 进程额度一直持有到操作系统确认退出，不能只凭取消通知报告回收。
        access.watch(&capacity)?;
        let idle = stream::iter(0..size)
            .map(|_| {
                launch(
                    program.plan.clone(),
                    capacity.clone(),
                    &program.material.budget,
                )
            })
            .buffer_unordered(4)
            .try_collect::<Vec<_>>()
            .await?;
        let negotiated = idle
            .first()
            .context("empty native process pool")?
            .negotiated();
        ensure!(
            negotiated.1 >= minimum
                && idle
                    .iter()
                    .all(|worker| worker.negotiated() == negotiated && worker.ready()),
            "native_handshake_failed"
        );
        let core = Arc::new(Core {
            plan: program.plan.clone(),
            material: program.material.clone(),
            capacity,
            size,
            negotiated,
            release: program.release.clone(),
            state: Mutex::new(State {
                idle,
                busy: 0,
                created: size as u64,
                retired: 0,
                exits: 0,
                rebuilding: false,
                failures: 0,
                retry_at: None,
                confirmed: SystemTime::now(),
            }),
        });
        let stop = CancellationToken::new();
        tokio::spawn(core.clone().maintain(stop.clone()));
        Ok(Self {
            core,
            stop,
        })
    }

    /// 业务作用：供请求在投递前排除不能装入本池完整信封的业务输入。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：本池实际握手确认的业务输入上限。
    pub(super) fn input(&self) -> usize {
        self.core.negotiated.1
    }

    /// 业务作用：展示安装实际选片、进程健康、已确认预算与重建进度，不输出节点文件位置。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：当前可投递进程、在途和累计退役等独立计数。没有业务排队。
    pub(in crate::extensions::platform) fn describe(&self) -> Value {
        let state = self.core.state.lock();
        let available = state.idle.iter().filter(|worker| worker.ready()).count();
        let backoff = state.retry_at.map_or(0, |deadline| {
            deadline
                .saturating_duration_since(Instant::now())
                .as_millis()
        });
        let limits = self.core.negotiated.0;
        json!({
            "selection":selection(&self.core.material),
            "profile":native::PROFILE,"release":self.core.release,
            "workers":self.core.size,"available":available,"in_flight":state.busy,"queued":0,
            "created":state.created,"retired":state.retired,"exits":state.exits,
            "restarts":state.created-self.core.size as u64,"rebuilding":state.rebuilding,
            "consecutive_failures":state.failures,"backoff_ms":backoff,
            "confirmed_at_ms":state.confirmed.duration_since(UNIX_EPOCH).ok().map(|duration|duration.as_millis()),
            "diagnostics":limits.diagnostics,"max_input_bytes":limits.input,
            "max_output_bytes":limits.output,"request_bytes":self.input(),
        })
    }

    /// 业务作用：只向已握手的空闲进程发送一次授权输入，未取得空闲进程时立即失败关闭。
    ///
    /// 参数说明:
    /// - `request`：本次准备完成的主体和目标投影。
    /// - `calls`：本绑定取得专用通道后发起的调用次数。
    /// - `templates`：当前输出级别下允许发送的已授权模板。
    ///
    /// 返回：已验证的原始裁决和独立诊断。调用被取消、撤权或通道失效后不回收到可用队列。
    pub(super) async fn invoke(
        &self,
        request: InvokeRequest,
        calls: &AtomicU64,
        templates: &[String],
    ) -> Result<(InvokeReply, Option<Vec<u8>>), Fault> {
        let mut checkout = {
            let mut state = self.core.state.lock();
            let Some(worker) = state.idle.pop() else {
                return Err(if state.retry_at.is_some_and(|at| at > Instant::now()) {
                    Fault::Backoff
                } else {
                    Fault::Capacity
                });
            };
            state.busy += 1;
            Checkout {
                core: &self.core,
                worker: Some(worker),
            }
        };
        let worker = checkout.worker.as_mut().ok_or(Fault::Unavailable)?;
        // 池耗尽和重建冷却都只计入拒绝，不能冒充已经发起的业务执行。
        calls.fetch_add(1, Ordering::Relaxed);
        let result = worker
            .invoke_with_templates(request, templates)
            .await
            .map_err(|error| {
                if error.is::<tokio::time::error::Elapsed>() {
                    Fault::Timeout
                } else if worker.exited() {
                    Fault::WorkerExit
                } else if error.is::<std::io::Error>() {
                    Fault::Channel
                } else {
                    Fault::InvalidReply
                }
            })?;
        // 只有当前调用的完整有效答复才能恢复复用资格，业务拒绝同样属于正常完成。
        let mut state = self.core.state.lock();
        state.failures = 0;
        state.busy -= 1;
        state
            .idle
            .push(checkout.worker.take().expect("exclusive native process"));
        Ok(result)
    }
}

impl Drop for Checkout<'_> {
    /// 业务作用：覆盖普通错误和异步取消的所有出口，不把部分写入的连接重新交给其他请求。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：未归还的进程按失效计数，监督线程负责实际回收。
    fn drop(&mut self) {
        if let Some(worker) = &self.worker {
            let mut state = self.core.state.lock();
            state.busy -= 1;
            state.retired += 1;
            state.exits += u64::from(worker.exited());
            state.failed();
        }
    }
}

impl Drop for Pool {
    /// 业务作用：停止补充已经退役的池，撤权和排空后不再占用空闲进程。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：向独立监督任务发送取消信号，进程回收不阻塞发布锁。
    fn drop(&mut self) {
        self.stop.cancel();
    }
}
