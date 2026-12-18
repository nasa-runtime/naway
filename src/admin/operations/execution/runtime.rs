//! 固定三个任务共用唯一命令扫描器，各业务域分别授权定时器与终态释放。

use super::{authority, cache::Cache, publisher::Publisher, release::Cursor};
use crate::admin::{
    operations::{
        certificates::execution::authority as material_authority,
        model::Error,
        runtime_actions::{authority as runtime_authority, tasks as runtime_tasks},
        store::DATASOURCE,
        workflow::dispatch::Family,
        Store,
    },
    AdminState,
};
use anyhow::{ensure, Context, Result};
use std::{
    sync::{Arc, Weak},
    time::{Duration, Instant},
};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

pub(in crate::admin::operations) struct Runtime {
    tasks: [JoinHandle<()>; 3],
    owner: [u8; 16],
}

#[derive(Clone, Copy, Debug)]
enum Task {
    Dispatch,
    Timers,
    Release,
}

impl Store {
    /// 业务作用：在唯一管理 owner 挂接后建立固定运行任务，数据库和工作流关闭时不创建派发器。
    ///
    /// 参数说明：
    /// - state：同一完整控制面实例，任务只保留弱引用避免资源循环持有。
    ///
    /// 返回：已装配独立的派发、timer 和释放 owner；执行关闭时全部休眠，启用缺少结构或发行身份则启动失败。
    pub(in crate::admin::operations) fn start_executor(
        self: &Arc<Self>,
        state: &Arc<AdminState>,
    ) -> Result<()> {
        if self.workflow.get().is_none() {
            return Ok(());
        }
        if self.plan.config.execution.enabled {
            authority::running(state, self, &state.snap.load_full())
                .map_err(|_| anyhow::anyhow!("operations execution authority unavailable"))?;
        }
        if self.plan.config.certificates.execution.enabled {
            material_authority::running(state, self, &state.snap.load_full())
                .map_err(|_| anyhow::anyhow!("material execution authority unavailable"))?;
        }
        if self.plan.config.runtime_actions.enabled {
            runtime_authority::running(state, self, &state.snap.load_full())
                .map_err(|_| anyhow::anyhow!("runtime execution authority unavailable"))?;
        }
        ensure!(
            self.executor.get().is_none(),
            "operations executor already installed"
        );
        let mut owner = [0; 16];
        getrandom::getrandom(&mut owner).context("execution owner entropy unavailable")?;
        let cache = Arc::new(Cache::default());
        let tasks = [Task::Dispatch, Task::Timers, Task::Release].map(|task| {
            tokio::spawn(drive(
                Arc::downgrade(state),
                Arc::downgrade(self),
                self.stopping.clone(),
                owner,
                task,
                cache.clone(),
            ))
        });
        self.executor
            .set(tokio::sync::Mutex::new(Some(Runtime {
                tasks,
                owner,
            })))
            .map_err(|_| anyhow::anyhow!("operations executor owner changed"))?;
        Ok(())
    }

    /// 业务作用：显式控制请求沿用本进程发送owner，不从数据库读出其它Admin的owner冒充租约持有者。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：当前唯一后台执行owner；停机、尚未安装或正在关闭时拒绝，不等待持锁的网络工作。
    pub(in crate::admin::operations) fn execution_owner(&self) -> Result<[u8; 16], Error> {
        if self.stopping.is_cancelled() {
            return Err(Error::Unavailable);
        }
        let runtime = self
            .executor
            .get()
            .ok_or(Error::Unavailable)?
            .try_lock()
            .map_err(|_| Error::Unavailable)?;
        runtime
            .as_ref()
            .map(|runtime| runtime.owner)
            .ok_or(Error::Unavailable)
    }
}

impl Runtime {
    /// 业务作用：停机撤权之后有界等待三个任务退出，随后才允许关闭共享数据库池。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：任务均已结束或取消；未知事务由原持久身份重试，不删除节点资格。
    pub(in crate::admin::operations) async fn close(&mut self) {
        for task in &mut self.tasks {
            if tokio::time::timeout(Duration::from_secs(5), &mut *task)
                .await
                .is_err()
            {
                task.abort();
                let _ = task.await;
            }
        }
    }
}

impl Drop for Runtime {
    /// 业务作用：非正常 owner 释放也取消后台等待，避免任务脱离唯一管理生命周期。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：只取消本实例三个任务，已经交给阻塞节点工作的许可由原工作单元保持。
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

/// 业务作用：按当前快照决定本轮是否推进，慢网络与 timer 分别使用固定任务和有界数据库资源。
///
/// 参数说明：
/// - state：管理实例的弱引用，退出后不重建 owner。
/// - store：共享存储的弱引用，避免任务与资源互相保持存活。
/// - stopping：停机前首先撤销的运行权。
/// - owner：本进程独立随机身份，兼作节点租约 owner。
/// - task：固定任务用途，分别推进有限 timer 批次、单条 Outbox 或单个释放目标。
/// - cache：三个 owner 共享的最多十六份原候选缓存，timer 不读取候选。
///
/// 返回：停止或 owner 消失时结束；失败保留原持久工作，日志按状态变化及一分钟间隔限制。
async fn drive(
    state: Weak<AdminState>,
    store: Weak<Store>,
    stopping: CancellationToken,
    owner: [u8; 16],
    task: Task,
    cache: Arc<Cache>,
) {
    let mut cursor = Cursor::default();
    let mut dispatch_cursor = nasa::outbox::pgsql::AggregateCursor::default();
    let mut materials =
        crate::admin::operations::certificates::execution::release::Cursor::default();
    let mut release_turn = 0;
    let mut runtime_cursor = String::new();
    let name = crate::admin::operations::model::hex(&owner);
    let mut last: Option<(Error, Instant)> = None;
    loop {
        tokio::select! {
            biased;
            _ = stopping.cancelled() => break,
            _ = tokio::time::sleep(Duration::from_millis(500)) => {}
        }
        let (Some(state), Some(store)) = (state.upgrade(), store.upgrade()) else {
            break;
        };
        let snapshot = state.snap.load_full();
        let enabled = |family| enabled(&state, &store, &snapshot, family);
        let authorize = || running(&state, &store, &snapshot);
        if !enabled(Family::Material) {
            // 撤销独立材料运行权时释放缓存自己的秘密引用，原数据库与节点责任仍保持到合法恢复。
            store.material_cache.clear();
        }
        if authorize().is_err() {
            continue;
        }
        let run = async {
            match task {
                Task::Timers => {
                    if enabled(Family::Configuration) || enabled(Family::Material) {
                        store.advance_timers(&name, &authorize, &enabled).await?;
                    }
                    if runtime_authority::running(&state, &store, &snapshot).is_ok() {
                        runtime_tasks::advance(
                            &state,
                            &store,
                            &snapshot,
                            &owner,
                            &mut runtime_cursor,
                            false,
                        )
                        .await?;
                    }
                    Ok(())
                }
                Task::Release => {
                    let active = [
                        enabled(Family::Configuration),
                        enabled(Family::Material),
                        runtime_authority::running(&state, &store, &snapshot).is_ok(),
                    ];
                    let selected = (0..3)
                        .map(|offset| (release_turn + offset) % 3)
                        .find(|index| active[*index]);
                    if let Some(index) = selected {
                        release_turn = (index + 1) % 3;
                    }
                    match selected {
                        Some(0) => cursor.advance(&state, &store, &owner, &cache).await,
                        Some(1) => materials.advance(&state, &store, &owner).await,
                        Some(2) => {
                            runtime_tasks::advance(
                                &state,
                                &store,
                                &snapshot,
                                &owner,
                                &mut runtime_cursor,
                                true,
                            )
                            .await
                        }
                        _ => Ok(()),
                    }
                }
                Task::Dispatch => {
                    if enabled(Family::Configuration) {
                        cache.refresh(&store).await?;
                    }
                    if enabled(Family::Material) {
                        store.material_cache.refresh(&store).await?;
                    }
                    authorize()?;
                    let outbox = nasa::outbox::pgsql::PgOutbox::with_datasource(DATASOURCE)
                        .map_err(|_| Error::Unavailable)?;
                    let report = outbox
                        // 原控制权门成立后只投递一个聚合根的头事件；失败保留原行，下轮允许另一操作前进。
                        .dispatch_next_aggregate(
                            &Publisher {
                                state: &state,
                                store: &store,
                                owner: &owner,
                                cache: &cache,
                            },
                            &mut dispatch_cursor,
                            16 * 1024,
                        )
                        .await
                        .map_err(|_| Error::Unavailable)?;
                    if report.first_error.is_some() {
                        return Err(Error::Unavailable);
                    }
                    Ok(())
                }
            }
        };
        // 停机先撤销所有授权，再取消网络和数据库等待；未知 COMMIT 不能被当作未发生。
        let result = tokio::select! {
            biased;
            _ = stopping.cancelled() => break,
            result = tokio::time::timeout(Duration::from_secs(60), Box::pin(run)) => result.unwrap_or(Err(Error::OutcomeUnknown)),
        };
        match result {
            Ok(()) => {
                if last.take().is_some() {
                    tracing::info!(?task, "operations execution polling resumed");
                }
            }
            Err(error) => {
                if last.is_none_or(|(previous, at)| {
                    previous != error || at.elapsed() >= Duration::from_secs(60)
                }) {
                    tracing::warn!(?task, ?error, "operations execution polling not confirmed");
                    last = Some((error, Instant::now()));
                }
            }
        }
    }
}

/// 业务作用：按原工作流领域复验精确快照与独立执行开关，共享扫描和计时器不合并领域写权。
///
/// 参数说明：
/// - `state`：实际控制面owner。
/// - `store`：原命名数据库资源。
/// - `snapshot`：本轮共同使用的精确活动实例。
/// - `family`：原不可变工作流所属业务域。
///
/// 返回：该域当前全部运行门成立时为真；其它域开启不能改变结论。
fn enabled(
    state: &AdminState,
    store: &Store,
    snapshot: &Arc<crate::config::GatewaySnapshot>,
    family: Family,
) -> bool {
    match family {
        Family::Configuration => authority::running(state, store, snapshot).is_ok(),
        Family::Material => material_authority::running(state, store, snapshot).is_ok(),
    }
}

/// 业务作用：只在至少一个业务域有当前运行权时允许共享基础任务工作，具体迁移仍须原域再次授权。
///
/// 参数说明：
/// - `state`：实际管理角色和当前快照owner。
/// - `store`：已绑定集群的共享存储。
/// - `snapshot`：本轮领取、事务和提交复用的活动实例。
///
/// 返回：共同运行门成立时成功；所有域均关闭、快照变化或停机时拒绝读取和推进。
fn running(
    state: &AdminState,
    store: &Store,
    snapshot: &Arc<crate::config::GatewaySnapshot>,
) -> Result<(), Error> {
    if enabled(state, store, snapshot, Family::Configuration)
        || enabled(state, store, snapshot, Family::Material)
        || runtime_authority::running(state, store, snapshot).is_ok()
    {
        Ok(())
    } else {
        Err(Error::Unavailable)
    }
}
