//! 原生效果必须持有一次Entered权威，准备、查询和重投只观察同一持久节点责任。

use super::{cache, facts, Work};
use crate::{
    admin::{audit, AdminState},
    control::{
        journal::{RuntimeAdmission, RuntimePreparation},
        runtime_actions::{
            command::Phase,
            input::{decimal, Action, Kind, Selector},
            report::{Observation, Report, Stage},
        },
    },
    runtime::connections::CohortSelector,
};
use anyhow::{ensure, Context, Result};
use std::{
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

enum NativeEffect<'a> {
    Connections(CohortSelector<'a>),
    Cache(Arc<crate::cache::http::HttpCachePolicy>),
    Fact(facts::Fact),
}

/// 业务作用：在真实节点发布权和同一永久owner内推进原动作，HTTP或RPC等待取消不提前释放实际工作。
///
/// 参数说明：
/// - `state`：同一数据节点的真实注册表、审计和唯一文件事务owner。
/// - `work`：已完整验签且持当前精确权限与实际动作许可的原工作。
///
/// 返回：同一head确认的原报告；Entered未知只回读，不重新关闭连接或伪造客户端确认。
pub(super) async fn process(state: Arc<AdminState>, work: Arc<Work>) -> Result<Report> {
    work.authorize(&state)?;
    let publication = Arc::new(
        tokio::time::timeout(Duration::from_secs(2), state.apply_coordinator.lock_owned())
            .await
            .context("runtime publication capacity unavailable")?,
    );
    let observed = inspect(state.clone(), work.clone(), publication.clone()).await?;
    let phase = work.command().phase;
    if phase == Phase::Query
        || (phase == Phase::Prepare && observed.stage != Stage::Unseen)
        || (phase == Phase::Execute && observed.stage != Stage::Prepared)
    {
        work.authorize(&state)?;
        return Ok(observed);
    }
    let mut cache_receipt = None;
    if matches!(phase, Phase::Prepare | Phase::Execute) {
        native_effect(&work)?;
        if work.command().intent.action.kind() == Kind::CacheInvalidate {
            cache_receipt = cache::preflight(state.clone(), work.clone()).await?;
        }
        if matches!(
            work.command().intent.action.kind(),
            Kind::Blacklist(_) | Kind::InterfaceDisable(_)
        ) {
            // 实际共享域与原写者证据必须先成立；缺证不能先持久Entered再把纯读取失败包装成未知副作用。
            facts::preflight(state.clone(), work.clone()).await?;
        }
    }
    let baseline = if phase == Phase::Prepare {
        let observed = state
            .config_history
            .node_observation(state.snap.load_full())
            .await;
        Some(
            observed
                .baseline
                .context("runtime preparation baseline unavailable")?,
        )
    } else {
        None
    };
    if phase == Phase::Execute {
        // 先取得持久审计确认，再持久Entered；依赖失败不会在没有审计责任时调用原生效果。
        record(&state, &work, "attempt", None).await?;
        work.authorize(&state)?;
    }
    let state_for_work = state.clone();
    let work_for_native = work.clone();
    let retained_publication = publication.clone();
    let runtime = tokio::runtime::Handle::current();
    let outcome = tokio::task::spawn_blocking(move || {
        // 许可、发布锁和原会话由实际阻塞工作持有，取消外层等待不能产生无权后台写者。
        let _publication = retained_publication;
        state_for_work.config_history.with_node_action(|journal| {
            let work = &work_for_native;
            let state = &state_for_work;
            work.authorize(state)?;
            let command = work.command();
            match command.phase {
                Phase::Prepare => journal.prepare_runtime(
                    RuntimePreparation {
                        command,
                        active: work.active(),
                        baseline: baseline
                            .as_ref()
                            .context("runtime preparation evidence absent")?,
                        // 只有连接动作冻结连接分母；缓存准备不清理表示，也不借用连接截止伪造执行证据。
                        cohort_before: matches!(&command.intent.action, Action::Connections { .. })
                            .then(|| state.conn_registry.cohort_boundary()),
                    },
                    || work.authorize(state),
                ),
                Phase::Execute => {
                    let native = native_effect(work)?;
                    match journal.enter_runtime(command, || work.authorize(state))? {
                        RuntimeAdmission::Observed(report) => Ok(report),
                        RuntimeAdmission::Entered(entry) => {
                            let observation = match native {
                                NativeEffect::Connections(selector) => {
                                    let before = entry
                                        .cohort_before()
                                        .context("runtime connection cohort absent")?;
                                    // 唯一Entry已同步后才发送首次关闭信号，范围始终使用原准备截止，后来的连接不受影响。
                                    let result =
                                        state.conn_registry.close_cohort(before, selector)?;
                                    Observation::Connections {
                                        matched: result.matched.to_string(),
                                        signalled: result.signalled.to_string(),
                                        remaining: result.remaining.to_string(),
                                    }
                                }
                                NativeEffect::Cache(policy) => {
                                    // 原Entry持有唯一责任；共享提交和本机发布都由原工作复验，重投只回读原回执。
                                    runtime.block_on(cache::execute(
                                        Arc::clone(state),
                                        Arc::clone(work),
                                        policy,
                                        cache_receipt,
                                    ))?
                                }
                                NativeEffect::Fact(fact) => {
                                    // 原Entry、许可与发布锁由真实工作持有，异步事实I/O结束后才保存原结果。
                                    runtime.block_on(facts::execute(
                                        Arc::clone(state),
                                        Arc::clone(work),
                                        fact,
                                    ))?
                                }
                            };
                            entry.complete(observation)
                        }
                    }
                }
                Phase::Cancel => journal.cancel_runtime(command, || work.authorize(state)),
                Phase::Release => journal.release_runtime(command, || work.authorize(state)),
                Phase::Query => journal.read_runtime(command),
            }
        })
    })
    .await
    .context("runtime native worker did not complete")??;
    if phase == Phase::Execute && outcome.stage == Stage::Completed {
        // 完成审计失败不撤销原效果；同步回执仍可按同一操作只读恢复，不能重新执行。
        record(&state, &work, "completed", Some(200)).await?;
    }
    work.authorize(&state)?;
    Ok(outcome)
}

/// 业务作用：在同一发布权内回读原持久报告，报告查询不采样新连接或改变受理代际。
///
/// 参数说明：
/// - `state`：同一节点的唯一文件事务owner。
/// - `work`：当前会话与许可仍由真实查询持有的原工作。
/// - `publication`：保持到磁盘查询结束的同一配置发布权。
///
/// 返回：同步确认的原报告；存储、身份或当前读取权失败时拒绝，不构造成功收据。
async fn inspect(
    state: Arc<AdminState>,
    work: Arc<Work>,
    publication: Arc<tokio::sync::OwnedMutexGuard<()>>,
) -> Result<Report> {
    tokio::task::spawn_blocking(move || {
        let _publication = publication;
        state.config_history.with_node_action(|journal| {
            work.authorize(&state)?;
            let report = journal.read_runtime(work.command())?;
            work.authorize(&state)?;
            Ok(report)
        })
    })
    .await
    .context("runtime query worker did not complete")?
}

/// 业务作用：在受理责任与实际Entered之前验证当前节点的原生执行范围，能力缺席不得留下伪受理。
///
/// 参数说明：
/// - `work`：已完成共同输入和权限校验的原工作。
///
/// 返回：已绑定的连接范围、缓存策略或原生事实；目标缺席和角色不一致拒绝，实际共享域由受理前检查复验。
fn native_effect(work: &Work) -> Result<NativeEffect<'_>> {
    let intent = &work.command().intent;
    match &intent.action {
        Action::Connections {
            ..
        } => Ok(NativeEffect::Connections(connection_selector(
            &intent.action,
        )?)),
        Action::CacheInvalidate {
            ..
        } => Ok(NativeEffect::Cache(cache::prepare(work)?)),
        Action::Blacklist {
            ..
        }
        | Action::InterfaceDisable {
            ..
        } => Ok(NativeEffect::Fact(facts::prepare(work)?)),
    }
}

/// 业务作用：把冻结选择器映射到同一注册表原生扫描，解析失败必须发生在授予Entry之前。
///
/// 参数说明：
/// - `action`：完整签名中的固定业务动作。
///
/// 返回：四种有限连接范围；非连接动作拒绝，不自动改写成全局扫描。
fn connection_selector(action: &Action) -> Result<CohortSelector<'_>> {
    let Action::Connections {
        selector,
    } = action
    else {
        anyhow::bail!("runtime native effect is unavailable");
    };
    Ok(match selector {
        Selector::Route {
            route,
        } => CohortSelector::Route(route),
        Selector::Ip {
            ip,
        } => CohortSelector::Ip(*ip),
        Selector::Consumer {
            consumer,
        } => CohortSelector::Consumer(consumer),
        Selector::Stale {
            before,
            ..
        } => CohortSelector::OlderThan(decimal(before)?),
    })
}

/// 业务作用：为不可回滚效果持久记录原主体与意图摘要，不把选择器、凭据或请求正文写入审计。
///
/// 参数说明：
/// - `state`：同一发布权保护的真实审计owner。
/// - `work`：已经冻结实际主体、动作及目标的原工作。
/// - `phase`：固定attempt或completed阶段。
/// - `status`：只有已确认原生结果的completed使用成功状态。
///
/// 返回：完整持久审计确认后成功；失败不证明已经进入的原效果没有发生。
async fn record(state: &AdminState, work: &Work, phase: &str, status: Option<u16>) -> Result<()> {
    let intent = &work.command().intent;
    let (resource, action) = intent.action.kind().permission();
    let digest = intent
        .fingerprint()?
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    let workspace = if intent.scope == "platform" {
        None
    } else {
        let id = intent
            .scope
            .strip_prefix("workspace.")
            .context("runtime audit scope unavailable")?;
        // 归属来自仍受发布权保护的原快照；工作区只委派精确缓存动作，不获得历史连接或全局事实写权。
        ensure!(
            intent.action.kind() == Kind::CacheInvalidate,
            "runtime workspace effect is unavailable"
        );
        Some(audit::WorkspaceAudit {
            binding: work
                .active()
                .ownership
                .binding(id)
                .context("runtime audit workspace is absent")?,
            candidate_sha256: digest.clone(),
            approved_by: None,
        })
    };
    state
        .audit
        .record_required(audit::AdminAuditPayload {
            workspace,
            ts_ms: SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis(),
            principal: intent.principal.clone(),
            method: "GRPC".into(),
            path: "/management/runtime-actions".into(),
            resource: audit::resource_name(resource).into(),
            action: audit::action_name(action).into(),
            phase: phase.into(),
            status,
            query_sha256: Some(digest),
            config_version: work.active().version,
        })
        .await
}
