//! 本机L1与共享L2责任分开处理，原共享收据只供观察，不授予第二次代号推进。

use super::Work;
use crate::{
    admin::AdminState,
    cache::http::HttpCachePolicy,
    config::GatewaySnapshot,
    control::runtime_actions::{
        command::{EffectRole, Phase},
        input::Action,
        inspection::EffectAuthority,
        report::Observation,
        shared::Receipt,
    },
};
use anyhow::{ensure, Context, Result};
use std::sync::Arc;

/// 业务作用：从原配置选择精确缓存策略，目标缺席或本机/共享责任不一致时拒绝进入副作用。
///
/// 参数说明：
/// - `work`：已经冻结主体、动作与配置的实际工作。
///
/// 返回：原路由缓存策略；没有策略、错误角色或缺少共享制品能力时拒绝。
pub(super) fn prepare(work: &Work) -> Result<Arc<HttpCachePolicy>> {
    let policy = policy(work.active(), &work.command().intent.action)
        .context("runtime cache target is absent")?;
    let shared = work.command().intent.target.effect != EffectRole::Local;
    // 原角色属于持久完整分母；实际共享策略不能退回每节点本机清理而虚称完成。
    ensure!(
        policy.l2_enabled() == shared && (!shared || cfg!(feature = "redis-runtime")),
        "runtime cache role and native backend differ"
    );
    Ok(policy)
}

/// 业务作用：只读取当前实际缓存后端的永久域，不清理表示、不推进代号，也不从URL推断分组。
///
/// 参数说明：
/// - `state`：当前发布锁内的真实缓存运行时。
/// - `active`：同一原配置及可信归属目录。
/// - `action`：固定缓存目标。
/// - `cluster`：节点永久基线确认的原集群。
///
/// 返回：本机或实际共享域；缺策略、缺域或缺制品能力为空，依赖坏值与读取错误拒绝。
pub(super) async fn inspection(
    state: &AdminState,
    active: &GatewaySnapshot,
    action: &Action,
    cluster: &str,
) -> Result<Option<EffectAuthority>> {
    let Some(policy) = policy(active, action) else {
        return Ok(None);
    };
    if !policy.l2_enabled() {
        return Ok(Some(EffectAuthority::Local));
    }
    #[cfg(feature = "redis-runtime")]
    {
        target(state, active, action)?
            .authority(cluster)
            .await?
            .map(|authority| {
                Ok(EffectAuthority::Shared {
                    group: authority.group(cluster)?,
                })
            })
            .transpose()
    }
    #[cfg(not(feature = "redis-runtime"))]
    {
        let _ = (state, cluster);
        Ok(None)
    }
}

/// 业务作用：在Entered之前核对真实分组，观察者执行须已确认原写者收据且不借此取得发布权。
///
/// 参数说明：
/// - `state`：同一实际节点及后端。
/// - `work`：持当前会话、许可和原绝对期限的工作。
///
/// 返回：观察者保留原完整收据，其它角色为空；缺域、异域或当前资格失效时拒绝受理。
pub(super) async fn preflight(state: Arc<AdminState>, work: Arc<Work>) -> Result<Option<Receipt>> {
    work.authorize(&state)?;
    let intent = &work.command().intent;
    let actual = inspection(
        &state,
        work.active(),
        &intent.action,
        &intent.target.baseline.cluster_id,
    )
    .await?
    .context("runtime cache authority unavailable")?;
    work.authorize(&state)?;
    let expected = match &intent.target.effect {
        EffectRole::Local => EffectAuthority::Local,
        EffectRole::SharedWriter {
            group,
        }
        | EffectRole::SharedObserver {
            group,
            ..
        } => EffectAuthority::Shared {
            group: group.clone(),
        },
    };
    // 共享后端更换不能在此改选写者、缩小分母或把原操作改成本机失效。
    ensure!(
        actual == expected,
        "runtime cache original authority differs"
    );
    let receipt = if work.command().phase == Phase::Execute
        && matches!(intent.target.effect, EffectRole::SharedObserver { .. })
    {
        #[cfg(feature = "redis-runtime")]
        {
            let check = authority_check(state.clone(), work.clone());
            Some(
                target(&state, work.active(), &intent.action)?
                    .receipt(intent, &check)
                    .await?,
            )
        }
        #[cfg(not(feature = "redis-runtime"))]
        anyhow::bail!("runtime shared cache backend unavailable")
    } else {
        None
    };
    work.authorize(&state)?;
    Ok(receipt)
}

/// 业务作用：让唯一Entered工作承担本机清理或共享原责任，重投由持久节点回执拦截。
///
/// 参数说明：
/// - `state`：同一发布锁内的真实节点资源。
/// - `work`：持原工作许可及会话的唯一责任。
/// - `policy`：Entered前编译的原精确路由缓存。
/// - `original`：仅观察者在Entered前只读确认的原收据。
///
/// 返回：已知L2与本机观察分别记账；传输未知保留Entered，不能自动重新推进代号。
pub(super) async fn execute(
    state: Arc<AdminState>,
    work: Arc<Work>,
    policy: Arc<HttpCachePolicy>,
    original: Option<Receipt>,
) -> Result<Observation> {
    if work.command().intent.target.effect == EffectRole::Local {
        // 原本机责任已经持久Entered，清理只在首次执行发生，后来回填由原回执重投保护。
        policy.invalidate_all();
        return Ok(Observation::Cache {
            l1_invalidated: true,
            l2_advanced: false,
            generation: None,
            generation_epoch: None,
        });
    }
    #[cfg(feature = "redis-runtime")]
    {
        execute_shared(state, work, policy, original).await
    }
    #[cfg(not(feature = "redis-runtime"))]
    {
        let _ = (state, original);
        anyhow::bail!("runtime shared cache backend unavailable")
    }
}

/// 业务作用：从完整原配置选择路由策略，浏览器或消息不能传入任意缓存指针。
///
/// 参数说明：
/// - `active`：受理时冻结的配置。
/// - `action`：原固定入口和路由动作。
///
/// 返回：精确策略或目标缺席，不自动选择同名其它入口。
fn policy(active: &GatewaySnapshot, action: &Action) -> Option<Arc<HttpCachePolicy>> {
    let Action::CacheInvalidate {
        proxy,
        route,
    } = action
    else {
        return None;
    };
    active
        .proxy(proxy)
        .and_then(|proxy| proxy.router.route_by_id(route))
        .and_then(|route| route.http_cache.clone())
}

/// 业务作用：将原业务目标和服务端归属映射到同一实际后端代，不能由操作输入指定Redis键。
///
/// 参数说明：
/// - `state`：当前发布锁保护的真实缓存运行时。
/// - `active`：冻结的原归属目录。
/// - `action`：精确入口与路由。
///
/// 返回：实际共享目标；目标种类错误或后端未装配时拒绝，不退回本机清理。
#[cfg(feature = "redis-runtime")]
fn target(
    state: &AdminState,
    active: &GatewaySnapshot,
    action: &Action,
) -> Result<crate::cache::http::actions::Target> {
    let Action::CacheInvalidate {
        proxy,
        route,
    } = action
    else {
        anyhow::bail!("runtime cache action required")
    };
    let namespace = active
        .ownership
        .route_owner(proxy, route)
        .map(|owner| owner.namespace());
    state
        .http_cache
        .runtime_action_target(proxy, route, namespace)
        .context("runtime shared cache backend unavailable")
}

/// 业务作用：在唯一共享写者或只读观察者责任下推进本机状态，已知共享提交不能因随后失权被抹去。
///
/// 参数说明：
/// - `state`：同一原节点资源。
/// - `work`：全程保留许可、原会话和绝对期限的实际工作。
/// - `policy`：原精确缓存策略。
/// - `original`：观察者Entered前已确认的原收据，不包含可复用的发布快照。
///
/// 返回：原收据与实际L1观察；写入未知失败且不重发，失权或只读观察失败只记录L1未确认。
#[cfg(feature = "redis-runtime")]
async fn execute_shared(
    state: Arc<AdminState>,
    work: Arc<Work>,
    policy: Arc<HttpCachePolicy>,
    original: Option<Receipt>,
) -> Result<Observation> {
    use crate::control::runtime_actions::shared::Effect;
    let intent = &work.command().intent;
    let target = target(&state, work.active(), &intent.action)?;
    let check = authority_check(state.clone(), work.clone());
    let writer = matches!(intent.target.effect, EffectRole::SharedWriter { .. });
    let receipt = if writer {
        let applied = target.commit(intent, &check).await?;
        // 只有首次已知提交可广播；传输未知已提前返回，观察者和原收据回读不会再次发布提示。
        if applied.committed
            && check().is_ok()
            && target
                .announce(intent, &applied.receipt, &check)
                .await
                .is_err()
        {
            tracing::warn!("runtime shared cache invalidation hint unavailable");
        }
        applied.receipt
    } else {
        original.context("runtime cache original observer receipt absent")?
    };
    let observed = if check().is_ok() {
        target
            .observe(&policy, intent, &check)
            .await
            .is_ok_and(|actual| actual == receipt)
    } else {
        false
    };
    let Effect::Cache {
        epoch,
        generation,
    } = receipt.effect
    else {
        anyhow::bail!("runtime cache receipt kind differs")
    };
    Ok(Observation::Cache {
        l1_invalidated: observed,
        l2_advanced: writer,
        generation: Some(generation),
        generation_epoch: Some(epoch),
    })
}

/// 业务作用：让缓存网络等待与后续发布持有原真实工作，取消外层请求不能释放仍在执行的许可。
///
/// 参数说明：
/// - `state`：原实际节点。
/// - `work`：原签名、会话及许可持有者。
///
/// 返回：当前资格复验闭包，不创建第二份许可或延长原期限。
#[cfg(feature = "redis-runtime")]
fn authority_check(
    state: Arc<AdminState>,
    work: Arc<Work>,
) -> crate::runtime::state::actions::facts::AuthorityCheck {
    Arc::new(move || work.authorize(&state))
}
