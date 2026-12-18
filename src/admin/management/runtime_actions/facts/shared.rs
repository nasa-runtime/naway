//! 共享写者只承担一次权威提交，观察者仅凭原收据刷新本机状态，不重放写入或业务通知。

use super::{Fact, Work};
use crate::{
    admin::AdminState,
    config::GatewaySnapshot,
    control::runtime_actions::{
        command::{EffectRole, Phase},
        input::{decimal, Action},
        inspection::EffectAuthority,
        report::Observation,
    },
    runtime::state::actions::{
        self,
        facts::{AuthorityCheck, Mutation},
        snapshot,
    },
    security::blacklist::notification,
};
use anyhow::{ensure, Context, Result};
use std::sync::Arc;

/// 业务作用：只从实际已初始化后端读取事实分组，配置地址或浏览器声明不能决定共享写者。
///
/// 参数说明：
/// - `state`：同一发布权内的实际后端。
/// - `active`：当前已验证的原配置快照。
/// - `action`：固定原生事实动作。
/// - `cluster`：真实节点基线的永久集群。
///
/// 返回：File本机或实际共享域；关闭态和缺域不支持，依赖故障与坏元信息明确拒绝。
pub(in crate::admin::management::runtime_actions) async fn inspection(
    state: &AdminState,
    active: &GatewaySnapshot,
    action: &Action,
    cluster: &str,
) -> Result<Option<EffectAuthority>> {
    let config = &active.runtime_state;
    let collection = match action {
        Action::Blacklist {
            ..
        } if config.blacklist.enabled => &config.blacklist.collection,
        Action::InterfaceDisable {
            ..
        } if config.interface_disable.enabled => &config.interface_disable.collection,
        _ => return Ok(None),
    };
    if matches!(
        config.store.backend.trim().to_ascii_lowercase().as_str(),
        "" | "file" | "local"
    ) {
        return Ok(Some(EffectAuthority::Local));
    }
    // 没有实际永久域时不能借同名配置推断共享成功，也不在条件读取中初始化后端。
    let authority = actions::authority(&state.dynamic_store.current(), collection, cluster).await?;
    authority
        .map(|authority| {
            Ok(EffectAuthority::Shared {
                group: authority.group(cluster)?,
            })
        })
        .transpose()
}

/// 业务作用：在持久Entered之前核对实际分组，观察者执行必须已有原写者真实收据。
///
/// 参数说明：
/// - `state`：持同一配置发布权的实际节点。
/// - `work`：持唯一许可、原意图与当前会话的工作。
///
/// 返回：实际角色和原证据成立时成功；缺域、域更换和证据不足拒绝受理或进入副作用。
pub(super) async fn preflight(state: Arc<AdminState>, work: Arc<Work>) -> Result<()> {
    work.authorize(&state)?;
    let intent = &work.command().intent;
    let actual = inspection(
        &state,
        work.active(),
        &intent.action,
        &intent.target.baseline.cluster_id,
    )
    .await?
    .context("runtime fact authority unavailable")?;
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
    // 原角色已经属于持久完整分母，域更换不能在此改选另一个写者或退回本机重复写入。
    ensure!(
        actual == expected,
        "runtime fact original authority differs"
    );
    if work.command().phase == Phase::Execute {
        if let EffectRole::SharedObserver {
            ..
        } = intent.target.effect
        {
            let check = authority_check(state.clone(), work.clone());
            // 这里只确认原收据，不保留快照供发布；实际刷新仍须先领取本机发布令牌再重新原子读取。
            snapshot::capture(
                &state.dynamic_store.current(),
                collection(&work)?,
                intent,
                &check,
            )
            .await?;
        }
    }
    work.authorize(&state)
}

/// 业务作用：由唯一Entered责任完成共享写入或只读观察，各节点只发布自己的真实本机状态。
///
/// 参数说明：
/// - `state`：同一发布锁内的实际节点资源。
/// - `work`：持原工作许可、主体、期限及共享责任的工作。
/// - `fact`：原精确事实种类，参数已在受理前编译。
///
/// 返回：共享写入与本机观察分别记账；未知写保持Entered，不自动换写者或再次发送原事件。
pub(super) async fn execute(
    state: Arc<AdminState>,
    work: Arc<Work>,
    fact: Fact,
) -> Result<Observation> {
    let collection = collection(&work)?.to_owned();
    let intent = Arc::new(work.command().intent.clone());
    let store = state.dynamic_store.current();
    let notification_plan = state.blacklist.notifications.plan();
    let check = authority_check(state.clone(), work.clone());
    let writer = match &intent.target.effect {
        EffectRole::SharedWriter {
            ..
        } => true,
        EffectRole::SharedObserver {
            ..
        } => false,
        EffectRole::Local => anyhow::bail!("runtime shared fact role unavailable"),
    };
    let event = if writer {
        if let Fact::Blacklist {
            ip,
            blocked,
            ..
        } = &fact
        {
            Some(
                state.blacklist.create_event(
                    if *blocked {
                        notification::Action::Ban
                    } else {
                        notification::Action::Unban
                    },
                    *ip,
                    &intent.principal,
                    notification::Source::Admin,
                    intent
                        .expires_at_ms
                        .as_deref()
                        .map(decimal)
                        .transpose()?
                        .map(|value| value as i64),
                )?,
            )
        } else {
            None
        }
    } else {
        None
    };
    let mut committed_receipt = None;
    if writer {
        let stored_event = event
            .as_ref()
            .filter(|event| event.action == notification::Action::Ban);
        let mutation = Mutation::from_intent(&intent, stored_event)?;
        let applied =
            actions::facts::commit(&store, &collection, intent.clone(), mutation, check.clone())
                .await?;
        committed_receipt = Some(applied.receipt.clone());
        if applied.committed {
            if let Some(event) = &event {
                let ttl = match &fact {
                    Fact::Blacklist {
                        ttl_ms,
                        ..
                    } => *ttl_ms,
                    _ => None,
                };
                // 真实已提交的原事件即使随后失权也须保留本机事实记录，不能重建身份后补发。
                state.blacklist.record_event(event, ttl);
            }
            if check().is_ok()
                && actions::facts::announce(&store, &collection, &intent, stored_event, &check)
                    .await
                    .is_err()
            {
                tracing::warn!("runtime shared fact change hint unavailable");
            }
            if check().is_ok() {
                if let Some(event) = &event {
                    state
                        .blacklist
                        .notifications
                        .publish(event, notification_plan);
                }
            }
        }
    }
    if check().is_err() {
        return Ok(observed(writer, false, 0));
    }
    let view = snapshot::Store::new(store, collection.clone(), intent, check.clone());
    let published = match &fact {
        Fact::Blacklist {
            ..
        } => {
            state
                .blacklist
                .refresh_authorized_from_store(&view, &collection, || check())
                .await
        }
        Fact::Interface {
            ..
        } => {
            state
                .interface_disable
                .refresh_authorized_from_store(&view, &collection, || check())
                .await
        }
    }
    .unwrap_or(false);
    let confirmed = view
        .observed_receipt()
        .ok()
        .flatten()
        .is_some_and(|receipt| {
            committed_receipt
                .as_ref()
                .is_none_or(|written| written == receipt)
        });
    // 完整原收据、当前发布令牌和当前资格缺一不可；观察失败不能用旧缓存计作本次成功。
    let published = published && confirmed;
    let close_signals = match fact {
        Fact::Blacklist {
            ip,
            blocked: true,
            ..
        } if published && check().is_ok() && state.blacklist.is_blocked(ip) => {
            state.conn_registry.close_by_ip(ip) as u64
        }
        _ => 0,
    };
    Ok(observed(writer, published, close_signals))
}

/// 业务作用：把事实动作约束到当前原配置绑定的单一集合，不能以动作输入选择任意后端路径。
///
/// 参数说明：
/// - `work`：已经冻结原动作和配置的工作。
///
/// 返回：原事实集合；非事实动作拒绝。
fn collection(work: &Work) -> Result<&str> {
    match work.command().intent.action {
        Action::Blacklist {
            ..
        } => Ok(&work.active().runtime_state.blacklist.collection),
        Action::InterfaceDisable {
            ..
        } => Ok(&work.active().runtime_state.interface_disable.collection),
        _ => anyhow::bail!("runtime shared fact collection unavailable"),
    }
}

/// 业务作用：让后端actor和每次后续步骤持有真实原工作并复验当前资格，等待取消不提前释放许可。
///
/// 参数说明：
/// - `state`：原实际节点资源。
/// - `work`：同一持久操作及会话的实际许可持有者。
///
/// 返回：持原工作引用的复验门；不创建第二个工作许可或延长原期限。
fn authority_check(state: Arc<AdminState>, work: Arc<Work>) -> AuthorityCheck {
    Arc::new(move || work.authorize(&state))
}

/// 业务作用：分别编码唯一共享写者与每个本机观察结果，不把观察者累加为第二次权威写入。
///
/// 参数说明：
/// - `writer`：原责任是否为共享写者。
/// - `published`：本次完整原快照是否实际发布到本机。
/// - `close_signals`：本机确实发送的关闭信号数量。
///
/// 返回：不承诺客户端确认的精确事实观察。
fn observed(writer: bool, published: bool, close_signals: u64) -> Observation {
    Observation::Fact {
        authority_written: writer,
        local_observed: published,
        close_signals: close_signals.to_string(),
    }
}
