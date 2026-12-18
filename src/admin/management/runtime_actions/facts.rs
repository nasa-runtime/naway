//! 事实写入与本机观察分别记账，结果查询不能续期、重放写入或再次发送连接信号。

mod shared;
mod store;

pub(super) use shared::inspection;

use super::Work;
use crate::{
    admin::AdminState,
    control::runtime_actions::{
        command::EffectRole,
        input::{decimal, Action},
        report::Observation,
    },
    runtime::state::DynamicStore,
    security::blacklist::notification,
};
use anyhow::{ensure, Context, Result};
use serde_json::Value;
use std::net::IpAddr;

pub(super) enum Fact {
    Blacklist {
        ip: IpAddr,
        blocked: bool,
        value: Option<Value>,
        ttl_ms: Option<u64>,
    },
    Interface {
        id: String,
        value: Option<Vec<u8>>,
    },
}

/// 业务作用：在节点持久受理前编译精确事实，角色须匹配实际后端，绝对期限取原意图而非执行时刻。
///
/// 参数说明：
/// - `work`：已验签并绑定原配置、主体和目标的工作。
///
/// 返回：已校验正文；角色与后端不一致、关闭态或非事实动作拒绝，不留下准备责任。
pub(super) fn prepare(work: &Work) -> Result<Fact> {
    let intent = &work.command().intent;
    let config = &work.active().runtime_state;
    let supported = match config.store.backend.trim().to_ascii_lowercase().as_str() {
        "" | "file" | "local" => intent.target.effect == EffectRole::Local,
        "redis" | "nacos" => intent.target.effect != EffectRole::Local,
        _ => false,
    };
    // 共享源只能走唯一写者和只读观察协议，不能把各节点本地写入累加为多个共享效果。
    ensure!(supported, "runtime fact role and native backend differ");
    let mut input = intent.action.clone().prepare(String::new())?;
    if let Some(expires_at_ms) = &intent.expires_at_ms {
        let value = input
            .value
            .as_mut()
            .context("runtime fact value is absent")?;
        value["expire_at_unix_ms"] = serde_json::json!(decimal(expires_at_ms)?);
    }
    match &intent.action {
        Action::Blacklist {
            ip,
            blocked,
            ..
        } => {
            ensure!(config.blacklist.enabled, "runtime blacklist is disabled");
            Ok(Fact::Blacklist {
                ip: crate::io::net::canonical_ip(*ip),
                blocked: *blocked,
                value: input.value,
                ttl_ms: input.ttl_ms,
            })
        }
        Action::InterfaceDisable {
            id,
            ..
        } => {
            ensure!(
                config.interface_disable.enabled,
                "runtime interface disable is disabled"
            );
            Ok(Fact::Interface {
                id: id.clone(),
                value: input.value.as_ref().map(serde_json::to_vec).transpose()?,
            })
        }
        _ => anyhow::bail!("runtime fact kind is unavailable"),
    }
}

/// 业务作用：由唯一Entered工作执行原事实责任，把权威写入与只读观察分别保存在原回执。
///
/// 参数说明：
/// - `state`：由同一发布锁保护的实际节点运行资源。
/// - `work`：持原许可、当前会话与绝对期限的工作。
/// - `fact`：在Entered前已编译的精确原事实。
///
/// 返回：原写者或观察者的实际结果；写入未知保留Entered，已确认后失权或刷新失败不声称本机观察成功。
pub(super) async fn execute(
    state: std::sync::Arc<AdminState>,
    work: std::sync::Arc<Work>,
    fact: Fact,
) -> Result<Observation> {
    if work.command().intent.target.effect != EffectRole::Local {
        return shared::execute(state, work, fact).await;
    }
    execute_local(&state, &work, fact).await
}

/// 业务作用：在实际Entered之前核对共享域，观察者执行还须看到原写者真实收据。
///
/// 参数说明：
/// - `state`：同一实际节点与冻结的原事实后端。
/// - `work`：原许可、会话及绝对期限仍有效的工作。
///
/// 返回：当前实际域与原责任一致时成功；缺失、异域或观察证据不足不留下Entered责任。
pub(super) async fn preflight(
    state: std::sync::Arc<AdminState>,
    work: std::sync::Arc<Work>,
) -> Result<()> {
    shared::preflight(state, work).await
}

/// 业务作用：由唯一Entered责任执行File本机事实，原生多步写入与本机观察分别复验资格。
///
/// 参数说明：
/// - `state`：同一发布锁内的本机资源。
/// - `work`：持原许可、当前会话与绝对期限的工作。
/// - `fact`：原意图已经编译的精确事实。
///
/// 返回：确认写入后的本机观察；写入未知保留Entered，已写后失权只记录未观察。
async fn execute_local(state: &AdminState, work: &Work, fact: Fact) -> Result<Observation> {
    let store = store::Store {
        state,
        work,
        inner: state.dynamic_store.current(),
    };
    match fact {
        Fact::Blacklist {
            ip,
            blocked,
            mut value,
            ttl_ms,
        } => {
            let collection = &work.active().runtime_state.blacklist.collection;
            let plan = state.blacklist.notifications.plan();
            let expires_at = work
                .command()
                .intent
                .expires_at_ms
                .as_deref()
                .map(decimal)
                .transpose()?
                .map(|value| value as i64);
            let event = state.blacklist.create_event(
                if blocked {
                    notification::Action::Ban
                } else {
                    notification::Action::Unban
                },
                ip,
                &work.command().intent.principal,
                notification::Source::Admin,
                expires_at,
            )?;
            if let Some(value) = value.as_mut() {
                value["notification"] = serde_json::to_value(&event)?;
                store
                    .put(collection, &ip.to_string(), &serde_json::to_vec(value)?)
                    .await?;
            } else {
                // 规范与映射地址沿用同一原生撤销体，每个后端删除仍由受限视图重新验权。
                crate::security::blacklist::revoke_ip(&store, collection, ip).await?;
            }
            // 已确认的事实先登记真实操作；失权不抹掉已发生的写入，也不授予后续通知或路由发布权。
            state.blacklist.record_event(&event, ttl_ms);
            if work.authorize(state).is_err() {
                return Ok(observed(false, 0));
            }
            state.blacklist.notifications.publish(&event, plan);
            let published = state
                .blacklist
                .refresh_authorized_from_store(&store, collection, || work.authorize(state))
                .await
                .unwrap_or(false);
            // 只在当前事实确实发布且仍有权时发送连接信号；通知或刷新完成均不能延长原TTL。
            let closed = if published
                && blocked
                && work.authorize(state).is_ok()
                && state.blacklist.is_blocked(ip)
            {
                state.conn_registry.close_by_ip(ip)
            } else {
                0
            };
            Ok(observed(published, closed as u64))
        }
        Fact::Interface {
            id,
            value,
        } => {
            let collection = &work.active().runtime_state.interface_disable.collection;
            if let Some(value) = value {
                store.put(collection, &id, &value).await?;
            } else {
                store.delete(collection, &id).await?;
            }
            let published = state
                .interface_disable
                .refresh_authorized_from_store(&store, collection, || work.authorize(state))
                .await
                .unwrap_or(false);
            Ok(observed(published, 0))
        }
    }
}

/// 业务作用：将确认写入后的本机观察编码为有限回执，刷新缺席不升级为整体效果完成。
///
/// 参数说明：
/// - `published`：本次完整读取是否实际发布到数据面。
/// - `close_signals`：本次实际发出的连接关闭信号数，不代表对端确认。
///
/// 返回：权威写入已确认且本机观察如实独立的事实回执。
fn observed(published: bool, close_signals: u64) -> Observation {
    Observation::Fact {
        authority_written: true,
        local_observed: published,
        close_signals: close_signals.to_string(),
    }
}
