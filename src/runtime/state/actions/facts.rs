//! 共享事实效果与原收据在同一后端事务提交，异域或未知结果不触发替代写入。

#[cfg(any(test, feature = "nacos-sdk", feature = "redis-runtime"))]
use super::{decode_control, Control};
#[cfg(any(test, feature = "nacos-sdk", feature = "redis-runtime"))]
use crate::control::runtime_actions::shared::{operation, Effect};
use crate::{
    control::runtime_actions::{
        command::{EffectRole, Intent},
        input::{decimal, Action, Kind},
        shared::Receipt,
    },
    runtime::state::{validate_dynamic_key, DynamicStore, MAX_DYNAMIC_VALUE_BYTES},
    security::blacklist::notification::{self, Event},
};
use anyhow::{ensure, Context, Result};
use std::{collections::BTreeMap, sync::Arc};

pub(crate) type AuthorityCheck = Arc<dyn Fn() -> Result<()> + Send + Sync>;

#[derive(PartialEq, Eq)]
pub(crate) struct Mutation {
    entries: BTreeMap<String, Option<Vec<u8>>>,
}

pub(crate) struct Applied {
    pub(crate) receipt: Receipt,
    pub(crate) committed: bool,
}

pub(in crate::runtime::state) struct Write {
    pub(super) intent: Arc<Intent>,
    pub(super) mutation: Mutation,
    pub(super) check: AuthorityCheck,
}

impl Mutation {
    /// 业务作用：直接从原签名意图构造事实原文，调用方不能另选键、改写响应或重新计算TTL。
    ///
    /// 参数说明：
    /// - `intent`：已经冻结的原事实动作及绝对期限。
    /// - `event`：封禁写入携带的原事件，其主体、地址、来源和期限须与意图相同。
    ///
    /// 返回：单个原事实或同一IPv4的两种精确撤销键；额外事件、错字段及非事实动作拒绝。
    pub(crate) fn from_intent(intent: &Intent, event: Option<&Event>) -> Result<Self> {
        intent.validate()?;
        let mut prepared = intent.action.clone().prepare(String::new())?;
        if let Some(expires) = &intent.expires_at_ms {
            prepared
                .value
                .as_mut()
                .context("runtime expiring fact is absent")?["expire_at_unix_ms"] =
                serde_json::json!(decimal(expires)?);
        }
        let mut entries = BTreeMap::new();
        match &intent.action {
            Action::Blacklist {
                ip,
                blocked,
                ..
            } => {
                let ip = crate::io::net::canonical_ip(*ip);
                if *blocked {
                    let event = event.context("runtime shared ban event is absent")?;
                    event.validate()?;
                    ensure!(
                        event.action == notification::Action::Ban
                            && event.source == notification::Source::Admin
                            && event.actor == intent.principal
                            && event.ip == ip.to_string()
                            && event.expire_at_unix_ms == intent.expires_at_ms,
                        "runtime shared ban event differs from original intent"
                    );
                    let value = prepared
                        .value
                        .as_mut()
                        .context("runtime shared ban fact is absent")?;
                    value["notification"] = serde_json::to_value(event)?;
                    entries.insert(ip.to_string(), Some(serde_json::to_vec(value)?));
                } else {
                    ensure!(event.is_none(), "runtime unban has no stored event");
                    entries.insert(ip.to_string(), None);
                    if let std::net::IpAddr::V4(ip) = ip {
                        entries.insert(ip.to_ipv6_mapped().to_string(), None);
                    }
                }
            }
            Action::InterfaceDisable {
                id,
                ..
            } => {
                ensure!(
                    event.is_none(),
                    "runtime interface fact cannot carry a ban event"
                );
                entries.insert(
                    id.clone(),
                    prepared
                        .value
                        .as_ref()
                        .map(serde_json::to_vec)
                        .transpose()?,
                );
            }
            _ => anyhow::bail!("runtime shared mutation is not a fact"),
        }
        Ok(Self {
            entries,
        })
    }

    /// 业务作用：在实际后端事务入口重新核对编译结果，另一意图的事实正文不能借原收据取得成功。
    ///
    /// 参数说明：
    /// - `intent`：此次实际事务的原签名意图。
    ///
    /// 返回：键、原文、绝对期限及嵌入事件与原意图完全一致时成功，否则拒绝整个事务。
    fn validate(&self, intent: &Intent) -> Result<()> {
        let event: Option<Event> = if matches!(intent.action.kind(), Kind::Blacklist(true)) {
            let ip = match &intent.action {
                Action::Blacklist {
                    ip,
                    ..
                } => crate::io::net::canonical_ip(*ip).to_string(),
                _ => unreachable!(),
            };
            let bytes = self
                .entries
                .get(&ip)
                .and_then(Option::as_ref)
                .context("runtime original ban value absent")?;
            let value: serde_json::Value = serde_json::from_slice(bytes)?;
            value
                .get("notification")
                .cloned()
                .map(serde_json::from_value)
                .transpose()?
        } else {
            None
        };
        ensure!(
            self == &Self::from_intent(intent, event.as_ref())?,
            "runtime mutation differs from original intent"
        );
        Ok(())
    }
}

impl Write {
    /// 业务作用：限定原子写入只承担原指定共享事实写者责任，存储适配不能扩大动作或事实数量。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：原意图、单次事实及当前资格均有效时成功；本地角色、观察者、缓存和超限变更拒绝。
    fn validate(&self) -> Result<()> {
        self.intent.validate()?;
        // 观察者只有读取实际原收据的资格，不能因调用了内部适配而取得共享写权。
        let shared_writer = matches!(&self.intent.target.effect, EffectRole::SharedWriter { .. });
        ensure!(
            shared_writer
                && matches!(
                    self.intent.action.kind(),
                    Kind::Blacklist(_) | Kind::InterfaceDisable(_)
                ),
            "runtime shared fact writer is required"
        );
        ensure!(
            (1..=2).contains(&self.mutation.entries.len()),
            "runtime shared fact mutation count differs"
        );
        let mut total = 0usize;
        for (key, value) in &self.mutation.entries {
            validate_dynamic_key(key)?;
            if let Some(value) = value {
                total = total
                    .checked_add(value.len())
                    .context("runtime fact bytes overflow")?;
            }
        }
        ensure!(
            total <= MAX_DYNAMIC_VALUE_BYTES,
            "runtime fact mutation exceeds limit"
        );
        self.mutation.validate(&self.intent)?;
        (self.check)()
    }

    /// 业务作用：只在实际永久域中生成原操作的事实收据，已有同一收据只回读而不再次修改后来事实。
    ///
    /// 参数说明：
    /// - `bytes`：此次实际后端返回的完整控制正文。
    ///
    /// 返回：原控制记录、完整原收据与是否需要首次提交；异域或矛盾旧收据拒绝。
    #[cfg(any(test, feature = "nacos-sdk", feature = "redis-runtime"))]
    fn control(&self, bytes: &[u8]) -> Result<(Control, Applied)> {
        let mut control = decode_control(bytes, &self.intent.target.baseline.cluster_id)?;
        let receipt = Receipt {
            schema: 1,
            group: control
                .authority
                .group(&self.intent.target.baseline.cluster_id)?,
            operation_sha256: operation(&self.intent)?,
            writer: self.intent.target.node_id.clone(),
            effect: Effect::Fact,
        };
        receipt.validate(&self.intent, &control.authority)?;
        if let Some(previous) = &control.receipt {
            if previous.operation_sha256 == receipt.operation_sha256 {
                // 已有原收据证明首次效果已经提交；即使当前事实被合法改写，也不得重放旧值。
                ensure!(
                    previous == &receipt,
                    "runtime original fact receipt differs"
                );
                return Ok((
                    control,
                    Applied {
                        receipt,
                        committed: false,
                    },
                ));
            }
        }
        control.receipt = Some(receipt.clone());
        Ok((
            control,
            Applied {
                receipt,
                committed: true,
            },
        ))
    }
}

/// 业务作用：在实际内置后端提交共享事实及原收据，未知网络结果由原Entered责任保留。
///
/// 参数说明：
/// - `store`：原发布实例冻结的实际事实后端。
/// - `collection`：原配置绑定的唯一事实集合。
/// - `intent`：已签名并永久冻结的原写者意图。
/// - `mutation`：原生事实编译器产生的精确变更，包含原绝对期限。
/// - `check`：持有原工作、许可及发布权的当前资格复验。
///
/// 返回：同事务确认的原收据及是否首次提交；缺域、冲突、失权或未知不返回成功，不在适配层重发未知事务。
pub(crate) async fn commit(
    store: &Arc<dyn DynamicStore>,
    collection: &str,
    intent: Arc<Intent>,
    mutation: Mutation,
    check: AuthorityCheck,
) -> Result<Applied> {
    let write = Write {
        intent,
        mutation,
        check,
    };
    write.validate()?;
    let instance = store
        .native_instance()
        .context("runtime native fact store unavailable")?;
    #[cfg(feature = "redis-runtime")]
    if let Some(store) = instance.downcast_ref::<crate::runtime::state::RedisDynamicStore>() {
        return redis(store, collection, write).await;
    }
    #[cfg(feature = "nacos-sdk")]
    if let Some(store) = instance.downcast_ref::<crate::runtime::state::NacosDynamicStore>() {
        let data_id = store.data_id(collection)?;
        let (reply, response) = tokio::sync::oneshot::channel();
        store
            .commands
            .send(crate::runtime::state::NacosStoreCommand::RuntimeFact {
                data_id,
                write,
                reply,
            })
            .await
            .context("Nacos runtime fact actor stopped")?;
        return response.await.context("Nacos runtime fact reply dropped")?;
    }
    let _ = (instance, collection, write);
    anyhow::bail!("runtime native fact transaction unavailable")
}

/// 业务作用：在首次共享事实已确认后发布原生失效提示，观察者和原收据重读不发送第二次提示。
///
/// 参数说明：
/// - `store`：已完成原事务的实际后端。
/// - `collection`：同一原事实集合。
/// - `intent`：原指定写者和精确动作。
/// - `event`：封禁写入使用的同一个事件，不能重新分配身份。
/// - `check`：当前写者工作的资格复验。
///
/// 返回：Redis提示已提交或Nacos原文档watch自行传播时成功；失权或通知失败不撤销先前事实与收据。
pub(crate) async fn announce(
    store: &Arc<dyn DynamicStore>,
    collection: &str,
    intent: &Intent,
    event: Option<&Event>,
    check: &AuthorityCheck,
) -> Result<()> {
    let mutation = Mutation::from_intent(intent, event)?;
    check()?;
    let instance = store
        .native_instance()
        .context("runtime native fact notification unavailable")?;
    #[cfg(feature = "redis-runtime")]
    if let Some(store) = instance.downcast_ref::<crate::runtime::state::RedisDynamicStore>() {
        let (key, value) = mutation
            .entries
            .iter()
            .next()
            .context("runtime original fact absent")?;
        let kind = if value.is_some() {
            crate::runtime::state::DynamicStoreChangeKind::Put
        } else {
            crate::runtime::state::DynamicStoreChangeKind::Delete
        };
        let notification = value
            .as_deref()
            .and_then(crate::runtime::state::notification_from_value);
        // 原收据只允许调用方在首次提交后进入此分支；等待期间失权不会授予新的业务通知资格。
        check()?;
        return store
            .publish_change(collection, key, kind, notification)
            .await;
    }
    #[cfg(feature = "nacos-sdk")]
    if instance.is::<crate::runtime::state::NacosDynamicStore>() {
        return Ok(());
    }
    let _ = (instance, collection, mutation);
    anyhow::bail!("runtime native fact notification unavailable")
}

/// 业务作用：比较实际同槽控制正文后一次提交事实和收据，依赖重连不能把未知旧请求当作未执行重发。
///
/// 参数说明：
/// - `store`：原实际Redis连接与数据前缀。
/// - `collection`：固定事实集合。
/// - `write`：持原写者意图和当前资格的精确变更。
///
/// 返回：脚本确认原子提交或已存在的原收据；域变更、并发变化或传输失败关闭本次执行。
#[cfg(feature = "redis-runtime")]
async fn redis(
    store: &crate::runtime::state::RedisDynamicStore,
    collection: &str,
    write: Write,
) -> Result<Applied> {
    (write.check)()?;
    let data_key = store.collection_key(collection)?;
    let control_key = super::redis_key(store, collection)?;
    let values: Vec<Vec<u8>> = store
        .client
        .eval(
            include_str!("../../redis/runtime_control_read.lua"),
            &[&control_key],
            &[],
        )
        .await?;
    ensure!(values.len() == 1, "runtime shared fact domain is absent");
    let original = String::from_utf8(values[0].clone())?;
    let (control, applied) = write.control(original.as_bytes())?;
    // 读取期间可能失权；检查完成不等于取得一次不可撤销的新写入许可。
    (write.check)()?;
    if !applied.committed {
        return Ok(applied);
    }
    let mut args = vec![
        original,
        serde_json::to_string(&control)?,
        write.mutation.entries.len().to_string(),
    ];
    for (key, value) in &write.mutation.entries {
        args.push(key.clone());
        args.push(
            if value.is_some() {
                "put"
            } else {
                "delete"
            }
            .to_string(),
        );
        args.push(
            value
                .as_ref()
                .map(|value| crate::runtime::state::encode_redis_lua_hex(value))
                .transpose()?
                .unwrap_or_default(),
        );
    }
    let borrowed: Vec<&str> = args.iter().map(String::as_str).collect();
    // 脚本先复验完整原控制正文再写入；永久域被重建或另一个操作已提交时，迟到请求不得覆盖它。
    let committed: u64 = store
        .client
        .eval(
            include_str!("../../redis/runtime_fact_commit.lua"),
            &[&data_key, &control_key],
            &borrowed,
        )
        .await?;
    ensure!(committed == 1, "runtime shared fact control changed");
    Ok(applied)
}

/// 业务作用：在Nacos actor实际处理及每轮CAS前复验原工作，将事实和收据保存到同一已有文档。
///
/// 参数说明：
/// - `client`：实际actor持有的单一配置客户端。
/// - `data_id`：当前配置绑定的原事实文档。
/// - `group`：原Nacos配置组。
/// - `limit`：该后端原文档字节上限。
/// - `write`：持原许可与绝对期限的工作和精确事实。
///
/// 返回：真实同文档CAS成功或原收据已存在；缺失文档不隐式初始化，冲突耗尽与失权拒绝。
#[cfg(feature = "nacos-sdk")]
pub(in crate::runtime::state) async fn nacos(
    client: &nasa::config::nacos::NacosConfigClient,
    data_id: &str,
    group: &str,
    limit: usize,
    write: Write,
) -> Result<Applied> {
    write.validate()?;
    for attempt in 0..8 {
        // actor排队与上轮CAS冲突都可能跨越会话撤销，不能沿用入队时的资格。
        (write.check)()?;
        let (mut snapshot, md5) =
            crate::runtime::state::nacos_load_snapshot(client, data_id, group, limit)
                .await?
                .context("runtime shared fact document is absent")?;
        let bytes = snapshot
            .runtime_control
            .as_deref()
            .context("runtime shared fact domain is absent")?;
        let (control, applied) = write.control(bytes)?;
        (write.check)()?;
        if !applied.committed {
            return Ok(applied);
        }
        for (key, value) in &write.mutation.entries {
            if let Some(value) = value {
                snapshot.entries.insert(key.clone(), value.clone());
            } else {
                snapshot.entries.remove(key);
            }
        }
        snapshot.runtime_control = Some(serde_json::to_vec(&control)?);
        snapshot.revision = snapshot
            .revision
            .checked_add(1)
            .context("Nacos runtime revision overflow")?;
        let content = crate::runtime::state::encode_nacos_dynamic_document(&snapshot, limit)?;
        // 完整原文档MD5与永久域一起保护实际提交；CAS不能回落到非原子初始发布。
        (write.check)()?;
        if client
            .publish_cas_typed(data_id, group, &content, "json", &md5)
            .await?
        {
            return Ok(applied);
        }
        if attempt + 1 < 8 {
            // 仅明确CAS失配可有界等待后重读；传输未知已提前返回，等待也不能延长原工作资格。
            (write.check)()?;
            tokio::time::sleep(std::time::Duration::from_millis(75)).await;
        }
    }
    anyhow::bail!("Nacos runtime fact CAS conflict retry limit exceeded")
}
