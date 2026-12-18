//! 原收据与完整事实在同次后端读取中冻结，本机观察不能清理过期值或再次发出共享写入。

use super::{decode_control, facts::AuthorityCheck};
use crate::{
    control::runtime_actions::{
        command::{EffectRole, Intent},
        input::Kind,
        shared::{operation, Effect, Receipt},
    },
    runtime::state::{DynamicStore, StoreCapacityOutcome, StoreFuture},
};
use anyhow::{ensure, Context, Result};
use std::{collections::BTreeMap, sync::Arc};

const MAX_SNAPSHOT_BYTES: usize = 16 * 1024 * 1024;

pub(in crate::runtime::state) struct Raw {
    control: Vec<u8>,
    entries: BTreeMap<String, Vec<u8>>,
}

pub(crate) struct Snapshot {
    pub(crate) receipt: Receipt,
    entries: BTreeMap<String, Vec<u8>>,
}

pub(crate) struct Store {
    inner: Arc<dyn DynamicStore>,
    collection: String,
    intent: Arc<Intent>,
    check: AuthorityCheck,
    frozen: tokio::sync::OnceCell<Snapshot>,
}

/// 业务作用：在当前资格内原子读取原收据与完整共享事实，不把缺失或另一操作收据当成观察成功。
///
/// 参数说明：
/// - `store`：原配置冻结的实际内置后端。
/// - `collection`：当前原事实集合。
/// - `intent`：原写者或观察者的完整意图。
/// - `check`：持原工作许可的当前读取资格复验。
///
/// 返回：与原效果同域且总量有界的冻结快照；Nacos仅为同一原收据进行有限只读追随，域变化、坏值或失权立即拒绝。
pub(crate) async fn capture(
    store: &Arc<dyn DynamicStore>,
    collection: &str,
    intent: &Intent,
    check: &AuthorityCheck,
) -> Result<Snapshot> {
    intent.validate()?;
    ensure!(
        matches!(
            intent.action.kind(),
            Kind::Blacklist(_) | Kind::InterfaceDisable(_)
        ) && intent.target.effect != EffectRole::Local,
        "runtime shared fact observation is required"
    );
    let group = match &intent.target.effect {
        EffectRole::SharedWriter {
            group,
        }
        | EffectRole::SharedObserver {
            group,
            ..
        } => group,
        EffectRole::Local => anyhow::bail!("runtime shared fact observation is required"),
    };
    let original = operation(intent)?;
    #[cfg(feature = "nacos-sdk")]
    let attempts = match store
        .native_instance()
        .is_some_and(|native| native.is::<crate::runtime::state::NacosDynamicStore>())
    {
        true => 5,
        false => 1,
    };
    #[cfg(not(feature = "nacos-sdk"))]
    let attempts = 1;
    for attempt in 0..attempts {
        check()?;
        let raw = read(store, collection).await?;
        // 排队和网络等待均不能延长读取资格；失权后不得把已取得的事实用于本机发布。
        check()?;
        let control = decode_control(&raw.control, &intent.target.baseline.cluster_id)?;
        // 域已更换时必须立即停止，不能把旧操作追随成另一个后端或临时重建的权威。
        ensure!(
            control
                .authority
                .group(&intent.target.baseline.cluster_id)?
                == *group,
            "runtime fact snapshot original domain differs"
        );
        validate_entries(&raw.entries)?;
        if let Some(receipt) = &control.receipt {
            ensure!(
                receipt.effect == Effect::Fact,
                "runtime fact snapshot receipt kind differs"
            );
        }
        let original_visible = control
            .receipt
            .as_ref()
            .is_some_and(|receipt| receipt.operation_sha256 == original);
        if !original_visible {
            ensure!(
                attempt + 1 < attempts,
                "runtime original shared receipt is not observable"
            );
            // Nacos同域暂未出现原收据时仅重复有界读取；原意图、写者、期限与完整分母始终不变。
            check()?;
            drop(raw);
            tokio::time::sleep(std::time::Duration::from_millis(75)).await;
            continue;
        }
        // 事实可能已被后来合法操作改变，只有实际同域的原收据能证明此次共享效果曾提交。
        let receipt = control
            .receipt
            .context("runtime original shared receipt is absent")?;
        receipt.validate(intent, &control.authority)?;
        check()?;
        return Ok(Snapshot {
            receipt,
            entries: raw.entries,
        });
    }
    anyhow::bail!("runtime original shared receipt is not observable")
}

/// 业务作用：在等待原收据或本机发布之前拒绝不完整、畸形或超限集合，坏快照不能被解释成暂未就绪。
///
/// 参数说明：
/// - `entries`：同次实际后端读取的完整条目集。
///
/// 返回：键、数量及总字节均处于原生硬上限时成功；不截断、修剪或删除任何共享值。
fn validate_entries(entries: &BTreeMap<String, Vec<u8>>) -> Result<()> {
    ensure!(
        entries.len() <= crate::runtime::state::MAX_DYNAMIC_KEYS,
        "runtime fact snapshot key limit exceeded"
    );
    let mut bytes = 0usize;
    for (key, value) in entries {
        crate::runtime::state::validate_dynamic_key(key)?;
        bytes = bytes
            .checked_add(key.len())
            .and_then(|bytes| bytes.checked_add(value.len()))
            .context("runtime fact snapshot size overflow")?;
    }
    ensure!(
        bytes <= MAX_SNAPSHOT_BYTES,
        "runtime fact snapshot byte limit exceeded"
    );
    Ok(())
}

/// 业务作用：只从实际原生后端取得同一时刻的控制记录及事实，不通过普通读取触发脏值或过期回收。
///
/// 参数说明：
/// - `store`：原实际后端。
/// - `collection`：原集合定位。
///
/// 返回：同次原子读取的有界原文；缺域、错型和不支持的自定义后端拒绝。
async fn read(store: &Arc<dyn DynamicStore>, collection: &str) -> Result<Raw> {
    let instance = store
        .native_instance()
        .context("runtime native fact snapshot unavailable")?;
    #[cfg(feature = "redis-runtime")]
    if let Some(store) = instance.downcast_ref::<crate::runtime::state::RedisDynamicStore>() {
        let data = store.collection_key(collection)?;
        let control = super::redis_key(store, collection)?;
        let values: Vec<Vec<u8>> = store
            .client
            .eval(
                include_str!("../../redis/runtime_fact_snapshot.lua"),
                &[&data, &control],
                &[],
            )
            .await?;
        ensure!(
            !values.is_empty() && values.len() % 2 == 1,
            "runtime fact snapshot response differs"
        );
        let mut entries = BTreeMap::new();
        for pair in values[1..].chunks_exact(2) {
            let key = String::from_utf8(pair[0].clone())?;
            ensure!(
                entries.insert(key, pair[1].clone()).is_none(),
                "runtime fact snapshot duplicate key"
            );
        }
        return Ok(Raw {
            control: values[0].clone(),
            entries,
        });
    }
    #[cfg(feature = "nacos-sdk")]
    if let Some(store) = instance.downcast_ref::<crate::runtime::state::NacosDynamicStore>() {
        let data_id = store.data_id(collection)?;
        let (reply, response) = tokio::sync::oneshot::channel();
        store
            .commands
            .send(crate::runtime::state::NacosStoreCommand::RuntimeSnapshot {
                data_id,
                reply,
            })
            .await
            .context("Nacos runtime snapshot actor stopped")?;
        return response
            .await
            .context("Nacos runtime snapshot reply dropped")?;
    }
    let _ = (instance, collection);
    anyhow::bail!("runtime native fact snapshot unavailable")
}

/// 业务作用：在既有Nacos actor中一次读取完整已有文档，不新增文档、修剪事实或改写收据。
///
/// 参数说明：
/// - `client`：实际actor的原连接。
/// - `data_id`：原事实文档身份。
/// - `group`：原配置组。
/// - `limit`：该后端已配置的原文档大小门。
///
/// 返回：同文档冻结的控制与事实；缺文档或缺元信息明确拒绝。
#[cfg(feature = "nacos-sdk")]
pub(in crate::runtime::state) async fn nacos(
    client: &nasa::config::nacos::NacosConfigClient,
    data_id: &str,
    group: &str,
    limit: usize,
) -> Result<Raw> {
    let (snapshot, _) = crate::runtime::state::nacos_load_snapshot(client, data_id, group, limit)
        .await?
        .context("runtime shared fact document is absent")?;
    Ok(Raw {
        control: snapshot
            .runtime_control
            .context("runtime shared fact domain is absent")?,
        entries: snapshot.entries,
    })
}

impl Store {
    /// 业务作用：创建延迟冻结的只读视图，使原生刷新先取得自己的发布令牌，再开始实际后端读取。
    ///
    /// 参数说明：
    /// - `inner`：当前实际事实后端。
    /// - `collection`：此视图唯一允许读取的原集合。
    /// - `intent`：同一持久工作冻结的原意图。
    /// - `check`：持原工作许可与当前资格的复验。
    ///
    /// 返回：尚未读取或发布任何内容的视图；首次读取后所有键固定在同一实际原子快照。
    pub(crate) fn new(
        inner: Arc<dyn DynamicStore>,
        collection: String,
        intent: Arc<Intent>,
        check: AuthorityCheck,
    ) -> Self {
        Self {
            inner,
            collection,
            intent,
            check,
            frozen: tokio::sync::OnceCell::new(),
        }
    }

    /// 业务作用：只回报本次原生刷新已经取得的原收据，不在发布令牌之外提前冻结事实。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：当前仍有读取资格时返回已观察收据或尚未读取；失权拒绝，不发起额外后端请求。
    pub(crate) fn observed_receipt(&self) -> Result<Option<&Receipt>> {
        (self.check)()?;
        Ok(self.frozen.get().map(|snapshot| &snapshot.receipt))
    }

    /// 业务作用：在同一次本机刷新中复用完整原快照，集合越界或失权不能读取缓存中的事实。
    ///
    /// 参数说明：
    /// - `collection`：原生加载器请求的实际集合。
    ///
    /// 返回：当前仍有权的同一冻结快照；首次失败不构造空集，调用方不得据此发布成功。
    async fn snapshot(&self, collection: &str) -> Result<&Snapshot> {
        (self.check)()?;
        ensure!(
            collection == self.collection,
            "runtime snapshot collection differs"
        );
        let snapshot = self
            .frozen
            .get_or_try_init(|| capture(&self.inner, collection, &self.intent, &self.check))
            .await?;
        (self.check)()?;
        Ok(snapshot)
    }
}

impl DynamicStore for Store {
    /// 业务作用：只读取原收据对应的冻结事实，避免逐键网络重读混入不同操作的部分状态。
    ///
    /// 参数说明：
    /// - `collection`：视图唯一集合。
    /// - `key`：原生加载器选择的条目。
    ///
    /// 返回：冻结值或缺失；集合越界、失权或快照失败拒绝。
    fn get<'a>(
        &'a self,
        collection: &'a str,
        key: &'a str,
    ) -> StoreFuture<'a, Result<Option<Vec<u8>>>> {
        Box::pin(async move {
            let snapshot = self.snapshot(collection).await?;
            Ok(snapshot.entries.get(key).cloned())
        })
    }

    /// 业务作用：关闭观察者写入入口，共享收据不能变成额外写者责任。
    ///
    /// 参数说明：
    /// - `collection`：被拒绝的集合。
    /// - `key`：被拒绝的条目。
    /// - `value`：不会发送给后端的正文。
    ///
    /// 返回：始终拒绝，无后端写入。
    fn put<'a>(
        &'a self,
        collection: &'a str,
        key: &'a str,
        value: &'a [u8],
    ) -> StoreFuture<'a, Result<()>> {
        let _ = (collection, key, value);
        Box::pin(std::future::ready(Err(anyhow::anyhow!(
            "runtime snapshot is read only"
        ))))
    }

    /// 业务作用：关闭观察者直接删除入口，原生过期过滤不能撤销后来共享事实。
    ///
    /// 参数说明：
    /// - `collection`：被拒绝的集合。
    /// - `key`：被拒绝的条目。
    ///
    /// 返回：始终拒绝，不删除共享值。
    fn delete<'a>(&'a self, collection: &'a str, key: &'a str) -> StoreFuture<'a, Result<()>> {
        let _ = (collection, key);
        Box::pin(std::future::ready(Err(anyhow::anyhow!(
            "runtime snapshot is read only"
        ))))
    }

    /// 业务作用：让原生加载器跳过过期值，同时保持观察者没有外部清理副作用。
    ///
    /// 参数说明：
    /// - `collection`：原集合。
    /// - `key`：加载器已判定过期的冻结条目。
    /// - `expected`：仅用于原生过滤流程，不发送比较删除。
    ///
    /// 返回：当前读取资格有效时恒为未删除；失权或越界拒绝，不创建回收任务。
    fn delete_if_value<'a>(
        &'a self,
        collection: &'a str,
        key: &'a str,
        expected: &'a [u8],
    ) -> StoreFuture<'a, Result<bool>> {
        let _ = (key, expected);
        Box::pin(async move {
            self.snapshot(collection).await?;
            Ok(false)
        })
    }

    /// 业务作用：以同次原子快照枚举完整原集合，不从后来目录增补或缩减观察分母。
    ///
    /// 参数说明：
    /// - `collection`：视图唯一集合。
    ///
    /// 返回：原快照的完整键集；缺收据、失权或越界不返回伪空目录。
    fn list_keys<'a>(&'a self, collection: &'a str) -> StoreFuture<'a, Result<Vec<String>>> {
        Box::pin(async move {
            Ok(self
                .snapshot(collection)
                .await?
                .entries
                .keys()
                .cloned()
                .collect())
        })
    }

    /// 业务作用：关闭观察者容量写入，避免通用加载器接口扩大为第二个准入写者。
    ///
    /// 参数说明：
    /// - `collection`：被拒绝的集合。
    /// - `key`：被拒绝的条目。
    /// - `value`：不会发送给后端的正文。
    /// - `max_entries`：不会用于新准入的容量声明。
    ///
    /// 返回：始终拒绝，不改变后端容量或事实。
    fn put_if_capacity<'a>(
        &'a self,
        collection: &'a str,
        key: &'a str,
        value: &'a [u8],
        max_entries: usize,
    ) -> StoreFuture<'a, Result<StoreCapacityOutcome>> {
        let _ = (collection, key, value, max_entries);
        Box::pin(std::future::ready(Err(anyhow::anyhow!(
            "runtime snapshot is read only"
        ))))
    }
}
