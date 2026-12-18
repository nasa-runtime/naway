//! 原生共享域只从实际后端读取，条件检查不创建域、续期或写入业务事实。

use super::DynamicStore;
use crate::control::runtime_actions::shared::{Authority, Receipt};
#[cfg(any(feature = "nacos-sdk", feature = "redis-runtime"))]
use anyhow::Context;
use anyhow::{ensure, Result};
use serde::{Deserialize, Serialize};
use std::sync::Arc;

pub(crate) mod facts;
pub mod initialize;
pub(crate) mod snapshot;

const MAX_CONTROL_BYTES: usize = 16 * 1024;

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Control {
    pub(crate) schema: u32,
    pub(crate) authority: Authority,
    pub(crate) receipt: Option<Receipt>,
}

/// 业务作用：只从实际内置事务后端读取永久共享域，配置地址相同或调用者自报身份均不构成证明。
///
/// 参数说明：
/// - `store`：本次发布实例冻结的实际后端引用。
/// - `collection`：原生动作已选定的事实集合。
/// - `cluster`：永久基线和真实发行者共同确认的集群。
///
/// 返回：已初始化且有效的后端权威；自定义后端或未初始化返回空，读取或坏元信息拒绝。
pub(crate) async fn authority(
    store: &Arc<dyn DynamicStore>,
    collection: &str,
    cluster: &str,
) -> Result<Option<Authority>> {
    let Some(instance) = store.native_instance() else {
        return Ok(None);
    };
    #[cfg(feature = "redis-runtime")]
    if let Some(store) = instance.downcast_ref::<super::RedisDynamicStore>() {
        return redis_control(store, collection, cluster).await;
    }
    #[cfg(feature = "nacos-sdk")]
    if let Some(store) = instance.downcast_ref::<super::NacosDynamicStore>() {
        let data_id = store.data_id(collection)?;
        let (reply, response) = tokio::sync::oneshot::channel();
        store
            .commands
            .send(super::NacosStoreCommand::Control {
                data_id,
                reply,
            })
            .await
            .context("Nacos runtime control actor stopped")?;
        let bytes = response
            .await
            .context("Nacos runtime control reply dropped")??;
        return bytes.map(|bytes| decode(&bytes, cluster)).transpose();
    }
    let _ = (instance, collection, cluster);
    Ok(None)
}

/// 业务作用：在原生体积门内解析永久域，旧操作收据不能重定义当前发行集群。
///
/// 参数说明：
/// - `bytes`：实际后端返回的有界原始元信息。
/// - `cluster`：本次受管节点的永久集群。
///
/// 返回：格式正确且属于原集群的权威，不初始化缺失元信息。
#[cfg(any(test, feature = "nacos-sdk", feature = "redis-runtime"))]
fn decode(bytes: &[u8], cluster: &str) -> Result<Authority> {
    Ok(decode_control(bytes, cluster)?.authority)
}

/// 业务作用：复验同一后端的永久域与当前原操作收据，供原子事实事务保持完整控制状态。
///
/// 参数说明：
/// - `bytes`：实际后端读取的有界控制正文。
/// - `cluster`：受信原操作绑定的永久集群。
///
/// 返回：完整有效的控制记录；畸形、异域或超限状态关闭事务，不创建替代域。
pub(crate) fn decode_control(bytes: &[u8], cluster: &str) -> Result<Control> {
    ensure!(
        bytes.len() <= MAX_CONTROL_BYTES,
        "runtime control exceeds limit"
    );
    let control: Control = serde_json::from_slice(bytes)?;
    ensure!(control.schema == 1, "runtime control schema differs");
    control.authority.group(cluster)?;
    if let Some(receipt) = &control.receipt {
        receipt.validate_domain(&control.authority, cluster)?;
    }
    Ok(control)
}

/// 业务作用：复用实际数据键的同槽规则创建独立元信息定位，不污染业务hash字段或混淆同槽不同集合。
///
/// 参数说明：
/// - `store`：持有原实际Redis连接与显式数据前缀的后端。
/// - `collection`：当前动作的原集合。
///
/// 返回：与业务hash同槽且包含源键摘要的辅助键，不读取或写入Redis。
#[cfg(feature = "redis-runtime")]
pub(super) fn redis_key(store: &super::RedisDynamicStore, collection: &str) -> Result<String> {
    metadata_key(&store.collection_key(collection)?)
}

/// 业务作用：让同一实际数据键稳定定位其同槽元信息，不同源键即使落在同一slot也不能借用彼此权威。
///
/// 参数说明：
/// - `source`：内置后端已经验证的完整物理业务键。
///
/// 返回：复用NASA同槽规则并绑定完整源摘要的UTF-8辅助键。
#[cfg(feature = "redis-runtime")]
pub(crate) fn metadata_key(source: &str) -> Result<String> {
    use sha2::{Digest, Sha256};

    let suffix = format!(
        "naway-runtime-authority:{:x}",
        Sha256::digest(source.as_bytes())
    );
    let key = nasa::redis::keytag::derive_same_slot_key(source.as_bytes(), &suffix);
    String::from_utf8(key).context("runtime authority key is not UTF-8")
}

/// 业务作用：有界只读永久域，读取不能通过创建或续期改变共享执行权威。
///
/// 参数说明：
/// - `store`：原配置冻结的实际Redis后端。
/// - `collection`：本次原生事实集合。
/// - `cluster`：原永久集群身份。
///
/// 返回：已存在的合法域或缺失；类型、体积和传输异常关闭检查，不回退到配置摘要。
#[cfg(feature = "redis-runtime")]
async fn redis_control(
    store: &super::RedisDynamicStore,
    collection: &str,
    cluster: &str,
) -> Result<Option<Authority>> {
    let key = redis_key(store, collection)?;
    let values: Vec<Vec<u8>> = store
        .client
        .eval(
            include_str!("../redis/runtime_control_read.lua"),
            &[&key],
            &[],
        )
        .await?;
    ensure!(values.len() <= 1, "runtime control response differs");
    values
        .first()
        .map(|bytes| decode(bytes, cluster))
        .transpose()
}
