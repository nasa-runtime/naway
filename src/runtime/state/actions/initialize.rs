//! 显式离线绑定共享事实或缓存的永久域；普通启动、条件检查和效果执行均不创建它。

#[cfg(any(test, feature = "nacos-sdk", feature = "redis-runtime"))]
use super::{decode_control, Control};
use crate::config::{operations::token, GatewaySnapshot};
#[cfg(any(test, feature = "nacos-sdk", feature = "redis-runtime"))]
use crate::control::runtime_actions::shared::Authority;
use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};
#[cfg(any(test, feature = "nacos-sdk", feature = "redis-runtime"))]
use sha2::{Digest, Sha256};
use std::path::Path;

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Target {
    Blacklist,
    Interfaces,
    Cache {
        proxy: String,
        route: String,
    },
}

pub struct Request {
    pub target: Target,
    pub cluster: String,
    pub expected: Option<String>,
    pub offline: bool,
    pub nacos_upgraded: bool,
}

#[derive(Debug, Serialize)]
pub struct Status {
    pub schema: u32,
    pub backend: &'static str,
    pub cluster_id: String,
    pub initialized: bool,
    pub created: bool,
    pub can_initialize: bool,
    pub domain_id: Option<String>,
    pub group: Option<String>,
    pub expected: Option<String>,
}

impl Request {
    /// 业务作用：在连接外部后端前限制离线维护输入，读取不能隐式获得初始化资格。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：固定集群、目标与完整状态令牌有效时成功；初始化缺少离线声明或令牌畸形时拒绝。
    fn validate(&self) -> Result<()> {
        ensure!(
            token(&self.cluster, 128),
            "runtime domain cluster is invalid"
        );
        if let Target::Cache {
            proxy,
            route,
        } = &self.target
        {
            ensure!(
                token(proxy, 128) && token(route, 128),
                "runtime domain route is invalid"
            );
        }
        if let Some(expected) = &self.expected {
            // 新域改变全部消费者的执行权威，必须由管理员先停止其它写者，不能从只读令牌推导在线写权。
            ensure!(
                self.offline,
                "runtime domain initialization requires offline confirmation"
            );
            ensure!(
                crate::control::runtime_actions::command::hex(expected, 64),
                "runtime domain expected token is invalid"
            );
        }
        Ok(())
    }
}

#[cfg(any(test, feature = "nacos-sdk", feature = "redis-runtime"))]
impl Request {
    /// 业务作用：只为显式初始化生成新随机永久域，地址或集合名不能决定共享写者分组。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：无收据的新控制记录；熵源失败时不发起外部写入。
    fn control(&self) -> Result<Control> {
        let mut random = [0u8; 32];
        getrandom::getrandom(&mut random)
            .map_err(|_| anyhow::anyhow!("runtime domain randomness unavailable"))?;
        let control = Control {
            schema: 1,
            authority: Authority {
                schema: 1,
                cluster_id: self.cluster.clone(),
                domain_id: random.iter().map(|byte| format!("{byte:02x}")).collect(),
            },
            receipt: None,
        };
        control.authority.group(&self.cluster)?;
        Ok(control)
    }

    /// 业务作用：将本次读取的完整后端状态绑定到维护令牌，初始化不能覆盖读取后出现的域。
    ///
    /// 参数说明：
    /// - `backend`：实际选中的原生后端类型。
    /// - `binding`：实际物理目标及其条件状态，不包含连接凭据。
    /// - `control`：有界读取的原控制正文。
    /// - `can_initialize`：后端是否提供安全的缺域绑定条件。
    ///
    /// 返回：精确只读投影及状态令牌；异集群或畸形控制记录拒绝。
    fn status(
        &self,
        backend: &'static str,
        binding: &[u8],
        control: Option<&[u8]>,
        can_initialize: bool,
    ) -> Result<Status> {
        let decoded = control
            .map(|bytes| decode_control(bytes, &self.cluster))
            .transpose()?;
        let mut digest = Sha256::new();
        digest.update(b"naway-runtime-domain-maintenance\0");
        for bytes in [
            backend.as_bytes(),
            self.cluster.as_bytes(),
            &serde_json::to_vec(&self.target)?,
            binding,
            control.unwrap_or_default(),
        ] {
            digest.update((bytes.len() as u64).to_be_bytes());
            digest.update(bytes);
        }
        Ok(Status {
            schema: 1,
            backend,
            cluster_id: self.cluster.clone(),
            initialized: decoded.is_some(),
            created: false,
            can_initialize: can_initialize && decoded.is_none(),
            domain_id: decoded
                .as_ref()
                .map(|value| value.authority.domain_id.clone()),
            group: decoded
                .as_ref()
                .map(|value| value.authority.group(&self.cluster))
                .transpose()?,
            expected: Some(format!("{:x}", digest.finalize())),
        })
    }

    /// 业务作用：在生成新域前复验原状态令牌，已有域和缺少原子条件的后端不得重新初始化。
    ///
    /// 参数说明：
    /// - `status`：本次实际读取的后端状态。
    ///
    /// 返回：原令牌仍匹配且缺域可安全创建时成功，否则不写入。
    fn verify(&self, status: &Status) -> Result<()> {
        ensure!(
            self.expected.is_some() && self.expected == status.expected,
            "runtime domain state changed; read status again"
        );
        ensure!(!status.initialized, "runtime domain is already initialized");
        ensure!(
            status.can_initialize,
            "runtime Nacos collection must already exist"
        );
        Ok(())
    }
}

/// 业务作用：根据完整候选配置选择固定事实集合或精确缓存路由，在任何服务监听前完成显式维护。
///
/// 参数说明：
/// - `snapshot`：完整构建成功的本地配置，提供真实后端和可信路由归属。
/// - `config_path`：实际主配置路径，用于解析后端资源。
/// - `request`：固定目标、集群和只读或离线初始化选择。
///
/// 返回：当前状态或已确认创建的永久域；File、关闭态、缺少能力和未知外部结果拒绝，不自动重发。
pub async fn maintain(
    snapshot: &GatewaySnapshot,
    config_path: &Path,
    request: Request,
) -> Result<Status> {
    request.validate()?;
    // 关闭或缺席对象不能成为任意后端键的初始化入口，目标只从完整业务配置与可信归属生成。
    let collection = match &request.target {
        Target::Blacklist => {
            ensure!(
                snapshot.runtime_state.blacklist.enabled,
                "runtime blacklist is disabled"
            );
            Some(snapshot.runtime_state.blacklist.collection.as_str())
        }
        Target::Interfaces => {
            ensure!(
                snapshot.runtime_state.interface_disable.enabled,
                "runtime interfaces are disabled"
            );
            Some(snapshot.runtime_state.interface_disable.collection.as_str())
        }
        Target::Cache {
            proxy,
            route,
        } => {
            let policy = snapshot
                .proxy(proxy)
                .and_then(|proxy| proxy.router.route_by_id(route))
                .and_then(|route| route.http_cache.as_ref());
            ensure!(
                policy.is_some_and(|policy| policy.l2_enabled()),
                "runtime cache target requires an existing L2 route"
            );
            #[cfg(feature = "redis-runtime")]
            {
                let runtime =
                    crate::cache::http::HttpCacheRuntime::build(&snapshot.runtime_state.http_cache)
                        .await?;
                let namespace = snapshot
                    .ownership
                    .route_owner(proxy, route)
                    .map(|owner| owner.namespace());
                let target =
                    crate::cache::http::actions::Target::new(runtime, proxy, route, namespace)
                        .context("runtime cache domain requires Redis")?;
                let (client, source) = target.backend()?;
                return redis(client, &super::metadata_key(&source)?, &request).await;
            }
            #[cfg(not(feature = "redis-runtime"))]
            anyhow::bail!("runtime cache domain requires redis-runtime");
        }
    }
    .context("runtime domain collection is absent")?;
    let store = super::super::build_dynamic_store(&snapshot.runtime_state, config_path).await?;
    let native = store
        .native_instance()
        .context("runtime domain requires a native shared store")?;
    #[cfg(feature = "redis-runtime")]
    if let Some(store) = native.downcast_ref::<super::super::RedisDynamicStore>() {
        return redis(
            &store.client,
            &super::redis_key(store, collection)?,
            &request,
        )
        .await;
    }
    #[cfg(feature = "nacos-sdk")]
    if let Some(store) = native.downcast_ref::<super::super::NacosDynamicStore>() {
        let data_id = store.data_id(collection)?;
        let (reply, response) = tokio::sync::oneshot::channel();
        store
            .commands
            .send(super::super::NacosStoreCommand::RuntimeDomain {
                data_id,
                request,
                reply,
            })
            .await
            .context("Nacos runtime domain actor stopped")?;
        return response
            .await
            .context("Nacos runtime domain reply dropped")?;
    }
    let _ = (native, collection);
    anyhow::bail!("runtime domain requires Redis or Nacos");
}

/// 业务作用：通过原生同槽辅助键创建缺失永久域，比较读取令牌后仍由Redis单事务排除并发创建。
///
/// 参数说明：
/// - `client`：配置选中的实际后端连接。
/// - `key`：原生集合或缓存目标推导出的同槽控制键。
/// - `request`：原离线维护意图。
///
/// 返回：只读状态或首次创建确认；已有域、临时键、竞态和传输未知拒绝，不续期或删除任何键。
#[cfg(feature = "redis-runtime")]
async fn redis(client: &nasa::redis::RedisClient, key: &str, request: &Request) -> Result<Status> {
    request.validate()?;
    let values: Vec<Vec<u8>> = client
        .eval(
            include_str!("../../redis/runtime_control_read.lua"),
            &[key],
            &[],
        )
        .await?;
    ensure!(values.len() <= 1, "runtime domain read response differs");
    let status = request.status(
        "redis",
        key.as_bytes(),
        values.first().map(Vec::as_slice),
        true,
    )?;
    if request.expected.is_none() {
        return Ok(status);
    }
    // 永久域一旦存在就不可借维护令牌重置；并发缺域读取由后端单次创建作最终裁决。
    request.verify(&status)?;
    let control = serde_json::to_string(&request.control()?)?;
    let committed: i64 = client
        .eval(
            include_str!("../../redis/runtime_control_init.lua"),
            &[key],
            &[&control],
        )
        .await?;
    ensure!(
        committed == 1,
        "runtime domain appeared concurrently; read status again"
    );
    let mut result = request.status("redis", key.as_bytes(), Some(control.as_bytes()), false)?;
    result.created = true;
    result.expected = None;
    Ok(result)
}

/// 业务作用：只在已存在的同一Nacos事实文档内用MD5 CAS附加永久域，不能以普通首次发布冒充原子创建。
///
/// 参数说明：
/// - `client`：实际配置actor持有的SDK连接。
/// - `data_id`：原固定集合的文档身份。
/// - `group`：原配置组。
/// - `max_document_bytes`：完整文档字节硬上限。
/// - `request`：离线声明、全体读写者升级声明及原状态令牌。
///
/// 返回：只读状态或同文档CAS创建确认；缺文档、旧读写者、并发修改和未知回复拒绝，不覆盖事实或原收据。
#[cfg(feature = "nacos-sdk")]
pub(in crate::runtime::state) async fn nacos(
    client: &nasa::config::nacos::NacosConfigClient,
    data_id: &str,
    group: &str,
    max_document_bytes: usize,
    request: Request,
) -> Result<Status> {
    request.validate()?;
    let current =
        super::super::nacos_load_snapshot(client, data_id, group, max_document_bytes).await?;
    let binding = serde_json::to_vec(&(data_id, group, current.as_ref().map(|(_, md5)| md5)))?;
    let control = current
        .as_ref()
        .and_then(|(snapshot, _)| snapshot.runtime_control.as_deref());
    let status = request.status("nacos", &binding, control, current.is_some())?;
    if request.expected.is_none() {
        return Ok(status);
    }
    // 新字段会被旧reader拒绝；必须先停止或升级全体读写者，且普通路径已禁止缺文档首次发布。
    ensure!(
        request.nacos_upgraded,
        "runtime Nacos domain requires all readers and writers upgraded"
    );
    request.verify(&status)?;
    let (mut snapshot, md5) = current.context("runtime Nacos collection must already exist")?;
    let control = serde_json::to_vec(&request.control()?)?;
    snapshot.revision = snapshot
        .revision
        .checked_add(1)
        .context("Nacos runtime domain revision overflow")?;
    snapshot.runtime_control = Some(control.clone());
    let content = super::super::encode_nacos_dynamic_document(&snapshot, max_document_bytes)?;
    // 元信息和全部原事实必须由同一原文MD5一次提交；冲突或未知均不重新读取后替换原维护意图。
    let committed = client
        .publish_cas_typed(data_id, group, &content, "json", &md5)
        .await?;
    ensure!(
        committed,
        "runtime Nacos domain changed concurrently; read status again"
    );
    let mut result = request.status("nacos", &binding, Some(&control), false)?;
    result.created = true;
    result.expected = None;
    Ok(result)
}
