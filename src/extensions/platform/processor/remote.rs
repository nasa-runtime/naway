//! 处理器的信任锚、套接字和部署版本只来自节点部署记录。描述包不指定网络目标。

use super::super::lifecycle::Executor;
use super::{Bound, Catalog, Client, Extensions, Installation, Provider, DIAGNOSTICS};
use anyhow::{ensure, Context, Result};
use futures::{stream, StreamExt, TryStreamExt};
use naway_plugin::{identifier, unique, Package, Runtime};
use naway_processor::{
    v1::{DescribeRequest, Phase},
    Processor,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::Read,
    net::SocketAddr,
    path::Path,
    sync::{Arc, LazyLock},
    time::Duration,
};
use tokio::runtime::Runtime as TokioRuntime;
use tonic::transport::{Certificate, ClientTlsConfig, Endpoint};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::extensions::platform) struct Deployment {
    id: String,
    workspace: String,
    artifact: String,
    release: String,
    address: SocketAddr,
    server_name: String,
    ca_pem: String,
    #[serde(default)]
    pub(super) signing_templates: Vec<super::signing::Template>,
}

/// 业务作用：将部署锁引用的独立签名密钥纳入同一代变更观察，密钥变化也须经过完整候选验证。
///
/// 参数说明:
/// - `directory`：节点本地部署根目录。
///
/// 返回：可解析的部署依赖路径。部署记录损坏时由构建流程拒绝候选，观察列表仍保留部署文件本身。
pub(crate) fn signing_dependencies(directory: &Path) -> Vec<std::path::PathBuf> {
    let Ok(bytes) = crate::io::bounded_io::read_file(
        &directory.join("naway-processors.json"),
        1024 * 1024,
        "processor deployments",
    ) else {
        return Vec::new();
    };
    let Ok(entries) = serde_json::from_slice::<Vec<Deployment>>(&bytes) else {
        return Vec::new();
    };
    entries
        .iter()
        .take(128)
        .flat_map(|entry| entry.signing_templates.iter().take(16))
        .filter_map(|template| template.path(directory).ok())
        .collect()
}

#[derive(Default)]
pub(in crate::extensions::platform) struct Deployments(BTreeMap<(String, String), Arc<Deployment>>);

impl Deployments {
    /// 业务作用：从配置目录固定文件读取部署方设置的处理器身份，不接受制品或表单传入的文件路径。
    ///
    /// 参数说明:
    /// - `spec`：声明了具名远端服务的插件配置。
    /// - `directory`：节点受管配置根。
    ///
    /// 返回：工作区内唯一的部署记录。未使用远端服务时不打开文件，缺失或重复时不能使用远端安装。
    pub(in crate::extensions::platform) fn load(
        spec: &Extensions,
        directory: &Path,
    ) -> Result<Self> {
        let mut records = Self::default();
        if !spec
            .installations
            .iter()
            .any(|entry| entry.service_ref.is_some())
        {
            return Ok(records);
        }
        let dir = cap_std::fs::Dir::open_ambient_dir(
            if directory.as_os_str().is_empty() {
                Path::new(".")
            } else {
                directory
            },
            cap_std::ambient_authority(),
        )?;
        let file = "naway-processors.json";
        ensure!(
            dir.symlink_metadata(file)?.is_file(),
            "processor deployment file required"
        );
        let mut bytes = Vec::new();
        dir.open(file)?
            .take(1024 * 1024 + 1)
            .read_to_end(&mut bytes)?;
        ensure!(
            bytes.len() <= 1024 * 1024,
            "processor deployments exceed limit"
        );
        let entries: Vec<Deployment> =
            serde_json::from_slice(&bytes).context("invalid processor deployments")?;
        ensure!(entries.len() <= 128, "too many processor deployments");
        for mut entry in entries {
            identifier(&entry.id)?;
            identifier(&entry.release)?;
            ensure!(
                !entry.workspace.is_empty()
                    && entry.address.port() != 0
                    && !entry.address.ip().is_unspecified()
                    && !entry.address.ip().is_multicast()
                    && !entry.server_name.is_empty()
                    && entry.server_name.len() <= 253
                    && entry.ca_pem.len() <= 32768
                    && entry
                        .ca_pem
                        .trim()
                        .starts_with("-----BEGIN CERTIFICATE-----")
                    && entry.ca_pem.trim().ends_with("-----END CERTIFICATE-----")
                    && !entry.ca_pem.contains("PRIVATE KEY"),
                "invalid processor deployment identity"
            );
            // 即使尚无流量，也要验证 TLS 名称与信任材料。这里不建立网络连接。
            entry.endpoint()?;
            super::signing::prepare(&mut entry.signing_templates, directory)?;
            ensure!(
                records
                    .0
                    .insert((entry.workspace.clone(), entry.id.clone()), Arc::new(entry))
                    .is_none(),
                "duplicate processor deployment"
            );
        }
        Ok(records)
    }

    /// 业务作用：把部署方确认的摘要与签名清单的版本一起锁入当前安装。
    ///
    /// 参数说明:
    /// - `item`：工作区安装和服务引用。
    /// - `package`：独立校验过的制品。
    ///
    /// 返回：非远端安装不分配服务，工作区、摘要或版本不一致时拒绝。
    pub(in crate::extensions::platform) fn select(
        &self,
        item: &Installation,
        package: &Package,
    ) -> Result<Option<Arc<Deployment>>> {
        let Some(service) = &item.service_ref else {
            return Ok(None);
        };
        let record = self
            .0
            .get(&(item.workspace.clone(), service.clone()))
            .context("processor not registered for workspace")?;
        ensure!(
            record.artifact == item.artifact
                && matches!(&package.manifest.runtime,Runtime::Grpc{release,..} if *release==record.release),
            "processor deployment disagrees with artifact"
        );
        Ok(Some(record.clone()))
    }
}

impl Deployment {
    /// 业务作用：同时绑定目标套接字和 TLS 名称，只接受部署方为该版本指定的信任链。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：有界连接和发送队列的专用通道配置，TLS 准备失败时不回落到明文。
    fn endpoint(&self) -> Result<Endpoint> {
        let tls = ClientTlsConfig::new()
            .domain_name(&self.server_name)
            .ca_certificate(Certificate::from_pem(self.ca_pem.as_bytes()));
        Ok(Endpoint::from_shared(format!("https://{}", self.address))?
            .connect_timeout(Duration::from_secs(2))
            .tcp_nodelay(true)
            .buffer_size(64)
            .concurrency_limit(256)
            .tls_config(tls)?)
    }
}

pub(in crate::extensions::platform) struct Remote {
    pub(super) client: Processor,
    pub(super) input: usize,
    pub(super) output: usize,
    pub(super) diagnostics: bool,
    service: String,
    release: String,
}

impl Remote {
    /// 业务作用：公开当前通道已经完成的协商结果，排除地址、证书及业务内容。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：固定服务引用、版本、诊断模式和有效预算。
    pub(in crate::extensions::platform) fn describe(&self) -> serde_json::Value {
        serde_json::json!({"service_ref":self.service,"release":self.release,"max_input_bytes":self.input,
            "max_output_bytes":self.output,"diagnostics":self.diagnostics})
    }

    /// 业务作用：使用无凭据 Describe 对照本次授权、部署锁和全部声明入口，不能将自报版本当作身份。
    ///
    /// 参数说明:
    /// - `bound`：签名入口、服务及单份授权已经交叉验证的绑定。
    ///
    /// 返回：仅当 TLS、版本、特性、阶段、预算均有效时取得可调用通道。
    async fn prepare(bound: &Bound) -> Result<Self> {
        let decision = bound
            .decision
            .as_ref()
            .context("processor decision missing")?;
        let record = decision.deployment()?;
        let diagnostics = !bound.contract.diagnostics.is_empty();
        let features = if diagnostics {
            vec![DIAGNOSTICS.to_owned()]
        } else {
            Vec::new()
        };
        let client = Processor::new(
            record
                .endpoint()?
                .connect()
                .await
                .context("processor TLS connection failed")?,
        );
        let reply = client
            .describe(
                DescribeRequest {
                    plugin: bound.plugin.clone(),
                    required_features: features.clone(),
                },
                Duration::from_secs(2),
            )
            .await
            .map_err(|_| anyhow::anyhow!("processor negotiation failed"))?;
        unique(&reply.features, 32)?;
        for feature in &reply.features {
            identifier(feature)?;
        }
        ensure!(
            reply.plugin == bound.plugin
                && reply.release == record.release
                && features
                    .iter()
                    .all(|feature| reply.features.contains(feature)),
            "processor version or features mismatch"
        );
        let mut seen = BTreeSet::new();
        // 入口表是本次协商的边界，不允许同名覆盖、额外分支、零预算或阶段漂移。
        for entry in &reply.entries {
            ensure!(
                seen.insert(&entry.name)
                    && entry.max_input_bytes != 0
                    && entry.max_output_bytes != 0
                    && decision
                        .entries
                        .get(&entry.name)
                        .is_some_and(
                            |expected| Phase::try_from(entry.phase).ok().as_ref() == Some(expected)
                        ),
                "processor entry mismatch"
            );
        }
        ensure!(
            seen.len() == decision.entries.len(),
            "processor entry missing"
        );
        let entry = reply
            .entries
            .iter()
            .find(|entry| entry.name == bound.binding.entry)
            .context("processor binding missing")?;
        let input = bound
            .grant
            .limits
            .max_input_bytes
            .min(entry.max_input_bytes as usize);
        let output = bound
            .grant
            .limits
            .max_output_bytes
            .min(entry.max_output_bytes as usize);
        ensure!(
            input >= decision.minimum_input && output >= 64,
            "insufficient negotiated processor budget"
        );
        Ok(Self {
            client,
            input,
            output,
            diagnostics,
            service: record.id.clone(),
            release: record.release.clone(),
        })
    }
}

// 配置装配可从同步线程或 Tokio 任务发起。通道依赖长期存活的驱动，不能在预检返回时销毁。
static DRIVER: LazyLock<std::io::Result<TokioRuntime>> = LazyLock::new(|| {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .thread_name("naway-processor")
        .enable_all()
        .build()
});

/// 业务作用：核算已启用处理器的通道与进程预算，获得执行资格后再并发协商。
///
/// 参数说明:
/// - `catalog`：尚未接收请求的同代计划。
/// - `start`：是否允许连接服务和启动本机执行器。
///
/// 返回：静态审阅仅确认容量，正式准备要求全部握手成功后才登记各入口。
pub(in crate::extensions::platform) fn prepare(catalog: &Catalog, start: bool) -> Result<()> {
    let mut seen = BTreeSet::new();
    let mut pending: Vec<_> = catalog
        .routes
        .iter()
        .flat_map(|route| &route.plan.steps)
        .map(|step| step.binding.clone())
        .filter(|bound| {
            bound.decision.is_some()
                && !bound.blocked()
                && seen.insert((bound.binding.workspace.clone(), bound.binding.id.clone()))
        })
        .collect();
    if pending.is_empty() {
        return Ok(());
    }
    ensure!(pending.len() <= 128, "processor channel capacity exceeded");
    pending.sort_by(|a, b| {
        (&a.binding.workspace, &a.binding.id).cmp(&(&b.binding.workspace, &b.binding.id))
    });
    #[cfg(feature = "native-plugins")]
    let sizes = super::native::allocate(&pending)?;
    #[cfg(not(feature = "native-plugins"))]
    let sizes = std::iter::repeat(0usize);
    // 审阅阶段到此已完成同一套分配检查，禁止用待批准的配置触发网络握手或加载原生库。
    if !start {
        return Ok(());
    }
    let driver = DRIVER
        .as_ref()
        .map_err(|_| anyhow::anyhow!("processor runtime unavailable"))?;
    let (tx, rx) = std::sync::mpsc::sync_channel(1);
    // 等待端不进入现有异步运行时。独立驱动执行握手和统一截止，取消候选时自动释放未采用通道。
    let task = driver.spawn(async move {
        let jobs = stream::iter(pending.into_iter().zip(sizes))
            .map(|(bound, _size)| async move {
                // 许可覆盖整个握手与交付过程，已撤权的候选不能利用准备通道重新外呼。
                let opening=bound.access.preparing()?;
                let decision = bound
                    .decision
                    .as_ref()
                    .context("missing processor decision")?;
                // 启动方式由已批准的包和部署锁决定，任一执行器准备失败都不能通过另一方式重试。
                let prepare = async {
                    match &decision.provider {
                        Provider::Grpc(_) => Remote::prepare(&bound).await.map(Client::Grpc),
                        #[cfg(feature = "native-plugins")]
                        Provider::Native(program) => {
                            super::native::Pool::prepare(&bound.access,program, _size, decision.minimum_input)
                                .await
                                .map(Client::Native)
                        }
                    }
                };
                let client = tokio::select! {
                    biased;
                    _ = opening.cancelled() => anyhow::bail!("plugin grant revoked during preparation"),
                    result=tokio::time::timeout(Duration::from_secs(6),prepare)=>result.context("processor preparation timed out")??,
                };
                Ok::<_, anyhow::Error>((bound, client,opening))
            })
            .buffer_unordered(8)
            .try_collect::<Vec<_>>();
        let _ = tx.send(tokio::time::timeout(Duration::from_secs(10), jobs).await);
    });
    let prepared = rx
        .recv_timeout(Duration::from_secs(11))
        .inspect_err(|_| task.abort())
        .context("processor preparation stopped")?
        .context("processor preparation deadline")??;
    for (bound, client, opening) in prepared {
        // 批次内其它入口可能耗尽整个租期，不能仅凭本入口先前的握手结果登记。
        opening.validate()?;
        catalog
            .generation
            .register(&bound, Executor::Processor(client))?;
    }
    Ok(())
}
