//! 同代管理身份与固定出站端点；构建计划不会创建网络连接。

use super::{issuer, security};
use crate::config::management::Config;
use anyhow::{ensure, Context, Result};
use nagrpc::GrpcTlsAcceptor;
use nasa::grpc::{Certificate, ClientTlsConfig, Endpoint, GrpcTlsIdentity, Identity};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

pub(crate) struct Plan {
    #[cfg(any(feature = "config-providers", feature = "telemetry-otlp"))]
    pub(in crate::admin) sources_enabled: bool,
    #[cfg(any(feature = "config-providers", feature = "telemetry-otlp"))]
    pub(in crate::admin) diagnostics_enabled: bool,
    pub(crate) actions_enabled: bool,
    pub(crate) runtime_actions_enabled: bool,
    pub(crate) previews_enabled: bool,
    pub(crate) material_previews_enabled: bool,
    pub(crate) material_installations_enabled: bool,
    pub(crate) material_actions_enabled: bool,
    pub(super) report_metrics: bool,
    pub(super) report_plugins: bool,
    pub(super) authority: [u8; 32],
    pub(in crate::admin) node_id: String,
    pub(in crate::admin) receiver: Option<Receiver>,
    pub(super) targets: Vec<Target>,
}

pub(in crate::admin) struct Receiver {
    #[cfg(feature = "admin-operations-pgsql")]
    pub revocation_listen: Option<SocketAddr>,
    #[cfg(feature = "admin-operations-pgsql")]
    pub plugin_revocations: bool,
    pub plugins: bool,
    pub metrics: bool,
    pub sources: bool,
    pub diagnostics: bool,
    pub listen: SocketAddr,
    pub acceptor: GrpcTlsAcceptor,
    pub nodes: BTreeMap<String, String>,
    #[cfg(feature = "admin-operations-workflow-pgsql")]
    pub runtime_targets: BTreeSet<String>,
    pub expires_at: u64,
    pub(super) issuer: Option<issuer::Signer>,
}

pub(super) struct Target {
    pub revocations: Option<Endpoint>,
    pub endpoint: Endpoint,
    pub expires_at: u64,
    pub issuer: Option<Arc<issuer::Verifier>>,
}

impl Plan {
    /// 业务作用：确定本机轨迹所属的唯一受信集群，不捏造多目标节点的归属。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：所有已配置发行身份一致时返回集群名，其余情形只能按本机查看。
    pub(in crate::admin) fn trace_cluster(&self) -> Option<&str> {
        let mut clusters = self
            .receiver
            .iter()
            .filter_map(|receiver| receiver.issuer.as_ref().map(|issuer| issuer.cluster()))
            .chain(
                self.targets
                    .iter()
                    .filter_map(|target| target.issuer.as_ref().map(|issuer| issuer.cluster())),
            );
        let first = clusters.next()?;
        clusters.all(|name| name == first).then_some(first)
    }

    /// 业务作用：区分只观察插件清单的接收端和显式参与持久撤权的发行端。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：只有声明启用独立撤权通道的管理接收端为真。
    #[cfg(feature = "admin-operations-pgsql")]
    pub(crate) fn plugin_revocations_enabled(&self) -> bool {
        self.receiver
            .as_ref()
            .is_some_and(|receiver| receiver.plugin_revocations)
    }

    /// 业务作用：确认本节点是否承担需要跨节点复核主体权限的清单签发或回传职责。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：接收和上报任一方向开启清单读取时为真。
    pub(crate) fn plugin_inventory_enabled(&self) -> bool {
        self.report_plugins
            || self
                .receiver
                .as_ref()
                .is_some_and(|receiver| receiver.plugins)
    }

    /// 业务作用：在配置构建期确认执行集群有明确的本机发行身份，不把网络接收能力等同签名权。
    ///
    /// 参数说明：
    /// - cluster：持久执行声明的唯一集群。
    ///
    /// 返回：当前计划显式配置同集群配对签名密钥才为真，不授予实际租约或业务权限。
    #[cfg(any(feature = "node-actions", feature = "admin-operations-pgsql"))]
    pub(crate) fn can_issue(&self, cluster: &str) -> bool {
        self.receiver
            .as_ref()
            .and_then(|receiver| receiver.issuer.as_ref())
            .is_some_and(|issuer| issuer.cluster() == cluster)
    }

    /// 业务作用：将节点本地持久目录限制到同一节点和全部显式可信的发行目标。
    ///
    /// 参数说明：
    /// - `node`：目录永久绑定的管理节点。
    /// - `cluster`：目录永久绑定的发行集群。
    ///
    /// 返回：目标均要求发行者证明且集群匹配时为true；缺少验证计划、跨域或节点变化时为false。
    #[cfg(feature = "node-journal")]
    pub(crate) fn matches_journal(&self, node: &str, cluster: &str) -> bool {
        self.node_id == node
            && !self.targets.is_empty()
            && self.targets.iter().all(|target| {
                target
                    .issuer
                    .as_ref()
                    .is_some_and(|issuer| issuer.cluster() == cluster)
            })
            && self
                .receiver
                .as_ref()
                .and_then(|receiver| receiver.issuer.as_ref())
                .is_none_or(|issuer| issuer.cluster() == cluster)
    }

    /// 业务作用：向候选分类提供管理监听拓扑，避免把需要预绑定的地址变更当作普通内容换代。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：已声明的接收地址；仅主动上报的节点返回空。
    pub(crate) fn receiver_address(&self) -> Option<SocketAddr> {
        self.receiver.as_ref().map(|receiver| receiver.listen)
    }

    /// 业务作用：完整验证管理接收身份与主动上报端点，关闭管理时不读取材料或扩大网络权限。
    ///
    /// 参数说明：
    /// - `cfg`：强类型管理声明。
    /// - `root`：材料路径的唯一配置根。
    ///
    /// 返回：关闭时为空；开启时返回有界不可变计划，任意身份或TLS错误阻止候选发布。
    pub(crate) fn build(cfg: &Config, root: &Path) -> Result<Option<Arc<Self>>> {
        if !cfg.enabled {
            return Ok(None);
        }
        ensure!(
            security::identifier(&cfg.node_id),
            "invalid management node_id"
        );
        ensure!(
            cfg.receiver.is_some() || cfg.reporter.is_some(),
            "management needs receiver or reporter"
        );
        let mut authority = Sha256::new();
        stamp(&mut authority, cfg.node_id.as_bytes());
        stamp(
            &mut authority,
            &[
                u8::from(cfg.receiver.is_some()),
                u8::from(cfg.reporter.is_some()),
            ],
        );
        let receiver = cfg
            .receiver
            .as_ref()
            .map(|receiver| {
                let listen: SocketAddr = receiver
                    .listen
                    .parse()
                    .context("management listen needs IP:port")?;
                ensure!(
                    listen.port() != 0 && !listen.ip().is_multicast(),
                    "invalid management listen"
                );
                ensure!(
                    receiver.nodes.len() <= 127,
                    "management receiver allows at most 127 remote nodes"
                );
                let mut nodes = BTreeMap::new();
                #[cfg(feature = "admin-operations-workflow-pgsql")]
                let mut runtime_targets = BTreeSet::new();
                stamp(&mut authority, &[u8::from(receiver.metrics)]);
                if receiver.sources || receiver.diagnostics {
                    ensure!(
                        !receiver.sources || cfg!(feature = "config-providers"),
                        "management receiver sources require config-providers"
                    );
                    ensure!(
                        !receiver.diagnostics || cfg!(feature = "telemetry-otlp"),
                        "management receiver diagnostics require telemetry-otlp"
                    );
                    stamp(&mut authority, b"node_console_receiver");
                    stamp(
                        &mut authority,
                        &[u8::from(receiver.sources), u8::from(receiver.diagnostics)],
                    );
                }
                stamp(&mut authority, receiver.listen.as_bytes());
                let mut certificates = BTreeSet::new();
                for (id, member) in &receiver.nodes {
                    ensure!(
                        !member.runtime_target || cfg!(feature = "node-actions"),
                        "management runtime_target requires node-actions"
                    );
                    ensure!(
                        security::identifier(id) && id != &cfg.node_id,
                        "invalid or local management member id"
                    );
                    let hash = &member.certificate_sha256;
                    ensure!(
                        hash.len() == 64
                            && hash
                                .bytes()
                                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)),
                        "management certificate requires lowercase SHA-256 hex"
                    );
                    ensure!(
                        certificates.insert(hash),
                        "management certificate must bind exactly one node"
                    );
                    nodes.insert(id.clone(), format!("sha256:{hash}"));
                    stamp(&mut authority, id.as_bytes());
                    stamp(&mut authority, hash.as_bytes());
                    if member.runtime_target {
                        // 固定目标变化必须撤销旧会话，缺席节点不能在新操作中被静默省略。
                        #[cfg(feature = "admin-operations-workflow-pgsql")]
                        runtime_targets.insert(id.clone());
                        stamp(&mut authority, b"runtime_target");
                    }
                }
                let certificate = security::pem(root, &receiver.tls.cert_file)?;
                let key = security::pem(root, &receiver.tls.key_file)?;
                let ca = security::pem(root, &receiver.tls.ca_file)?;
                for material in [&certificate, &key, &ca] {
                    stamp(&mut authority, material);
                }
                let identity = GrpcTlsIdentity::mutual(certificate, key, ca)?;
                let issuer = issuer::Signer::build(&receiver.issuer, root, &mut authority)?;
                if let Some(address) = receiver.plugin_revocation_listen {
                    ensure!(
                        receiver.plugin_revocations
                            && address.port() != 0
                            && !address.ip().is_multicast()
                            && address.port() != listen.port(),
                        "plugin revocation listener requires a distinct management port"
                    );
                    stamp(&mut authority, address.to_string().as_bytes());
                }
                if receiver.plugin_revocations {
                    // 只有显式受信的发行者才能代表共享账本签发水位，普通采样能力不构成许可。
                    ensure!(
                        cfg!(feature = "admin-operations-pgsql") && issuer.is_some(),
                        "plugin revocation authority requires PostgreSQL operations and issuer"
                    );
                    stamp(&mut authority, b"plugin-revocation-authority");
                }
                if receiver.plugins {
                    // 清单读取和节点动作独立授权，变更读取开关也必须轮换管理会话。
                    ensure!(
                        issuer.is_some(),
                        "management plugin receiver requires issuer"
                    );
                    stamp(&mut authority, b"plugin-inventory-receiver");
                }
                ensure!(
                    !(receiver.sources || receiver.diagnostics) || issuer.is_some(),
                    "management console receiver requires issuer"
                );
                Ok::<_, anyhow::Error>(Receiver {
                    #[cfg(feature = "admin-operations-pgsql")]
                    revocation_listen: receiver.plugin_revocation_listen,
                    #[cfg(feature = "admin-operations-pgsql")]
                    plugin_revocations: receiver.plugin_revocations,
                    plugins: receiver.plugins,
                    metrics: receiver.metrics,
                    sources: receiver.sources,
                    diagnostics: receiver.diagnostics,
                    listen,
                    expires_at: identity.certificate_expiry_timestamp()?,
                    acceptor: GrpcTlsAcceptor::prepare(&identity)?,
                    nodes,
                    #[cfg(feature = "admin-operations-workflow-pgsql")]
                    runtime_targets,
                    issuer,
                })
            })
            .transpose()?;
        let mut targets = Vec::new();
        if let Some(reporter) = &cfg.reporter {
            ensure!(
                !reporter.sources || cfg!(feature = "config-providers"),
                "management reporter sources require config-providers"
            );
            ensure!(
                !reporter.diagnostics || cfg!(feature = "telemetry-otlp"),
                "management reporter diagnostics require telemetry-otlp"
            );
            if reporter.sources || reporter.diagnostics {
                // 领域同意属于接入权威；收回时原会话和尚未交付的正文同时失效。
                stamp(&mut authority, b"node_console_reporter");
                stamp(
                    &mut authority,
                    &[u8::from(reporter.sources), u8::from(reporter.diagnostics)],
                );
            }
            ensure!(
                !reporter.runtime_actions || cfg!(feature = "node-actions"),
                "management reporter runtime_actions require node-actions"
            );
            ensure!(
                !reporter.actions || cfg!(feature = "node-actions"),
                "management reporter actions require node-actions"
            );
            ensure!(
                !reporter.previews || cfg!(feature = "node-actions"),
                "management reporter previews require node-actions"
            );
            ensure!(
                !reporter.material_previews || cfg!(feature = "node-actions"),
                "management reporter material_previews require node-actions"
            );
            stamp(&mut authority, &[u8::from(reporter.actions)]);
            ensure!(
                !reporter.material_installations || cfg!(feature = "node-actions"),
                "management reporter material_installations require node-actions"
            );
            ensure!(
                !reporter.material_actions || cfg!(feature = "node-actions"),
                "management reporter material_actions require node-actions"
            );
            stamp(&mut authority, &[u8::from(reporter.previews)]);
            // 关闭的新能力不改变已有管理会话身份，开启则必须撤销不具该权限的原连接。
            if reporter.material_previews {
                stamp(&mut authority, b"material_previews");
            }
            if reporter.material_installations {
                stamp(&mut authority, b"material_installations");
            }
            if reporter.material_actions {
                stamp(&mut authority, b"material_actions");
            }
            if reporter.plugins {
                stamp(&mut authority, b"plugin-inventory-reporter");
            }
            if reporter.runtime_actions {
                stamp(&mut authority, b"runtime_actions");
            }
            stamp(&mut authority, &[u8::from(reporter.metrics)]);
            ensure!(
                !reporter.targets.is_empty() && reporter.targets.len() <= 8,
                "management reporter needs 1..=8 targets"
            );
            let ca = security::pem(root, &reporter.tls.ca_file)?;
            let certificate = security::pem(root, &reporter.tls.cert_file)?;
            let key = security::pem(root, &reporter.tls.key_file)?;
            for material in [&certificate, &key, &ca] {
                stamp(&mut authority, material);
            }
            // 空CA不能回退到系统根；身份必须允许clientAuth且在当前时刻有效。
            crate::tls::root_store_from_ca_bytes(&ca, "management CA")?;
            let expires_at = nagrpc::client_certificate_expiry_timestamp(&certificate)?;
            let tls = ClientTlsConfig::new()
                .ca_certificate(Certificate::from_pem(ca))
                .identity(Identity::from_pem(certificate, key));
            let mut addresses = BTreeSet::new();
            let mut revocation_cluster = None;
            for target in &reporter.targets {
                let address: SocketAddr = target
                    .address
                    .parse()
                    .context("management target needs IP:port")?;
                ensure!(
                    address.port() != 0
                        && !address.ip().is_unspecified()
                        && !address.ip().is_multicast(),
                    "invalid management target"
                );
                ensure!(addresses.insert(address), "duplicate management target");
                stamp(&mut authority, target.address.as_bytes());
                stamp(&mut authority, target.authority.as_bytes());
                let issuer = issuer::Verifier::build(&target.issuer, root, &mut authority)?;
                ensure!(
                    !(reporter.actions
                        || reporter.plugins
                        || reporter.previews
                        || reporter.material_previews
                        || reporter.material_installations
                        || reporter.material_actions
                        || reporter.runtime_actions
                        || reporter.sources
                        || reporter.diagnostics)
                        || issuer.is_some(),
                    "management reporter actions, previews and plugin inventory require trusted issuers"
                );
                ensure!(
                    !target.authority.is_empty()
                        && target.authority.len() <= 253
                        && target
                            .authority
                            .bytes()
                            .all(|byte| byte.is_ascii_alphanumeric() || b".-:".contains(&byte)),
                    "invalid management TLS authority"
                );
                let endpoint = Endpoint::from_shared(format!("https://{address}"))?
                    .tls_config(tls.clone().domain_name(target.authority.clone()))?
                    .connect_timeout(super::RPC_TIMEOUT)
                    .timeout(super::RPC_TIMEOUT)
                    .concurrency_limit(2)
                    .buffer_size(1)
                    .initial_stream_window_size(32 * 1024)
                    .initial_connection_window_size(64 * 1024)
                    .tcp_nodelay(true)
                    .tcp_keepalive(Some(Duration::from_secs(10)));
                let revocations = if let Some(service) = target.plugin_revocation_address {
                    // 独立连接不复用普通动作队列，各入口必须属于同一可信发行域，不能选择落后的权威续租。
                    let trusted = issuer
                        .as_ref()
                        .context("plugin revocation issuer required")?;
                    ensure!(
                        service.port() != 0
                            && !service.ip().is_unspecified()
                            && !service.ip().is_multicast()
                            && addresses.insert(service)
                            && revocation_cluster
                                .as_deref()
                                .is_none_or(|cluster| cluster == trusted.cluster()),
                        "invalid plugin revocation target or issuer cluster"
                    );
                    revocation_cluster = Some(trusted.cluster().to_owned());
                    stamp(&mut authority, b"plugin-revocation-target");
                    stamp(&mut authority, service.to_string().as_bytes());
                    Some(
                        Endpoint::from_shared(format!("https://{service}"))?
                            .tls_config(tls.clone().domain_name(target.authority.clone()))?
                            .connect_timeout(super::RPC_TIMEOUT)
                            .timeout(super::RPC_TIMEOUT)
                            .concurrency_limit(1)
                            .buffer_size(1)
                            .initial_stream_window_size(32 * 1024)
                            .initial_connection_window_size(64 * 1024)
                            .tcp_nodelay(true)
                            .tcp_keepalive(Some(Duration::from_secs(10))),
                    )
                } else {
                    None
                };
                targets.push(Target {
                    revocations,
                    endpoint,
                    expires_at,
                    issuer,
                });
            }
            if let Some(seconds) = reporter.plugin_lease_seconds {
                ensure!(
                    revocation_cluster.is_some() && (3..=60).contains(&seconds),
                    "plugin lease requires independent revocation target and 3..60 seconds"
                );
                stamp(&mut authority, &seconds.to_be_bytes());
            }
        }
        Ok(Some(Arc::new(Self {
            #[cfg(any(feature = "config-providers", feature = "telemetry-otlp"))]
            sources_enabled: cfg
                .reporter
                .as_ref()
                .is_some_and(|reporter| reporter.sources),
            #[cfg(any(feature = "config-providers", feature = "telemetry-otlp"))]
            diagnostics_enabled: cfg
                .reporter
                .as_ref()
                .is_some_and(|reporter| reporter.diagnostics),
            runtime_actions_enabled: cfg
                .reporter
                .as_ref()
                .is_some_and(|reporter| reporter.runtime_actions),
            actions_enabled: cfg
                .reporter
                .as_ref()
                .is_some_and(|reporter| reporter.actions),
            previews_enabled: cfg
                .reporter
                .as_ref()
                .is_some_and(|reporter| reporter.previews),
            material_previews_enabled: cfg
                .reporter
                .as_ref()
                .is_some_and(|reporter| reporter.material_previews),
            material_installations_enabled: cfg
                .reporter
                .as_ref()
                .is_some_and(|reporter| reporter.material_installations),
            material_actions_enabled: cfg
                .reporter
                .as_ref()
                .is_some_and(|reporter| reporter.material_actions),
            report_plugins: cfg
                .reporter
                .as_ref()
                .is_some_and(|reporter| reporter.plugins),
            report_metrics: cfg
                .reporter
                .as_ref()
                .is_some_and(|reporter| reporter.metrics),
            authority: authority.finalize().into(),
            node_id: cfg.node_id.clone(),
            receiver,
            targets,
        })))
    }
}

/// 业务作用：用长度前缀摘要冻结管理端点、成员与实际材料，不复制或序列化秘密到中间文档。
///
/// 参数说明：
/// - `hash`：当前完整权威的增量摘要器。
/// - `bytes`：本段身份、目标或材料的原始字节。
///
/// 返回：只更新不可逆摘要状态，分段不会因串接歧义产生同一合同。
pub(super) fn stamp(hash: &mut Sha256, bytes: &[u8]) {
    hash.update((bytes.len() as u64).to_be_bytes());
    hash.update(bytes);
}
