//! 配置加载编排 + 运行期不可变快照。
//!
//! `GatewaySnapshot` 是一次请求要读的全部配置的不可变快照,由 `ArcSwap` 原子换版(无感热更)。

pub mod bootstrap;
pub(crate) mod candidate;
pub(crate) mod source_identity;
pub use candidate::load_candidate_snapshot;
pub(crate) mod centers;
pub mod cgi;
pub(crate) mod document;
pub mod ip_policy;
pub mod layers;
pub mod management;
pub mod media;
pub mod model;
mod modules;
#[cfg(feature = "admin-grpc")]
pub(crate) mod replication;
pub(crate) use modules::{ActiveDocument, DocumentDomain, NAMED_DOCUMENT_LIMIT};
pub(crate) mod monitor;
pub mod named_nacos;
pub mod operations;
pub mod providers;
pub mod scg;
pub(crate) mod schema;
pub mod scripts;
pub(crate) mod sentinel;
use sentinel::{load_sentinel_rules, SentinelRouteFilters};
pub mod telemetry;
pub(crate) mod upstream_tls;
pub mod webdav;
pub mod xds_server;

use std::collections::hash_map::DefaultHasher;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::hash::{Hash, Hasher};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{bail, Context, Result};
use base64::Engine as _;
use naml::{LoadedYml, YmlLoader, YmlLocalSources};
use serde::Serialize;
use sha2::Digest as _;

use crate::io::net::{self, Cidr};
use crate::observability::access_log::AccessLogRuntime;
use crate::protocols::proxy_protocol::ProxyProtocolWriteVersion;
use crate::routing::variable::VariablePlan;
use crate::routing::Router;
use crate::security::guard::InterfaceGuard;
use crate::tls::UpstreamTlsProfile;
use crate::upstream::{DynamicUpstreamStore, UpstreamDirectory};
use model::{
    AcmeCfg, AdminAction, AdminApprovalCfg, AdminCfg, AdminResource, AdminRole, AdminRolloutCfg,
    ConfigSourceCfg, ControlPlaneCfg, ControlPlaneModeCfg, DiscoveryCfg, GatewayConfig, GuardFile,
    Http3Cfg, ProxyCfg, ProxyProtocolCfg, RegistryServiceRef, ReusableSnippetCfg, RuntimeStateCfg,
    SentinelFile, ServerCfg, ServerLimitsCfg, SnippetsCfg, StreamCfg, TimeoutCfg,
    XdsResourceOwnerCfg, XdsStartupPolicyCfg,
};

/// 业务作用：承载一次成功候选的本地来源事实和附加依赖，禁止 watcher 自行猜测 profile 或观察目标。
#[derive(Clone, Debug)]
pub(crate) struct ConfigWatchPlan {
    /// 与候选强类型配置来自同一次 naml tracked load 的本地来源事实。
    sources: YmlLocalSources,
    /// 已从候选模型收集、排序并去重的应用附加文件目标。
    dependencies: Arc<[PathBuf]>,
}

impl ConfigWatchPlan {
    /// 业务作用：冻结一次成功配置构建对应的 naml 来源与应用附加依赖，供发布前精确对账 watcher。
    ///
    /// 参数说明：
    /// - `sources`：来自同一次 tracked load
    /// - `dependencies`：来自已展开并校验的候选配置。
    ///
    /// 返回：可随候选快照传递、不会再从磁盘重新推导的观察计划。
    fn new(sources: YmlLocalSources, dependencies: Vec<PathBuf>) -> Self {
        Self {
            sources,
            dependencies: dependencies.into(),
        }
    }

    /// 业务作用：向 naml watcher 提供与候选加载完全一致的本地来源。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：主配置、活动 profile 和 profile 监听候选的只读来源事实。
    pub(crate) fn sources(&self) -> &YmlLocalSources {
        &self.sources
    }

    /// 业务作用：向 naml watcher 提供配置模型声明的精确附加文件集合。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：已排序去重的 guard、规则、Secret、schema、snippet 等依赖路径。
    pub(crate) fn dependencies(&self) -> &[PathBuf] {
        &self.dependencies
    }
}

/// 一次请求要读的全部配置的不可变快照；换版通过构建新值并由 `ArcSwap` 原子替换指针完成。
#[derive(Clone)]
pub struct GatewaySnapshot {
    /// 全局静态 ACL 与真实来源策略，与所有业务路由原子换代。
    pub ip_policy: crate::security::ip_policy::Plan,
    /// 与路由同代的实际 Sentinel 规则，只供控制面比较，不在请求路径重新求值。
    pub(crate) sentinel_rules: Arc<model::SentinelFile>,
    /// 路径及请求属性值索引随同代快照发布。
    pub(crate) sentinel_requests: Arc<sentinel::request::RequestRules>,
    /// 已验证的进程日志启动声明；候选构建不打开日志文件。
    pub process_log: crate::observability::logging::LogPlan,
    scoped_log_plan: crate::observability::logging::scoped::Plan,
    /// 与本代业务共同采用的已准备模块及实例文件输出。
    pub scoped_log: crate::observability::logging::scoped::Active,
    /// 具名入口随候选发布，用于约束与三文档写入协议之间的切换。
    pub(crate) named_configuration: bool,
    /// 与该代快照绑定的具名业务原文，仅用于管理面读取。
    pub(crate) named_documents: Arc<[modules::ActiveDocument]>,
    /// 活动快照采用的具名参数文档批准，供下一候选复验原插件清单。
    named_parameter_documents: Arc<[crate::extensions::platform::model::DocumentParameterSource]>,
    /// 与原生路由原子发布的下游 xDS 投影，未启用制品时不存在该资源域。
    #[cfg(feature = "xds-server")]
    pub xds_server: Option<Arc<crate::control::xds_server::Plan>>,
    /// 与已验证候选同代的对象归属、跨域引用和工作区授权图。
    pub ownership: Arc<crate::control::ownership::OwnershipCatalog>,
    /// 与路由同代发布的安装和绑定事实，空目录不持有执行器。
    pub(crate) plugins: Arc<crate::extensions::platform::Catalog>,
    /// 来源水位、期限与物化声明属于本快照，不能独立于路由发布。
    #[cfg(feature = "config-providers")]
    pub(crate) providers: Option<Arc<crate::control::providers::Snapshot>>,
    /// 单调递增的成功配置版本。
    pub version: u64,
    /// 已上线配置集指纹，覆盖构建时的主文档及依赖；管理编辑基线也使用活动快照的归档。
    /// 隔离管理候选或构建期无法取得可靠值时为 None，不以另一份原文的指纹冒充当前输入。
    pub config_fingerprint: Option<u64>,
    /// 原子 Nacos 三文档的原始摘要；只证明输入身份，不代替完整依赖与权限验证。
    pub config_bundle_digest: Option<String>,
    /// 本次实际读取的三份base原文身份，不代替profile、依赖和授权复验。
    pub(crate) document_identity: Option<source_identity::Identity>,
    /// 构建本快照的主配置来源；远程 secret 定时刷新必须复用同一物化候选而非猜测 bootstrap。
    pub(crate) source_config_path: Arc<PathBuf>,
    /// 本次完整合并后的真实文档位置；管理发布不能用活动配置重算候选规则目标。
    pub(crate) document_paths: candidate::Paths,
    /// 配置 schema 版本，用于兼容性判断、迁移和告警。
    pub schema_version: u32,
    /// 主数据面监听地址；拓扑变化由 listener supervisor 在快照发布前 prepare 并在发布后换代。
    pub listen: String,
    /// 可选 TLS 数据面监听(明文/TLS 分 socket)。
    pub tls: Option<TlsRuntimeCfg>,
    /// 管理/观测面监听地址；变更时先绑定候选端口，发布后启动新代并优雅停收旧代。
    pub admin_listen: String,
    /// 是否在管理面暴露 `/metrics`。
    pub expose_metrics: bool,
    /// 同代监控采样与有限静态成员计划，关闭后不发起监控外连。
    pub(crate) admin_monitor: Arc<monitor::Plan>,
    pub(crate) admin_registry_membership: Arc<[RegistryServiceRef]>,
    /// 独立持久管理权威；数据请求不读取或等待此计划。
    pub admin_operations: Option<Arc<operations::Plan>>,
    /// 仅已验证的管理身份与目标可以进入接收和主动报告任务。
    #[cfg(feature = "admin-grpc")]
    pub(crate) admin_management: Option<Arc<crate::admin::management::Plan>>,
    /// 管理面自身认证策略。随配置快照热更新,但不影响 admin listener 绑定。
    pub admin_auth: AdminAuthRuntimeCfg,
    /// 管理操作审计 bootstrap 计划；writer/client 在进程启动时创建。
    pub admin_audit: AdminAuditRuntimeCfg,
    /// 集群配置渐进发布策略；只由管理面状态机读取。
    pub admin_rollout: AdminRolloutCfg,
    /// 高危管理变更 maker-checker 策略；只由管理面待审批状态机读取。
    pub admin_approval: AdminApprovalCfg,
    /// 控制面候选 gateway.yml 请求体上限。
    pub admin_max_config_body_bytes: usize,
    /// Nacos 等发现后端配置。热路径不直接连接远端,只供 discovery manager reconcile。
    pub discovery: DiscoveryCfg,
    /// 当前监听与注册目标共同决定的写入资格，观察者只能报告同一注册计划的健康。
    #[cfg(feature = "managed-registration")]
    pub(crate) registration_layout: Option<[u8; 32]>,
    /// Kubernetes Ingress/Gateway API 路由源；只供后台 controller，不进入请求热路径。
    pub kubernetes_routes: model::KubernetesRouteSourceCfg,
    /// 当前快照实际合并的 Kubernetes 物化文档身份，用于状态发布和删除确认。
    pub(crate) kubernetes_revision: Option<crate::control::kubernetes::MaterializedRevision>,
    /// 统一配置来源。热路径不用它,只供 reload/config source worker 与 admin 展示。
    pub config_source: ConfigSourceCfg,
    /// xDS bootstrap 与资源域 owner；请求热路径不读取。
    pub control_plane: ControlPlaneCfg,
    /// 运行态共享后端配置。启动装配读取它创建 RateLimiter/DynamicStore 后端。
    pub runtime_state: RuntimeStateCfg,
    /// 与平台快照同代的封禁通知目的地和材料；候选不会启动投递任务。
    pub acl_notifications: Arc<crate::security::blacklist::notification::Plan>,
    /// access log 运行参数。构建期已编译格式/条件表达式。
    pub access_log: AccessLogRuntime,
    /// OpenTelemetry bootstrap 配置。运行期 exporter 常驻，不在请求热路径重建。
    pub telemetry: model::TelemetryCfg,
    #[cfg(feature = "telemetry-otlp")]
    pub(crate) telemetry_sampling: Arc<crate::observability::telemetry::sampling::SamplingCatalog>,
    /// 热重载 worker 的有界队列/去抖参数；启动时固定，不进入数据面热路径。
    pub reload: model::ReloadCfg,
    /// 与本快照同一次 tracked load 生成的本地文件观察计划。
    pub(crate) config_watch: ConfigWatchPlan,
    /// WS/gRPC 长连接换版与宽限期策略。
    pub long_connections: model::LongConnectionCfg,
    /// 当前快照在构建期实际解析的文件型 SecretSource；reload watcher 据此独立轮换。
    pub secret_files: Arc<[PathBuf]>,
    /// 已使用远程 Secret provider 的最短后台刷新周期；空值表示本快照没有远程依赖。
    pub(crate) remote_secret_refresh_ms: Option<u64>,
    /// 数据面资源上限,由 main/proxy 在真实执行点使用。
    pub limits: ServerLimitsCfg,
    /// 数据面超时与优雅停机预算。
    pub timeouts: TimeoutCfg,
    /// 旧版单入口兼容 router，指向第一个 proxy 的已编译路由表。
    pub router: Arc<Router>,
    /// 与路由快照同版的静态接口禁用规则。
    pub interface_guard: Arc<InterfaceGuard>,
    /// 已构建的静态/动态上游目录；实例快照内部用 `Arc` 共享。
    pub upstreams: Arc<UpstreamDirectory>,
    /// 多入口代理。旧 `server.listen + routes` 会兼容成一个 `default` proxy。
    pub proxies: Arc<Vec<ProxyRuntime>>,
    /// L4 stream TCP listener 列表。
    pub stream_listeners: Arc<Vec<StreamRuntime>>,
    /// 与当前配置同代的监听器事实，不参与 socket 拓扑或运行配置的相等比较。
    pub(crate) stream_traffic: Arc<crate::observability::stream_traffic::Catalog>,
    /// 开发者门户/API 目录；OpenAPI 文档和 operation 摘要均随快照原子换版。
    pub developer_portal: Arc<crate::portal::DeveloperPortalRuntime>,
    /// 与认证和产品目录同代的层级授权、额度和上下文策略。
    pub scoped_policies: Arc<crate::security::scopes::ScopeCatalog>,
    /// 候选阶段验证的外部计量传输计划，不持有后台任务。
    pub usage_meter: crate::portal::meter::MeterPlan,
    /// 独立流量事件的启动期传输计划，不依赖产品或应用订阅。
    pub traffic_meter: crate::observability::meter::MeterPlan,
    /// 与 route 模板同版的变量执行计划；数据面和管理面路由推演共用同一语义。
    pub variables: Arc<VariablePlan>,
    /// gRPC 边缘模式集群中继计划；None = 未配置或显式单机，不绑定 relay 端口、不建 peer 连接。
    pub grpc_edge_cluster: Option<Arc<crate::edge::config::GrpcEdgeClusterPlan>>,
}

/// 管理面展示/干跑使用的快照摘要。
///
/// 字段保持低基数,避免把路由 id、服务名等高基数明细直接塞进 metrics 或默认响应。
#[derive(Clone, Serialize)]
pub struct GatewaySnapshotSummary {
    /// 当前全局静态访问与来源解析策略，不包含地址原文。
    pub ip_policy: crate::security::ip_policy::Summary,
    /// 配置快照版本。
    pub version: u64,
    /// 配置 schema 版本。
    pub schema_version: u32,
    /// 所有 proxy 下 route 总数。
    pub routes: usize,
    /// 静态接口守卫规则数。
    pub interface_rules: usize,
    /// 已声明上游服务数。
    pub upstream_services: usize,
    /// 数据面 HTTP proxy listener 数。
    pub proxies: usize,
    /// L4 stream listener 数。
    pub stream_listeners: usize,
    /// 启用 gRPC 边缘模式的 route 总数(0 = 纯 L7 透传)。
    pub grpc_edge_routes: usize,
    /// 是否配置了边缘集群中继面。
    pub grpc_edge_cluster: bool,
    /// 启用 descriptor 转码的 route 数；0 表示普通 native gRPC 零反射计划。
    pub grpc_transcoding_routes: usize,
    /// 所有 descriptor route 白名单内的 RPC 数，不暴露高基数 method 名称。
    pub grpc_transcoding_methods: usize,
    /// 已发布批领边界，不包含 Redis 地址、凭据或维度身份。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rate_preallocation: Option<model::RatePreallocationCfg>,
}

/// 单个 TLS listener 的运行期配置；路径已相对主配置解析，域名等字符串已构建期规范化。
#[derive(Clone)]
pub struct TlsRuntimeCfg {
    /// TLS 数据面监听地址。
    pub listen: String,
    /// 默认证书(SNI 不匹配 `certs` 时兜底)。
    pub cert_file: PathBuf,
    /// 默认 PEM 私钥文件；ACME 成功后原子替换它。
    pub key_file: PathBuf,
    /// 外部 signer 计划；存在时握手私钥操作只允许走远程 provider。
    pub(crate) private_key_provider:
        Option<crate::security::external_crypto::ExternalPrivateKeyPlan>,
    /// SPIRE Workload API 动态身份来源；存在时文件证书、外部 signer 与 SNI 身份均为空。
    pub(crate) spire: Option<Arc<crate::tls::spire::SpireTlsSource>>,
    /// cert/key pair 的单一原子指针；存在时 TLS loader/watcher 只消费其指向的完整版本。
    pub keypair_manifest_file: Option<PathBuf>,
    /// SNI 多证书：运行期已解析路径与小写化 server_names；空值只使用默认身份。
    pub certs: Vec<SniCertRuntime>,
    /// mTLS 客户端证书校验；None 表示不要求客户端证书。
    pub client_auth: Option<ClientAuthRuntime>,
    /// 默认证书的 OCSP staple 来源与 freshness 门禁。
    pub ocsp_stapling: Option<OcspStaplingRuntime>,
    /// 显式共享的 session ticket key 集；空值保持无状态 ticket 关闭。
    pub session_tickets: Option<SessionTicketRuntime>,
    /// ACME 自动签发/续期策略；None 表示静态证书模式。
    pub acme: Option<AcmeRuntimeCfg>,
    /// SDS 下发且仅驻留内存的证书材料；存在时禁止回退到文件、manifest、SNI 文件或 ACME。
    pub in_memory: Option<Arc<InMemoryTlsMaterial>>,
}

/// SDS listener 使用的进程内 TLS 材料。
///
/// 该类型不实现 `Debug`/`Serialize`，避免私钥或 CA 被配置转储、日志和错误链意外输出。
#[derive(Clone, PartialEq, Eq)]
pub struct InMemoryTlsMaterial {
    /// PEM 证书链；只交给 rustls parser。
    pub certificate_chain: Arc<[u8]>,
    /// PEM 私钥；只交给 rustls parser。
    pub private_key: Arc<[u8]>,
    /// 可选 mTLS 客户端 CA PEM。
    pub client_ca: Option<Arc<[u8]>>,
    /// 存在客户端 CA 时，是否强制客户端出示合法证书。
    pub require_client_certificate: bool,
}

/// 构建期校验后的 HTTP/3/QUIC listener 计划。
///
/// 业务作用：把 feature 门、安全默认和资源硬上限固化进不可变快照，供 listener supervisor
/// prepare UDP endpoint；关闭态为零值计划，不创建 transport task。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Http3RuntimeCfg {
    /// 是否启用 HTTP/3 listener。
    pub enabled: bool,
    /// readiness 后是否发布 Alt-Svc。
    pub advertise_alt_svc: bool,
    /// 已在构建期编码的本 listener Alt-Svc；关闭广告时为 None。
    pub alt_svc_header: Option<http::HeaderValue>,
    /// QUIC connection idle timeout。
    pub max_idle_timeout_ms: u64,
    /// QUIC 物理连接上限。
    pub max_connections: usize,
    /// 单握手来源 IP 的 QUIC 物理连接上限。
    pub max_connections_per_ip: usize,
    /// endpoint 未决 Initial/handshake 数量上限。
    pub max_pending_handshakes: usize,
    /// 单条未决 handshake 的追加 datagram 缓冲上限。
    pub max_pending_handshake_bytes: u64,
    /// 单连接 request stream 上限。
    pub max_bidi_streams_per_connection: u32,
    /// 单连接客户端单向 stream 总上限，同时覆盖 H3 控制流与 WebTransport。
    pub max_uni_streams_per_connection: u32,
    /// H3 header section 上限。
    pub max_request_header_bytes: usize,
    /// 单 stream 内部 buffer/queue 字节上限。
    pub max_stream_buffer_bytes: usize,
    /// 是否开放 CONNECT-UDP extended CONNECT 数据通路。
    pub connect_udp: bool,
    /// 是否协商并处理 HTTP/3 DATAGRAM。
    pub datagram: bool,
    /// 是否开放 WebTransport session。
    pub webtransport: bool,
    /// 单连接同时存活的 CONNECT-UDP 会话上限。
    pub max_connect_udp_sessions: usize,
    /// 单会话下行 DATAGRAM 有界队列长度。
    pub max_datagram_queue: usize,
    /// 单个 UDP payload 字节上限。
    pub max_datagram_bytes: usize,
    /// Retry 地址验证策略。
    pub retry: model::Http3RetryCfg,
    /// Retry token 有效期。
    pub retry_token_lifetime_seconds: u64,
    /// Retry token 认证主密钥轮换周期。
    pub retry_token_rotation_seconds: u64,
    /// 是否已打开 TLS 0-RTT 接收；请求仍必须通过 route 与 anti-replay 门禁。
    pub zero_rtt: bool,
    /// 有状态 TLS 恢复代轮换周期；轮换只影响后续握手。
    pub early_data_session_rotation_seconds: u64,
    /// 声明本 listener 的 anti-replay 后端可跨节点共享。
    pub early_data_shared_replay_cache: bool,
    /// 是否按多节点形态校验 0-RTT 失败闭合。
    pub multi_node: bool,
}

/// 构建期校验并规范化后的 ACME worker 配置。
#[derive(Clone, PartialEq, Eq)]
pub struct AcmeRuntimeCfg {
    /// 允许无 seed 证书启动；TLS socket 先绑定，签发落盘后由同一进程激活。
    pub bootstrap_without_seed: bool,
    /// ACME directory URL（生产、staging 或 Pebble）。
    pub directory_url: String,
    /// ACME directory HTTPS 自定义根 CA；None 使用平台根证书。
    pub directory_ca_file: Option<PathBuf>,
    /// 已小写化、去尾点且去重的 DNS SAN 列表。
    pub domains: Arc<[String]>,
    /// ACME account contact 列表。
    pub contacts: Arc<[String]>,
    /// 构建期固定的 challenge 类型。
    pub challenge: AcmeChallenge,
    /// DNS-01 command provider；HTTP-01 时为空。
    pub dns01: Option<AcmeDns01RuntimeCfg>,
    /// account credentials JSON secret 文件。
    pub account_credentials_file: PathBuf,
    /// 到期前续期窗口（天）。
    pub renew_before_days: u64,
    /// 到期检查间隔(ms)。
    pub check_interval_ms: u64,
    /// 失败退避(ms)。
    pub retry_backoff_ms: u64,
    /// 单订单轮询上限(ms)。
    pub order_timeout_ms: u64,
    /// 首签 cert/key 落盘后的 TLS listener 激活轮询间隔(ms)。
    pub activation_poll_ms: u64,
    /// `local` 或 `redis`。
    pub lock_backend: String,
    /// 业务锁 key。
    pub lock_key: String,
    /// `local-file` 或 `shared-file`。
    pub storage_mode: String,
    /// manifest 模式保留的完整 keypair 代数。
    pub keypair_retention_generations: usize,
}

/// ACME challenge 类型；构建后 worker 不再解析字符串。
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum AcmeChallenge {
    /// 数据面精确 GET 临时响应。
    Http01,
    /// 通过外部 provider 写 `_acme-challenge` TXT。
    Dns01,
}

/// 构建期校验后的 DNS-01 provider。
#[derive(Clone, PartialEq, Eq)]
pub struct AcmeDns01RuntimeCfg {
    /// 已冻结 provider 类型和凭据；运行期不再读取 SecretSource。
    pub provider: AcmeDns01ProviderRuntime,
    /// present 成功后的 DNS 传播等待(ms)。
    pub propagation_delay_ms: u64,
    /// present/cleanup 单操作总 deadline(ms)。
    pub timeout_ms: u64,
    /// 包含首次调用的最大尝试次数。
    pub retry_attempts: usize,
    /// 重试退避(ms)。
    pub retry_backoff_ms: u64,
    /// HTTP 响应体硬上限。
    pub max_response_bytes: usize,
    /// TXT TTL。
    pub ttl_seconds: u32,
}

/// DNS-01 provider 的已解析运行计划；secret 字段不实现 Debug/Serialize。
#[derive(Clone, PartialEq, Eq)]
pub enum AcmeDns01ProviderRuntime {
    /// 直接 exec，不经 shell。
    Command {
        command: PathBuf,
        args: Arc<[String]>,
    },
    /// Cloudflare DNS Records API。
    Cloudflare {
        api_base: String,
        zone_id: String,
        api_token: String,
    },
    /// RFC2136 TCP UPDATE + HMAC-SHA256 TSIG。
    Rfc2136 {
        server: std::net::SocketAddr,
        zone: String,
        tsig_key_name: String,
        tsig_secret: Arc<[u8]>,
    },
    /// 固定 HTTPS Vault action endpoint。
    Vault {
        endpoint: String,
        token: String,
        namespace: Option<String>,
        present_path: String,
        cleanup_path: String,
    },
}

/// mTLS 运行期配置。
#[derive(Clone, PartialEq, Eq)]
pub struct ClientAuthRuntime {
    /// true = require(握手必须出示合法客户端证书);false = optional(出示才校验)。
    pub require: bool,
    /// true = 请求客户端证书但不按 CA 信任链拒绝，仍校验握手签名以证明私钥持有。
    pub allow_untrusted: bool,
    /// 受信任的客户端 CA PEM 路径。
    pub ca_file: PathBuf,
    /// 已规范化的客户端证书 CRL PEM 路径。
    pub crl_files: Vec<PathBuf>,
    /// true 表示 CRL 无法覆盖证书状态时允许握手，明确 revoked 仍拒绝。
    pub allow_unknown_revocation_status: bool,
    /// true 表示超过 `nextUpdate` 的 CRL 立即失效。
    pub enforce_crl_expiration: bool,
    /// 可选握手后在线 OCSP 复验状态；缓存与并发门绑定当前 listener generation。
    pub client_ocsp: Option<ClientCertificateOcspRuntime>,
    /// 已规范化的精确 SPIFFE ID allowlist。
    pub(crate) allowed_spiffe_ids: Arc<[String]>,
    /// 已规范化的 SPIFFE trust domain allowlist。
    pub(crate) allowed_spiffe_trust_domains: Arc<[String]>,
}

/// 客户端证书 OCSP 对依赖故障的处理模式。
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ClientCertificateOcspMode {
    /// responder 不可用或超时均拒绝连接。
    HardFail,
    /// 只对依赖不可用放行；明确坏响应或吊销仍拒绝。
    SoftFail,
}

/// 一张客户端证书已验证 good 的 OCSP 缓存窗口。
#[derive(Clone)]
pub(crate) struct ClientOcspCacheRecord {
    /// 严格 freshness 截止时刻。
    pub(crate) valid_until: chrono::DateTime<chrono::Utc>,
    /// soft-fail 可沿用的最大陈旧截止时刻。
    pub(crate) stale_until: chrono::DateTime<chrono::Utc>,
}

/// 客户端证书在线 OCSP 的有界运行态。
#[derive(Clone)]
pub struct ClientCertificateOcspRuntime {
    /// 依赖故障模式。
    pub(crate) mode: ClientCertificateOcspMode,
    /// 单次检查总 deadline。
    pub(crate) timeout_ms: u64,
    /// soft-fail 缓存最大陈旧期。
    pub(crate) max_stale_seconds: u64,
    /// 响应无 `nextUpdate` 时的年龄上限。
    pub(crate) max_age_without_next_update_seconds: u64,
    /// responder 时间容差。
    pub(crate) clock_skew_seconds: u64,
    /// 缓存身份数硬上限。
    pub(crate) max_cache_entries: usize,
    /// responder 并发请求数硬上限。
    pub(crate) max_concurrency: usize,
    /// 客户端 AIA 被允许访问的私网 responder 地址范围。
    pub(crate) allowed_responder_cidrs: Arc<Vec<Cidr>>,
    /// 已验证 good 状态；key 是客户端叶证书 SHA-256，不含主体信息。
    pub(crate) cache: Arc<dashmap::DashMap<[u8; 32], ClientOcspCacheRecord>>,
    /// 对 responder 的并发请求门。
    pub(crate) concurrency: Arc<tokio::sync::Semaphore>,
}

impl PartialEq for ClientCertificateOcspRuntime {
    /// 业务作用：比较会改变握手安全语义的配置，不让运行缓存内容制造 listener 拓扑抖动。
    ///
    /// 参数说明：
    /// - `other`：是候选运行策略。
    ///
    /// 返回：所有声明式门限和模式一致时为 true；缓存及当前 permit 不参与配置等价。
    fn eq(&self, other: &Self) -> bool {
        self.mode == other.mode
            && self.timeout_ms == other.timeout_ms
            && self.max_stale_seconds == other.max_stale_seconds
            && self.max_age_without_next_update_seconds == other.max_age_without_next_update_seconds
            && self.clock_skew_seconds == other.clock_skew_seconds
            && self.max_cache_entries == other.max_cache_entries
            && self.max_concurrency == other.max_concurrency
            && self.allowed_responder_cidrs == other.allowed_responder_cidrs
    }
}

impl Eq for ClientCertificateOcspRuntime {}

/// 已解析且不实现公开调试输出的 TLS session ticket key 集。
#[derive(Clone, PartialEq, Eq)]
pub struct SessionTicketRuntime {
    /// 首项用于签发，全部项用于解密；每项固定 256 bit。
    pub(crate) keys: Arc<[[u8; 32]]>,
    /// TLS ticket lifetime hint，秒。
    pub(crate) lifetime_seconds: u32,
}

/// 已完成路径归一和数值门禁的服务端 OCSP staple 配置。
#[derive(Clone, PartialEq, Eq)]
pub struct OcspStaplingRuntime {
    /// DER OCSPResponse 文件。
    pub(crate) response_file: PathBuf,
    /// 显式 issuer PEM；为空时从证书链取第二张。
    pub(crate) issuer_file: Option<PathBuf>,
    /// true 表示无有效 staple 时拒绝新握手。
    pub(crate) required: bool,
    /// 无 `nextUpdate` 响应的最长年龄。
    pub(crate) max_age_without_next_update_seconds: u64,
    /// responder 与网关的允许时钟偏差。
    pub(crate) clock_skew_seconds: u64,
    /// true 表示后台从叶证书 AIA 主动获取新响应。
    pub(crate) fetch_from_aia: bool,
    /// 主动获取周期。
    pub(crate) refresh_interval_seconds: u64,
    /// 单次 responder 交互 deadline。
    pub(crate) request_timeout_ms: u64,
    /// 显式授权的私网 responder 地址范围。
    pub(crate) allowed_responder_cidrs: Arc<Vec<Cidr>>,
}

/// 一组 SNI 证书运行期配置：命中这些 server_name 的握手使用该身份。
#[derive(Clone, PartialEq, Eq)]
pub struct SniCertRuntime {
    /// 小写化的 server_name 列表(精确或 `*.foo.com` 通配)。
    pub server_names: Vec<String>,
    /// 该 SNI 集合对应的证书链 PEM。
    pub cert_file: PathBuf,
    /// 与证书匹配的 PEM 私钥。
    pub key_file: PathBuf,
    /// 该身份的外部 signer；存在时不得读取本地私钥。
    pub(crate) private_key_provider:
        Option<crate::security::external_crypto::ExternalPrivateKeyPlan>,
    /// 该证书专属的 OCSP staple 来源与 freshness 门禁。
    pub ocsp_stapling: Option<OcspStaplingRuntime>,
}

#[derive(Clone, PartialEq, Eq)]
/// 代理协议运行期开关及可信来源。
pub struct ProxyProtocolRuntimeCfg {
    /// 是否接受 PROXY 协议。
    pub enabled: bool,
    /// 是否允许 v1 文本格式。
    pub allow_v1: bool,
    /// 是否允许 v2 二进制格式。
    pub allow_v2: bool,
    /// 可信前置直连对端网段:只有落在这里的对端才允许携带 PROXY 头(构建期已解析成 [`Cidr`],运行期零分配匹配)。
    pub accept_from: Arc<Vec<Cidr>>,
    /// 读取前置头的超时（毫秒）。
    pub timeout_ms: u64,
}

#[derive(Clone)]
/// 已完成校验、可直接驱动数据面的代理运行时快照。
pub struct ProxyRuntime {
    /// 接入入口的明确守卫拒绝属于本配置所有者，不能从尚未匹配的路由推导归属。
    pub(crate) ingress_protection: Arc<crate::observability::ingress_protection::Counters>,
    /// 动态终结器必须在当前快照中仍具备权威；旧物理连接不能代替已撤回的 ECDS 证明。
    #[cfg(feature = "xds-client-extensions")]
    pub(crate) xds_extension_bound: bool,
    /// 稳定代理标识。
    pub id: String,
    /// 明文监听地址。
    pub listen: String,
    /// 是否在 `listen` 上启动明文 HTTP accept；LDS TLS listener 为 false，避免同一地址双绑。
    pub plain_enabled: bool,
    /// 可选 TLS 监听配置。
    pub tls: Option<TlsRuntimeCfg>,
    /// HTTP/3/QUIC listener 计划；启用时 UDP 端口复用 `tls.listen`。
    pub http3: Http3RuntimeCfg,
    /// 该代理允许的 SNI 名称。
    pub server_names: Arc<Vec<String>>,
    /// Gateway API 共享 HTTP/HTTPS socket 的逻辑 listener 选择表。
    pub gateway_listeners: Arc<Vec<GatewayListenerRuntime>>,
    /// PROXY 协议策略。
    pub proxy_protocol: ProxyProtocolRuntimeCfg,
    /// 可信前置代理网段：决定是否信任入站 XFF / traceparent，构建期预解析。
    pub trusted_proxies: Arc<Vec<Cidr>>,
    /// 请求及连接资源上限。
    pub limits: ServerLimitsCfg,
    /// 各阶段超时策略。
    pub timeouts: TimeoutCfg,
    /// HTTP→HTTPS 跳转:Some 时,明文入口一律 3xx 跳到 TLS 端口。构建期从 tls.listen 端口派生。
    pub redirect_https: Option<RedirectHttps>,
    /// HSTS 头预编译值:Some(如 `max-age=31536000`)时,TLS 响应带 Strict-Transport-Security。
    pub hsts_header: Option<http::HeaderValue>,
    /// 路由表快照。
    pub router: Arc<Router>,
}

/// 已规范化、可直接执行精确/通配优先级选择的 Gateway API HTTP/HTTPS listener。
#[derive(Clone, PartialEq, Eq)]
pub struct GatewayListenerRuntime {
    /// listener 稳定身份，用于比较 SNI 与 Host 是否落到同一权威边界。
    pub id: Arc<str>,
    /// 小写且去尾点的精确或最左通配 hostname；None 是兜底 listener。
    pub hostname: Option<Arc<str>>,
}

/// HTTP→HTTPS 跳转运行期:明文入口收到请求即跳到本 proxy 的 TLS 端口。
#[derive(Clone, PartialEq, Eq)]
pub struct RedirectHttps {
    /// 跳转目标端口(取自本 proxy 的 TLS 监听端口)。
    pub to_port: u16,
    /// 跳转状态码(301 或 308)。
    pub status: u16,
}

/// 管理面运行期认证策略。
#[derive(Clone, PartialEq, Eq)]
pub struct AdminAuthRuntimeCfg {
    /// 是否启用认证。
    pub enabled: bool,
    /// 可选 Bearer token 期望值。
    pub bearer_token: Option<Vec<u8>>,
    /// 可选 Basic `user:password` 期望值。
    pub basic_expected: Option<Vec<u8>>,
    /// Basic challenge realm。
    pub realm: String,
    /// 是否允许 `/healthz` 匿名访问。
    pub allow_healthz_unauthenticated: bool,
    /// 是否允许本节点用自己的 admin 凭据抓取同集群其它节点的 `/metrics`。
    /// 默认 false——它让 admin 从"只被访问"变成"会主动外连",是攻击面的实质变化。
    pub allow_cluster_metrics_scrape: bool,
    /// 已规范化的浏览器管理面来源 allowlist（scheme + authority）。
    pub allowed_origins: Vec<String>,
    /// 是否启用 principal 级 RBAC；false 保持旧凭据全权兼容模式。
    pub rbac_enabled: bool,
    /// 已解析 SecretSource 并编译权限位图的主体表。
    pub principals: Arc<[AdminPrincipalRuntime]>,
}

/// 快照内的管理主体；每请求只扫描小型静态表并做常量时间凭据比较。
#[derive(Clone, PartialEq, Eq)]
pub struct AdminPrincipalRuntime {
    /// 审计稳定主体 id。
    pub id: Arc<str>,
    /// 可选 Bearer token 期望值。
    pub bearer_token: Option<Vec<u8>>,
    /// 可选 Basic `user:password` 期望值。
    pub basic_expected: Option<Vec<u8>>,
    /// `resource × action` 固定位图；授权检查不分配、不查 HashMap。
    permissions: u128,
}

/// 管理操作审计的已校验 bootstrap 计划。
#[derive(Clone, PartialEq, Eq)]
pub struct AdminAuditRuntimeCfg {
    /// 是否启用审计。
    pub enabled: bool,
    /// append-only 本地 spool 绝对/规范相对路径。
    pub file: PathBuf,
    /// HMAC key；只保存在快照/审计 worker，不写日志或响应。
    pub signing_key: Arc<str>,
    /// 可选外部持久 sink endpoint。
    pub endpoint: Option<Arc<str>>,
    /// 可选 Authorization header，已标记 sensitive。
    pub authorization: Option<http::HeaderValue>,
    /// 单次外部确认超时。
    pub timeout: std::time::Duration,
    /// 每条本地事件是否 sync_data。
    pub fsync: bool,
    /// 单条 canonical JSON 上限。
    pub max_record_bytes: usize,
    /// 管理查询的内存尾部窗口。
    pub history_limit: usize,
}

impl AdminAuditRuntimeCfg {
    /// 业务作用：比较会占用进程级资源、因而只能重启切换的审计 bootstrap 配置。
    ///
    /// 审计关闭时，`file` 仍会基于各自配置目录解析为绝对路径，但没有文件被打开、密钥被
    /// 使用或 worker 被创建。把这些休眠字段纳入比较，会让 Nacos 物化目录天然不同的等价
    /// 配置被误判为 bootstrap 变化；因此只有 enabled 状态不同，或双方启用且资源配置不同，
    /// 才要求重启。
    pub(crate) fn same_bootstrap(&self, other: &Self) -> bool {
        self.enabled == other.enabled && (!self.enabled || self == other)
    }
}

impl AdminPrincipalRuntime {
    /// 业务作用：判断主体是否拥有一项确切权限。
    ///
    /// 参数说明：
    /// - `resource`: API 所属固定资源域。
    /// - `action`: API 的风险动作；emergency-kill 不会被普通 write 隐式包含。
    pub fn allows(&self, resource: AdminResource, action: AdminAction) -> bool {
        self.permissions & permission_bit(resource, action) != 0
    }

    /// 业务作用：返回只含授权位的 Copy 值，供请求身份脱离 ArcSwap guard；不会复制任何凭据字节。
    pub(crate) const fn permission_bits(&self) -> u128 {
        self.permissions
    }
}

/// L4 stream TCP listener 运行期配置。
#[derive(Clone, PartialEq, Eq)]
pub struct StreamRuntime {
    /// listener 唯一标识。
    pub id: String,
    /// 本地监听地址。
    pub listen: String,
    /// 构建期固定传输协议；协议决定 socket 类型，属于 listener 拓扑。
    pub protocol: StreamProtocolRuntime,
    /// TCP stream TLS 终止配置；证书由 accept loop 的 watcher 原子热换。
    pub tls: Option<TlsRuntimeCfg>,
    /// 下游 stream TLS 握手 deadline；0 仅表示未启用 TLS。
    pub tls_handshake_timeout_ms: u64,
    /// UDP 会话预算；TCP runtime 保留默认值但不读取。
    pub udp: StreamUdpRuntime,
    /// 兼容旧日志展示的默认上游 TCP 地址。
    pub upstream: String,
    /// TLS preread 配置。
    pub preread: StreamPrereadRuntime,
    /// 显式启用的 MQTT 协议治理计划；未开 feature 时该字段不进入制品。
    #[cfg(feature = "mqtt-governance")]
    pub mqtt: Option<Arc<crate::protocols::mqtt::MqttPolicy>>,
    /// 显式启用的 Kafka 协议治理计划；未开 feature 时该字段不进入制品。
    #[cfg(feature = "kafka-governance")]
    pub kafka: Option<Arc<crate::protocols::kafka::KafkaPolicy>>,
    /// stream route 列表。旧版单 upstream 会被编译成一条 default route。
    pub routes: Arc<Vec<StreamRouteRuntime>>,
    /// PROXY protocol v1/v2 解析策略。
    pub proxy_protocol: ProxyProtocolRuntimeCfg,
    /// 发往上游的 PROXY protocol 头策略。
    pub proxy_protocol_to_upstream: StreamProxyProtocolUpstreamRuntime,
    /// 上游连接超时(ms)。
    pub connect_timeout_ms: u64,
    /// 会话总超时(ms),0 表示不限制。
    pub timeout_ms: u64,
}

/// L4 stream preread 运行期配置。
#[derive(Clone, PartialEq, Eq)]
pub struct StreamPrereadRuntime {
    pub prefix_bytes: usize,
    /// 是否启用 TLS ClientHello SNI preread。
    pub ssl_preread: bool,
    /// 是否解析 MQTT CONNECT client id。
    pub mqtt_connect: bool,
    /// preread 超时(ms)。
    pub timeout_ms: u64,
    /// preread 最大字节数。
    pub max_bytes: usize,
}

/// stream 发往上游的 PROXY protocol 头运行期配置。
#[derive(Clone, PartialEq, Eq)]
pub struct StreamProxyProtocolUpstreamRuntime {
    /// 是否向上游写 PROXY protocol 头。
    pub enabled: bool,
    /// 写出的 PROXY protocol 版本。
    pub version: ProxyProtocolWriteVersion,
}

/// L4 stream route 运行期配置。
#[derive(Clone, PartialEq, Eq)]
pub struct StreamRouteRuntime {
    /// route 唯一标识。
    pub id: String,
    /// SNI 精确值或 `*.` 前缀的 suffix wildcard，已小写化。
    pub sni: Option<String>,
    /// MQTT client id 精确匹配。
    pub mqtt_client_id: Option<String>,
    /// 是否默认路由。
    pub default: bool,
    /// 选中后是否终止下游 TLS；false 保持 ClientHello 及后续字节透传。
    pub terminate_tls: bool,
    /// 上游 TCP 地址。
    pub upstream: String,
    /// 按连接或 UDP session 选择的带权上游；空集合沿用单一 `upstream`。
    pub weighted_upstreams: Arc<[(String, u32)]>,
    /// 直连 stream 上游 TLS profile。`lb://` 路由在选实例后继承 service profile。
    pub upstream_tls: Option<UpstreamTlsProfile>,
}

/// 构建期固定的 L4 socket 协议。
#[derive(Clone, Copy, Eq, PartialEq)]
pub enum StreamProtocolRuntime {
    /// TCP 有序字节流，可分别启用下游或上游 TLS。
    Tcp,
    /// 数据报代理；按对端维护有界会话表。
    Udp,
}

/// 构建期校验后的 UDP session table 资源预算。
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct StreamUdpRuntime {
    /// 对端连续未发送下游数据报达到此毫秒数后回收会话。
    pub idle_timeout_ms: u64,
    /// 当前监听器同时登记的下游对端数硬上限。
    pub max_sessions: usize,
    /// 每会话有界响应队列；满额丢弃数据报，不阻塞其它对端。
    pub queue_capacity: usize,
    /// 双向可接收的数据报字节上限，超限丢弃。
    pub max_datagram_bytes: usize,
}

impl ProxyRuntime {
    /// 业务作用：区分允许按连接代排空的普通入口与必须持有当前扩展证明的动态入口。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：普通 listener 删除后允许已建连接继续排空；ECDS 入口删除后禁止发起新请求。
    pub(crate) fn allows_removed_listener_drain(&self) -> bool {
        #[cfg(feature = "xds-client-extensions")]
        {
            !self.xds_extension_bound
        }
        #[cfg(not(feature = "xds-client-extensions"))]
        {
            true
        }
    }

    /// 业务作用：直连对端 `ip` 是否为可信前置代理(据此决定是否采信其转发的真实客户端 IP / trace)。
    /// PROXY protocol 已解析出 `real_peer` 的连接视为独立的可信来源,由调用方另行判定。
    pub fn is_trusted_peer(&self, ip: std::net::IpAddr) -> bool {
        net::any_contains(&self.trusted_proxies, ip)
    }
}

impl GatewaySnapshot {
    /// 业务作用：为所有业务协议提供同一启动门，管理与恢复入口仍可独立工作。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：当前进程已完成必要的插件启动确认时为真，在线撤权仍由各条路由单独复核。
    pub fn startup_open(&self) -> bool {
        self.plugins.startup_open()
    }

    /// 业务作用: 将宿主已实际发布的版本提交给受限通知入口。
    /// 参数说明: 无。
    /// 返回: 符合接流条件的当前代安排独立回调，未开放的启动快照继续等待确认。
    #[cfg(feature = "lua-scripts")]
    pub fn notify_plugins_published(&self) {
        self.plugins.notify_activation(self.version);
    }

    /// 业务作用：在候选业务开放前验证该代的范围日志均可独立写入。
    ///
    /// 参数说明：
    /// - `owner`：进程内的文件输出资源所有者。
    ///
    /// 返回：准备成功后保存本代范围目的地，失败时不切换活动配置。
    pub fn prepare_scoped_log(
        &mut self,
        owner: &crate::observability::logging::ProcessLog,
    ) -> Result<()> {
        self.scoped_log = owner.prepare_scopes(&self.process_log, &self.scoped_log_plan)?;
        Ok(())
    }

    /// 业务作用：仅在全局与范围策略都相同时继承当前资源，保持物理目录隔离约束。
    ///
    /// 参数说明：
    /// - `active`：当前活动配置和其实际文件句柄。
    ///
    /// 返回：已继承活动范围资源时为真，策略变更时由调用方重新准备。
    pub(crate) fn inherit_scoped_log(&mut self, active: &Self) -> bool {
        if !self.process_log.same_bootstrap(&active.process_log)
            || !self.scoped_log_plan.same_as(&active.scoped_log_plan)
        {
            return false;
        }
        self.scoped_log = active.scoped_log.clone();
        true
    }

    /// 业务作用：识别候选是否依赖独立文件输出资源，避免没有日志所有者的进程发布私有声明。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：候选包含任一私有输出时为真。
    pub(crate) fn requires_scoped_log(&self) -> bool {
        !self.scoped_log_plan.is_empty()
    }

    /// 业务作用：为本快照已经选择的监听器创建唯一接入观察器，旧会话不切换计数所有者。
    ///
    /// 参数说明：
    /// - `listener`：调用方从同一快照选定的真实监听器身份。
    ///
    /// 返回：登记尝试与在途量的观察器；监控关闭、身份缺席或容量不足时为空，不阻断转发。
    pub fn stream_observation(
        &self,
        listener: &str,
    ) -> Option<crate::observability::stream_traffic::Observation> {
        if !self.admin_monitor.enabled {
            return None;
        }
        self.stream_traffic.start(listener)
    }

    /// 业务作用：为监听器的数据报门禁取得同代事实引用，不建立或重复释放会话。
    ///
    /// 参数说明：
    /// - `listener`：当前快照选中的真实监听器身份。
    ///
    /// 返回：只更新原配置累计的引用；监控关闭、目录不完整或身份缺席时为空。
    pub fn stream_observation_handle(
        &self,
        listener: &str,
    ) -> Option<crate::observability::stream_traffic::Handle> {
        if !self.admin_monitor.enabled {
            return None;
        }
        self.stream_traffic.handle(listener)
    }

    /// 业务作用：按入口 id 找当前版本的 proxy 配置。
    pub fn proxy(&self, id: &str) -> Option<&ProxyRuntime> {
        self.proxies.iter().find(|proxy| proxy.id == id)
    }

    /// 业务作用：生成当前快照的低基数摘要,供 Admin dry-run 和状态展示使用。
    pub fn summary(&self) -> GatewaySnapshotSummary {
        let (grpc_transcoding_routes, grpc_transcoding_methods) = self
            .proxies
            .iter()
            .map(|proxy| proxy.router.grpc_transcoding_summary())
            .fold((0, 0), |(routes, methods), current| {
                (routes + current.0, methods + current.1)
            });
        GatewaySnapshotSummary {
            ip_policy: self.ip_policy.summary(),
            version: self.version,
            schema_version: self.schema_version,
            routes: self.proxies.iter().map(|proxy| proxy.router.len()).sum(),
            interface_rules: self.interface_guard.rule_count(),
            upstream_services: self.upstreams.service_count(),
            proxies: self.proxies.len(),
            stream_listeners: self.stream_listeners.len(),
            grpc_edge_routes: self
                .proxies
                .iter()
                .map(|proxy| proxy.router.grpc_edge_route_count())
                .sum(),
            grpc_edge_cluster: self.grpc_edge_cluster.is_some(),
            grpc_transcoding_routes,
            grpc_transcoding_methods,
            rate_preallocation: self.runtime_state.rate_limiter.local_preallocation,
        }
    }

    /// 业务作用：启动期已绑定的 listener 拓扑。热更时这些字段变更必须拒绝,避免快照与真实 socket 错位。
    pub fn listen_topology(&self) -> Vec<ProxyListenTopology> {
        self.proxies
            .iter()
            .map(|proxy| ProxyListenTopology {
                id: format!("proxy:{}", proxy.id),
                listen: proxy.listen.clone(),
                plain_enabled: proxy.plain_enabled,
                tls: proxy.tls.clone(),
                http3: proxy.http3.clone(),
                proxy_protocol_enabled: proxy.proxy_protocol.enabled,
                proxy_protocol_accept_from: proxy.proxy_protocol.accept_from.as_ref().clone(),
                proxy_protocol_allow_v1: proxy.proxy_protocol.allow_v1,
                proxy_protocol_allow_v2: proxy.proxy_protocol.allow_v2,
            })
            .chain(
                self.stream_listeners
                    .iter()
                    .map(|stream| ProxyListenTopology {
                        id: format!(
                            "stream:{}:{}",
                            stream.id,
                            match stream.protocol {
                                StreamProtocolRuntime::Tcp => "tcp",
                                StreamProtocolRuntime::Udp => "udp",
                            }
                        ),
                        listen: stream.listen.clone(),
                        plain_enabled: true,
                        tls: stream.tls.clone(),
                        http3: Http3RuntimeCfg::default(),
                        proxy_protocol_enabled: stream.proxy_protocol.enabled,
                        proxy_protocol_accept_from: stream
                            .proxy_protocol
                            .accept_from
                            .as_ref()
                            .clone(),
                        proxy_protocol_allow_v1: stream.proxy_protocol.allow_v1,
                        proxy_protocol_allow_v2: stream.proxy_protocol.allow_v2,
                    }),
            )
            .collect()
    }

    /// 业务作用：校验 service-mesh sidecar profile 的业务 listener 只绑定 loopback，
    /// 防止启动或热更把原本仅供本 Pod/主机访问的代理端口暴露到外部网络。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：所有 HTTP/TLS/HTTP3/L4 和显式 xDS 管理监听都是 loopback 时成功，否则拒绝部署。
    pub fn validate_sidecar_listeners(&self) -> Result<()> {
        #[cfg(feature = "xds-server")]
        if let Some(server) = &self.xds_server {
            validate_sidecar_listen("xds-server", &server.listen.to_string())?;
        }
        for topology in self.listen_topology() {
            validate_sidecar_listen(&topology.id, &topology.listen)?;
            if let Some(tls) = topology.tls.as_ref() {
                validate_sidecar_listen(&format!("{}:tls", topology.id), &tls.listen)?;
            }
        }
        Ok(())
    }
}

/// 业务作用：验证一个 sidecar 数据面 socket 地址不会监听非本机接口。
///
/// 参数说明：
/// - `listener_id`：用于错误定位
/// - `listen`：是必须可解析为 `SocketAddr` 的监听地址。
///
/// 返回：地址是 IPv4/IPv6 loopback 时成功；解析失败或地址可被外部访问时失败。
fn validate_sidecar_listen(listener_id: &str, listen: &str) -> Result<()> {
    let address = listen.parse::<std::net::SocketAddr>().with_context(|| {
        format!("sidecar listener `{listener_id}` has invalid address `{listen}`")
    })?;
    anyhow::ensure!(
        address.ip().is_loopback(),
        "sidecar listener `{listener_id}` must bind loopback, got `{listen}`"
    );
    Ok(())
}

#[derive(Clone, Eq, PartialEq)]
/// 用于 reload 拓扑比较的监听摘要。
pub struct ProxyListenTopology {
    /// 代理标识。
    pub id: String,
    /// 明文监听地址。
    pub listen: String,
    /// 是否实际绑定明文 TCP socket。
    pub plain_enabled: bool,
    /// TLS 监听摘要。
    pub tls: Option<TlsRuntimeCfg>,
    /// HTTP/3/QUIC UDP listener 摘要；参与 prepare/publish 拓扑比较。
    pub http3: Http3RuntimeCfg,
    /// 是否启用 PROXY 协议。
    pub proxy_protocol_enabled: bool,
    /// 可信前置网段。
    pub proxy_protocol_accept_from: Vec<Cidr>,
    /// 是否允许 v1。
    pub proxy_protocol_allow_v1: bool,
    /// 是否允许 v2。
    pub proxy_protocol_allow_v2: bool,
}

impl PartialEq for TlsRuntimeCfg {
    /// 业务作用：比较监听入口的协议接入约束，用于判断配置热更是否需要重建入口资源。
    ///
    /// 参数说明：
    /// - `other`：完整候选监听策略；证书文件在原路径的轮换由 watcher 单独处理。
    ///
    /// 返回：全部声明策略相同时为真；OCSP 缓存和 SPIRE 当前材料不参与配置比较。
    fn eq(&self, other: &Self) -> bool {
        let Self {
            listen,
            cert_file,
            key_file,
            private_key_provider,
            spire,
            keypair_manifest_file,
            certs,
            client_auth,
            ocsp_stapling,
            session_tickets,
            acme,
            in_memory,
        } = self;
        listen == &other.listen
            && cert_file == &other.cert_file
            && key_file == &other.key_file
            && private_key_provider == &other.private_key_provider
            && spire == &other.spire
            && keypair_manifest_file == &other.keypair_manifest_file
            && certs == &other.certs
            && client_auth == &other.client_auth
            && ocsp_stapling == &other.ocsp_stapling
            && session_tickets == &other.session_tickets
            && acme == &other.acme
            && in_memory == &other.in_memory
    }
}

impl Eq for TlsRuntimeCfg {}

/// 缺省配置 schema 保持为 1，显式安全策略不能因省略兼容门而被当作已启用。
const DEFAULT_SCHEMA_VERSION: u32 = 1;
/// 主配置同时约束显式访问、来源、多信号封禁、通知和统一插件声明，独立保护文档保留各自的版本。
const SUPPORTED_GATEWAY_SCHEMA_VERSION: u32 = 5;
/// reload 指纹单文件硬上限。它覆盖主配置、OpenAPI/schema、WASM 与 SecretSource 依赖；
/// 各构建器仍执行更严格的业务上限，这里先防 watcher 因敌意大文件产生无界分配。
const MAX_FINGERPRINT_FILE_BYTES: usize = 32 * 1024 * 1024;
const MAX_SNIPPET_IMPORTS: usize = 32;
/// 单个 snippet import 的硬上限，避免小引用图带入过大控制面文档。
const MAX_SNIPPET_FILE_BYTES: usize = 1024 * 1024;
const MAX_SNIPPET_DEFINITIONS: usize = 256;
const MAX_SNIPPET_FILTERS_PER_DEFINITION: usize = 128;
const MAX_EXPANDED_FILTERS_PER_ROUTE: usize = 512;
const MAX_EXPANDED_FILTER_BYTES_PER_ROUTE: usize = 1024 * 1024;
const MAX_SNIPPET_DEPTH: usize = 16;
/// 所有会进入 `Instant + Duration`、timer wheel 或后台 sleep 的通用运行期时长上限。
/// 一年已经覆盖连接/流/换版治理需求，同时拒绝 `u64::MAX` 一类会在不同平台触发时间溢出的配置。
const MAX_RUNTIME_DURATION_MS: u64 = 365 * 24 * 60 * 60 * 1_000;

/// 业务作用：从本地主配置构建新的不可变运行快照，并为动态上游使用独立事实源。
///
/// 参数说明：
/// - `cfg_path`：是主配置路径
/// - `version`：是仅在成功发布后才生效的候选版本。
///
/// 返回：配置、profile 和全部依赖均可构建时返回快照；任一步失败返回错误且调用方保留旧快照。
pub fn load_snapshot(cfg_path: &Path, version: u64) -> Result<GatewaySnapshot> {
    load_snapshot_with_dynamic(cfg_path, version, DynamicUpstreamStore::new())
}

/// 业务作用：在单一构建事务中加载主配置、profile 与附加文件，并编译路由、安全规则和上游目录。
///
/// 参数说明：
/// - `cfg_path`：是主配置路径
/// - `version`：是候选版本
/// - `dynamic_upstreams`：是跨换版常驻的发现事实源。
///
/// 返回：完整候选及其同源 watcher 计划；任一来源读取、解析或语义校验失败时返回错误且不产生快照。
pub fn load_snapshot_with_dynamic(
    cfg_path: &Path,
    version: u64,
    dynamic_upstreams: Arc<DynamicUpstreamStore>,
) -> Result<GatewaySnapshot> {
    load_snapshot_input(
        cfg_path,
        version,
        dynamic_upstreams,
        None,
        #[cfg(feature = "config-providers")]
        crate::control::providers::Input::default(),
    )
}

/// 业务作用：为已有动态来源状态建立完整构建事务入口，来源观测不能绕过本地文件与权限校验。
///
/// 参数说明：
/// - `cfg_path`：是候选权威
/// - `version`：是候选权威
/// - `dynamic_upstreams`：是候选权威
/// - `input`：是已发布来源目录与可选新观测。
///
/// 返回：完整候选，不发布数据面；任一门禁失败均保留调用方的旧状态。
#[cfg(feature = "config-providers")]
pub(crate) fn load_snapshot_with_providers(
    cfg_path: &Path,
    version: u64,
    dynamic_upstreams: Arc<DynamicUpstreamStore>,
    input: crate::control::providers::Input,
) -> Result<GatewaySnapshot> {
    load_snapshot_input(cfg_path, version, dynamic_upstreams, None, input)
}

/// 业务作用：从活动来源重读文档和模块，在现有插件授权下进行静态审阅。
///
/// 参数说明:
/// - `active`：确定文件根、现役授权和动态来源的活动快照。
/// - `version`：本轮检查使用的候选快照版本。
///
/// 返回：只用于报告差异的候选，来源不一致时拒绝，禁止启动插件或替换业务目录。
pub(crate) fn inspect_snapshot(active: &GatewaySnapshot, version: u64) -> Result<GatewaySnapshot> {
    load_snapshot_input(
        &active.source_config_path,
        version,
        DynamicUpstreamStore::new(),
        Some(crate::extensions::platform::Authority::Active(
            &active.plugins,
            crate::extensions::platform::Preparation::Inspect,
        )),
        #[cfg(feature = "config-providers")]
        crate::control::providers::Input {
            previous: active.providers.clone(),
            observation: None,
        },
    )
}

/// 业务作用: 证明具名 Nacos 候选只使用本地批准的新参数，保留对普通远端插件变更的限制。
///
/// 参数说明:
/// - `path`：本轮实际读取的同进程具名入口。
/// - `active`：仍对业务开放的基线快照。
/// - `candidate`：已经完整校验、尚未获得发布权的快照。
///
/// 返回: 普通模块原文不变、仅更换了已批准的参数正文，且恢复旧参数能重建原插件清单时为真。
pub(crate) fn only_approved_nacos_parameters(
    path: &Path,
    active: &GatewaySnapshot,
    candidate: &GatewaySnapshot,
) -> Result<bool> {
    let old = &active.named_parameter_documents;
    let new = &candidate.named_parameter_documents;
    let matching_modules = active
        .named_documents
        .iter()
        .map(|item| (&item.name, item.domain, item.digest))
        .eq(candidate
            .named_documents
            .iter()
            .map(|item| (&item.name, item.domain, item.digest)));
    if old.is_empty()
        || old.len() != new.len()
        || !matching_modules
        || active.schema_version != candidate.schema_version
        || active.source_config_path.as_path() != path
        || !old.iter().zip(new.iter()).all(|(previous, next)| {
            previous.workspace == next.workspace
                && previous.id == next.id
                && previous.exports == next.exports
                && Path::new(&previous.document.file).file_name()
                    == Path::new(&next.document.file).file_name()
        })
        || !old
            .iter()
            .zip(new.iter())
            .any(|(previous, next)| previous.document.sha256 != next.document.sha256)
    {
        // 缺少同源证明时保持原有远端门禁，不能借参数更新发布新的工作区、模块或读权。
        return Ok(false);
    }
    let mut loaded = load_gateway_config_tracked(path)?;
    anyhow::ensure!(
        loaded.value.named_parameter_documents.as_slice() == new.as_ref(),
        "Nacos parameter approvals changed during publication"
    );
    let extensions = loaded
        .value
        .extensions
        .as_mut()
        .context("missing Nacos parameter extensions")?;
    let unchanged = extensions
        .parameter_documents
        .strip_suffix(new.as_ref())
        .context("Nacos parameter documents no longer match candidate")?
        .len();
    extensions.parameter_documents.truncate(unchanged);
    extensions.parameter_documents.extend_from_slice(old);
    loaded.value.named_parameter_documents = old.to_vec();
    // 使用旧原文和新候选的其余输入独立构建静态清单，确保证据不会掩盖制品、授权或执行计划变化。
    let baseline = build_snapshot_from_config(
        path,
        candidate::Documents {
            gateway: path,
            sidecars: None,
        },
        candidate.version,
        DynamicUpstreamStore::new(),
        loaded,
        Some(crate::extensions::platform::Authority::Active(
            &active.plugins,
            crate::extensions::platform::Preparation::Inspect,
        )),
        #[cfg(feature = "config-providers")]
        crate::control::providers::Input {
            previous: active.providers.clone(),
            observation: None,
        },
    )?;
    Ok(baseline.config_fingerprint == candidate.config_fingerprint
        && active.plugins.same_inventory(&baseline.plugins))
}

/// 业务作用：加载同源本地文档并把可选来源证据交给唯一语义构建器。
///
/// 参数说明：
/// - `cfg_path`：主配置路径。
/// - `version`：候选快照版本。
/// - `dynamic_upstreams`：共享动态实例目录。
/// - `active_plugins`：管理预检权威或已决定文件方向的计划承诺，普通部署不提供。
/// - `input`：显式来源观测与控制面输入。
///
/// 返回：完整快照或拒绝原因，函数自身不开放路由。
pub(crate) fn load_snapshot_input(
    cfg_path: &Path,
    version: u64,
    dynamic_upstreams: Arc<DynamicUpstreamStore>,
    active_plugins: Option<crate::extensions::platform::Authority<'_>>,
    #[cfg(feature = "config-providers")] input: crate::control::providers::Input,
) -> Result<GatewaySnapshot> {
    let main = source_identity::Document::read(cfg_path)?;
    let loaded = load_gateway_config_tracked(cfg_path)?;
    let documents = candidate::Documents {
        gateway: cfg_path,
        sidecars: None,
    };
    let identity = source_identity::Prepared::new(
        candidate::Paths::new(cfg_path, &loaded.value),
        documents,
        main,
    )?;
    let module_sources = loaded.value.module_sources.clone();
    let mut snapshot = build_snapshot_from_config(
        cfg_path,
        documents,
        version,
        dynamic_upstreams,
        loaded,
        active_plugins,
        #[cfg(feature = "config-providers")]
        input,
    )?;
    if let Some(sources) = module_sources {
        sources.revalidate()?;
        snapshot.named_documents = sources.active_documents(
            &snapshot.document_paths,
            snapshot.admin_max_config_body_bytes,
        )?;
    }
    identity.finish(snapshot)
}

/// 业务作用：把已解析配置与同目录 guard、规则和 secret 编译为不可变快照，并冻结同源观察计划。
///
/// 参数说明：
/// - `cfg_path`：是相对路径根
/// - `documents`：是本次实际读取的主文档与可选规则 base。
/// - `version`：是候选版本
/// - `dynamic_upstreams`：是发现事实源
/// - `loaded`：完成分层合并的配置及同一次读取跟踪到的本地来源。
/// - `active_plugins`：管理候选的插件基线和执行资格。受信部署使用已落盘的授权。
/// - `provider_input`：提供同代来源目录与待验证的新观测。
///
/// 返回：全部运行态计划和资源预算合法时返回快照；任一依赖或安全门失败时返回错误。
fn build_snapshot_from_config(
    cfg_path: &Path,
    documents: candidate::Documents<'_>,
    version: u64,
    dynamic_upstreams: Arc<DynamicUpstreamStore>,
    loaded: LoadedYml<GatewayConfig>,
    active_plugins: Option<crate::extensions::platform::Authority<'_>>,
    #[cfg(feature = "config-providers")] provider_input: crate::control::providers::Input,
) -> Result<GatewaySnapshot> {
    let mut cfg = loaded.value;
    let sources = loaded.sources;
    centers::apply(&mut cfg)?;
    let schema_version = resolve_schema_version_with_limit(
        cfg.schema_version,
        "gateway.yml",
        SUPPORTED_GATEWAY_SCHEMA_VERSION,
    )?;
    anyhow::ensure!(
        schema_version >= 5
            || (cfg.discovery.connections.is_empty() && cfg.discovery.registrations.is_empty()),
        "named discovery and registrations require schema_version: 5"
    );
    // 通知会向外部系统交付安全操作事实，旧制品必须拒绝不能执行的目的地与签名合同。
    anyhow::ensure!(
        schema_version >= 4 || cfg.runtime_state.blacklist.notifications.is_none(),
        "blacklist notifications require schema_version: 4"
    );
    // 原生拒绝信号会产生全局封禁副作用，必须让不能执行该合同的旧制品先拒绝整份声明。
    anyhow::ensure!(
        schema_version >= 3
            || (cfg.runtime_state.blacklist.auto_ban.waf_rejections == 0
                && cfg.runtime_state.blacklist.auto_ban.authentication_failures == 0
                && cfg.runtime_state.blacklist.auto_ban.abnormal_rejections == 0),
        "additional auto-ban signals require schema_version: 3"
    );
    // 新安全声明要求新的配置合同；旧制品会拒绝该版本，不能忽略字段后报告发布成功。
    anyhow::ensure!(
        schema_version >= 2 || (cfg.acl.is_none() && cfg.client_ip_policy.is_none()),
        "acl and client_ip_policy require schema_version: 2"
    );
    #[cfg(feature = "xds-server")]
    anyhow::ensure!(
        cfg.xds_server.is_none() || (cfg.acl.is_none() && cfg.client_ip_policy.is_none()),
        "xds_server http_routing does not project acl or client_ip_policy"
    );
    let ip_policy =
        crate::security::ip_policy::Plan::build(cfg.acl.as_ref(), cfg.client_ip_policy.as_ref())?;
    let process_log = crate::observability::logging::LogPlan::build(cfg.log.take())?;
    let config_dir = cfg_path.parent().unwrap_or_else(|| Path::new("."));
    #[cfg(feature = "scg-compat")]
    scg::apply(&mut cfg, config_dir)?;
    // 先检查配置权威和引用边界，再解析远程凭据或编译扩展，拒绝的候选不能借构建触发外呼。
    crate::control::ownership::OwnershipCatalog::build(&cfg)?;
    #[cfg(not(feature = "config-providers"))]
    anyhow::ensure!(
        !cfg.providers.enabled && cfg.providers.sources.is_empty(),
        "configuration providers require config-providers feature"
    );
    #[cfg(feature = "config-providers")]
    let providers = provider_input.prepare(&mut cfg, config_dir)?;
    let crypto_catalog =
        crate::security::external_crypto::build_catalog(config_dir, &cfg.crypto_providers)
            .context("build external crypto providers")?;
    let kubernetes_revision =
        crate::control::kubernetes::apply_generated_routes(&mut cfg, config_dir)
            .context("merge Kubernetes generated routes")?;
    let developer_portal =
        crate::portal::DeveloperPortalRuntime::build_and_apply(&mut cfg, config_dir)
            .context("build developer portal and generated OpenAPI routes")?;
    let scoped_policies = crate::security::scopes::ScopeCatalog::build_and_apply(&mut cfg)
        .context("build scoped policies")?;
    // 自动目录与静态策略物化后再次验证，派生对象也不能绕过配额和跨域引用图。
    let ownership = crate::control::ownership::OwnershipCatalog::build(&cfg)?;
    // 在任一插件取得预热资格前复验独立撤权记录，重启或旧配置不能恢复已撤销的签发域。
    let admin_audit = build_admin_audit(&cfg.admin, config_dir).context("build admin audit")?;
    // 所有来源和归属均已固定。路由计划、制品锁与管理目录须同代构建，不能跨代拼装。
    let (sentinel, sentinel_sources) = load_sentinel_rules(
        cfg_path,
        &cfg.sentinel_rules_file,
        documents.sidecars.map(|paths| paths.sentinel),
    )?;
    let plugins = crate::extensions::platform::compile(
        &mut cfg,
        &sentinel.rules,
        config_dir,
        &ownership,
        active_plugins,
        &admin_audit.signing_key,
    )
    .map_err(crate::extensions::platform::compilation_error)?;
    cgi::validate_services(&cfg)?;
    webdav::validate_routes(&cfg, config_dir)?;
    let usage_meter =
        crate::portal::meter::MeterPlan::build(cfg.usage_plans.meter.as_ref(), config_dir)?;
    let traffic_meter = crate::observability::meter::MeterPlan::build(
        cfg.runtime_state.traffic_meter.as_ref(),
        config_dir,
    )?;
    // 配置明确要求持久事件时不可静默降级到只有内存额度，完整候选必须具备对应 sink。
    anyhow::ensure!(
        traffic_meter.enabled()
            || !cfg
                .routes
                .iter()
                .chain(cfg.proxies.iter().flat_map(|proxy| proxy.routes.iter()))
                .any(|route| route
                    .traffic_limit
                    .as_ref()
                    .is_some_and(|policy| policy.events)),
        "traffic_limit.events requires runtime_state.traffic_meter"
    );
    anyhow::ensure!(
        !usage_meter.enabled() || developer_portal.management.is_some(),
        "usage meter requires managed product/application attribution"
    );
    let remote_secret_refresh_ms = crate::security::upstream_credential::resolve_references(
        &mut cfg,
        config_dir,
        &crypto_catalog,
    )
    .context("resolve upstream credential references")?;
    validate_control_plane(&mut cfg.control_plane, &cfg.upstreams, config_dir)
        .context("validate control_plane.xds bootstrap")?;
    validate_xds_owned_native_domains(&cfg)
        .context("validate control_plane.xds native domain isolation")?;
    let secret_files = collect_secret_dependencies(&cfg, config_dir);
    let admin_auth = build_admin_auth(&cfg.admin, config_dir).context("build admin auth/RBAC")?;
    let admin_monitor = monitor::build(&cfg.admin.monitor, &admin_auth)?;
    let admin_operations = operations::Plan::build(&cfg.admin.operations, &admin_auth, config_dir)?;
    #[cfg(not(feature = "admin-grpc"))]
    anyhow::ensure!(
        !cfg.admin.management.enabled,
        "admin.management requires the admin-grpc feature"
    );
    #[cfg(feature = "admin-grpc")]
    let admin_management =
        crate::admin::management::Plan::build(&cfg.admin.management, config_dir)?;
    #[cfg(all(feature = "admin-grpc", feature = "admin-operations-pgsql"))]
    if let Some(plan) = admin_management
        .as_ref()
        .filter(|plan| plan.plugin_revocations_enabled())
    {
        // 撤权和审计必须使用同一个持久集群，不允许把本机临时状态当作全域权威。
        anyhow::ensure!(
            cfg.schema_version == Some(5)
                && admin_audit.enabled && admin_audit.fsync
                && admin_operations.as_ref().is_some_and(|ops| plan.can_issue(&ops.config.cluster_id)),
            "plugin revocation authority requires unified plugins, durable audit and matching operations cluster"
        );
    }
    #[cfg(feature = "admin-grpc")]
    anyhow::ensure!(
        !cfg.admin.management.enabled
            || cfg.admin.management.receiver.is_none()
            || admin_auth.enabled,
        "management receiver requires admin.auth.enabled=true"
    );
    #[cfg(feature = "admin-grpc")]
    // 明细请求只携带签发端核对过的主体 ID，两端都必须能依照各自的权限表独立确认读取权。
    anyhow::ensure!(
        !admin_management
            .as_ref()
            .is_some_and(|plan| plan.plugin_inventory_enabled())
            || (admin_auth.enabled && admin_auth.rbac_enabled),
        "management plugin inventory requires authenticated RBAC"
    );
    #[cfg(feature = "admin-grpc")]
    anyhow::ensure!(
        !admin_management
            .as_ref()
            .is_some_and(|plan| plan.runtime_actions_enabled)
            || (admin_auth.enabled
                && admin_auth.rbac_enabled
                && admin_audit.enabled
                && admin_audit.fsync),
        "management reporter runtime_actions require authenticated RBAC and durable audit"
    );
    anyhow::ensure!(
        !admin_operations.as_ref().is_some_and(|plan| {
            plan.config.execution.enabled || plan.config.certificates.execution.enabled
        }) || (admin_audit.enabled && admin_audit.fsync),
        "configuration and material execution require audit enabled and fsync"
    );
    #[cfg(feature = "node-actions")]
    anyhow::ensure!(
        !admin_operations.as_ref().is_some_and(|plan| {
            plan.config.execution.enabled || plan.config.certificates.execution.enabled
        }) || admin_management
            .as_ref()
            .is_some_and(|plan| plan.can_issue(&cfg.admin.operations.cluster_id)),
        "configuration and material execution require a matching management issuer"
    );
    anyhow::ensure!(
        !admin_operations
            .as_ref()
            .is_some_and(|plan| plan.config.runtime_actions.enabled)
            || (admin_audit.enabled && admin_audit.fsync),
        "runtime execution requires audit enabled and fsync"
    );
    #[cfg(feature = "node-actions")]
    anyhow::ensure!(
        !admin_operations
            .as_ref()
            .is_some_and(|plan| plan.config.runtime_actions.enabled)
            || admin_management
                .as_ref()
                .is_some_and(|plan| plan.can_issue(&cfg.admin.operations.cluster_id)),
        "runtime execution requires a matching management issuer"
    );
    #[cfg(feature = "node-actions")]
    anyhow::ensure!(
        !admin_operations
            .as_ref()
            .is_some_and(|plan| plan.config.runtime_actions.local_target)
            || admin_management
                .as_ref()
                .is_some_and(|plan| plan.runtime_actions_enabled),
        "runtime local target requires independent management runtime_actions"
    );
    #[cfg(feature = "admin-grpc")]
    anyhow::ensure!(
        !admin_management
            .as_ref()
            .is_some_and(|plan| plan.actions_enabled || plan.material_actions_enabled)
            || (admin_auth.enabled
                && admin_auth.rbac_enabled
                && admin_audit.enabled
                && !cfg.config_source.nacos.enabled),
        "management reporter actions and material_actions require authenticated RBAC, audit and local file source"
    );
    #[cfg(feature = "admin-grpc")]
    anyhow::ensure!(
        !admin_management
            .as_ref()
            .is_some_and(|plan| plan.previews_enabled)
            || (admin_auth.enabled && admin_auth.rbac_enabled && !cfg.config_source.nacos.enabled),
        "management reporter previews require authenticated RBAC and local file source"
    );
    #[cfg(feature = "admin-grpc")]
    anyhow::ensure!(
        !admin_management
            .as_ref()
            .is_some_and(|plan| plan.material_previews_enabled || plan.material_installations_enabled)
            || (admin_auth.enabled && admin_auth.rbac_enabled && !cfg.config_source.nacos.enabled),
        "management reporter material observations require authenticated RBAC and local file source"
    );
    validate_admin_rollout(
        &cfg.admin.rollout,
        &cfg.config_source,
        &cfg.discovery,
        &admin_auth,
        &admin_audit,
    )
    .context("validate admin rollout")?;
    validate_admin_approval(&cfg.admin.approval, &admin_auth, &admin_audit, &ownership)
        .context("validate admin approval")?;
    anyhow::ensure!(
        (1024..=16 * 1024 * 1024).contains(&cfg.admin.max_config_body_bytes),
        "admin.max_config_body_bytes must be within 1024..=16777216"
    );
    validate_optional_duration(
        "reload.debounce_ms",
        cfg.reload.debounce_ms,
        MAX_RUNTIME_DURATION_MS,
    )?;
    validate_optional_duration(
        "long_connections.drain_grace_ms",
        cfg.long_connections.drain_grace_ms,
        MAX_RUNTIME_DURATION_MS,
    )?;
    validate_admin_exposure(&cfg.admin.listen, &admin_auth)?;
    let access_log =
        AccessLogRuntime::build(&cfg.access_log, config_dir).context("build access log")?;
    crate::observability::telemetry::validate_config(&cfg.telemetry)
        .context("validate telemetry")?;
    if cfg
        .telemetry
        .multi_signal
        .as_ref()
        .is_some_and(|multi| multi.traffic_tap)
    {
        // 诊断不是普通配置读能力；必须有独立双主体写权限和已启用持久审计。
        anyhow::ensure!(admin_auth.enabled && admin_auth.rbac_enabled && admin_audit.enabled
            && admin_auth.principals.iter().filter(|principal| principal.allows(model::AdminResource::Diagnostics, model::AdminAction::Write)).count() >= 2,
            "traffic_tap requires authenticated RBAC, durable audit and two diagnostics write principals");
    }
    #[cfg(feature = "telemetry-otlp")]
    let telemetry_sampling =
        crate::observability::telemetry::sampling::SamplingCatalog::build(&cfg, &ownership)?;
    // 主 profile 和环境已确定真实声明；候选 base 另行绑定，不能重新读回活动规则而漏验待发布正文。
    let (guard, guard_sources) = load_interface_guard(
        cfg_path,
        &cfg.interface_guard_file,
        documents.sidecars.map(|paths| paths.guard),
    )?;
    let config_watch = ConfigWatchPlan::new(
        sources,
        config_watch_dependencies(
            cfg_path,
            &cfg,
            config_dir,
            [&guard_sources, &sentinel_sources],
        ),
    );
    let variables = VariablePlan::build(&cfg.variables).context("build variables")?;
    let usage_plans =
        crate::routing::UsagePlanCatalog::build(&cfg.usage_plans).context("build usage plans")?;
    let xds_listener_owned = cfg.control_plane.xds.enabled
        && cfg.control_plane.xds.ownership.listeners == XdsResourceOwnerCfg::Xds;
    let (proxies, bootstrap_router, bootstrap_limits, bootstrap_timeouts) = if xds_listener_owned {
        // LDS 拥有 listener 时 bootstrap 只保留治理默认值，绝不能先绑定一份 native 业务入口；
        // 首个完整 LDS/RDS/CDS/EDS/SDS 闭包会经 listener two-phase transaction 激活 socket。
        sentinel.ensure_all_matched(&HashSet::new())?;
        let router =
            Router::build_with_usage_plans(&[], variables.clone(), config_dir, usage_plans.clone())
                .context("build empty xDS bootstrap router")?;
        (
            Vec::new(),
            Arc::new(router),
            ServerLimitsCfg::default(),
            TimeoutCfg::default(),
        )
    } else {
        let proxies = build_proxies(
            cfg_path,
            &cfg,
            &sentinel,
            variables.clone(),
            usage_plans,
            &crypto_catalog,
        )
        .context("build proxies")?;
        let default_proxy = proxies
            .first()
            .cloned()
            .context("gateway must have at least one proxy listener")?;
        (
            proxies,
            default_proxy.router,
            default_proxy.limits,
            default_proxy.timeouts,
        )
    };
    crate::routing::traffic::validate_scopes(&proxies, &ownership)?;
    #[cfg(feature = "redis-runtime")]
    if proxies.iter().any(|proxy| {
        proxy.router.routes().iter().any(|route| {
            route
                .traffic_limit
                .as_ref()
                .is_some_and(|policy| policy.redis_backend)
        })
    }) {
        anyhow::ensure!(
            cfg.runtime_state
                .rate_limiter
                .backend
                .trim()
                .eq_ignore_ascii_case("redis"),
            "traffic_limit backend=redis requires runtime_state.rate_limiter.backend=redis"
        );
    }
    cfg.runtime_state.rate_limiter.validate_preallocation()?;
    if cfg.runtime_state.rate_limiter.local_preallocation.is_some() {
        // 完整原生路由与 Sentinel 翻译使用相同数值门，坏规则不得等发布后再由数据面拒绝。
        for proxy in &proxies {
            for route in proxy.router.routes() {
                for policy in &route.limit_req {
                    model::RatePreallocationCfg::validate_rule(
                        policy.limit,
                        policy.window,
                        policy.burst,
                    )?;
                }
            }
        }
    }
    crate::cache::http::validate_runtime_config(&cfg.runtime_state.http_cache)
        .context("validate runtime_state.http_cache")?;
    crate::security::blacklist::validate_config(&cfg.runtime_state.blacklist)
        .context("validate runtime_state.blacklist")?;
    let acl_notifications = crate::security::blacklist::notification::Plan::build(
        cfg.runtime_state.blacklist.notifications.as_ref(),
        config_dir,
    )?;
    validate_early_data_runtime(&proxies, &cfg.runtime_state)
        .context("validate HTTP/3 early-data runtime state")?;
    if proxies
        .iter()
        .any(|proxy| proxy.router.uses_http_cache_l2())
        && !cfg
            .runtime_state
            .http_cache
            .backend
            .trim()
            .eq_ignore_ascii_case("redis")
    {
        bail!("proxy_cache l2=true requires runtime_state.http_cache.backend=redis");
    }
    if proxies.iter().any(|proxy| proxy.router.uses_llm_cache_l2())
        && !cfg
            .runtime_state
            .http_cache
            .backend
            .trim()
            .eq_ignore_ascii_case("redis")
    {
        bail!("llm.semantic_cache l2=true requires runtime_state.http_cache.backend=redis");
    }
    let stream_listeners = build_stream_listeners(&cfg.stream, cfg_path, &crypto_catalog)
        .context("build stream listeners")?;
    let stream_traffic =
        crate::observability::stream_traffic::Catalog::build(&stream_listeners, &ownership);
    crate::upstream::managed_discovery::validate(&mut cfg.discovery, config_dir)?;
    crate::upstream::managed_registration::validate(
        &mut cfg.discovery,
        &proxies,
        &stream_listeners,
        config_dir,
    )?;
    let upstreams = UpstreamDirectory::build_with_dynamic_at_discovery(
        &cfg.upstreams,
        dynamic_upstreams,
        &cfg.discovery,
        cfg_path,
    )
    .context("build upstream directory")?;
    if cfg.module_sources.is_some() {
        validate_named_upstream_refs(&proxies, &stream_listeners, &upstreams)?;
    }
    #[cfg(feature = "xds-server")]
    let xds_server = crate::control::xds_server::Plan::build(
        &cfg,
        config_dir,
        &ownership,
        guard.rule_count() != 0 || !sentinel.by_route.is_empty(),
    )?;
    // 边缘集群中继的值校验与 feature 门在构建期完成，坏配置保留旧快照。
    let grpc_edge_cluster = crate::edge::config::GrpcEdgeClusterPlan::build_with_discovery(
        cfg.grpc_edge_cluster.as_ref(),
        &cfg.discovery,
        config_dir,
    )
    .context("build grpc_edge_cluster")?
    .map(Arc::new);
    let document_paths = candidate::Paths::new(cfg_path, &cfg);
    let discovery = crate::upstream::discovery::build_runtime_config(cfg.discovery, config_dir)
        .context("build discovery runtime config")?;
    #[cfg(feature = "managed-registration")]
    let registration_layout =
        crate::upstream::managed_registration::layout(&discovery, &proxies, &stream_listeners)?;
    let admin_registry_membership =
        monitor::build_registry_membership(cfg.admin.registry_membership, &discovery, &admin_auth)?;
    Ok(GatewaySnapshot {
        ip_policy,
        sentinel_rules: sentinel.rules,
        sentinel_requests: Arc::new(sentinel.requests),
        process_log,
        scoped_log_plan: cfg
            .module_sources
            .as_ref()
            .map(|sources| sources.scoped_logs.clone())
            .unwrap_or_default(),
        scoped_log: crate::observability::logging::scoped::Active::default(),
        named_configuration: cfg.module_sources.is_some(),
        named_documents: Arc::from([]),
        named_parameter_documents: cfg.named_parameter_documents.into(),
        #[cfg(feature = "xds-server")]
        xds_server,
        ownership,
        plugins,
        #[cfg(feature = "config-providers")]
        providers,
        version,
        // 隔离候选不拥有活动文件集身份；借用真实目录指纹会把另一份原文误标为本次候选。
        config_fingerprint: if documents.gateway == cfg_path && documents.sidecars.is_none() {
            config_fingerprint(cfg_path).ok()
        } else {
            None
        },
        config_bundle_digest: None,
        document_identity: None,
        source_config_path: Arc::new(cfg_path.to_path_buf()),
        document_paths,
        schema_version,
        listen: proxies
            .first()
            .map(|proxy| proxy.listen.clone())
            .unwrap_or_else(|| "0.0.0.0:0".to_owned()),
        tls: proxies.first().and_then(|proxy| proxy.tls.clone()),
        admin_listen: cfg.admin.listen,
        expose_metrics: cfg.admin.expose_metrics,
        admin_monitor,
        admin_registry_membership,
        admin_operations,
        #[cfg(feature = "admin-grpc")]
        admin_management,
        admin_auth,
        admin_audit,
        admin_rollout: cfg.admin.rollout,
        admin_approval: cfg.admin.approval,
        admin_max_config_body_bytes: cfg.admin.max_config_body_bytes,
        discovery,
        #[cfg(feature = "managed-registration")]
        registration_layout,
        kubernetes_routes: cfg.kubernetes_routes,
        kubernetes_revision,
        config_source: cfg.config_source,
        control_plane: cfg.control_plane,
        runtime_state: cfg.runtime_state,
        acl_notifications,
        access_log,
        telemetry: cfg.telemetry,
        #[cfg(feature = "telemetry-otlp")]
        telemetry_sampling,
        reload: cfg.reload,
        config_watch,
        long_connections: cfg.long_connections,
        secret_files: secret_files.into(),
        remote_secret_refresh_ms,
        limits: bootstrap_limits,
        timeouts: bootstrap_timeouts,
        router: bootstrap_router,
        interface_guard: Arc::new(guard),
        upstreams: Arc::new(upstreams),
        proxies: Arc::new(proxies),
        stream_listeners: Arc::new(stream_listeners),
        stream_traffic: Arc::new(stream_traffic),
        developer_portal,
        scoped_policies,
        usage_meter,
        traffic_meter,
        variables,
        grpc_edge_cluster,
    })
}

/// 业务作用：在具名模块候选发布前核对固定路由目标与本代上游声明。
/// 参数说明：
/// - `proxies`：候选 HTTP 监听及其已编译路由。
/// - `streams`：候选流监听及其已编译路由。
/// - `upstreams`：同一候选声明的逻辑服务目录。
///
/// 返回：固定目标均已声明时成功，服务当前没有实例不影响候选校验。
fn validate_named_upstream_refs(
    proxies: &[ProxyRuntime],
    streams: &[StreamRuntime],
    upstreams: &UpstreamDirectory,
) -> Result<()> {
    for proxy in proxies {
        for (service, route) in proxy.router.upstream_service_refs() {
            anyhow::ensure!(
                upstreams.has_service(&service),
                "proxy `{}` route `{route}` references undeclared upstream `{service}`",
                proxy.id
            );
        }
    }
    for stream in streams {
        for route in stream.routes.iter() {
            let targets = std::iter::once(route.upstream.as_str()).chain(
                route
                    .weighted_upstreams
                    .iter()
                    .map(|(target, _)| target.as_str()),
            );
            for service in targets.filter_map(|target| target.strip_prefix("lb://")) {
                anyhow::ensure!(
                    upstreams.has_service(service),
                    "stream `{}` route `{}` references undeclared upstream `{service}`",
                    stream.id,
                    route.id
                );
            }
        }
    }
    Ok(())
}

/// 业务作用：用真实 runtime-state 配置复核 HTTP/3 0-RTT 的跨节点防重放声明，
/// 防止一个独立布尔开关冒充已安装的共享账本。
///
/// 参数说明：
/// - `proxies`：是已编译 listener 计划
/// - `runtime_state`：是同一候选的 ReplayGuard 后端与故障策略。
///
/// 返回：单节点使用本地账本成功；多节点仅在 Redis 且 fail-closed 时成功；
/// 声明与真实后端不一致时拒绝候选快照。
fn validate_early_data_runtime(
    proxies: &[ProxyRuntime],
    runtime_state: &RuntimeStateCfg,
) -> Result<()> {
    let enabled = proxies.iter().filter(|proxy| proxy.http3.zero_rtt);
    let backend = runtime_state
        .replay_guard
        .backend
        .trim()
        .to_ascii_lowercase();
    let fail_mode = runtime_state
        .replay_guard
        .fail_mode
        .trim()
        .to_ascii_lowercase();
    for proxy in enabled {
        let shared = backend == "redis";
        anyhow::ensure!(
            proxy.http3.early_data_shared_replay_cache == shared,
            "proxy `{}` http3.early_data_shared_replay_cache must match runtime_state.replay_guard.backend=redis",
            proxy.id
        );
        if shared {
            anyhow::ensure!(
                fail_mode == "closed",
                "proxy `{}` HTTP/3 early_data requires runtime_state.replay_guard.fail_mode=closed",
                proxy.id
            );
        }
        if proxy.http3.multi_node {
            anyhow::ensure!(
                shared,
                "proxy `{}` multi-node HTTP/3 early_data requires runtime_state.replay_guard.backend=redis",
                proxy.id
            );
        }
    }
    Ok(())
}

/// 业务作用：在任何 ADS socket/task 创建前锁定本地 trust root、Node identity、资源预算与
/// 单一 owner，避免未编 feature、明文远端或 native/xDS 双写进入运行期。
///
/// 参数说明：
/// - `control_plane`：是待规范化的 bootstrap
/// - `upstreams`：用于核对 `source: xds`
/// - `config_dir`：是证书文件的相对路径基准。
///
/// 返回：合法配置原地规范化文件路径并返回成功；任何越权、未支持阶段或资源风险均 fail closed。
fn validate_control_plane(
    control_plane: &mut ControlPlaneCfg,
    upstreams: &model::UpstreamsCfg,
    config_dir: &Path,
) -> Result<()> {
    let xds = &mut control_plane.xds;
    let owners = &xds.ownership;
    let all_native = [
        owners.listeners,
        owners.routes,
        owners.clusters,
        owners.endpoints,
        owners.secrets,
    ]
    .into_iter()
    .all(|owner| owner == XdsResourceOwnerCfg::Native);

    if !xds.enabled {
        anyhow::ensure!(
            control_plane.mode == ControlPlaneModeCfg::Native,
            "control_plane.mode must be native when control_plane.xds.enabled=false"
        );
        anyhow::ensure!(
            all_native,
            "control_plane.xds ownership must remain native while xDS is disabled"
        );
        anyhow::ensure!(
            !upstreams.services.values().any(|service| {
                service
                    .source
                    .as_deref()
                    .is_some_and(|source| source.eq_ignore_ascii_case("xds"))
            }),
            "upstream source xds requires control_plane.xds.enabled=true"
        );
        return Ok(());
    }

    anyhow::ensure!(
        cfg!(feature = "xds-client"),
        "control_plane.xds.enabled=true requires the `xds-client` feature"
    );
    anyhow::ensure!(
        matches!(
            control_plane.mode,
            ControlPlaneModeCfg::Hybrid | ControlPlaneModeCfg::Xds
        ),
        "enabled xDS requires control_plane.mode=hybrid|xds"
    );
    anyhow::ensure!(
        xds.startup_policy == XdsStartupPolicyCfg::RequireXds,
        "control_plane.xds.startup_policy=signed_last_good is not supported"
    );
    let eds_only = owners.listeners == XdsResourceOwnerCfg::Native
        && owners.routes == XdsResourceOwnerCfg::Native
        && owners.clusters == XdsResourceOwnerCfg::Native
        && owners.endpoints == XdsResourceOwnerCfg::Xds
        && owners.secrets == XdsResourceOwnerCfg::Native;
    let cds_rds = owners.listeners == XdsResourceOwnerCfg::Native
        && owners.routes == XdsResourceOwnerCfg::Xds
        && owners.clusters == XdsResourceOwnerCfg::Xds
        && owners.endpoints == XdsResourceOwnerCfg::Xds
        && owners.secrets == XdsResourceOwnerCfg::Native;
    let full_xds = owners.listeners == XdsResourceOwnerCfg::Xds
        && owners.routes == XdsResourceOwnerCfg::Xds
        && owners.clusters == XdsResourceOwnerCfg::Xds
        && owners.endpoints == XdsResourceOwnerCfg::Xds
        && owners.secrets == XdsResourceOwnerCfg::Xds;
    anyhow::ensure!(
        eds_only || cds_rds || full_xds,
        "xDS ownership must select EDS-only, native-listener policy, or the atomic LDS/RDS/CDS/EDS/SDS profile"
    );
    if full_xds {
        anyhow::ensure!(
            control_plane.mode == ControlPlaneModeCfg::Xds,
            "full LDS/RDS/CDS/EDS/SDS ownership requires control_plane.mode=xds"
        );
    } else {
        anyhow::ensure!(
            control_plane.mode == ControlPlaneModeCfg::Hybrid,
            "partial xDS ownership requires control_plane.mode=hybrid"
        );
    }

    let server = reqwest::Url::parse(xds.server.trim())
        .context("control_plane.xds.server must be an absolute http(s) URI")?;
    anyhow::ensure!(
        matches!(server.scheme(), "http" | "https") && server.host_str().is_some(),
        "control_plane.xds.server must use http or https with an authority"
    );
    anyhow::ensure!(
        server.username().is_empty() && server.password().is_none(),
        "control_plane.xds.server must not embed credentials"
    );
    anyhow::ensure!(
        server.path() == "/" && server.query().is_none() && server.fragment().is_none(),
        "control_plane.xds.server must contain only scheme and authority"
    );
    let loopback = xds_server_is_loopback(&server);
    if server.scheme() == "http" {
        anyhow::ensure!(
            loopback,
            "plaintext xDS is allowed only for a loopback management server"
        );
        anyhow::ensure!(
            xds.tls.ca.file.trim().is_empty()
                && xds.tls.cert.file.trim().is_empty()
                && xds.tls.key.file.trim().is_empty()
                && xds.tls.server_name.trim().is_empty(),
            "control_plane.xds.tls must be empty for loopback plaintext xDS"
        );
    } else {
        anyhow::ensure!(
            !xds.tls.server_name.trim().is_empty(),
            "control_plane.xds.tls.server_name is required for HTTPS xDS"
        );
        validate_xds_identity(&xds.tls.server_name, "control_plane.xds.tls.server_name")?;
        xds.tls.ca.file = normalize_xds_pem_file(
            &xds.tls.ca.file,
            config_dir,
            "control_plane.xds.tls.ca.file",
        )?;
        xds.tls.cert.file = normalize_xds_pem_file(
            &xds.tls.cert.file,
            config_dir,
            "control_plane.xds.tls.cert.file",
        )?;
        xds.tls.key.file = normalize_xds_pem_file(
            &xds.tls.key.file,
            config_dir,
            "control_plane.xds.tls.key.file",
        )?;
    }
    xds.server = xds.server.trim_end_matches('/').to_owned();

    validate_xds_identity(&xds.node.id, "control_plane.xds.node.id")?;
    validate_xds_identity(&xds.node.cluster, "control_plane.xds.node.cluster")?;
    const METADATA_KEYS: &[&str] = &["region", "zone", "network", "namespace"];
    anyhow::ensure!(
        xds.node.metadata.len() <= METADATA_KEYS.len(),
        "control_plane.xds.node.metadata exceeds the fixed allowlist"
    );
    for (key, value) in &xds.node.metadata {
        anyhow::ensure!(
            METADATA_KEYS.contains(&key.as_str()),
            "control_plane.xds.node.metadata key `{key}` is not allowed"
        );
        validate_xds_identity(value, &format!("control_plane.xds.node.metadata.{key}"))?;
    }

    let initial_backoff = parse_xds_duration_ms(
        &xds.reconnect.initial_backoff,
        "control_plane.xds.reconnect.initial_backoff",
    )?;
    let max_backoff = parse_xds_duration_ms(
        &xds.reconnect.max_backoff,
        "control_plane.xds.reconnect.max_backoff",
    )?;
    anyhow::ensure!(
        (10..=60_000).contains(&initial_backoff) && max_backoff >= initial_backoff,
        "control_plane.xds reconnect backoff must be 10..=60000ms and max >= initial"
    );
    anyhow::ensure!(
        xds.reconnect.jitter.is_finite() && (0.0..=1.0).contains(&xds.reconnect.jitter),
        "control_plane.xds.reconnect.jitter must be finite within 0..=1"
    );
    let keepalive_interval = parse_xds_duration_ms(
        &xds.keepalive.interval,
        "control_plane.xds.keepalive.interval",
    )?;
    let keepalive_timeout = parse_xds_duration_ms(
        &xds.keepalive.timeout,
        "control_plane.xds.keepalive.timeout",
    )?;
    anyhow::ensure!(
        (1_000..=3_600_000).contains(&keepalive_interval)
            && (100..=60_000).contains(&keepalive_timeout)
            && keepalive_timeout < keepalive_interval,
        "control_plane.xds keepalive must use interval 1s..=1h and timeout 100ms..60s below interval"
    );
    let warming_timeout = parse_xds_duration_ms(
        &xds.limits.warming_timeout,
        "control_plane.xds.limits.warming_timeout",
    )?;
    anyhow::ensure!(
        (100..=3_600_000).contains(&warming_timeout),
        "control_plane.xds.limits.warming_timeout must be within 100ms..=1h"
    );
    anyhow::ensure!(
        (1024..=64 * 1024 * 1024).contains(&xds.limits.max_response_bytes),
        "control_plane.xds.limits.max_response_bytes must be within 1024..=67108864"
    );
    anyhow::ensure!(
        (1..=100_000).contains(&xds.limits.max_resources_per_type),
        "control_plane.xds.limits.max_resources_per_type must be within 1..=100000"
    );
    anyhow::ensure!(
        (1..=4 * 1024 * 1024).contains(&xds.limits.max_resource_bytes)
            && xds.limits.max_resource_bytes <= xds.limits.max_response_bytes,
        "control_plane.xds.limits.max_resource_bytes must fit within response bytes and be <=4194304"
    );
    anyhow::ensure!(
        (1..=100_000).contains(&xds.limits.max_warming_resources),
        "control_plane.xds.limits.max_warming_resources must be within 1..=100000"
    );
    anyhow::ensure!(
        (1..=1024).contains(&xds.limits.max_apply_queue),
        "control_plane.xds.limits.max_apply_queue must be within 1..=1024"
    );

    let mut xds_services = 0usize;
    for (logical_service, service) in &upstreams.services {
        let source = service.source.as_deref().unwrap_or("static");
        if !source.eq_ignore_ascii_case("xds") {
            continue;
        }
        xds_services = xds_services.saturating_add(1);
        anyhow::ensure!(
            service.instances.is_empty(),
            "xDS-owned service `{logical_service}` must not declare native instances"
        );
        if let Some(cluster) = service.registry_service.as_deref() {
            validate_xds_identity(cluster, "upstreams.services[].registry_service")?;
        }
    }
    if eds_only {
        anyhow::ensure!(
            xds_services > 0,
            "xDS endpoint ownership requires at least one upstream service with source: xds"
        );
    } else {
        anyhow::ensure!(
            xds_services == 0,
            "xDS CDS ownership derives services dynamically; native upstream declarations are forbidden"
        );
    }
    Ok(())
}

/// 业务作用：在构建路由/上游前复验 xDS owner 域没有 native 影子声明，阻止双写或 reload 覆盖。
///
/// 参数说明：
/// - `cfg`：已完成 generated routes 合并与 xDS bootstrap 校验。
///
/// 返回：CDS/RDS profile 的 native routes/upstreams 全空时成功；任何影子声明都拒绝整份快照。
fn validate_xds_owned_native_domains(cfg: &GatewayConfig) -> Result<()> {
    if !cfg.control_plane.xds.enabled
        || cfg.control_plane.xds.ownership.routes != XdsResourceOwnerCfg::Xds
    {
        return Ok(());
    }
    // routes/clusters/endpoints 必须作为一个原子依赖闭包交给 xDS；留下任一 native 声明都会
    // 让两个控制面在同一 Snapshot 上竞争，造成 ACK 与真实数据面版本不一致。
    anyhow::ensure!(
        cfg.routes.is_empty()
            && cfg.proxies.iter().all(|proxy| proxy.routes.is_empty())
            && cfg.upstreams.services.is_empty(),
        "xDS-owned routes/clusters require empty native routes and upstreams.services"
    );
    if cfg.control_plane.xds.ownership.listeners == XdsResourceOwnerCfg::Xds {
        // LDS 是整个业务 socket 域的唯一 owner；即使 native listener 没有 route，也不能把它
        // 当作“模板”留下，否则启动期 bind 会早于 xDS 依赖闭包并形成脏路由窗口。
        anyhow::ensure!(
            cfg.server.is_none() && cfg.proxies.is_empty() && cfg.stream.listeners.is_empty(),
            "xDS-owned listeners require empty native server/proxies/stream listeners"
        );
    }
    Ok(())
}

/// 判断 management server authority 是否严格属于本机 loopback。
///
/// 业务作用：只给测试/开发回环端点开放明文 ADS，防止误把生产 xDS 身份暴露到网络。
///
/// 参数说明：
/// - `url`：是已解析且含 host 的 xDS server URI。
///
/// 返回：localhost 或 loopback IP 返回 true；其它 host 返回 false。
fn xds_server_is_loopback(url: &reqwest::Url) -> bool {
    let Some(host) = url.host_str() else {
        return false;
    };
    host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

/// 校验一个会发给 xDS server 或用于资源映射的稳定标识。
///
/// 业务作用：限制 Node/cluster/metadata 的长度和字符集，避免秘密、控制字符或高熵任意环境值外泄。
///
/// 参数说明：
/// - `value`：是标识原值
/// - `field`：用于返回可定位错误。
///
/// 返回：1..=256 bytes 且仅含安全 ASCII 字符时成功，否则拒绝配置。
fn validate_xds_identity(value: &str, field: &str) -> Result<()> {
    anyhow::ensure!(!value.is_empty(), "{field} cannot be empty");
    anyhow::ensure!(value.len() <= 256, "{field} must be <= 256 bytes");
    anyhow::ensure!(
        value.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-' | b'/' | b':')
        }),
        "{field} contains unsupported characters"
    );
    Ok(())
}

/// 解析并检查 xDS bootstrap PEM 文件。
///
/// 业务作用：在启动 transport 前固定证书路径与 1 MiB 上限，拒绝目录、缺失文件和超大 secret。
///
/// 参数说明：
/// - `raw`：是配置路径
/// - `config_dir`：是相对基准
/// - `field`：用于错误定位。
///
/// 返回：成功时返回绝对或规范相对 PathBuf 字符串；失败时不创建任何网络资源。
fn normalize_xds_pem_file(raw: &str, config_dir: &Path, field: &str) -> Result<String> {
    anyhow::ensure!(!raw.trim().is_empty(), "{field} cannot be empty");
    let configured = Path::new(raw.trim());
    let path = if configured.is_absolute() {
        configured.to_path_buf()
    } else {
        config_dir.join(configured)
    };
    let metadata =
        fs::metadata(&path).with_context(|| format!("read {field} {}", path.display()))?;
    anyhow::ensure!(metadata.is_file(), "{field} must be a regular file");
    anyhow::ensure!(
        metadata.len() <= 1024 * 1024,
        "{field} must be <= 1048576 bytes"
    );
    Ok(path.to_string_lossy().into_owned())
}

/// 解析 xDS 配置中的紧凑 duration 字符串。
///
/// 业务作用：统一接受 `ms/s/m/h` 并在 checked arithmetic 下转换，避免溢出 timer 或不同模块口径漂移。
///
/// 参数说明：
/// - `raw`：是 duration
/// - `field`：用于返回可定位错误。
///
/// 返回：成功时返回毫秒；空值、未知单位、零值和溢出返回错误。
fn parse_xds_duration_ms(raw: &str, field: &str) -> Result<u64> {
    let raw = raw.trim();
    let (number, multiplier) = if let Some(number) = raw.strip_suffix("ms") {
        (number, 1_u64)
    } else if let Some(number) = raw.strip_suffix('s') {
        (number, 1_000_u64)
    } else if let Some(number) = raw.strip_suffix('m') {
        (number, 60_000_u64)
    } else if let Some(number) = raw.strip_suffix('h') {
        (number, 3_600_000_u64)
    } else {
        bail!("{field} must use ms/s/m/h duration syntax");
    };
    let value = number
        .parse::<u64>()
        .with_context(|| format!("{field} contains an invalid integer"))?;
    anyhow::ensure!(value > 0, "{field} must be greater than zero");
    value
        .checked_mul(multiplier)
        .with_context(|| format!("{field} overflows milliseconds"))
}

/// 业务作用：构建管理面运行期认证策略，并在发布前拒绝匿名跨节点抓取或缺少 Cluster/Read 主体的配置。
///
/// 参数说明：
/// - `cfg`：是完整 admin 认证/RBAC 配置
/// - `config_dir`：是 SecretSource 相对路径基准。
///
/// 返回：认证、来源门与主体权限全部合法时返回不可变运行态；矛盾配置或密钥解析失败时拒绝候选快照。
fn build_admin_auth(cfg: &AdminCfg, config_dir: &Path) -> Result<AdminAuthRuntimeCfg> {
    let auth = &cfg.auth;
    let mut allowed_origins = Vec::with_capacity(auth.allowed_origins.len());
    for raw in &auth.allowed_origins {
        let uri: http::Uri = raw
            .parse()
            .with_context(|| format!("admin.auth.allowed_origins contains invalid URI `{raw}`"))?;
        anyhow::ensure!(
            uri.path_and_query()
                .map(|path| path.as_str() == "/")
                .unwrap_or(true),
            "admin.auth.allowed_origins entry `{raw}` must contain only scheme and authority"
        );
        let origin = normalize_http_origin(raw).with_context(|| {
            format!("admin.auth.allowed_origins contains invalid origin `{raw}`")
        })?;
        if !allowed_origins.contains(&origin) {
            allowed_origins.push(origin);
        }
    }
    if cfg.rbac.enabled && !auth.enabled {
        bail!("admin.rbac.enabled requires admin.auth.enabled=true");
    }
    if auth.allow_cluster_metrics_scrape && !auth.enabled {
        bail!("admin.auth.allow_cluster_metrics_scrape requires admin.auth.enabled=true");
    }
    if !auth.enabled {
        return Ok(AdminAuthRuntimeCfg {
            enabled: false,
            bearer_token: None,
            basic_expected: None,
            realm: auth.realm.clone(),
            allow_healthz_unauthenticated: auth.allow_healthz_unauthenticated,
            allow_cluster_metrics_scrape: auth.allow_cluster_metrics_scrape,
            allowed_origins,
            rbac_enabled: false,
            principals: Arc::from([]),
        });
    }
    validate_auth_secret("admin.auth.realm", &auth.realm)?;
    let bearer_token = if auth.bearer_token.is_empty() {
        None
    } else {
        let token = crate::security::secret::resolve_text(
            &auth.bearer_token,
            config_dir,
            "admin.auth.bearer_token",
        )?;
        validate_auth_secret("admin.auth.bearer_token", &token)?;
        Some(token.into_bytes())
    };
    let basic_expected = match (auth.basic_user.is_empty(), auth.basic_password.is_empty()) {
        (true, true) => None,
        (false, false) => {
            validate_basic_user("admin.auth.basic_user", &auth.basic_user)?;
            let password = crate::security::secret::resolve_text(
                &auth.basic_password,
                config_dir,
                "admin.auth.basic_password",
            )?;
            validate_auth_secret("admin.auth.basic_password", &password)?;
            Some(format!("{}:{password}", auth.basic_user).into_bytes())
        }
        _ => bail!("admin.auth basic_user and basic_password must be configured together"),
    };
    let principals = build_admin_principals(cfg, config_dir)?;
    if cfg.rbac.enabled && (bearer_token.is_some() || basic_expected.is_some()) {
        bail!(
            "admin.rbac.enabled forbids legacy admin.auth credentials; bind every credential to admin.rbac.principals"
        );
    }
    if !cfg.rbac.enabled && bearer_token.is_none() && basic_expected.is_none() {
        bail!("admin.auth enabled requires bearer_token or basic_user/basic_password");
    }
    if auth.allow_cluster_metrics_scrape
        && cfg.rbac.enabled
        && !principals
            .iter()
            .any(|principal| principal.allows(AdminResource::Cluster, AdminAction::Read))
    {
        bail!(
            "admin.auth.allow_cluster_metrics_scrape with RBAC requires a principal with cluster read permission"
        );
    }
    Ok(AdminAuthRuntimeCfg {
        enabled: true,
        bearer_token,
        basic_expected,
        realm: auth.realm.clone(),
        allow_healthz_unauthenticated: auth.allow_healthz_unauthenticated,
        allow_cluster_metrics_scrape: auth.allow_cluster_metrics_scrape,
        allowed_origins,
        rbac_enabled: cfg.rbac.enabled,
        principals,
    })
}

/// 业务作用：校验并解析管理审计配置；RBAC 模式强制启用审计，防止高危动作无留痕。
///
/// 参数说明：
/// - `cfg`: 完整 admin 配置。
/// - `config_dir`: 相对 spool/SecretSource 路径基准。
fn build_admin_audit(cfg: &AdminCfg, config_dir: &Path) -> Result<AdminAuditRuntimeCfg> {
    let audit = &cfg.audit;
    if cfg.rbac.enabled && !audit.enabled {
        bail!("admin.rbac.enabled requires admin.audit.enabled=true");
    }
    let file = if Path::new(&audit.file).is_absolute() {
        PathBuf::from(&audit.file)
    } else {
        config_dir.join(&audit.file)
    };
    if !audit.enabled {
        return Ok(AdminAuditRuntimeCfg {
            enabled: false,
            file,
            signing_key: Arc::from(""),
            endpoint: None,
            authorization: None,
            timeout: std::time::Duration::from_millis(audit.timeout_ms),
            fsync: audit.fsync,
            max_record_bytes: audit.max_record_bytes,
            history_limit: audit.history_limit,
        });
    }
    if audit.file.trim().is_empty() {
        bail!("admin.audit.file cannot be empty");
    }
    if let Ok(metadata) = fs::symlink_metadata(&file) {
        if metadata.file_type().is_symlink() {
            bail!("admin.audit.file cannot be a symlink");
        }
        if !metadata.is_file() {
            bail!("admin.audit.file must be a regular file");
        }
    }
    let signing_key = crate::security::secret::resolve_text(
        &audit.signing_key,
        config_dir,
        "admin.audit.signing_key",
    )?;
    if !(32..=64 * 1024).contains(&signing_key.len()) {
        bail!("admin.audit.signing_key must resolve to 32..=65536 bytes");
    }
    if !(100..=120_000).contains(&audit.timeout_ms) {
        bail!("admin.audit.timeout_ms must be within 100..=120000");
    }
    if !(1024..=1024 * 1024).contains(&audit.max_record_bytes) {
        bail!("admin.audit.max_record_bytes must be within 1024..=1048576");
    }
    if !(1..=100_000).contains(&audit.history_limit) {
        bail!("admin.audit.history_limit must be within 1..=100000");
    }
    let endpoint = if audit.endpoint.trim().is_empty() {
        if !audit.allow_local_only {
            bail!(
                "admin.audit.endpoint is required; set allow_local_only=true only for explicit single-node development"
            );
        }
        None
    } else {
        let uri: http::Uri = audit
            .endpoint
            .parse()
            .context("admin.audit.endpoint is invalid")?;
        if !matches!(uri.scheme_str(), Some("http" | "https")) || uri.authority().is_none() {
            bail!("admin.audit.endpoint must be an absolute http/https URI");
        }
        Some(Arc::from(audit.endpoint.as_str()))
    };
    let authorization = if audit.authorization.is_empty() {
        None
    } else {
        if endpoint.is_none() {
            bail!("admin.audit.authorization requires endpoint");
        }
        let value = crate::security::secret::resolve_text(
            &audit.authorization,
            config_dir,
            "admin.audit.authorization",
        )?;
        let mut value = http::HeaderValue::from_str(&value)
            .context("admin.audit.authorization contains invalid header bytes")?;
        value.set_sensitive(true);
        Some(value)
    };
    Ok(AdminAuditRuntimeCfg {
        enabled: true,
        file,
        signing_key: Arc::from(signing_key),
        endpoint,
        authorization,
        timeout: std::time::Duration::from_millis(audit.timeout_ms),
        fsync: audit.fsync,
        max_record_bytes: audit.max_record_bytes,
        history_limit: audit.history_limit,
    })
}

/// 业务作用：校验集群渐进发布的批次、观察窗和健康阈值，避免控制面进入永不完成或无门槛放量状态。
///
/// 参数说明：
/// - `cfg`：是 rollout 声明
/// - `source`：提供原子配置与成员事实
/// - `discovery`：提供原子配置与成员事实
/// - `auth`：提供抓取授权与持久审计门禁。
/// - `audit`：提供抓取授权与持久审计门禁。
///
/// 返回：全部资源与阈值可安全执行时成功；非法选择器、窗口或浮点值返回构建错误。
fn validate_admin_rollout(
    cfg: &AdminRolloutCfg,
    source: &ConfigSourceCfg,
    discovery: &DiscoveryCfg,
    auth: &AdminAuthRuntimeCfg,
    audit: &AdminAuditRuntimeCfg,
) -> Result<()> {
    anyhow::ensure!(
        (1..=32).contains(&cfg.canary_count),
        "admin.rollout.canary_count must be within 1..=32"
    );
    anyhow::ensure!(
        (5..=3_600).contains(&cfg.observation_seconds),
        "admin.rollout.observation_seconds must be within 5..=3600"
    );
    anyhow::ensure!(
        cfg.max_5xx_ratio.is_finite() && (0.0..=1.0).contains(&cfg.max_5xx_ratio),
        "admin.rollout.max_5xx_ratio must be finite and within 0..=1"
    );
    anyhow::ensure!(
        cfg.max_p99_regression_ratio.is_finite()
            && (1.0..=100.0).contains(&cfg.max_p99_regression_ratio),
        "admin.rollout.max_p99_regression_ratio must be finite and within 1..=100"
    );
    anyhow::ensure!(
        (1..=600_000).contains(&cfg.max_p99_ms),
        "admin.rollout.max_p99_ms must be within 1..=600000"
    );
    if cfg.selector_key.trim().is_empty() {
        anyhow::ensure!(
            cfg.selector_value.trim().is_empty(),
            "admin.rollout.selector_value requires selector_key"
        );
    } else {
        anyhow::ensure!(
            cfg.selector_key.len() <= 128
                && cfg.selector_value.len() <= 256
                && !cfg.selector_key.chars().any(char::is_control)
                && !cfg.selector_value.chars().any(char::is_control),
            "admin.rollout selector key/value exceeds limits or contains control characters"
        );
    }
    if cfg.enabled {
        anyhow::ensure!(
            source.nacos.enabled && !source.nacos.bundle_data_id.trim().is_empty(),
            "admin.rollout.enabled requires config_source.nacos.enabled and an atomic bundle_data_id"
        );
        anyhow::ensure!(
            discovery.nacos.enabled && discovery.nacos.self_register.enabled,
            "admin.rollout.enabled requires discovery.nacos self-registration"
        );
        anyhow::ensure!(
            auth.enabled && auth.allow_cluster_metrics_scrape,
            "admin.rollout.enabled requires authenticated admin peer metrics scraping"
        );
        anyhow::ensure!(
            audit.enabled,
            "admin.rollout.enabled requires admin.audit.enabled=true"
        );
        if cfg.require_approval {
            anyhow::ensure!(
                auth.rbac_enabled,
                "admin.rollout.require_approval requires admin.rbac.enabled=true"
            );
            let approvers = auth
                .principals
                .iter()
                .filter(|principal| principal.allows(AdminResource::Config, AdminAction::Write))
                .count();
            anyhow::ensure!(
                approvers >= 2,
                "admin.rollout.require_approval requires at least two Config/Write principals"
            );
        }
    }
    Ok(())
}

/// 业务作用：校验 maker-checker 的资源边界、容量、时效与双主体授权，避免启用后无人可审批或候选
/// 无限滞留。
///
/// 参数说明：
/// - `cfg`：是审批策略
/// - `auth`：是已编译主体权限
/// - `audit`：是持久审计事实
/// - `ownership`：同代归属目录，用于检查工作区独立审批角色和容量范围。
///
/// 返回：资源、容量与独立复核职责均满足时成功。插件要求提交和复核角色分立，其余域要求两名写主体。
fn validate_admin_approval(
    cfg: &AdminApprovalCfg,
    auth: &AdminAuthRuntimeCfg,
    audit: &AdminAuditRuntimeCfg,
    ownership: &crate::control::ownership::OwnershipCatalog,
) -> Result<()> {
    anyhow::ensure!(
        (30..=86_400).contains(&cfg.ttl_seconds),
        "admin.approval.ttl_seconds must be within 30..=86400"
    );
    anyhow::ensure!(
        (1..=1024).contains(&cfg.max_pending),
        "admin.approval.max_pending must be within 1..=1024"
    );
    let mut seen = Vec::new();
    for resource in &cfg.resources {
        anyhow::ensure!(
            matches!(
                resource,
                AdminResource::Sentinel
                    | AdminResource::Consumers
                    | AdminResource::Certs
                    | AdminResource::Plugins
            ),
            "admin.approval.resources only supports sentinel, consumers, certs and plugins"
        );
        anyhow::ensure!(
            !seen.contains(resource),
            "admin.approval.resources contains a duplicate"
        );
        seen.push(*resource);
    }
    if cfg.enabled {
        anyhow::ensure!(
            !cfg.resources.is_empty() || ownership.enabled(),
            "admin.approval.enabled requires at least one resource"
        );
        anyhow::ensure!(
            auth.enabled && auth.rbac_enabled,
            "admin.approval.enabled requires admin auth and RBAC"
        );
        anyhow::ensure!(
            audit.enabled,
            "admin.approval.enabled requires admin.audit.enabled=true"
        );
        for resource in &cfg.resources {
            if *resource == AdminResource::Plugins {
                // 申请和复核可由两个不重叠的角色完成，不能要求复核人同时具有修改插件的权限。
                anyhow::ensure!(
                    auth.principals.iter().any(|maker| {
                        maker.allows(AdminResource::Plugins, AdminAction::Write)
                            && maker.allows(AdminResource::Plugins, AdminAction::Read)
                            && maker.allows(AdminResource::Config, AdminAction::Write)
                            && auth.principals.iter().any(|reviewer| {
                                reviewer.id != maker.id
                                    && reviewer
                                        .allows(AdminResource::PluginReviews, AdminAction::Read)
                                    && reviewer
                                        .allows(AdminResource::PluginReviews, AdminAction::Write)
                            })
                    }) || ownership.plugin_review_pair(),
                    "plugin approval requires distinct plugin writer and reviewer"
                );
                continue;
            }
            let writers = auth
                .principals
                .iter()
                .filter(|principal| principal.allows(*resource, AdminAction::Write))
                .count();
            anyhow::ensure!(
                writers >= 2,
                "admin.approval resource requires at least two principals with Write permission"
            );
        }
    }
    Ok(())
}

/// 业务作用：解析 RBAC principal SecretSource，并把角色/授权编译成固定权限位图。
///
/// 参数说明：
/// - `cfg`: 完整 admin 配置；同时用于检测 RBAC 是否启用。
/// - `config_dir`: SecretSource 相对路径基准。
///
/// 返回：凭据和权限均合法时创建主体表，重复身份、未定义权限或无效认证材料会阻止整代启用。
fn build_admin_principals(
    cfg: &AdminCfg,
    config_dir: &Path,
) -> Result<Arc<[AdminPrincipalRuntime]>> {
    if !cfg.rbac.enabled {
        return Ok(Arc::from([]));
    }
    if cfg.rbac.principals.is_empty() {
        bail!("admin.rbac.enabled requires at least one principal");
    }
    if cfg.rbac.principals.len() > 256 {
        bail!("admin.rbac supports at most 256 principals");
    }
    let mut principals = Vec::with_capacity(cfg.rbac.principals.len());
    for principal in &cfg.rbac.principals {
        if principal.id.is_empty()
            || principal.id.len() > 64
            || !principal.id.bytes().all(|byte| {
                byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-' | b'@')
            })
        {
            bail!(
                "admin.rbac principal id `{}` must be 1..=64 safe ASCII characters",
                principal.id
            );
        }
        if principals
            .iter()
            .any(|existing: &AdminPrincipalRuntime| existing.id.as_ref() == principal.id)
        {
            bail!("duplicate admin.rbac principal id `{}`", principal.id);
        }
        let bearer_token = if principal.bearer_token.is_empty() {
            None
        } else {
            let field = format!("admin.rbac.principals.{}.bearer_token", principal.id);
            let token =
                crate::security::secret::resolve_text(&principal.bearer_token, config_dir, &field)?;
            validate_auth_secret(&field, &token)?;
            Some(token.into_bytes())
        };
        let basic_expected = match (
            principal.basic_user.is_empty(),
            principal.basic_password.is_empty(),
        ) {
            (true, true) => None,
            (false, false) => {
                let user_field = format!("admin.rbac.principals.{}.basic_user", principal.id);
                validate_basic_user(&user_field, &principal.basic_user)?;
                let password_field =
                    format!("admin.rbac.principals.{}.basic_password", principal.id);
                let password = crate::security::secret::resolve_text(
                    &principal.basic_password,
                    config_dir,
                    &password_field,
                )?;
                validate_auth_secret(&password_field, &password)?;
                Some(format!("{}:{password}", principal.basic_user).into_bytes())
            }
            _ => bail!(
                "admin.rbac principal `{}` basic_user/basic_password must be configured together",
                principal.id
            ),
        };
        if bearer_token.is_none() && basic_expected.is_none() {
            bail!(
                "admin.rbac principal `{}` requires bearer_token or basic credentials",
                principal.id
            );
        }
        if principal.roles.is_empty() && principal.grants.is_empty() {
            bail!(
                "admin.rbac principal `{}` requires a role or custom grant",
                principal.id
            );
        }
        let mut permissions = 0_u128;
        for role in &principal.roles {
            add_role_permissions(&mut permissions, *role);
        }
        for grant in &principal.grants {
            if grant.actions.is_empty() {
                bail!(
                    "admin.rbac principal `{}` contains a grant with no actions",
                    principal.id
                );
            }
            for action in &grant.actions {
                // 未定义的槽不能预先授予，否则未来开放动作时旧主体可能直接获得权限。
                anyhow::ensure!(
                    grant.resource.supports(*action),
                    "unsupported admin action {action:?} for {:?}",
                    grant.resource
                );
                permissions |= permission_bit(grant.resource, *action);
            }
        }
        if principals.iter().any(|existing| {
            bearer_token.is_some() && existing.bearer_token.as_ref() == bearer_token.as_ref()
                || basic_expected.is_some()
                    && existing.basic_expected.as_ref() == basic_expected.as_ref()
        }) {
            bail!(
                "admin.rbac principal `{}` reuses another principal credential",
                principal.id
            );
        }
        principals.push(AdminPrincipalRuntime {
            id: Arc::from(principal.id.as_str()),
            bearer_token,
            basic_expected,
            permissions,
        });
    }
    Ok(principals.into())
}

/// 业务作用：编译内置管理职责，保证插件管理不随角色范围变化而隐式授权。
///
/// 参数说明：
/// - `permissions`：是权限位图
/// - `role`：是固定角色模板。
///
/// 返回：仅追加既有平台职责权限，工作区角色不获得平台权限，所有角色的插件动作均需显式授予。
fn add_role_permissions(permissions: &mut u128, role: AdminRole) {
    let mut allow = |resource: AdminResource, action| {
        // 兼容全部既有角色的位图，同时隔离制品、授权、复核和恢复等相互独立的职责。
        if !resource.plugin_resource() {
            *permissions |= permission_bit(resource, action);
        }
    };
    match role {
        AdminRole::Workspace => {}
        AdminRole::Viewer => {
            for resource in AdminResource::ALL {
                if !matches!(
                    resource,
                    AdminResource::Diagnostics | AdminResource::CertificateProposals
                ) {
                    allow(resource, AdminAction::Read);
                }
            }
        }
        AdminRole::Operator => {
            for resource in AdminResource::ALL {
                if !matches!(
                    resource,
                    AdminResource::Diagnostics | AdminResource::CertificateProposals
                ) {
                    allow(resource, AdminAction::Read);
                }
            }
            for resource in [
                AdminResource::Config,
                AdminResource::Routes,
                AdminResource::Sentinel,
            ] {
                allow(resource, AdminAction::DryRun);
                allow(resource, AdminAction::Write);
            }
        }
        AdminRole::SecuritySre => {
            for resource in AdminResource::ALL {
                if !matches!(
                    resource,
                    AdminResource::Diagnostics | AdminResource::CertificateProposals
                ) {
                    allow(resource, AdminAction::Read);
                }
            }
            for resource in [AdminResource::InterfaceGuard, AdminResource::Acl] {
                allow(resource, AdminAction::Write);
                allow(resource, AdminAction::EmergencyKill);
            }
        }
        AdminRole::Admin => {
            for resource in AdminResource::ALL {
                for action in [
                    AdminAction::Read,
                    AdminAction::DryRun,
                    AdminAction::Write,
                    AdminAction::EmergencyKill,
                    AdminAction::Rollback,
                ] {
                    allow(resource, action);
                }
            }
        }
    }
}

/// 业务作用：把固定资源和动作映射到授权位，避免请求时动态查询权限表。
///
/// 参数说明：
/// - `resource`：是已解析枚举。
/// - `action`：是已解析枚举。
///
/// 返回：u128 中唯一授权位，每个资源固定占五位。
pub(crate) const fn permission_bit(resource: AdminResource, action: AdminAction) -> u128 {
    1_u128 << (resource.index() * AdminAction::COUNT + action.index())
}

/// 业务作用：从 Origin 或 Referer URI 提取规范化的 `scheme://authority`。
pub(crate) fn normalize_http_origin(raw: &str) -> Result<String> {
    let uri: http::Uri = raw.trim().parse().context("parse HTTP origin URI")?;
    let scheme = uri
        .scheme_str()
        .filter(|scheme| {
            scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https")
        })
        .context("origin scheme must be http or https")?;
    let authority = uri.authority().context("origin authority is required")?;
    anyhow::ensure!(
        !authority.as_str().contains('@'),
        "origin authority must not contain userinfo"
    );
    Ok(format!(
        "{}://{}",
        scheme.to_ascii_lowercase(),
        authority.as_str().to_ascii_lowercase()
    ))
}

/// 业务作用：管理面若绑定到非回环地址，必须显式启用认证，避免默认配置误暴露控制面。
fn validate_admin_exposure(listen: &str, auth: &AdminAuthRuntimeCfg) -> Result<()> {
    let address: std::net::SocketAddr = listen
        .parse()
        .with_context(|| format!("invalid admin.listen `{listen}`"))?;
    if !address.ip().is_loopback() && !auth.enabled {
        bail!(
            "admin.listen `{listen}` is non-loopback; admin.auth.enabled with a credential is required"
        );
    }
    Ok(())
}

/// 业务作用：校验认证用户名。
///
/// 参数说明：
/// - `field`: 字段名,用于错误上下文。
/// - `value`: 用户名。
fn validate_basic_user(field: &str, value: &str) -> Result<()> {
    if value.is_empty() || value.bytes().any(|b| b == b':' || b < 0x20) {
        bail!("{field} is invalid");
    }
    Ok(())
}

/// 业务作用：校验认证 secret/realm 文本。
///
/// 参数说明：
/// - `field`: 字段名,用于错误上下文。
/// - `value`: 待校验文本。
fn validate_auth_secret(field: &str, value: &str) -> Result<()> {
    if value.is_empty() || value.bytes().any(|b| b < 0x20) {
        bail!("{field} is invalid");
    }
    Ok(())
}

/// 业务作用：把 L4 listener 配置编译为不可变运行时，并在发布快照前拒绝
/// 协议/profile/feature 不匹配与越界资源预算。
///
/// 参数说明：
/// - `cfg`：是顶层 stream 配置
/// - `cfg_path`：为 TLS 等相对文件提供可信基目录
/// - `crypto_catalog`：提供 stream TLS 外部私钥引用所需的共享签名 provider。
///
/// 返回：全部 listener 都通过门禁时返回 runtime 列表；任一 listener 无效时返回错误，
/// 旧快照不受影响。
fn build_stream_listeners(
    cfg: &StreamCfg,
    cfg_path: &Path,
    crypto_catalog: &crate::security::external_crypto::ExternalCryptoCatalog,
) -> Result<Vec<StreamRuntime>> {
    let mut out = Vec::with_capacity(cfg.listeners.len());
    let mut ids = HashSet::new();
    for listener in &cfg.listeners {
        if listener.id.trim().is_empty() {
            anyhow::bail!("stream listener id must not be empty");
        }
        if !ids.insert(listener.id.clone()) {
            anyhow::bail!("duplicate stream listener id `{}`", listener.id);
        }
        listener
            .listen
            .parse::<std::net::SocketAddr>()
            .with_context(|| {
                format!(
                    "invalid stream `{}` listen `{}`",
                    listener.id, listener.listen
                )
            })?;
        let prefix = listener.preread.prefix_bytes;
        anyhow::ensure!(
            prefix == 0
                || (listener.protocol == model::StreamProtocolCfg::Tcp
                    && !listener.preread.ssl_preread
                    && !listener.preread.mqtt_connect
                    && !listener.kafka.enabled
                    && prefix <= listener.preread.max_bytes.min(1024)
                    && (1..=30000).contains(&listener.preread.timeout_ms)
                    && listener
                        .plugins
                        .as_ref()
                        .is_some_and(|refs| refs.contains_key("stream_preread"))),
            "invalid TCP plugin prefix length, timeout or protocol"
        );
        let protocol = match listener.protocol {
            model::StreamProtocolCfg::Tcp => StreamProtocolRuntime::Tcp,
            model::StreamProtocolCfg::Udp => StreamProtocolRuntime::Udp,
        };
        anyhow::ensure!(
            (1..=60_000).contains(&listener.connect_timeout_ms),
            "stream `{}` connect_timeout_ms must be within 1..=60000",
            listener.id
        );
        validate_optional_duration(
            &format!("stream `{}` timeout_ms", listener.id),
            listener.timeout_ms,
            MAX_RUNTIME_DURATION_MS,
        )?;
        if listener.preread.ssl_preread || listener.preread.mqtt_connect {
            anyhow::ensure!(
                (1..=60_000).contains(&listener.preread.timeout_ms),
                "stream `{}` preread.timeout_ms must be within 1..=60000",
                listener.id
            );
            anyhow::ensure!(
                (256..=1024 * 1024).contains(&listener.preread.max_bytes),
                "stream `{}` preread.max_bytes must be within 256..=1048576",
                listener.id
            );
        }
        let tls = listener
            .tls
            .as_ref()
            .map(|tls| build_stream_server_tls(cfg_path, listener, tls, crypto_catalog))
            .transpose()?;
        let tls_handshake_timeout_ms = listener
            .tls
            .as_ref()
            .map(|tls| tls.handshake_timeout_ms)
            .unwrap_or(0);
        if listener.tls.is_some() && !(1..=60_000).contains(&tls_handshake_timeout_ms) {
            anyhow::bail!(
                "stream `{}` tls.handshake_timeout_ms must be within 1..=60000",
                listener.id
            );
        }
        if protocol == StreamProtocolRuntime::Udp && tls.is_some() {
            anyhow::bail!("stream `{}` UDP cannot terminate TLS", listener.id);
        }
        if protocol == StreamProtocolRuntime::Udp {
            anyhow::ensure!(
                !listener.preread.ssl_preread,
                "stream `{}` UDP cannot enable ssl_preread",
                listener.id
            );
            anyhow::ensure!(
                !listener.preread.mqtt_connect,
                "stream `{}` UDP cannot enable MQTT CONNECT preread",
                listener.id
            );
            anyhow::ensure!(
                !listener.proxy_protocol.enabled && !listener.proxy_protocol_to_upstream.enabled,
                "stream `{}` UDP does not support PROXY protocol",
                listener.id
            );
            anyhow::ensure!(
                (100..=86_400_000).contains(&listener.udp.idle_timeout_ms),
                "stream `{}` udp.idle_timeout_ms must be within 100..=86400000",
                listener.id
            );
            anyhow::ensure!(
                (1..=65_536).contains(&listener.udp.max_sessions),
                "stream `{}` udp.max_sessions must be within 1..=65536",
                listener.id
            );
            anyhow::ensure!(
                (1..=4096).contains(&listener.udp.queue_capacity),
                "stream `{}` udp.queue_capacity must be within 1..=4096",
                listener.id
            );
            anyhow::ensure!(
                (512..=65_507).contains(&listener.udp.max_datagram_bytes),
                "stream `{}` udp.max_datagram_bytes must be within 512..=65507",
                listener.id
            );
        }
        if listener.preread.ssl_preread && listener.preread.mqtt_connect {
            anyhow::bail!(
                "stream `{}` cannot combine ssl_preread passthrough with MQTT CONNECT preread",
                listener.id
            );
        }
        #[cfg(not(feature = "mqtt-governance"))]
        if listener.mqtt.enabled {
            anyhow::bail!(
                "stream `{}` MQTT governance requires binary feature `mqtt-governance`",
                listener.id
            );
        }
        #[cfg(feature = "mqtt-governance")]
        let mqtt = if listener.mqtt.enabled {
            anyhow::ensure!(
                protocol == StreamProtocolRuntime::Tcp,
                "stream `{}` MQTT governance requires protocol=tcp",
                listener.id
            );
            anyhow::ensure!(
                listener.preread.mqtt_connect,
                "stream `{}` MQTT governance requires preread.mqtt_connect=true",
                listener.id
            );
            Some(Arc::new(
                crate::protocols::mqtt::MqttPolicy::build(&listener.mqtt)
                    .with_context(|| format!("stream `{}` MQTT governance", listener.id))?,
            ))
        } else {
            None
        };
        #[cfg(not(feature = "kafka-governance"))]
        if listener.kafka.enabled {
            anyhow::bail!(
                "stream `{}` Kafka governance requires binary feature `kafka-governance`",
                listener.id
            );
        }
        #[cfg(feature = "kafka-governance")]
        let kafka = if listener.kafka.enabled {
            anyhow::ensure!(
                protocol == StreamProtocolRuntime::Tcp,
                "stream `{}` Kafka governance requires protocol=tcp",
                listener.id
            );
            anyhow::ensure!(
                !listener.mqtt.enabled && !listener.preread.mqtt_connect,
                "stream `{}` Kafka governance cannot share MQTT governance/preread",
                listener.id
            );
            anyhow::ensure!(
                !listener.preread.ssl_preread,
                "stream `{}` Kafka governance cannot inspect encrypted ssl_preread traffic",
                listener.id
            );
            Some(Arc::new(
                crate::protocols::kafka::KafkaPolicy::build(&listener.kafka)
                    .with_context(|| format!("stream `{}` Kafka governance", listener.id))?,
            ))
        } else {
            None
        };
        let routes = build_stream_routes(listener, cfg_path)
            .with_context(|| format!("stream `{}` routes", listener.id))?;
        if routes.iter().any(|route| route.terminate_tls) {
            anyhow::ensure!(
                tls.is_some() && listener.preread.ssl_preread,
                "stream `{}` route TLS termination requires listener tls and ssl_preread",
                listener.id
            );
        } else if tls.is_some() && listener.preread.ssl_preread {
            anyhow::bail!(
                "stream `{}` tls with ssl_preread requires at least one terminate_tls route",
                listener.id
            );
        }
        if routes.iter().any(|route| route.sni.is_some()) && !listener.preread.ssl_preread {
            anyhow::bail!(
                "stream `{}` SNI routes require preread.ssl_preread=true",
                listener.id
            );
        }
        if routes.iter().any(|route| route.mqtt_client_id.is_some())
            && !listener.preread.mqtt_connect
        {
            anyhow::bail!(
                "stream `{}` MQTT routes require preread.mqtt_connect=true",
                listener.id
            );
        }
        if protocol == StreamProtocolRuntime::Udp
            && !listener.reject_all
            && (routes.len() != 1
                || !routes[0].default
                || routes[0].sni.is_some()
                || routes[0].mqtt_client_id.is_some()
                || routes[0].upstream_tls.is_some())
        {
            anyhow::bail!(
                "stream `{}` UDP currently requires exactly one plaintext default route",
                listener.id
            );
        }
        let upstream = routes
            .iter()
            .find(|route| route.default)
            .or_else(|| routes.first())
            .map(|route| route.upstream.clone())
            .unwrap_or_default();
        out.push(StreamRuntime {
            id: listener.id.clone(),
            listen: listener.listen.clone(),
            protocol,
            tls,
            tls_handshake_timeout_ms,
            udp: StreamUdpRuntime {
                idle_timeout_ms: listener.udp.idle_timeout_ms,
                max_sessions: listener.udp.max_sessions,
                queue_capacity: listener.udp.queue_capacity,
                max_datagram_bytes: listener.udp.max_datagram_bytes,
            },
            upstream,
            preread: StreamPrereadRuntime {
                ssl_preread: listener.preread.ssl_preread,
                prefix_bytes: listener.preread.prefix_bytes,
                mqtt_connect: listener.preread.mqtt_connect,
                timeout_ms: listener.preread.timeout_ms,
                max_bytes: listener.preread.max_bytes,
            },
            #[cfg(feature = "mqtt-governance")]
            mqtt,
            #[cfg(feature = "kafka-governance")]
            kafka,
            routes: Arc::new(routes),
            proxy_protocol: build_proxy_protocol(&listener.proxy_protocol)
                .with_context(|| format!("stream `{}` proxy_protocol", listener.id))?,
            proxy_protocol_to_upstream: build_stream_proxy_protocol_to_upstream(
                &listener.proxy_protocol_to_upstream,
            )
            .with_context(|| format!("stream `{}` proxy_protocol_to_upstream", listener.id))?,
            connect_timeout_ms: listener.connect_timeout_ms,
            timeout_ms: listener.timeout_ms,
        });
    }
    Ok(out)
}

/// 业务作用：构建单个 stream listener 的路由表，并区分旧版单上游、显式多路由和
/// 全连接拒绝三种互斥形态，防止空配置意外开放默认转发。
///
/// 参数说明：
/// - `listener`：是 stream listener 原始配置
/// - `cfg_path`：为上游 TLS 文件提供可信基目录。
///
/// 返回：配置形态与路由约束均合法时返回运行时路由；冲突、重复或缺少安全默认路由时返回错误。
fn build_stream_routes(
    listener: &model::StreamListenerCfg,
    cfg_path: &Path,
) -> Result<Vec<StreamRouteRuntime>> {
    let mut routes = Vec::new();
    if listener.reject_all {
        anyhow::ensure!(
            listener.routes.is_empty() && listener.upstream.trim().is_empty(),
            "reject_all cannot combine with upstream or routes[]"
        );
        return Ok(routes);
    }
    if listener.routes.is_empty() {
        let upstream = normalize_stream_upstream(&listener.upstream)?;
        if upstream.trim().is_empty() {
            anyhow::bail!("upstream must not be empty when routes[] is empty");
        }
        routes.push(StreamRouteRuntime {
            id: "default".to_string(),
            sni: None,
            mqtt_client_id: None,
            default: true,
            terminate_tls: false,
            upstream,
            weighted_upstreams: Arc::from([]),
            upstream_tls: None,
        });
        return Ok(routes);
    }
    let mut ids = HashSet::new();
    let mut sni_seen = HashSet::new();
    let mut mqtt_seen = HashSet::new();
    let mut default_seen = false;
    for route in &listener.routes {
        if route.id.trim().is_empty() {
            anyhow::bail!("stream route id must not be empty");
        }
        if !ids.insert(route.id.clone()) {
            anyhow::bail!("duplicate stream route id `{}`", route.id);
        }
        let sni = route
            .sni
            .as_deref()
            .filter(|value| !value.trim().is_empty())
            .map(normalize_sni)
            .transpose()?;
        let mqtt_client_id = route
            .mqtt_client_id
            .as_deref()
            .filter(|value| !value.is_empty())
            .map(|value| {
                anyhow::ensure!(
                    value.len() <= 256 && !value.chars().any(|ch| ch == '\0'),
                    "stream route `{}` mqtt_client_id must be 1..=256 UTF-8 bytes without NUL",
                    route.id
                );
                Ok::<_, anyhow::Error>(value.to_owned())
            })
            .transpose()?;
        if sni.is_some() && mqtt_client_id.is_some() {
            anyhow::bail!(
                "stream route `{}` cannot combine sni and mqtt_client_id matchers",
                route.id
            );
        }
        if let Some(sni) = &sni {
            if !sni_seen.insert(sni.clone()) {
                anyhow::bail!("duplicate stream route sni `{sni}`");
            }
        }
        if let Some(client_id) = &mqtt_client_id {
            if !mqtt_seen.insert(client_id.clone()) {
                anyhow::bail!("duplicate stream route mqtt_client_id `{client_id}`");
            }
        }
        if route.default {
            if default_seen {
                anyhow::bail!("stream routes can have only one default route");
            }
            default_seen = true;
        } else if sni.is_none() && mqtt_client_id.is_none() {
            anyhow::bail!(
                "stream route `{}` requires `sni` or `default: true`",
                route.id
            );
        }
        let weighted_upstreams = route
            .weighted_upstreams
            .iter()
            .map(|backend| {
                Ok::<_, anyhow::Error>((
                    normalize_stream_upstream(&backend.upstream)?,
                    backend.weight,
                ))
            })
            .collect::<Result<Vec<_>>>()?;
        if !weighted_upstreams.is_empty() {
            anyhow::ensure!(
                route.tls.is_none()
                    && weighted_upstreams
                        .iter()
                        .all(|(upstream, _)| upstream.starts_with("lb://")),
                "stream route `{}` weighted_upstreams require service-level TLS on lb:// targets",
                route.id
            );
            let total_weight = weighted_upstreams
                .iter()
                .map(|(_, weight)| u64::from(*weight))
                .sum::<u64>();
            anyhow::ensure!(
                total_weight > 0 && total_weight <= u64::from(u32::MAX),
                "stream route `{}` weighted_upstreams require a positive bounded total weight",
                route.id
            );
        }
        routes.push(StreamRouteRuntime {
            id: route.id.clone(),
            sni,
            mqtt_client_id,
            default: route.default,
            terminate_tls: route.terminate_tls,
            upstream: normalize_stream_upstream(&route.upstream)?,
            weighted_upstreams: Arc::from(weighted_upstreams),
            upstream_tls: build_stream_upstream_tls(cfg_path, listener, route)?,
        });
    }
    anyhow::ensure!(
        default_seen || (listener.preread.ssl_preread && routes.iter().all(|route| route.sni.is_some())),
        "stream routes require one `default: true` route unless TLS preread routes cover only explicit SNI"
    );
    Ok(routes)
}

/// 业务作用：把 stream TLS 终止配置编译为与 L7 共用的 rustls server runtime，
/// 保持默认文件或 manifest 身份、SNI 身份和客户端认证策略一致。
///
/// 参数说明：
/// - `cfg_path`：主配置路径，作为材料与信任文件的相对路径基准。
/// - `listener`：当前流监听器的身份及绑定地址。
/// - `tls`：默认材料来源、SNI 身份及客户端验证策略。
/// - `crypto_catalog`：提供外部私钥引用所需的共享签名 provider。
///
/// 返回：配置完整时返回可热换 TLS runtime；认证模式或路径语义无效时返回错误。
fn build_stream_server_tls(
    cfg_path: &Path,
    listener: &model::StreamListenerCfg,
    tls: &model::StreamTlsCfg,
    crypto_catalog: &crate::security::external_crypto::ExternalCryptoCatalog,
) -> Result<TlsRuntimeCfg> {
    // 外部身份不能再声明本地激活指针，避免材料安装绕过外部私钥或身份订阅的控制权。
    anyhow::ensure!(
        tls.keypair_manifest_file.is_none()
            || (tls.private_key_provider.is_none() && tls.spire.is_none()),
        "listener `{}` keypair manifest cannot be combined with external private key or SPIRE identity",
        listener.id
    );
    let client_auth = tls
        .client_auth
        .as_ref()
        .map(|auth| {
            build_client_auth_runtime(cfg_path, listener.id.as_str(), auth, tls.spire.is_some())
        })
        .transpose()?;
    let spire = tls
        .spire
        .as_ref()
        .map(crate::tls::spire::build_source)
        .transpose()?;
    let (key_file, private_key_provider) = if spire.is_some() {
        anyhow::ensure!(
            tls.cert_file.trim().is_empty()
                && tls.key_file.trim().is_empty()
                && tls.private_key_provider.is_none()
                && tls.certs.is_empty()
                && tls.session_tickets.is_none(),
            "listener `{}` SPIRE identity cannot be combined with file certificate, external signer, SNI identities, or session tickets",
            listener.id
        );
        (PathBuf::new(), None)
    } else {
        build_tls_private_key(
            cfg_path,
            listener.id.as_str(),
            tls.key_file.as_str(),
            tls.private_key_provider.as_ref(),
            crypto_catalog,
        )?
    };
    Ok(TlsRuntimeCfg {
        listen: listener.listen.clone(),
        cert_file: if spire.is_some() {
            PathBuf::new()
        } else {
            resolve_relative(cfg_path, &tls.cert_file)
        },
        key_file,
        private_key_provider,
        spire,
        keypair_manifest_file: tls
            .keypair_manifest_file
            .as_deref()
            .map(|path| resolve_relative(cfg_path, path)),
        certs: tls
            .certs
            .iter()
            .map(|cert| {
                let (key_file, private_key_provider) = build_tls_private_key(
                    cfg_path,
                    listener.id.as_str(),
                    cert.key_file.as_str(),
                    cert.private_key_provider.as_ref(),
                    crypto_catalog,
                )?;
                Ok(SniCertRuntime {
                    server_names: cert
                        .server_names
                        .iter()
                        .map(|name| name.trim_end_matches('.').to_ascii_lowercase())
                        .collect(),
                    cert_file: resolve_relative(cfg_path, &cert.cert_file),
                    key_file,
                    private_key_provider,
                    ocsp_stapling: cert
                        .ocsp_stapling
                        .as_ref()
                        .map(|ocsp| {
                            build_ocsp_stapling_runtime(cfg_path, listener.id.as_str(), ocsp)
                        })
                        .transpose()?,
                })
            })
            .collect::<Result<Vec<_>>>()?,
        client_auth,
        ocsp_stapling: tls
            .ocsp_stapling
            .as_ref()
            .map(|ocsp| build_ocsp_stapling_runtime(cfg_path, listener.id.as_str(), ocsp))
            .transpose()?,
        session_tickets: tls
            .session_tickets
            .as_ref()
            .map(|tickets| build_session_ticket_runtime(cfg_path, listener.id.as_str(), tickets))
            .transpose()?,
        acme: None,
        in_memory: None,
    })
}

/// 业务作用：把本地私钥路径与外部 signer 引用收敛成互斥的单一 TLS 私钥来源。
///
/// 参数说明：
/// - `cfg_path`：是相对路径基准
/// - `owner`：标识 listener
/// - `key_file`：是候选来源
/// - `reference`：是候选来源
/// - `crypto_catalog`：提供本快照共享的远程 provider。
///
/// 返回：恰好声明一种来源时返回规范路径或外部签名计划；缺失、同时声明或引用无效时失败。
fn build_tls_private_key(
    cfg_path: &Path,
    owner: &str,
    key_file: &str,
    reference: Option<&model::ExternalPrivateKeyCfg>,
    crypto_catalog: &crate::security::external_crypto::ExternalCryptoCatalog,
) -> Result<(
    PathBuf,
    Option<crate::security::external_crypto::ExternalPrivateKeyPlan>,
)> {
    let has_local_key = !key_file.trim().is_empty();
    anyhow::ensure!(
        has_local_key != reference.is_some(),
        "listener `{owner}` TLS identity must configure exactly one of key_file or private_key_provider"
    );
    if let Some(reference) = reference {
        return Ok((
            PathBuf::new(),
            Some(crate::security::external_crypto::build_private_key_plan(
                reference,
                crypto_catalog,
            )?),
        ));
    }
    Ok((resolve_relative(cfg_path, key_file), None))
}

/// 业务作用：把 HTTP/stream 共用的客户端证书认证与 CRL 失败策略编译为单一运行契约。
///
/// 参数说明：
/// - `cfg_path`：是路径基准
/// - `owner`：是 listener 标识
/// - `auth`：是 mTLS 声明
/// - `spire_bundles`：表示客户端信任根是否来自当前 SPIRE 完整响应。
///
/// 返回：认证和吊销模式自洽时返回规范路径；未知模式、缺 CRL 或不安全组合拒绝候选。
fn build_client_auth_runtime(
    cfg_path: &Path,
    owner: &str,
    auth: &model::ClientAuthCfg,
    spire_bundles: bool,
) -> Result<ClientAuthRuntime> {
    let (require, allow_untrusted) = match auth.mode.trim().to_ascii_lowercase().as_str() {
        "require" => (true, false),
        "optional" => (false, false),
        "insecure_fallback" => (false, true),
        other => anyhow::bail!(
            "listener `{owner}` tls.client_auth.mode must be require|optional|insecure_fallback, got `{other}`"
        ),
    };
    if auth.crl_files.len() > 16 {
        anyhow::bail!("listener `{owner}` tls.client_auth.crl_files exceeds 16 entries");
    }
    let revocation = auth.revocation_mode.trim().to_ascii_lowercase();
    let allow_unknown_revocation_status = match revocation.as_str() {
        "off" if auth.crl_files.is_empty() => false,
        "off" => anyhow::bail!(
            "listener `{owner}` client CRL files require revocation_mode=hard_fail|soft_fail"
        ),
        "hard_fail" if !auth.crl_files.is_empty() => false,
        "soft_fail" if !auth.crl_files.is_empty() => true,
        "hard_fail" | "soft_fail" => anyhow::bail!(
            "listener `{owner}` client revocation mode requires at least one CRL file"
        ),
        _ => anyhow::bail!(
            "listener `{owner}` tls.client_auth.revocation_mode must be off|hard_fail|soft_fail"
        ),
    };
    if allow_untrusted
        && (revocation != "off"
            || auth.ocsp.is_some()
            || !auth.allowed_spiffe_ids.is_empty()
            || !auth.allowed_spiffe_trust_domains.is_empty())
    {
        // 不可信兼容模式没有稳定 issuer 链，CRL 覆盖关系无法成立；若允许组合就会给运维造成
        // 已执行吊销检查的假象，因此必须在发布前拒绝。
        anyhow::bail!(
            "listener `{owner}` insecure_fallback cannot combine with client revocation checks"
        );
    }
    if spire_bundles {
        anyhow::ensure!(
            auth.ca_file.trim().is_empty(),
            "listener `{owner}` SPIRE client trust cannot be combined with ca_file"
        );
        anyhow::ensure!(
            auth.crl_files.is_empty(),
            "listener `{owner}` SPIRE client trust cannot be combined with file CRLs"
        );
        anyhow::ensure!(
            !allow_untrusted,
            "listener `{owner}` SPIRE client trust cannot use insecure_fallback"
        );
        anyhow::ensure!(revocation == "off", "listener `{owner}` SPIRE client trust consumes Agent CRLs directly and requires revocation_mode=off");
        anyhow::ensure!(
            auth.ocsp.is_none(),
            "listener `{owner}` SPIRE client trust cannot combine with file-root client OCSP"
        );
        anyhow::ensure!(!auth.allowed_spiffe_ids.is_empty() || !auth.allowed_spiffe_trust_domains.is_empty(), "listener `{owner}` SPIRE client trust requires an explicit SPIFFE ID or trust-domain allowlist");
    } else {
        anyhow::ensure!(
            !auth.ca_file.trim().is_empty(),
            "listener `{owner}` tls.client_auth.ca_file must not be empty"
        );
    }
    let client_ocsp = auth
        .ocsp
        .as_ref()
        .map(|cfg| build_client_ocsp_runtime(owner, cfg))
        .transpose()?;
    anyhow::ensure!(
        auth.allowed_spiffe_ids.len() <= 1024,
        "listener `{owner}` client SPIFFE ID allowlist exceeds 1024 entries"
    );
    anyhow::ensure!(
        auth.allowed_spiffe_trust_domains.len() <= 128,
        "listener `{owner}` client SPIFFE trust-domain allowlist exceeds 128 entries"
    );
    let mut allowed_spiffe_ids = auth
        .allowed_spiffe_ids
        .iter()
        .map(|identity| normalize_spiffe_id(identity).map(|(identity, _)| identity))
        .collect::<Result<Vec<_>>>()?;
    allowed_spiffe_ids.sort();
    allowed_spiffe_ids.dedup();
    let mut allowed_spiffe_trust_domains = auth
        .allowed_spiffe_trust_domains
        .iter()
        .map(|domain| normalize_spiffe_trust_domain(domain))
        .collect::<Result<Vec<_>>>()?;
    allowed_spiffe_trust_domains.sort();
    allowed_spiffe_trust_domains.dedup();
    Ok(ClientAuthRuntime {
        require,
        allow_untrusted,
        ca_file: resolve_relative(cfg_path, &auth.ca_file),
        crl_files: auth
            .crl_files
            .iter()
            .map(|path| resolve_relative(cfg_path, path))
            .collect(),
        allow_unknown_revocation_status,
        enforce_crl_expiration: auth.enforce_crl_expiration,
        client_ocsp,
        allowed_spiffe_ids: allowed_spiffe_ids.into(),
        allowed_spiffe_trust_domains: allowed_spiffe_trust_domains.into(),
    })
}

/// 业务作用：规范化并验证 SPIFFE ID，拒绝 userinfo、port、query、fragment 和路径歧义。
///
/// 参数说明：
/// - `raw`：是控制面声明或证书 URI SAN。
///
/// 返回：合法时返回规范 SPIFFE ID 与 trust domain；不符合 SPIFFE URI 约束时失败。
pub(crate) fn normalize_spiffe_id(raw: &str) -> Result<(String, String)> {
    let parsed = reqwest::Url::parse(raw).context("parse SPIFFE ID")?;
    anyhow::ensure!(parsed.scheme() == "spiffe", "SPIFFE ID must use spiffe://");
    anyhow::ensure!(
        parsed.username().is_empty() && parsed.password().is_none(),
        "SPIFFE ID must not contain userinfo"
    );
    anyhow::ensure!(parsed.port().is_none(), "SPIFFE ID must not contain a port");
    anyhow::ensure!(
        parsed.query().is_none() && parsed.fragment().is_none(),
        "SPIFFE ID must not contain query or fragment"
    );
    let domain = parsed
        .host_str()
        .context("SPIFFE ID must contain a trust domain")?
        .to_ascii_lowercase();
    anyhow::ensure!(
        !domain.is_empty()
            && domain.len() <= 253
            && domain.split('.').all(|label| {
                !label.is_empty()
                    && label.len() <= 63
                    && !label.starts_with('-')
                    && !label.ends_with('-')
                    && label
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
            }),
        "SPIFFE trust domain is invalid"
    );
    let path = parsed.path();
    anyhow::ensure!(
        path.len() <= 2048
            && !path.contains('%')
            && !path.contains('\\')
            && !path.split('/').any(|segment| matches!(segment, "." | "..")),
        "SPIFFE workload path is ambiguous or exceeds 2048 bytes"
    );
    let normalized = if path == "/" || path.is_empty() {
        format!("spiffe://{domain}")
    } else {
        format!("spiffe://{domain}{path}")
    };
    Ok((normalized, domain))
}

/// 业务作用：验证并小写化 SPIFFE trust domain，供证书身份按边界精确授权。
///
/// 参数说明：
/// - `raw`：是不带 scheme 和 path 的 trust domain。
///
/// 返回：合法域名返回小写值；带 URI 其它部分或非法 label 时失败。
pub(crate) fn normalize_spiffe_trust_domain(raw: &str) -> Result<String> {
    anyhow::ensure!(
        !raw.contains('/') && !raw.contains(':') && !raw.contains('@'),
        "SPIFFE trust domain must be a bare domain"
    );
    normalize_spiffe_id(&format!("spiffe://{}", raw.trim().to_ascii_lowercase()))
        .map(|(_, domain)| domain)
}

/// 业务作用：编译客户端证书在线 OCSP 的失败模式、freshness、缓存和并发硬门。
///
/// 参数说明：
/// - `owner`：标识 listener
/// - `cfg`：是待校验的在线吊销策略。
///
/// 返回：全部预算有界时返回空缓存运行态；未知模式或无界预算拒绝候选。
fn build_client_ocsp_runtime(
    owner: &str,
    cfg: &model::ClientCertificateOcspCfg,
) -> Result<ClientCertificateOcspRuntime> {
    let mode = match cfg.mode.trim().to_ascii_lowercase().as_str() {
        "hard_fail" => ClientCertificateOcspMode::HardFail,
        "soft_fail" => ClientCertificateOcspMode::SoftFail,
        _ => anyhow::bail!(
            "listener `{owner}` client certificate OCSP mode must be hard_fail|soft_fail"
        ),
    };
    anyhow::ensure!(
        (100..=30_000).contains(&cfg.timeout_ms),
        "listener `{owner}` client certificate OCSP timeout must be within 100..=30000 ms"
    );
    anyhow::ensure!(
        cfg.max_stale_seconds <= 7 * 24 * 60 * 60,
        "listener `{owner}` client certificate OCSP max stale must not exceed 604800 seconds"
    );
    anyhow::ensure!(
        (60..=7 * 24 * 60 * 60).contains(&cfg.max_age_without_next_update_seconds),
        "listener `{owner}` client certificate OCSP max age must be within 60..=604800 seconds"
    );
    anyhow::ensure!(
        cfg.clock_skew_seconds <= 15 * 60,
        "listener `{owner}` client certificate OCSP clock skew must not exceed 900 seconds"
    );
    anyhow::ensure!(
        (1..=100_000).contains(&cfg.max_cache_entries),
        "listener `{owner}` client certificate OCSP cache must contain 1..=100000 entries"
    );
    anyhow::ensure!(
        (1..=64).contains(&cfg.max_concurrency),
        "listener `{owner}` client certificate OCSP concurrency must be within 1..=64"
    );
    Ok(ClientCertificateOcspRuntime {
        mode,
        timeout_ms: cfg.timeout_ms,
        max_stale_seconds: cfg.max_stale_seconds,
        max_age_without_next_update_seconds: cfg.max_age_without_next_update_seconds,
        clock_skew_seconds: cfg.clock_skew_seconds,
        max_cache_entries: cfg.max_cache_entries,
        max_concurrency: cfg.max_concurrency,
        allowed_responder_cidrs: Arc::new(
            net::parse_cidrs(&cfg.allowed_responder_cidrs)
                .context("parse client certificate OCSP responder CIDR allowlist")?,
        ),
        cache: Arc::new(dashmap::DashMap::new()),
        concurrency: Arc::new(tokio::sync::Semaphore::new(cfg.max_concurrency)),
    })
}

/// 业务作用：解析共享 session ticket key，冻结签发顺序并拒绝弱密钥或无界重叠代。
///
/// 参数说明：
/// - `cfg_path`：是 SecretSource 基准
/// - `owner`：是 listener 标识
/// - `cfg`：是 ticket 声明。
///
/// 返回：1..=4 个唯一 AES-256 key 与有界 lifetime 成功，否则拒绝候选且不回退随机本机 key。
fn build_session_ticket_runtime(
    cfg_path: &Path,
    owner: &str,
    cfg: &model::SessionTicketCfg,
) -> Result<SessionTicketRuntime> {
    if cfg.keys.is_empty() || cfg.keys.len() > 4 {
        anyhow::bail!("listener `{owner}` session ticket keys must contain 1..=4 entries");
    }
    if !(60..=7 * 24 * 60 * 60).contains(&cfg.lifetime_seconds) {
        anyhow::bail!("listener `{owner}` session ticket lifetime must be within 60..=604800");
    }
    let config_dir = cfg_path.parent().unwrap_or_else(|| Path::new("."));
    let mut keys = Vec::with_capacity(cfg.keys.len());
    let mut seen = HashSet::new();
    for source in &cfg.keys {
        let encoded =
            crate::security::secret::resolve_text(source, config_dir, "TLS session ticket key")?;
        let decoded = base64::engine::general_purpose::STANDARD
            .decode(encoded.as_bytes())
            .context("TLS session ticket key is not valid Base64")?;
        let key: [u8; 32] = decoded
            .try_into()
            .map_err(|_| anyhow::anyhow!("TLS session ticket key must decode to 32 bytes"))?;
        let digest: [u8; 32] = sha2::Sha256::digest(key).into();
        if !seen.insert(digest) {
            anyhow::bail!("listener `{owner}` repeats a TLS session ticket key");
        }
        keys.push(key);
    }
    Ok(SessionTicketRuntime {
        keys: keys.into(),
        lifetime_seconds: cfg.lifetime_seconds,
    })
}

/// 业务作用：把服务端 OCSP staple 声明编译为证书身份专属的文件与 freshness 契约。
///
/// 参数说明：
/// - `cfg_path`：是路径基准
/// - `owner`：标识 listener
/// - `cfg`：是待校验策略。
///
/// 返回：模式、时钟偏差和最大年龄均有界时返回运行配置，否则拒绝候选快照。
fn build_ocsp_stapling_runtime(
    cfg_path: &Path,
    owner: &str,
    cfg: &model::OcspStaplingCfg,
) -> Result<OcspStaplingRuntime> {
    let required = match cfg.mode.trim().to_ascii_lowercase().as_str() {
        "optional" => false,
        "required" => true,
        _ => anyhow::bail!("listener `{owner}` tls.ocsp_stapling.mode must be optional|required"),
    };
    anyhow::ensure!(
        (60..=7 * 24 * 60 * 60).contains(&cfg.max_age_without_next_update_seconds),
        "listener `{owner}` OCSP max age must be within 60..=604800 seconds"
    );
    anyhow::ensure!(
        cfg.clock_skew_seconds <= 15 * 60,
        "listener `{owner}` OCSP clock skew must not exceed 900 seconds"
    );
    if cfg.fetch_from_aia {
        anyhow::ensure!(
            (60..=24 * 60 * 60).contains(&cfg.refresh_interval_seconds),
            "listener `{owner}` OCSP refresh interval must be within 60..=86400 seconds"
        );
        anyhow::ensure!(
            (100..=30_000).contains(&cfg.request_timeout_ms),
            "listener `{owner}` OCSP request timeout must be within 100..=30000 ms"
        );
    }
    Ok(OcspStaplingRuntime {
        response_file: resolve_relative(cfg_path, &cfg.response_file),
        issuer_file: cfg
            .issuer_file
            .as_deref()
            .map(|path| resolve_relative(cfg_path, path)),
        required,
        max_age_without_next_update_seconds: cfg.max_age_without_next_update_seconds,
        clock_skew_seconds: cfg.clock_skew_seconds,
        fetch_from_aia: cfg.fetch_from_aia,
        refresh_interval_seconds: cfg.refresh_interval_seconds,
        request_timeout_ms: cfg.request_timeout_ms,
        allowed_responder_cidrs: Arc::new(
            net::parse_cidrs(&cfg.allowed_responder_cidrs)
                .context("parse OCSP responder CIDR allowlist")?,
        ),
    })
}

/// 业务作用：构建 route 级 stream 上游 TLS/mTLS profile。`lb://` 由 service 配置持有 profile，
/// 防止同一实例身份在 L7/L4 间使用两套证书策略却共享健康键。
///
/// 参数说明：
/// - `cfg_path`：主配置路径，用于解析相对材料文件。
/// - `listener`：所属流监听，提供拒绝配置时的定位信息。
/// - `route`：包含上游目标与 TLS 声明的流路由。
///
/// 返回：未配置 TLS 时返回空；完整策略有效时返回 profile；来源冲突或非法材料拒绝候选。
fn build_stream_upstream_tls(
    cfg_path: &Path,
    listener: &model::StreamListenerCfg,
    route: &model::StreamRouteCfg,
) -> Result<Option<UpstreamTlsProfile>> {
    let Some(tls) = &route.tls else {
        return Ok(None);
    };
    // LB 实例的身份与连接池归属由服务统一持有，路由不能覆盖它的信任或客户端材料。
    if route.upstream.trim().starts_with("lb://") {
        anyhow::bail!(
            "stream `{}` route `{}` lb:// upstream TLS must be configured on upstreams.services",
            listener.id,
            route.id
        );
    }
    upstream_tls::build_profile(cfg_path, tls)
        .with_context(|| format!("stream `{}` route `{}` upstream TLS", listener.id, route.id))
        .map(Some)
}

/// 业务作用：编译 stream 发往上游的 PROXY protocol 配置。
///
/// 参数说明：
/// - `cfg`: yml 中的 `proxy_protocol_to_upstream`。
fn build_stream_proxy_protocol_to_upstream(
    cfg: &model::StreamProxyProtocolUpstreamCfg,
) -> Result<StreamProxyProtocolUpstreamRuntime> {
    let version = if cfg.version.eq_ignore_ascii_case("v1") {
        ProxyProtocolWriteVersion::V1
    } else if cfg.version.eq_ignore_ascii_case("v2") {
        ProxyProtocolWriteVersion::V2
    } else {
        anyhow::bail!(
            "unsupported upstream PROXY protocol version `{}`",
            cfg.version
        );
    };
    Ok(StreamProxyProtocolUpstreamRuntime {
        enabled: cfg.enabled,
        version,
    })
}

/// 业务作用：规范化 stream 上游目标。
///
/// 参数说明：
/// - `raw`: `host:port`、`tcp://host:port` 或 `lb://service`。
fn normalize_stream_upstream(raw: &str) -> Result<String> {
    let raw = raw.trim();
    if let Some(service) = raw.strip_prefix("lb://") {
        validate_stream_lb_service(service)?;
        return Ok(format!("lb://{}", service.trim()));
    }
    let upstream = raw.strip_prefix("tcp://").unwrap_or(raw).trim();
    if upstream.is_empty() {
        return Ok(String::new());
    }
    let authority = upstream
        .parse::<http::uri::Authority>()
        .with_context(|| format!("invalid stream upstream `{raw}`"))?;
    anyhow::ensure!(
        authority.port_u16().is_some(),
        "stream upstream `{raw}` requires an explicit port"
    );
    Ok(authority.as_str().to_owned())
}

/// 业务作用：校验 stream `lb://service` 的服务名语法。
///
/// 参数说明：
/// - `service`: `lb://` 后面的逻辑服务名。
fn validate_stream_lb_service(service: &str) -> Result<()> {
    let service = service.trim();
    if service.is_empty()
        || service.bytes().any(|b| {
            b.is_ascii_control() || matches!(b, b'/' | b'?' | b'#' | b' ' | b'\t' | b'\r' | b'\n')
        })
    {
        anyhow::bail!("invalid stream lb service `{service}`");
    }
    Ok(())
}

/// 业务作用：规范化 SNI 匹配值。
///
/// 参数说明：
/// - `raw`: 配置中的 SNI host。
fn normalize_sni(raw: &str) -> Result<String> {
    let sni = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    if sni.is_empty()
        || sni.len() > 253
        || sni.contains('/')
        || sni.contains('\\')
        || sni.bytes().any(|b| b == 0 || b <= 0x20)
    {
        anyhow::bail!("invalid stream route sni `{raw}`");
    }
    Ok(sni)
}

/// 业务作用：把旧式单入口或多入口配置统一编译为数据面 listener 运行计划，并对 CONNECT
/// 自访问地址和 Sentinel 路由归属做全局校验。
///
/// 参数说明：
/// - `cfg_path`：提供相对路径基准
/// - `cfg`：是完整候选
/// - `sentinel`：是已编译共享依赖
/// - `variables`：是已编译共享依赖
/// - `usage_plans`：是已编译共享依赖
/// - `crypto_catalog`：提供各 listener 共用的外部密码 provider。
///
/// 返回：全部入口、路由及跨入口拓扑合法时返回运行计划；任一配置非法时拒绝候选快照。
fn build_proxies(
    cfg_path: &Path,
    cfg: &GatewayConfig,
    sentinel: &SentinelRouteFilters,
    variables: Arc<VariablePlan>,
    usage_plans: Arc<crate::routing::UsagePlanCatalog>,
    crypto_catalog: &crate::security::external_crypto::ExternalCryptoCatalog,
) -> Result<Vec<ProxyRuntime>> {
    let mut proxies = Vec::new();
    let mut sentinel_matched_routes = HashSet::new();
    let self_addrs = collect_forward_proxy_self_addrs(cfg)?;
    let mut context = ProxyBuildContext {
        cfg_path,
        sentinel,
        self_addrs: &self_addrs,
        sentinel_matched_routes: &mut sentinel_matched_routes,
        crypto_catalog,
    };
    if cfg.proxies.is_empty() {
        let server = cfg
            .server
            .as_ref()
            .context("missing `server` or `proxies[]`; configure one data-plane listener")?;
        proxies.push(build_legacy_proxy(
            &mut context,
            server,
            &cfg.routes,
            variables.clone(),
            usage_plans.clone(),
        )?);
    } else {
        for proxy in &cfg.proxies {
            proxies.push(build_proxy(
                &mut context,
                proxy,
                variables.clone(),
                usage_plans.clone(),
            )?);
        }
    }
    ensure_unique_proxy_topology(&proxies)?;
    sentinel.ensure_all_matched(&sentinel_matched_routes)?;
    Ok(proxies)
}

/// 构建所有 proxy 时共享的只读依赖与可变归属记录。
struct ProxyBuildContext<'a> {
    /// 主配置路径，用于解析相对依赖。
    cfg_path: &'a Path,
    /// 已编译的 Sentinel route filter 集合。
    sentinel: &'a SentinelRouteFilters,
    /// 所有本地数据面与管理面监听地址，供 CONNECT 自访问门禁使用。
    self_addrs: &'a [std::net::SocketAddr],
    /// 已被入口消费的 Sentinel route id，构建完成后用于发现悬空规则。
    sentinel_matched_routes: &'a mut HashSet<String>,
    /// 当前候选快照共享的外部密码 provider 目录。
    crypto_catalog: &'a crate::security::external_crypto::ExternalCryptoCatalog,
}

/// 业务作用：收集候选快照中的全部数据面、TLS 与管理面监听地址，作为 CONNECT 自访问门禁。
///
/// 参数说明：
/// - `cfg`：是已经完成基础字段校验的网关配置。
///
/// 返回：地址均可解析时返回去重后的监听集合；任一地址非法时拒绝候选快照。
fn collect_forward_proxy_self_addrs(cfg: &GatewayConfig) -> Result<Vec<std::net::SocketAddr>> {
    let mut raw = vec![cfg.admin.listen.as_str()];
    if cfg.proxies.is_empty() {
        if let Some(server) = cfg.server.as_ref() {
            raw.push(server.listen.as_str());
            if let Some(tls) = server.tls.as_ref() {
                raw.push(tls.listen.as_str());
            }
        }
    } else {
        for proxy in &cfg.proxies {
            raw.push(proxy.listen.as_str());
            if let Some(tls) = proxy.tls.as_ref() {
                raw.push(tls.listen.as_str());
            }
        }
    }
    let mut addrs = raw
        .into_iter()
        .map(|value| {
            value
                .parse::<std::net::SocketAddr>()
                .with_context(|| format!("invalid local listener `{value}`"))
        })
        .collect::<Result<Vec<_>>>()?;
    addrs.sort_unstable();
    addrs.dedup();
    Ok(addrs)
}

/// 业务作用：把兼容形态的 `server + routes` 映射为名为 `default` 的统一 proxy 运行计划。
///
/// 参数说明：
/// - `context`：保存路径基准、CONNECT 自访问地址与 Sentinel 归属记录
/// - `server`：是旧式入口
/// - `routes`：是旧式入口
/// - `variables`：是已编译共享依赖。
/// - `usage_plans`：是已编译共享依赖。
///
/// 返回：映射及全部门禁通过时返回运行计划；配置冲突或资源越界时返回错误。
fn build_legacy_proxy(
    context: &mut ProxyBuildContext<'_>,
    server: &ServerCfg,
    routes: &[model::RouteCfg],
    variables: Arc<VariablePlan>,
    usage_plans: Arc<crate::routing::UsagePlanCatalog>,
) -> Result<ProxyRuntime> {
    build_proxy_from_parts(
        context.cfg_path,
        context.crypto_catalog,
        "default",
        &server.listen,
        true,
        &server.tls,
        &server.http3,
        &[],
        &[],
        &server.trusted_proxies,
        &ProxyProtocolCfg::default(),
        &server.limits,
        &server.timeouts,
        routes,
        false, // 旧版 server 配置不支持 redirect_https/hsts(用 proxies[] 才有)
        308,
        0,
        context.sentinel,
        variables,
        usage_plans,
        context.self_addrs,
        &mut *context.sentinel_matched_routes,
    )
}

/// 业务作用：编译一个显式 proxy 入口，并把全局共享依赖和 CONNECT 自访问门禁注入其路由器。
///
/// 参数说明：
/// - `context`：保存路径基准、监听地址和 Sentinel 归属记录
/// - `proxy`：是单入口配置
/// - `variables`：是已编译共享依赖。
/// - `usage_plans`：是已编译共享依赖。
///
/// 返回：入口、TLS、HTTP/3、路由与资源预算全部合法时返回运行计划，否则拒绝候选。
fn build_proxy(
    context: &mut ProxyBuildContext<'_>,
    proxy: &ProxyCfg,
    variables: Arc<VariablePlan>,
    usage_plans: Arc<crate::routing::UsagePlanCatalog>,
) -> Result<ProxyRuntime> {
    build_proxy_from_parts(
        context.cfg_path,
        context.crypto_catalog,
        &proxy.id,
        &proxy.listen,
        proxy.plain_enabled,
        &proxy.tls,
        &proxy.http3,
        &proxy.server_names,
        &proxy.gateway_listeners,
        &proxy.trusted_proxies,
        &proxy.proxy_protocol,
        &proxy.limits,
        &proxy.timeouts,
        &proxy.routes,
        proxy.redirect_https,
        proxy.redirect_https_status,
        proxy.hsts_max_age,
        context.sentinel,
        variables,
        usage_plans,
        context.self_addrs,
        &mut *context.sentinel_matched_routes,
    )
}

/// 业务作用：校验并编译一个 TLS listener 的 ACME 配置。
///
/// 参数说明：
/// - `cfg_path`: 主配置路径，用于解析 account secret 相对路径。
/// - `proxy_id`: 错误上下文中的 proxy 标识。
/// - `cfg`: yml 反序列化得到的 ACME 配置。
///
/// 返回：只含规范化值和绝对路径的 worker 配置；危险/不完整配置直接拒绝整个候选快照上线。
fn build_acme_runtime(cfg_path: &Path, proxy_id: &str, cfg: &AcmeCfg) -> Result<AcmeRuntimeCfg> {
    let challenge = match cfg.challenge.trim().to_ascii_lowercase().as_str() {
        "http-01" | "http01" => AcmeChallenge::Http01,
        "dns-01" | "dns01" => AcmeChallenge::Dns01,
        other => anyhow::bail!(
            "proxy `{proxy_id}` tls.acme.challenge must be http-01|dns-01; got `{other}`"
        ),
    };
    if cfg.bootstrap_http01_only && challenge != AcmeChallenge::Http01 {
        anyhow::bail!(
            "proxy `{proxy_id}` bootstrap_http01_only is only valid with challenge=http-01; use bootstrap_without_seed for DNS-01"
        );
    }
    if cfg.domains.is_empty() {
        anyhow::bail!("proxy `{proxy_id}` tls.acme.domains must not be empty");
    }
    anyhow::ensure!(
        cfg.renew_before_days <= 3650,
        "proxy `{proxy_id}` tls.acme.renew_before_days must be 0..=3650"
    );
    anyhow::ensure!(
        cfg.domains.len() <= 100,
        "proxy `{proxy_id}` tls.acme.domains supports at most 100 names"
    );
    anyhow::ensure!(
        cfg.contacts.len() <= 32,
        "proxy `{proxy_id}` tls.acme.contacts supports at most 32 entries"
    );
    let mut seen = HashSet::with_capacity(cfg.domains.len());
    let mut domains = Vec::with_capacity(cfg.domains.len());
    for raw in &cfg.domains {
        let domain = raw.trim().trim_end_matches('.').to_ascii_lowercase();
        if domain.starts_with("*.") && challenge == AcmeChallenge::Http01 {
            anyhow::bail!(
                "proxy `{proxy_id}` HTTP-01 cannot issue wildcard domain `{domain}`; use a DNS-01 provider"
            );
        }
        if domain.contains('*') && !domain.starts_with("*.") {
            anyhow::bail!("proxy `{proxy_id}` invalid ACME wildcard domain `{domain}`");
        }
        let validation_domain = domain.strip_prefix("*.").unwrap_or(domain.as_str());
        tokio_rustls::rustls::pki_types::ServerName::try_from(validation_domain.to_owned())
            .with_context(|| format!("proxy `{proxy_id}` invalid ACME domain `{domain}`"))?;
        if seen.insert(domain.clone()) {
            domains.push(domain);
        }
    }
    let directory = cfg
        .directory_url
        .parse::<http::Uri>()
        .with_context(|| format!("proxy `{proxy_id}` invalid ACME directory_url"))?;
    if !matches!(directory.scheme_str(), Some("http" | "https")) || directory.authority().is_none()
    {
        anyhow::bail!("proxy `{proxy_id}` ACME directory_url requires http(s) authority");
    }
    let directory_ca_file = cfg
        .directory_ca_file
        .as_deref()
        .map(str::trim)
        .filter(|path| !path.is_empty())
        .map(|path| resolve_relative(cfg_path, path));
    if let Some(path) = &directory_ca_file {
        crate::io::bounded_io::read_file(path, 4 * 1024 * 1024, "ACME directory CA")?;
    }
    if cfg.check_interval_ms == 0
        || cfg.retry_backoff_ms == 0
        || cfg.order_timeout_ms == 0
        || cfg.activation_poll_ms == 0
    {
        anyhow::bail!(
            "proxy `{proxy_id}` ACME check_interval_ms/retry_backoff_ms/order_timeout_ms/activation_poll_ms must be positive"
        );
    }
    for (field, value) in [
        ("check_interval_ms", cfg.check_interval_ms),
        ("retry_backoff_ms", cfg.retry_backoff_ms),
        ("order_timeout_ms", cfg.order_timeout_ms),
        ("activation_poll_ms", cfg.activation_poll_ms),
    ] {
        validate_optional_duration(
            &format!("proxy `{proxy_id}` tls.acme.{field}"),
            value,
            MAX_RUNTIME_DURATION_MS,
        )?;
    }
    let dns01 = match challenge {
        AcmeChallenge::Http01 => {
            if cfg.dns01.is_some() {
                anyhow::bail!(
                    "proxy `{proxy_id}` tls.acme.dns01 is only valid with challenge=dns-01"
                );
            }
            None
        }
        AcmeChallenge::Dns01 => {
            let dns = cfg.dns01.as_ref().ok_or_else(|| {
                anyhow::anyhow!(
                    "proxy `{proxy_id}` challenge=dns-01 requires tls.acme.dns01 provider"
                )
            })?;
            anyhow::ensure!(
                dns.timeout_ms > 0,
                "proxy `{proxy_id}` ACME dns01.timeout_ms must be positive"
            );
            validate_optional_duration(
                &format!("proxy `{proxy_id}` tls.acme.dns01.propagation_delay_ms"),
                dns.propagation_delay_ms,
                MAX_RUNTIME_DURATION_MS,
            )?;
            anyhow::ensure!(
                dns.timeout_ms <= 60 * 60 * 1_000,
                "proxy `{proxy_id}` ACME dns01.timeout_ms must be within 1..=3600000"
            );
            anyhow::ensure!(
                (1..=5).contains(&dns.retry_attempts),
                "proxy `{proxy_id}` ACME dns01.retry_attempts must be within 1..=5"
            );
            anyhow::ensure!(
                dns.retry_backoff_ms <= 30_000,
                "proxy `{proxy_id}` ACME dns01.retry_backoff_ms must be within 0..=30000"
            );
            anyhow::ensure!(
                (1_024..=4 * 1024 * 1024).contains(&dns.max_response_bytes),
                "proxy `{proxy_id}` ACME dns01.max_response_bytes must be within 1024..=4194304"
            );
            anyhow::ensure!(
                (1..=86_400).contains(&dns.ttl_seconds),
                "proxy `{proxy_id}` ACME dns01.ttl_seconds must be within 1..=86400"
            );
            let config_dir = cfg_path.parent().unwrap_or_else(|| Path::new("."));
            let provider = match dns.provider.trim().to_ascii_lowercase().as_str() {
                "command" => {
                    anyhow::ensure!(
                        !dns.command.trim().is_empty(),
                        "proxy `{proxy_id}` ACME dns01.command must not be empty"
                    );
                    anyhow::ensure!(
                        dns.args.len() <= 64,
                        "proxy `{proxy_id}` ACME dns01.args supports at most 64 entries"
                    );
                    AcmeDns01ProviderRuntime::Command {
                        command: resolve_relative(cfg_path, dns.command.trim()),
                        args: dns.args.clone().into(),
                    }
                }
                "cloudflare" => {
                    validate_acme_https_endpoint(
                        proxy_id,
                        "cloudflare_api_base",
                        &dns.cloudflare_api_base,
                    )?;
                    validate_acme_provider_component(
                        proxy_id,
                        "cloudflare_zone_id",
                        &dns.cloudflare_zone_id,
                    )?;
                    let api_token = crate::security::secret::resolve_text(
                        &dns.cloudflare_api_token,
                        config_dir,
                        "ACME Cloudflare API token",
                    )?;
                    anyhow::ensure!(
                        !api_token.is_empty(),
                        "proxy `{proxy_id}` ACME Cloudflare API token must not be empty"
                    );
                    AcmeDns01ProviderRuntime::Cloudflare {
                        api_base: dns.cloudflare_api_base.trim_end_matches('/').to_owned(),
                        zone_id: dns.cloudflare_zone_id.trim().to_owned(),
                        api_token,
                    }
                }
                "rfc2136" => {
                    let server = dns.rfc2136_server.parse::<std::net::SocketAddr>().with_context(
                        || format!("proxy `{proxy_id}` invalid ACME RFC2136 server"),
                    )?;
                    let zone = normalize_acme_dns_name(proxy_id, "rfc2136_zone", &dns.rfc2136_zone)?;
                    let tsig_key_name = normalize_acme_dns_name(
                        proxy_id,
                        "rfc2136_tsig_key_name",
                        &dns.rfc2136_tsig_key_name,
                    )?;
                    let encoded = crate::security::secret::resolve_text(
                        &dns.rfc2136_tsig_secret,
                        config_dir,
                        "ACME RFC2136 TSIG secret",
                    )?;
                    let tsig_secret = base64::engine::general_purpose::STANDARD
                        .decode(encoded.trim())
                        .context("decode ACME RFC2136 TSIG secret as Base64")?;
                    anyhow::ensure!(
                        (16..=512).contains(&tsig_secret.len()),
                        "proxy `{proxy_id}` ACME RFC2136 TSIG secret must decode to 16..=512 bytes"
                    );
                    AcmeDns01ProviderRuntime::Rfc2136 {
                        server,
                        zone,
                        tsig_key_name,
                        tsig_secret: tsig_secret.into(),
                    }
                }
                "vault" => {
                    validate_acme_https_endpoint(
                        proxy_id,
                        "vault_endpoint",
                        &dns.vault_endpoint,
                    )?;
                    validate_acme_vault_path(proxy_id, "vault_present_path", &dns.vault_present_path)?;
                    validate_acme_vault_path(proxy_id, "vault_cleanup_path", &dns.vault_cleanup_path)?;
                    let token = crate::security::secret::resolve_text(
                        &dns.vault_token,
                        config_dir,
                        "ACME Vault token",
                    )?;
                    anyhow::ensure!(
                        !token.is_empty(),
                        "proxy `{proxy_id}` ACME Vault token must not be empty"
                    );
                    anyhow::ensure!(
                        dns.vault_namespace.len() <= 256
                            && !dns.vault_namespace.bytes().any(|byte| byte.is_ascii_control()),
                        "proxy `{proxy_id}` ACME Vault namespace is invalid"
                    );
                    AcmeDns01ProviderRuntime::Vault {
                        endpoint: dns.vault_endpoint.trim_end_matches('/').to_owned(),
                        token,
                        namespace: (!dns.vault_namespace.trim().is_empty())
                            .then(|| dns.vault_namespace.trim().to_owned()),
                        present_path: dns.vault_present_path.trim_start_matches('/').to_owned(),
                        cleanup_path: dns.vault_cleanup_path.trim_start_matches('/').to_owned(),
                    }
                }
                other => anyhow::bail!(
                    "proxy `{proxy_id}` ACME dns01.provider must be command|cloudflare|rfc2136|vault; got `{other}`"
                ),
            };
            Some(AcmeDns01RuntimeCfg {
                provider,
                propagation_delay_ms: dns.propagation_delay_ms,
                timeout_ms: dns.timeout_ms,
                retry_attempts: dns.retry_attempts,
                retry_backoff_ms: dns.retry_backoff_ms,
                max_response_bytes: dns.max_response_bytes,
                ttl_seconds: dns.ttl_seconds,
            })
        }
    };
    let lock_backend = cfg.lock_backend.trim().to_ascii_lowercase();
    if lock_backend != "local" && lock_backend != "redis" {
        anyhow::bail!("proxy `{proxy_id}` ACME lock_backend must be local|redis");
    }
    let storage_mode = cfg.storage_mode.trim().to_ascii_lowercase();
    if storage_mode != "local-file" && storage_mode != "shared-file" {
        anyhow::bail!("proxy `{proxy_id}` ACME storage_mode must be local-file|shared-file");
    }
    if lock_backend == "redis" && storage_mode != "shared-file" {
        anyhow::bail!(
            "proxy `{proxy_id}` distributed ACME requires storage_mode=shared-file so every node observes the issued keypair"
        );
    }
    if cfg.lock_key.trim().is_empty() {
        anyhow::bail!("proxy `{proxy_id}` ACME lock_key must not be empty");
    }
    anyhow::ensure!(
        (2..=64).contains(&cfg.keypair_retention_generations),
        "proxy `{proxy_id}` ACME keypair_retention_generations must be within 2..=64"
    );
    Ok(AcmeRuntimeCfg {
        bootstrap_without_seed: cfg.bootstrap_without_seed || cfg.bootstrap_http01_only,
        directory_url: cfg.directory_url.trim().to_owned(),
        directory_ca_file,
        domains: domains.into(),
        contacts: cfg
            .contacts
            .iter()
            .map(|contact| contact.trim().to_owned())
            .filter(|contact| !contact.is_empty())
            .collect::<Vec<_>>()
            .into(),
        challenge,
        dns01,
        account_credentials_file: resolve_relative(cfg_path, &cfg.account_credentials_file),
        renew_before_days: cfg.renew_before_days,
        check_interval_ms: cfg.check_interval_ms,
        retry_backoff_ms: cfg.retry_backoff_ms,
        order_timeout_ms: cfg.order_timeout_ms,
        activation_poll_ms: cfg.activation_poll_ms,
        lock_backend,
        lock_key: cfg.lock_key.trim().to_owned(),
        storage_mode,
        keypair_retention_generations: cfg.keypair_retention_generations,
    })
}

/// 业务作用：校验内建 ACME HTTP provider 的固定 authority，阻止凭据被明文传输或经 URL 注入外带。
///
/// 参数说明：
/// - `proxy_id`：定位配置
/// - `field`：定位配置
/// - `raw`：是待固定的 endpoint。
///
/// 返回：仅无 userinfo/query/fragment 的 HTTPS 绝对 URL 成功，其它输入拒绝候选快照。
fn validate_acme_https_endpoint(proxy_id: &str, field: &str, raw: &str) -> Result<()> {
    let url = reqwest::Url::parse(raw.trim())
        .with_context(|| format!("proxy `{proxy_id}` invalid ACME {field}"))?;
    anyhow::ensure!(
        url.scheme() == "https"
            && url.host_str().is_some()
            && url.username().is_empty()
            && url.password().is_none()
            && url.query().is_none()
            && url.fragment().is_none(),
        "proxy `{proxy_id}` ACME {field} must be an HTTPS URL without credentials, query or fragment"
    );
    Ok(())
}

/// 业务作用：限制会进入 Cloudflare URL path 的租户标识，避免路径重解释与无界日志字段。
///
/// 参数说明：
/// - `proxy_id`：定位配置
/// - `field`：定位配置
/// - `raw`：是单个 path component。
///
/// 返回：1..=128 个安全 ASCII 字符时成功，否则拒绝配置。
fn validate_acme_provider_component(proxy_id: &str, field: &str, raw: &str) -> Result<()> {
    let value = raw.trim();
    anyhow::ensure!(
        !value.is_empty()
            && value.len() <= 128
            && value
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_')),
        "proxy `{proxy_id}` ACME {field} is invalid"
    );
    Ok(())
}

/// 业务作用：规范化 RFC2136 zone/key name，使 UPDATE 和 TSIG MAC 使用唯一 wire 表示。
///
/// 参数说明：
/// - `proxy_id`：定位配置
/// - `field`：定位配置
/// - `raw`：是 DNS name。
///
/// 返回：合法有界 DNS name 的小写无尾点形式；空 label、过长 label 或非法字符失败。
fn normalize_acme_dns_name(proxy_id: &str, field: &str, raw: &str) -> Result<String> {
    let value = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    anyhow::ensure!(
        !value.is_empty()
            && value.len() <= 253
            && value.split('.').all(|label| {
                !label.is_empty()
                    && label.len() <= 63
                    && label
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
            }),
        "proxy `{proxy_id}` ACME {field} is not a valid DNS name"
    );
    Ok(value)
}

/// 业务作用：限制 Vault action path 只能停留在已配置 HTTPS authority 内。
///
/// 参数说明：
/// - `proxy_id`：定位配置
/// - `field`：定位配置
/// - `raw`：是相对 API path。
///
/// 返回：非空、无 traversal/query/fragment 的有界相对路径成功，否则拒绝。
fn validate_acme_vault_path(proxy_id: &str, field: &str, raw: &str) -> Result<()> {
    let value = raw.trim().trim_start_matches('/');
    anyhow::ensure!(
        !value.is_empty()
            && value.len() <= 1024
            && !value.contains('?')
            && !value.contains('#')
            && value
                .split('/')
                .all(|segment| !segment.is_empty() && segment != "." && segment != ".."),
        "proxy `{proxy_id}` ACME {field} must be a bounded relative path without traversal"
    );
    Ok(())
}

/// 业务作用：编译 Gateway API HTTPS 逻辑 listener 选择表，保证 SNI 与 Host 比较使用
/// 唯一、规范化且确定的权威边界。
///
/// 参数说明：
/// - `proxy_id`：标识错误归属
/// - `listeners`：是控制面生成的 listener 身份与 hostname。
///
/// 返回：配置唯一且 hostname 合法时返回运行期表；重复身份、重复 hostname 或非法通配时拒绝配置。
fn build_gateway_listener_runtime(
    proxy_id: &str,
    listeners: &[model::GatewayListenerCfg],
) -> Result<Vec<GatewayListenerRuntime>> {
    anyhow::ensure!(
        listeners.len() <= 128,
        "proxy `{proxy_id}` exceeds 128 Gateway listeners"
    );
    let mut ids = HashSet::new();
    let mut hostnames = HashSet::new();
    let mut output = Vec::with_capacity(listeners.len());
    for listener in listeners {
        let id = listener.id.trim();
        anyhow::ensure!(
            !id.is_empty() && id.len() <= 253,
            "proxy `{proxy_id}` Gateway listener id is invalid"
        );
        anyhow::ensure!(
            ids.insert(id.to_owned()),
            "proxy `{proxy_id}` has duplicate Gateway listener id `{id}`"
        );
        let hostname = listener
            .hostname
            .as_deref()
            .map(normalize_sni)
            .transpose()?;
        if let Some(hostname) = hostname.as_deref() {
            anyhow::ensure!(
                !hostname.contains('*')
                    || hostname.starts_with("*.") && !hostname[2..].contains('*'),
                "proxy `{proxy_id}` Gateway listener hostname `{hostname}` has invalid wildcard"
            );
        }
        anyhow::ensure!(
            hostnames.insert(hostname.clone()),
            "proxy `{proxy_id}` has duplicate Gateway listener hostname"
        );
        output.push(GatewayListenerRuntime {
            id: Arc::from(id),
            hostname: hostname.map(Arc::from),
        });
    }
    Ok(output)
}

#[allow(clippy::too_many_arguments)]
/// 业务作用：在单一事务中完成一个 proxy 的监听、TLS、HTTP/3、路由与响应安全策略编译，
/// 防止某一子计划通过后被单独发布。
///
/// 参数说明：
/// - `cfg_path`：相对路径解析基准。
/// - `crypto_catalog`：TLS 外部私钥使用的共享签名 provider 目录。
/// - `id`：入口唯一标识。
/// - `listen`：监听地址。
/// - `plain_enabled`：是否开放明文 HTTP 入口。
/// - `tls`：TLS 入口策略。
/// - `http3`：HTTP/3 入口策略。
/// - `server_names`：入口允许的服务域名。
/// - `gateway_listeners`：Gateway API listener 约束。
/// - `trusted_proxies`：允许提供转发身份的可信代理网段。
/// - `proxy_protocol`：PROXY protocol 接入策略。
/// - `limits`：入口资源上限。
/// - `timeouts`：入口超时策略。
/// - `routes`：候选业务路由集合。
/// - `redirect_https`：是否将明文请求重定向至 HTTPS。
/// - `redirect_https_status`：HTTPS 重定向状态码。
/// - `hsts_max_age`：HSTS 有效期秒数。
/// - `sentinel`：Sentinel 限流与并发规则。
/// - `variables`：构建期编译的变量计划。
/// - `usage_plans`：consumer 用量套餐目录。
/// - `self_addrs`：CONNECT 禁止回连的本机监听集合。
/// - `sentinel_matched_routes`：已被 Sentinel 规则引用的 route 集合。
///
/// 返回：全部配置通过安全与资源门禁时返回不可变运行计划；任何失败均返回错误且不产生半成品。
fn build_proxy_from_parts(
    cfg_path: &Path,
    crypto_catalog: &crate::security::external_crypto::ExternalCryptoCatalog,
    id: &str,
    listen: &str,
    plain_enabled: bool,
    tls: &Option<model::TlsCfg>,
    http3: &Http3Cfg,
    server_names: &[String],
    gateway_listeners: &[model::GatewayListenerCfg],
    trusted_proxies: &[String],
    proxy_protocol: &ProxyProtocolCfg,
    limits: &ServerLimitsCfg,
    timeouts: &TimeoutCfg,
    routes: &[model::RouteCfg],
    redirect_https: bool,
    redirect_https_status: u16,
    hsts_max_age: u64,
    sentinel: &SentinelRouteFilters,
    variables: Arc<VariablePlan>,
    usage_plans: Arc<crate::routing::UsagePlanCatalog>,
    self_addrs: &[std::net::SocketAddr],
    sentinel_matched_routes: &mut HashSet<String>,
) -> Result<ProxyRuntime> {
    if id.trim().is_empty() {
        anyhow::bail!("proxy id must not be empty");
    }
    validate_server_limits(id, limits)?;
    validate_timeout_cfg(id, timeouts)?;
    listen
        .parse::<std::net::SocketAddr>()
        .with_context(|| format!("invalid proxy `{id}` listen `{listen}`"))?;
    anyhow::ensure!(
        plain_enabled || tls.is_some(),
        "proxy `{id}` plain_enabled=false requires a tls listener"
    );
    let tls = match tls.as_ref() {
        None => None,
        Some(tls) => {
            // 客户端认证模式在构建期收敛，避免未知值把严格校验静默降级。
            let client_auth = tls
                .client_auth
                .as_ref()
                .map(|auth| build_client_auth_runtime(cfg_path, id, auth, tls.spire.is_some()))
                .transpose()?;
            anyhow::ensure!(
                tls.private_key_provider.is_none()
                    || tls.keypair_manifest_file.is_none() && tls.acme.is_none(),
                "proxy `{id}` external private key cannot be combined with keypair manifest or ACME"
            );
            let spire = tls
                .spire
                .as_ref()
                .map(crate::tls::spire::build_source)
                .transpose()?;
            let (key_file, private_key_provider) = if spire.is_some() {
                anyhow::ensure!(tls.cert_file.trim().is_empty() && tls.key_file.trim().is_empty() && tls.private_key_provider.is_none() && tls.certs.is_empty() && tls.keypair_manifest_file.is_none() && tls.acme.is_none() && tls.ocsp_stapling.is_none() && tls.session_tickets.is_none(), "proxy `{id}` SPIRE identity cannot be combined with file certificate, external signer, SNI, manifest, ACME, OCSP staple, or session tickets");
                (PathBuf::new(), None)
            } else {
                build_tls_private_key(
                    cfg_path,
                    id,
                    tls.key_file.as_str(),
                    tls.private_key_provider.as_ref(),
                    crypto_catalog,
                )?
            };
            Some(TlsRuntimeCfg {
                listen: tls.listen.clone(),
                cert_file: if spire.is_some() {
                    PathBuf::new()
                } else {
                    resolve_relative(cfg_path, &tls.cert_file)
                },
                key_file,
                private_key_provider,
                spire,
                keypair_manifest_file: tls
                    .keypair_manifest_file
                    .as_deref()
                    .map(|path| resolve_relative(cfg_path, path)),
                certs: tls
                    .certs
                    .iter()
                    .map(|c| {
                        let (key_file, private_key_provider) = build_tls_private_key(
                            cfg_path,
                            id,
                            c.key_file.as_str(),
                            c.private_key_provider.as_ref(),
                            crypto_catalog,
                        )?;
                        Ok(SniCertRuntime {
                            // server_name 在发布前统一规范化，防止大小写或尾点制造重复身份分支。
                            server_names: c
                                .server_names
                                .iter()
                                .map(|n| n.trim_end_matches('.').to_ascii_lowercase())
                                .collect(),
                            cert_file: resolve_relative(cfg_path, &c.cert_file),
                            key_file,
                            private_key_provider,
                            ocsp_stapling: c
                                .ocsp_stapling
                                .as_ref()
                                .map(|ocsp| build_ocsp_stapling_runtime(cfg_path, id, ocsp))
                                .transpose()?,
                        })
                    })
                    .collect::<Result<Vec<_>>>()?,
                client_auth,
                ocsp_stapling: tls
                    .ocsp_stapling
                    .as_ref()
                    .map(|ocsp| build_ocsp_stapling_runtime(cfg_path, id, ocsp))
                    .transpose()?,
                session_tickets: tls
                    .session_tickets
                    .as_ref()
                    .map(|tickets| build_session_ticket_runtime(cfg_path, id, tickets))
                    .transpose()?,
                acme: tls
                    .acme
                    .as_ref()
                    .map(|acme| build_acme_runtime(cfg_path, id, acme))
                    .transpose()?,
                in_memory: None,
            })
        }
    };
    if let Some(tls) = &tls {
        tls.listen
            .parse::<std::net::SocketAddr>()
            .with_context(|| format!("invalid proxy `{id}` tls.listen `{}`", tls.listen))?;
    }
    let http3 = build_http3_runtime(id, http3, tls.as_ref(), proxy_protocol, limits)?;
    // HTTP→HTTPS 跳转:派生跳转目标端口 = 本 proxy 的 TLS 监听端口;无 tls 却配 redirect_https → 坏配置拒上线。
    let redirect_https = if redirect_https {
        let tls = tls.as_ref().ok_or_else(|| {
            anyhow::anyhow!(
                "proxy `{id}` redirect_https=true requires a tls listener to redirect to"
            )
        })?;
        let to_port = tls
            .listen
            .parse::<std::net::SocketAddr>()
            .with_context(|| format!("proxy `{id}` tls.listen for redirect_https"))?
            .port();
        let status = match redirect_https_status {
            301 | 308 => redirect_https_status,
            other => {
                anyhow::bail!("proxy `{id}` redirect_https_status must be 301 or 308, got {other}")
            }
        };
        Some(RedirectHttps {
            to_port,
            status,
        })
    } else {
        None
    };
    // HSTS 头预编译:max-age 是数字,拼出的 header 值恒合法。
    let hsts_header = if hsts_max_age > 0 {
        Some(
            http::HeaderValue::from_str(&format!("max-age={hsts_max_age}"))
                .expect("hsts max-age header value is always valid"),
        )
    } else {
        None
    };
    let routes = routes_with_sentinel(routes, sentinel, sentinel_matched_routes)?;
    let gateway_listeners = build_gateway_listener_runtime(id, gateway_listeners)?;
    let config_dir = cfg_path.parent().unwrap_or_else(|| Path::new("."));
    let router = Router::build_with_usage_plans_and_self_addrs(
        &routes,
        variables,
        config_dir,
        usage_plans,
        self_addrs,
        Some(&sentinel.by_route),
    )
    .with_context(|| format!("proxy `{id}` routes"))?;
    if http3.webtransport {
        let (route_bidi, route_uni) = router.webtransport_stream_budget();
        let required_bidi = route_bidi
            .checked_add(1)
            .context("WebTransport bidi stream budget overflow")?;
        let required_uni = route_uni
            .checked_add(3)
            .context("WebTransport uni stream budget overflow")?;
        // WebTransport 业务流与 session CONNECT、H3 control/QPACK 共用 QUIC
        // `MAX_STREAMS`。若 listener 小于 route 声明，运行期会在达到 route 限额前
        // 永久阻塞，因此必须在发布候选前拒绝这种虚假容量。
        anyhow::ensure!(
            required_bidi <= u64::from(http3.max_bidi_streams_per_connection),
            "proxy `{id}` WebTransport route requires {required_bidi} bidi streams including the session request, exceeding http3.max_bidi_streams_per_connection={} ",
            http3.max_bidi_streams_per_connection
        );
        anyhow::ensure!(
            required_uni <= u64::from(http3.max_uni_streams_per_connection),
            "proxy `{id}` WebTransport route requires {required_uni} uni streams including H3 control/QPACK, exceeding http3.max_uni_streams_per_connection={} ",
            http3.max_uni_streams_per_connection
        );
    }
    anyhow::ensure!(
        router.uses_early_data() == http3.zero_rtt,
        if router.uses_early_data() {
            format!("proxy `{id}` has an early_data route but HTTP/3 0-RTT is not enabled")
        } else {
            format!(
                "proxy `{id}` enables HTTP/3 0-RTT but no route explicitly authorizes early_data"
            )
        }
    );
    Ok(ProxyRuntime {
        ingress_protection: Arc::default(),
        #[cfg(feature = "xds-client-extensions")]
        xds_extension_bound: false,
        id: id.to_string(),
        listen: listen.to_string(),
        plain_enabled,
        tls,
        http3,
        server_names: Arc::new(server_names.to_vec()),
        gateway_listeners: Arc::new(gateway_listeners),
        proxy_protocol: build_proxy_protocol(proxy_protocol)
            .with_context(|| format!("proxy `{id}` proxy_protocol"))?,
        // 可信前置代理网段构建期解析成 Cidr,非法即拒配置。
        trusted_proxies: Arc::new(
            net::parse_cidrs(trusted_proxies)
                .with_context(|| format!("proxy `{id}` trusted_proxies"))?,
        ),
        limits: limits.clone(),
        timeouts: timeouts.clone(),
        redirect_https,
        hsts_header,
        router: Arc::new(router),
    })
}

/// 校验并编译 HTTP/3/QUIC listener 计划。
///
/// 业务作用：在绑定 UDP socket 前拒绝缺 TLS、缺编译 feature、0-RTT、PROXY protocol 语义
/// 分叉和无界预算，确保坏候选不会进入 listener two-phase prepare。
///
/// 参数说明：
/// - `proxy_id`：用于错误定位
/// - `cfg`：是声明配置
/// - `tls`：是已规范化 TLS 身份
/// - `proxy_protocol`：是 TCP 前置代理策略
/// - `limits`：是同 proxy 的全局请求资源上限。
///
/// 返回：关闭时返回零值计划；启用且所有安全门通过时返回可直接构造 QUIC transport 的计划，
/// 任一门失败则拒绝整个候选快照并保留 last-known-good。
fn build_http3_runtime(
    proxy_id: &str,
    cfg: &Http3Cfg,
    tls: Option<&TlsRuntimeCfg>,
    proxy_protocol: &ProxyProtocolCfg,
    limits: &ServerLimitsCfg,
) -> Result<Http3RuntimeCfg> {
    // 能力声明必须先于 `enabled` 短路判定完成校验。若放在短路之后，
    // 「http3 未开启却声明了 webtransport」会被静默忽略,运维以为能力已生效,
    // 静默降级会让运维以为扩展协议已经开放，实际客户端只能落到普通 HTTP/3 路径。
    let declared = cfg
        .capabilities
        .iter()
        .map(|raw| crate::protocols::masque::Capability::parse(raw))
        .collect::<Result<Vec<_>>>()
        .with_context(|| format!("proxy `{proxy_id}` http3.capabilities"))?;
    if !declared.is_empty() {
        anyhow::ensure!(
            cfg.enabled,
            "proxy `{proxy_id}` 声明了 QUIC 扩展能力但 http3.enabled=false;不允许静默忽略"
        );
        for capability in &declared {
            // 这些能力只在 HTTP/3 传输上成立,在 TCP 形态没有等价物。
            crate::protocols::masque::check_support(
                *capability,
                crate::protocols::masque::Transport::Http3,
            )
            .with_context(|| format!("proxy `{proxy_id}` http3.capabilities"))?;
        }
        if declared.contains(&crate::protocols::masque::Capability::EarlyData) {
            // 0-RTT 的重放防护在多节点下依赖共享缓存;缺失时必须失败闭合,
            // 否则每个节点都把同一份 early data 判为「首次」,防护实际为零。
            anyhow::ensure!(
                !cfg.multi_node || cfg.early_data_shared_replay_cache,
                "proxy `{proxy_id}` multi-node HTTP/3 early_data requires a shared anti-replay cache"
            );
        }
    }

    let connect_udp = declared.contains(&crate::protocols::masque::Capability::ConnectUdp);
    let datagram = declared.contains(&crate::protocols::masque::Capability::Datagram);
    let webtransport = declared.contains(&crate::protocols::masque::Capability::WebTransport);
    let early_data = declared.contains(&crate::protocols::masque::Capability::EarlyData);
    let distinct_capabilities = usize::from(connect_udp)
        + usize::from(datagram)
        + usize::from(webtransport)
        + usize::from(early_data);
    anyhow::ensure!(
        distinct_capabilities == declared.len(),
        "proxy `{proxy_id}` http3.capabilities contains duplicate declarations"
    );
    anyhow::ensure!(
        !connect_udp || datagram,
        "proxy `{proxy_id}` connect_udp requires the datagram capability"
    );
    anyhow::ensure!(
        !webtransport || datagram,
        "proxy `{proxy_id}` webtransport requires the datagram capability"
    );
    anyhow::ensure!(
        datagram || (!connect_udp && !webtransport),
        "proxy `{proxy_id}` QUIC session capabilities require datagram"
    );
    anyhow::ensure!(
        !datagram || connect_udp || webtransport,
        "proxy `{proxy_id}` standalone datagram has no configured session consumer"
    );

    if !cfg.enabled {
        return Ok(Http3RuntimeCfg::default());
    }

    #[cfg(not(feature = "http3"))]
    {
        // 默认制品不编译 transport；显式消费只在 feature 形态才使用的参数，保持默认构建
        // `-D warnings` 干净，同时仍在任何 TLS/UDP 副作用前拒绝配置。
        let _ = (tls, proxy_protocol, limits);
        anyhow::bail!(
            "proxy `{proxy_id}` http3.enabled=true requires a binary compiled with feature `http3`"
        );
    }

    #[cfg(feature = "http3")]
    {
        anyhow::ensure!(
            tls.is_some(),
            "proxy `{proxy_id}` http3.enabled=true requires tls; QUIC only permits TLS 1.3"
        );
        // 现有 PROXY protocol parser 是 TCP stream 语义。让 QUIC 悄悄绕过会使同一 proxy 的
        // ACL/rate/audit 得到不同客户端身份，因此在 datagram PROXY v2 profile 落地前拒绝组合。
        anyhow::ensure!(
            !proxy_protocol.enabled,
            "proxy `{proxy_id}` HTTP/3 does not yet support PROXY protocol on QUIC datagrams"
        );
        anyhow::ensure!(
            cfg.zero_rtt == early_data,
            "proxy `{proxy_id}` http3.zero_rtt and the early_data capability must be enabled or disabled together"
        );
        if early_data {
            let tls = tls.expect("HTTP/3 TLS presence checked above");
            // rustls 只对有状态、单次消费的 TLS 1.3 session 接受 early data；
            // 自定义无状态 ticketer 会被库明确禁用 0-RTT。与其让配置看似开启却永远
            // 回落 1-RTT，不如在发布前拒绝矛盾组合。
            anyhow::ensure!(
                tls.session_tickets.is_none(),
                "proxy `{proxy_id}` HTTP/3 early_data requires rustls stateful single-use sessions and cannot combine with tls.session_tickets stateless keys"
            );
            anyhow::ensure!(
                tls.client_auth.is_none(),
                "proxy `{proxy_id}` HTTP/3 early_data cannot combine with TLS client authentication"
            );
        }
        anyhow::ensure!(
            (1..=31_536_000).contains(&cfg.alt_svc_max_age_seconds),
            "proxy `{proxy_id}` http3.alt_svc_max_age_seconds must be within 1..=31536000"
        );
        validate_optional_duration(
            &format!("proxy `{proxy_id}` http3.max_idle_timeout_ms"),
            cfg.max_idle_timeout_ms,
            MAX_RUNTIME_DURATION_MS,
        )?;
        anyhow::ensure!(
            cfg.max_idle_timeout_ms > 0,
            "proxy `{proxy_id}` http3.max_idle_timeout_ms must be within 1..={MAX_RUNTIME_DURATION_MS}"
        );
        anyhow::ensure!(
            (1..=10_000_000).contains(&cfg.max_connections),
            "proxy `{proxy_id}` http3.max_connections must be within 1..=10000000"
        );
        anyhow::ensure!(
            (1..=10_000_000).contains(&cfg.max_connections_per_ip),
            "proxy `{proxy_id}` http3.max_connections_per_ip must be within 1..=10000000"
        );
        anyhow::ensure!(
            (1..=1_000_000).contains(&cfg.max_pending_handshakes),
            "proxy `{proxy_id}` http3.max_pending_handshakes must be within 1..=1000000"
        );
        anyhow::ensure!(
            (1200..=1024 * 1024).contains(&cfg.max_pending_handshake_bytes),
            "proxy `{proxy_id}` http3.max_pending_handshake_bytes must be within 1200..=1048576"
        );
        anyhow::ensure!(
            (cfg.max_pending_handshakes as u128)
                .saturating_mul(u128::from(cfg.max_pending_handshake_bytes))
                <= 512 * 1024 * 1024,
            "proxy `{proxy_id}` HTTP/3 pending handshake memory budget must not exceed 536870912 bytes"
        );
        anyhow::ensure!(
            (1..=1_000_000).contains(&cfg.max_bidi_streams_per_connection),
            "proxy `{proxy_id}` http3.max_bidi_streams_per_connection must be within 1..=1000000"
        );
        anyhow::ensure!(
            (3..=1_000_000).contains(&cfg.max_uni_streams_per_connection),
            "proxy `{proxy_id}` http3.max_uni_streams_per_connection must be within 3..=1000000"
        );
        anyhow::ensure!(
            (8 * 1024..=16 * 1024 * 1024).contains(&cfg.max_request_header_bytes),
            "proxy `{proxy_id}` http3.max_request_header_bytes must be within 8192..=16777216"
        );
        anyhow::ensure!(
            cfg.max_request_header_bytes <= limits.max_header_bytes,
            "proxy `{proxy_id}` http3.max_request_header_bytes cannot exceed limits.max_header_bytes"
        );
        anyhow::ensure!(
            (4 * 1024..=1024 * 1024 * 1024).contains(&cfg.max_stream_buffer_bytes),
            "proxy `{proxy_id}` http3.max_stream_buffer_bytes must be within 4096..=1073741824"
        );
        if connect_udp {
            anyhow::ensure!(
                (1..=4096).contains(&cfg.max_connect_udp_sessions),
                "proxy `{proxy_id}` http3.max_connect_udp_sessions must be within 1..=4096"
            );
            anyhow::ensure!(
                cfg.max_connect_udp_sessions <= cfg.max_bidi_streams_per_connection as usize,
                "proxy `{proxy_id}` http3.max_connect_udp_sessions cannot exceed max_bidi_streams_per_connection"
            );
        }
        anyhow::ensure!(
            (1..=4096).contains(&cfg.max_datagram_queue),
            "proxy `{proxy_id}` http3.max_datagram_queue must be within 1..=4096"
        );
        anyhow::ensure!(
            (1..=crate::protocols::masque::MAX_DATAGRAM_PAYLOAD).contains(&cfg.max_datagram_bytes),
            "proxy `{proxy_id}` http3.max_datagram_bytes must be within 1..={} ",
            crate::protocols::masque::MAX_DATAGRAM_PAYLOAD
        );
        anyhow::ensure!(
            cfg.max_datagram_queue.saturating_mul(cfg.max_datagram_bytes) <= 16 * 1024 * 1024,
            "proxy `{proxy_id}` HTTP/3 per-session DATAGRAM queue budget must not exceed 16777216 bytes"
        );
        anyhow::ensure!(
            (1..=60).contains(&cfg.retry_token_lifetime_seconds),
            "proxy `{proxy_id}` http3.retry_token_lifetime_seconds must be within 1..=60"
        );
        anyhow::ensure!(
            (60..=86_400).contains(&cfg.retry_token_rotation_seconds),
            "proxy `{proxy_id}` http3.retry_token_rotation_seconds must be within 60..=86400"
        );
        anyhow::ensure!(
            cfg.retry_token_rotation_seconds
                >= cfg.retry_token_lifetime_seconds.saturating_mul(2),
            "proxy `{proxy_id}` http3.retry_token_rotation_seconds must be at least twice retry_token_lifetime_seconds"
        );
        anyhow::ensure!(
            (60..=86_400).contains(&cfg.early_data_session_rotation_seconds),
            "proxy `{proxy_id}` http3.early_data_session_rotation_seconds must be within 60..=86400"
        );
        let alt_svc_header = if cfg.advertise_alt_svc {
            let tls_listen: std::net::SocketAddr = tls
                .expect("HTTP/3 TLS presence checked above")
                .listen
                .parse()
                .with_context(|| {
                    format!("proxy `{proxy_id}` HTTP/3 cannot derive Alt-Svc from tls.listen")
                })?;
            Some(
                http::HeaderValue::from_str(&format!(
                    "h3=\":{}\"; ma={}",
                    tls_listen.port(),
                    cfg.alt_svc_max_age_seconds
                ))
                .with_context(|| format!("proxy `{proxy_id}` HTTP/3 Alt-Svc header"))?,
            )
        } else {
            None
        };
        Ok(Http3RuntimeCfg {
            enabled: true,
            advertise_alt_svc: cfg.advertise_alt_svc,
            alt_svc_header,
            max_idle_timeout_ms: cfg.max_idle_timeout_ms,
            max_connections: cfg.max_connections,
            max_connections_per_ip: cfg.max_connections_per_ip,
            max_pending_handshakes: cfg.max_pending_handshakes,
            max_pending_handshake_bytes: cfg.max_pending_handshake_bytes,
            max_bidi_streams_per_connection: cfg.max_bidi_streams_per_connection,
            max_uni_streams_per_connection: cfg.max_uni_streams_per_connection,
            max_request_header_bytes: cfg.max_request_header_bytes,
            max_stream_buffer_bytes: cfg.max_stream_buffer_bytes,
            connect_udp,
            datagram,
            webtransport,
            max_connect_udp_sessions: cfg.max_connect_udp_sessions,
            max_datagram_queue: cfg.max_datagram_queue,
            max_datagram_bytes: cfg.max_datagram_bytes,
            retry: cfg.retry,
            retry_token_lifetime_seconds: cfg.retry_token_lifetime_seconds,
            retry_token_rotation_seconds: cfg.retry_token_rotation_seconds,
            zero_rtt: cfg.zero_rtt,
            early_data_session_rotation_seconds: cfg.early_data_session_rotation_seconds,
            early_data_shared_replay_cache: cfg.early_data_shared_replay_cache,
            multi_node: cfg.multi_node,
        })
    }
}

/// 业务作用：在快照构建期拒绝超出运行时可表达范围的超时配置。
fn validate_timeout_cfg(proxy_id: &str, timeouts: &TimeoutCfg) -> Result<()> {
    for (field, value) in [
        (
            "upstream_ttfb_timeout_ms",
            timeouts.upstream_ttfb_timeout_ms,
        ),
        ("header_read_timeout_ms", timeouts.header_read_timeout_ms),
        ("connection_timeout_ms", timeouts.connection_timeout_ms),
        ("stream_idle_timeout_ms", timeouts.stream_idle_timeout_ms),
        (
            "downstream_write_timeout_ms",
            timeouts.downstream_write_timeout_ms,
        ),
        (
            "websocket_idle_timeout_ms",
            timeouts.websocket_idle_timeout_ms,
        ),
        (
            "websocket_max_lifetime_ms",
            timeouts.websocket_max_lifetime_ms,
        ),
        ("drain_timeout_ms", timeouts.drain_timeout_ms),
    ] {
        validate_optional_duration(
            &format!("proxy `{proxy_id}` timeouts.{field}"),
            value,
            MAX_RUNTIME_DURATION_MS,
        )?;
    }
    Ok(())
}

/// 业务作用：校验入口资源的硬上限，避免零值、溢出或不可执行预算进入数据面。
fn validate_server_limits(proxy_id: &str, limits: &ServerLimitsCfg) -> Result<()> {
    anyhow::ensure!(
        limits.max_connections <= 10_000_000,
        "proxy `{proxy_id}` limits.max_connections must be 0..=10000000"
    );
    anyhow::ensure!(
        (1..=32_768).contains(&limits.max_headers),
        "proxy `{proxy_id}` limits.max_headers must be within 1..=32768"
    );
    anyhow::ensure!(
        (8 * 1024..=16 * 1024 * 1024).contains(&limits.max_header_bytes),
        "proxy `{proxy_id}` limits.max_header_bytes must be within 8192..=16777216"
    );
    anyhow::ensure!(
        limits.max_body_bytes == 0 || limits.max_body_bytes <= 1024 * 1024 * 1024 * 1024,
        "proxy `{proxy_id}` limits.max_body_bytes must be 0 or <=1099511627776"
    );
    anyhow::ensure!(
        (1..=1_000_000).contains(&limits.max_concurrent_streams),
        "proxy `{proxy_id}` limits.max_concurrent_streams must be within 1..=1000000"
    );
    const H2_MAX_FLOW_CONTROL_WINDOW: u32 = 0x7fff_ffff;
    anyhow::ensure!(
        (1..=H2_MAX_FLOW_CONTROL_WINDOW).contains(&limits.h2_initial_stream_window_bytes),
        "proxy `{proxy_id}` limits.h2_initial_stream_window_bytes must be within 1..=2147483647"
    );
    anyhow::ensure!(
        (1..=H2_MAX_FLOW_CONTROL_WINDOW).contains(&limits.h2_initial_connection_window_bytes),
        "proxy `{proxy_id}` limits.h2_initial_connection_window_bytes must be within 1..=2147483647"
    );
    anyhow::ensure!(
        limits.max_path_bytes <= 1024 * 1024,
        "proxy `{proxy_id}` limits.max_path_bytes must be 0..=1048576"
    );
    anyhow::ensure!(
        limits.max_path_segments <= 65_536,
        "proxy `{proxy_id}` limits.max_path_segments must be 0..=65536"
    );
    anyhow::ensure!(
        limits.upstream_pending_limit <= 1_000_000,
        "proxy `{proxy_id}` limits.upstream_pending_limit must be 0..=1000000"
    );
    anyhow::ensure!(
        limits.pool_max_per_upstream <= 65_536,
        "proxy `{proxy_id}` limits.pool_max_per_upstream must be 0..=65536"
    );
    anyhow::ensure!(
        (1..=64).contains(&limits.h2_connection_shards_per_upstream),
        "proxy `{proxy_id}` limits.h2_connection_shards_per_upstream must be within 1..=64"
    );
    anyhow::ensure!(
        limits.pool_max_connections_per_upstream <= 65_536,
        "proxy `{proxy_id}` limits.pool_max_connections_per_upstream must be 0..=65536"
    );
    validate_optional_duration(
        &format!("proxy `{proxy_id}` limits.pool_idle_timeout_ms"),
        limits.pool_idle_timeout_ms,
        MAX_RUNTIME_DURATION_MS,
    )?;
    validate_optional_duration(
        &format!("proxy `{proxy_id}` limits.old_pool_retain_ms"),
        limits.old_pool_retain_ms,
        MAX_RUNTIME_DURATION_MS,
    )?;
    Ok(())
}

/// 业务作用：验证可关闭的时限声明，保持零值与有效持续时间的明确区别。
fn validate_optional_duration(field: &str, value: u64, max: u64) -> Result<()> {
    anyhow::ensure!(value <= max, "{field} must be 0..={max}");
    Ok(())
}

/// 业务作用：把精确 Sentinel 规则编译进候选路由，并拒绝不能产生上游样本的分支熔断规则。
///
/// 参数说明：
/// - `routes`：入口候选声明。
/// - `sentinel`：已经编译的精确规则及请求匹配索引。
/// - `sentinel_matched_routes`：累计可验证的精确路由绑定。
///
/// 返回：可供统一构建的路由；发现父层无法执行的熔断动作时拒绝候选。
fn routes_with_sentinel(
    routes: &[model::RouteCfg],
    sentinel: &SentinelRouteFilters,
    sentinel_matched_routes: &mut HashSet<String>,
) -> Result<Vec<model::RouteCfg>> {
    routes
        .iter()
        .map(|route| {
            // 父层没有业务上游响应，不能让条件熔断规则通过构建却永远不计样本。
            anyhow::ensure!(
                !route.layer.as_ref().is_some_and(|layer| layer.branch)
                    || !sentinel.requests.has_route_circuit(&route.id),
                "sentinel circuit breaker requires a terminal route: `{}`",
                route.id
            );
            let mut route = route.clone();
            if let Some(extra) = sentinel.by_route.get(&route.id) {
                // 层级校验必须看到完整过滤器顺序，才能拒绝父子间重复的保护策略。
                route
                    .filters
                    .extend(extra.iter().map(|filter| filter.spec.clone()));
                sentinel_matched_routes.insert(route.id.clone());
            }
            Ok(route)
        })
        .collect()
}

/// 业务作用：冻结 PROXY protocol 接入版本与可信来源，不能由未受信连接自报客户端身份。
fn build_proxy_protocol(cfg: &ProxyProtocolCfg) -> Result<ProxyProtocolRuntimeCfg> {
    let allow_v1 =
        cfg.versions.is_empty() || cfg.versions.iter().any(|v| v.eq_ignore_ascii_case("v1"));
    let allow_v2 =
        cfg.versions.is_empty() || cfg.versions.iter().any(|v| v.eq_ignore_ascii_case("v2"));
    for v in &cfg.versions {
        if !v.eq_ignore_ascii_case("v1") && !v.eq_ignore_ascii_case("v2") {
            anyhow::bail!("unsupported PROXY protocol version `{v}`");
        }
    }
    if cfg.enabled && !allow_v1 && !allow_v2 {
        anyhow::bail!("no accepted PROXY protocol versions");
    }
    if cfg.enabled && cfg.accept_from.is_empty() {
        anyhow::bail!("enabled listener must configure proxy_protocol.accept_from");
    }
    if cfg.enabled && !(1..=60_000).contains(&cfg.timeout_ms) {
        anyhow::bail!("enabled proxy_protocol.timeout_ms must be within 1..=60000");
    }
    Ok(ProxyProtocolRuntimeCfg {
        enabled: cfg.enabled,
        allow_v1,
        allow_v2,
        // 构建期把 accept_from 解析成 Cidr，使接入检查只读取已验证的地址范围。
        accept_from: Arc::new(net::parse_cidrs(&cfg.accept_from).context("accept_from")?),
        timeout_ms: cfg.timeout_ms,
    })
}

/// 业务作用：拒绝重复或冲突的监听拓扑，避免两个逻辑入口竞争同一接入权威。
fn ensure_unique_proxy_topology(proxies: &[ProxyRuntime]) -> Result<()> {
    let mut ids = std::collections::HashSet::with_capacity(proxies.len());
    let mut listens = std::collections::HashSet::with_capacity(proxies.len() * 2);
    for proxy in proxies {
        if !ids.insert(proxy.id.as_str()) {
            anyhow::bail!("duplicate proxy id `{}`", proxy.id);
        }
        if proxy.plain_enabled && !listens.insert(proxy.listen.as_str()) {
            anyhow::bail!("duplicate proxy listen `{}`", proxy.listen);
        }
        if let Some(tls) = &proxy.tls {
            if !listens.insert(tls.listen.as_str()) {
                anyhow::bail!("duplicate proxy tls.listen `{}`", tls.listen);
            }
        }
    }
    Ok(())
}

/// 业务作用：保持独立规则文档的兼容门，不因主配置支持新字段而放行未知保护规则格式。
///
/// 参数说明：
/// - `raw`：规则文档显式声明的 schema 版本。
/// - `file`：用于低敏拒绝说明的规则文档类型。
///
/// 返回：省略或零值按 schema 1 处理；显式未知版本拒绝，调用方保留活动规则。
fn resolve_schema_version(raw: Option<u32>, file: &str) -> Result<u32> {
    resolve_schema_version_with_limit(raw, file, DEFAULT_SCHEMA_VERSION)
}

/// 业务作用：按调用领域独立声明的兼容上限校验配置，不把主配置能力扩散到其它文档。
///
/// 参数说明：
/// - `raw`：文档显式声明的 schema 版本。
/// - `file`：用于低敏拒绝说明的文档类型。
/// - `supported`：该文档构建器实际支持的最高 schema。
///
/// 返回：合法版本原样返回，缺失或零值告警并按 schema 1 处理；过新版本拒绝完整候选。
fn resolve_schema_version_with_limit(raw: Option<u32>, file: &str, supported: u32) -> Result<u32> {
    match raw {
        None => {
            tracing::warn!(
                file,
                "config has no `schema_version`; assuming {DEFAULT_SCHEMA_VERSION}(建议显式声明,便于长期迁移)"
            );
            Ok(DEFAULT_SCHEMA_VERSION)
        }
        Some(0) => {
            tracing::warn!(
                file,
                "`schema_version: 0` invalid; assuming {DEFAULT_SCHEMA_VERSION}"
            );
            Ok(DEFAULT_SCHEMA_VERSION)
        }
        Some(v) if v > supported => anyhow::bail!(
            "{file}: schema_version {v} is newer than supported {supported}; upgrade gateway"
        ),
        Some(v) => Ok(v),
    }
}

/// 业务作用：加载主配置并完成 profile、环境变量、占位符和 snippet 展开，供控制面读取强类型候选。
///
/// 参数说明：
/// - `cfg_path`：是本轮主配置路径，也是全部相对依赖的权威根。
///
/// 返回：所有来源和 snippet 合法时返回强类型配置；读取超限、解析或展开失败时返回错误。
pub(crate) fn load_gateway_config(cfg_path: &Path) -> Result<GatewayConfig> {
    load_gateway_config_tracked(cfg_path).map(LoadedYml::into_value)
}

/// 业务作用：在加载 Naway 主配置的同时保留 naml 解析出的真实本地来源，供指纹和 watcher 同源复用。
///
/// 参数说明：
/// - `cfg_path`：是本轮主配置路径，也是全部相对依赖的权威根。
///
/// 返回：强类型配置和本轮实际来源同时成功时返回；失败时不暴露部分配置或部分来源。
fn load_gateway_config_tracked(cfg_path: &Path) -> Result<LoadedYml<GatewayConfig>> {
    load_gateway_documents(cfg_path, cfg_path, &[])
}

/// 业务作用：统一在线配置和隔离候选的 YAML 装配，保持部署根、profile 与有效环境相同。
///
/// 参数说明：
/// - `cfg_path`：真实部署入口与相对依赖根。
/// - `physical`：本轮主文档原文的位置。
/// - `replacements`：已登记模块的隔离输入。
///
/// 返回：完整强类型配置和本地来源。模块读取、表达式或业务配置不合法时拒绝候选。
fn load_gateway_documents(
    cfg_path: &Path,
    physical: &Path,
    replacements: &[modules::Replacement<'_>],
) -> Result<LoadedYml<GatewayConfig>> {
    // gateway.yml 内既允许普通配置占位符(`${GW_UPSTREAM:http://...}`),也允许 filter DSL 运行期变量
    // (`${remote_addr}` / `${request_id}`)。因此使用 naml 的宽松解析:能解析的配置占位符照常解析,
    // 未命中的运行期变量保留给 gateway 的变量系统解释。
    let loader = candidate::loader(cfg_path, Some(physical)).preserve_unresolved_placeholders(true);
    let entry: LoadedYml<serde_json::Value> = loader
        .load_tracked()
        .with_context(|| format!("load gateway config {}", physical.display()))?;
    let mut loaded = if let Some((overlay, sources)) =
        modules::load(cfg_path, physical, &entry.value, replacements)?
    {
        let mut combined: LoadedYml<serde_json::Value> =
            loader.load_tracked_with_overlays(&[overlay])?;
        let named_parameter_documents =
            named_nacos::attach_parameter_documents(cfg_path, &entry.value, &mut combined.value)?;
        crate::extensions::platform::validate_tree(&combined.value)?;
        let mut loaded = LoadedYml {
            value: serde_json::from_value::<GatewayConfig>(combined.value)
                .context("decode gateway modules")?,
            sources: combined.sources,
        };
        anyhow::ensure!(
            !loaded.value.config_source.nacos.enabled,
            "a local named configuration cannot enable legacy Nacos configuration"
        );
        loaded.value.module_sources = Some(sources);
        loaded.value.named_parameter_documents = named_parameter_documents;
        loaded
    } else {
        anyhow::ensure!(replacements.is_empty(), "named configuration entry changed");
        crate::extensions::platform::validate_tree(&entry.value)?;
        LoadedYml {
            value: serde_json::from_value(entry.value).context("decode gateway config")?,
            sources: entry.sources,
        }
    };
    expand_config_snippets(&mut loaded.value, cfg_path, physical)?;
    centers::apply(&mut loaded.value)?;
    Ok(loaded)
}

struct SnippetDefinition {
    config: ReusableSnippetCfg,
    source: PathBuf,
}

/// 业务作用：加载并展开主配置的可复用 filter snippet，使后续 Router 只接收普通确定性 DSL。
///
/// 参数说明：
/// - `cfg`：已完成 profile 和环境变量合并的候选配置。
/// - `base_path`：声明的主配置路径，仅给文件名时以工作目录为导入根。
/// - `source_path`：用于根定义溯源的实际配置来源。
///
/// 返回：全部 import、依赖与 route 引用合法时原地替换 filters；循环、重复展开、越界路径或资源超限返回错误。
fn expand_config_snippets(
    cfg: &mut GatewayConfig,
    base_path: &Path,
    source_path: &Path,
) -> Result<()> {
    // 单独文件名的父路径是空串，无法直接规范化。只在此时使用当前目录，
    // 仍须解析真实目录并约束全部导入，显式目录解析失败时不得换根重试。
    let root = base_path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
        .canonicalize()
        .with_context(|| format!("resolve snippet root for {}", base_path.display()))?;
    let root_scope = std::mem::take(&mut cfg.snippets);
    let mut definitions = HashMap::new();
    let mut imported = HashSet::new();
    collect_snippet_scope(
        root_scope,
        &root,
        &root,
        source_path,
        0,
        &mut imported,
        &mut definitions,
    )?;
    let mut snippet_files = imported.into_iter().collect::<Vec<_>>();
    snippet_files.sort();
    cfg.snippet_files = snippet_files;
    for route in &mut cfg.routes {
        route.resolved_snippets = route
            .filters
            .iter()
            .filter_map(|filter| parse_snippet_reference(filter).transpose())
            .map(|name| name.map(str::to_owned))
            .collect::<Result<_>>()?;
        route.filters = expand_route_filters(&route.id, &route.filters, &definitions)?;
    }
    for proxy in &mut cfg.proxies {
        for route in &mut proxy.routes {
            route.resolved_snippets = route
                .filters
                .iter()
                .filter_map(|filter| parse_snippet_reference(filter).transpose())
                .map(|name| name.map(str::to_owned))
                .collect::<Result<_>>()?;
            route.filters = expand_route_filters(&route.id, &route.filters, &definitions)?;
        }
    }
    // 展开只消除数据面的解释工作，声明与引用仍须留给后续权限图和派生路由验证。
    cfg.snippets.definitions = definitions
        .into_iter()
        .map(|(name, definition)| (name, definition.config))
        .collect();
    Ok(())
}

/// 业务作用：递归读取一个 snippet scope，并把定义连同源文件登记到单一候选 registry。
///
/// 参数说明：
/// - `scope`：当前文件的定义与 import 声明。
/// - `current_dir`：当前文件所在目录。
/// - `root`：不可越过的主配置目录。
/// - `source`：用于来源追踪的当前配置文件。
/// - `depth`：当前 import 递归深度。
/// - `imported`：已经导入的文件集合，用于阻止重复和循环。
/// - `definitions`：候选内累计的 snippet 定义目录。
///
/// 返回：定义成功登记；重复文件/名称、循环、非法路径或容量超限返回错误。
#[allow(clippy::too_many_arguments)]
fn collect_snippet_scope(
    scope: SnippetsCfg,
    current_dir: &Path,
    root: &Path,
    source: &Path,
    depth: usize,
    imported: &mut HashSet<PathBuf>,
    definitions: &mut HashMap<String, SnippetDefinition>,
) -> Result<()> {
    if depth > MAX_SNIPPET_DEPTH {
        bail!(
            "snippet import depth exceeds {MAX_SNIPPET_DEPTH} at {}",
            source.display()
        );
    }
    for (name, config) in scope.definitions {
        validate_snippet_name(&name)?;
        if config.filters.len() > MAX_SNIPPET_FILTERS_PER_DEFINITION
            || config.uses.len() > MAX_SNIPPET_FILTERS_PER_DEFINITION
        {
            bail!(
                "snippet `{name}` in {} exceeds item limit",
                source.display()
            );
        }
        if config.filters.iter().any(|filter| filter.len() > 64 * 1024) {
            bail!(
                "snippet `{name}` in {} contains an oversized filter",
                source.display()
            );
        }
        if definitions.len() >= MAX_SNIPPET_DEFINITIONS {
            bail!("snippet definitions exceed {MAX_SNIPPET_DEFINITIONS}");
        }
        if let Some(previous) = definitions.insert(
            name.clone(),
            SnippetDefinition {
                config,
                source: source.to_path_buf(),
            },
        ) {
            bail!(
                "duplicate snippet `{name}` in {} and {}",
                previous.source.display(),
                source.display()
            );
        }
    }
    for import in scope.imports {
        let relative = Path::new(&import);
        if import.is_empty()
            || relative.is_absolute()
            || relative.components().any(|component| {
                matches!(
                    component,
                    std::path::Component::ParentDir
                        | std::path::Component::RootDir
                        | std::path::Component::Prefix(_)
                )
            })
        {
            bail!("snippet import `{import}` must be a relative path without parent traversal");
        }
        let path = current_dir.join(relative).canonicalize().with_context(|| {
            format!(
                "resolve snippet import `{import}` from {}",
                source.display()
            )
        })?;
        if !path.starts_with(root) {
            bail!(
                "snippet import {} escapes configuration root",
                path.display()
            );
        }
        if !imported.insert(path.clone()) {
            bail!("snippet import {} is duplicated or cyclic", path.display());
        }
        if imported.len() > MAX_SNIPPET_IMPORTS {
            bail!("snippet imports exceed {MAX_SNIPPET_IMPORTS}");
        }
        let bytes =
            crate::io::bounded_io::read_file(&path, MAX_SNIPPET_FILE_BYTES, "snippet import")?;
        let imported_scope: SnippetsCfg = document::decode(&bytes, MAX_SNIPPET_FILE_BYTES)
            .with_context(|| format!("parse snippet import {}", path.display()))?;
        let directory = path.parent().unwrap_or(root);
        collect_snippet_scope(
            imported_scope,
            directory,
            root,
            &path,
            depth + 1,
            imported,
            definitions,
        )?;
    }
    Ok(())
}

/// 业务作用：校验 snippet 名可安全进入 route DSL 引用和低敏错误上下文。
///
/// 参数说明：
/// - `name`：是定义或引用名。
///
/// 返回：1..=128 字节的 ASCII 标识成功，其它返回错误。
fn validate_snippet_name(name: &str) -> Result<()> {
    if name.is_empty()
        || name.len() > 128
        || !name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
    {
        bail!("invalid snippet name `{name}`");
    }
    Ok(())
}

/// 业务作用：把一条 route 的 snippet 引用按声明顺序展开为普通 filters，并阻止同一片段重复生效。
///
/// 参数说明：
/// - `route_id`：用于错误定位
/// - `filters`：是 route 原声明
/// - `definitions`：是带来源 registry。
///
/// 返回：有界、无引用的 filter 列表；未知、循环、菱形重复或展开超限返回错误。
fn expand_route_filters(
    route_id: &str,
    filters: &[String],
    definitions: &HashMap<String, SnippetDefinition>,
) -> Result<Vec<String>> {
    let mut output = Vec::new();
    let mut active = Vec::new();
    let mut expanded = HashSet::new();
    for filter in filters {
        if let Some(name) = parse_snippet_reference(filter)? {
            expand_named_snippet(
                route_id,
                name,
                definitions,
                &mut active,
                &mut expanded,
                &mut output,
            )?;
        } else {
            output.push(filter.clone());
        }
        enforce_expanded_snippet_budget(route_id, &output)?;
    }
    Ok(output)
}

/// 业务作用：递归展开单个命名片段，使用 active/expanded 两套集合区分循环与重复应用。
///
/// 参数说明：
/// - `route_id`：正在展开的 route 标识。
/// - `name`：当前引用的 snippet 名称。
/// - `definitions`：已读取且校验过来源的定义目录。
/// - `active`：当前递归栈，用于阻止循环引用。
/// - `expanded`：已经展开的条目数，用于限制候选规模。
/// - `output`：本 route 事务内的过滤器输出。
///
/// 返回：成功把依赖和 filters 追加到 output；失败不发布候选快照。
fn expand_named_snippet(
    route_id: &str,
    name: &str,
    definitions: &HashMap<String, SnippetDefinition>,
    active: &mut Vec<String>,
    expanded: &mut HashSet<String>,
    output: &mut Vec<String>,
) -> Result<()> {
    validate_snippet_name(name)?;
    if active.iter().any(|current| current == name) {
        bail!(
            "route `{route_id}` snippet cycle: {} -> {name}",
            active.join(" -> ")
        );
    }
    if !expanded.insert(name.to_owned()) {
        bail!("route `{route_id}` expands snippet `{name}` more than once");
    }
    let definition = definitions
        .get(name)
        .with_context(|| format!("route `{route_id}` references unknown snippet `{name}`"))?;
    active.push(name.to_owned());
    for dependency in &definition.config.uses {
        expand_named_snippet(route_id, dependency, definitions, active, expanded, output)
            .with_context(|| {
                format!(
                    "snippet `{name}` from {} depends on `{dependency}`",
                    definition.source.display()
                )
            })?;
    }
    for filter in &definition.config.filters {
        if let Some(dependency) = parse_snippet_reference(filter)? {
            expand_named_snippet(route_id, dependency, definitions, active, expanded, output)?;
        } else {
            output.push(filter.clone());
        }
        enforce_expanded_snippet_budget(route_id, output)?;
    }
    active.pop();
    Ok(())
}

/// 业务作用：识别 route filter 位置唯一合法的 snippet 引用语法，不把相似普通指令误展开。
///
/// 参数说明：
/// - `filter`：是一条原始 filter DSL。
///
/// 返回：`snippet <name>`/`use_snippet <name>` 返回名称；普通 filter 返回 None；畸形引用返回错误。
pub(crate) fn parse_snippet_reference(filter: &str) -> Result<Option<&str>> {
    let mut tokens = filter.split_whitespace();
    let Some(command) = tokens.next() else {
        return Ok(None);
    };
    if !matches!(command, "snippet" | "use_snippet") {
        return Ok(None);
    }
    let name = tokens.next().context("snippet reference requires a name")?;
    if tokens.next().is_some() {
        bail!("snippet reference accepts exactly one name");
    }
    Ok(Some(name))
}

/// 业务作用：限制单 route 展开后的 filter 数量与文本总量，防止小引用图放大候选内存与构建成本。
///
/// 参数说明：
/// - `route_id`：用于错误定位
/// - `filters`：是当前已展开前缀。
///
/// 返回：预算内成功；数量或累计字节超限返回错误。
fn enforce_expanded_snippet_budget(route_id: &str, filters: &[String]) -> Result<()> {
    if filters.len() > MAX_EXPANDED_FILTERS_PER_ROUTE
        || filters
            .iter()
            .try_fold(0usize, |total, filter| total.checked_add(filter.len()))
            .is_none_or(|bytes| bytes > MAX_EXPANDED_FILTER_BYTES_PER_ROUTE)
    {
        bail!("route `{route_id}` expanded snippets exceed filter budget");
    }
    Ok(())
}

/// 业务作用：加载并编译接口禁用规则，同时保留其基础文件和 profile 候选供统一 watcher 使用。
///
/// 参数说明：
/// - `main_cfg`：是相对路径根
/// - `guard_file`：是主配置声明的守卫文件。
/// - `candidate`：显式文档集的隔离 base，profile 仍由真实守卫路径派生。
///
/// 返回：schema 与规则合法时返回运行态守卫及同次 naml 来源；缺失、超限或语义非法时返回错误。
fn load_interface_guard(
    main_cfg: &Path,
    guard_file: &str,
    candidate: Option<&Path>,
) -> Result<(InterfaceGuard, YmlLocalSources)> {
    let path = resolve_relative(main_cfg, guard_file);
    if !candidate.unwrap_or(&path).exists() {
        anyhow::bail!(
            "interface guard file {} does not exist; create an empty guard file or fix `interface_guard_file`",
            path.display()
        );
    }
    let loaded: LoadedYml<GuardFile> = candidate::loader(&path, candidate)
        .load_tracked()
        .with_context(|| format!("load interface guard {}", path.display()))?;
    // 守卫文件独立复验 schema；未知新格式必须拒绝，不能把未理解的规则当成空保护发布。
    resolve_schema_version(loaded.value.schema_version, "interface-guard.yml")?;
    let guard = InterfaceGuard::build(loaded.value)
        .with_context(|| format!("build interface guard from {}", path.display()))?;
    Ok((guard, loaded.sources))
}

/// 业务作用：为任一 Naway YAML 文件构造统一的 naml 加载器，固定 profile 派生和单文件读取上限。
///
/// 参数说明：
/// - `path`：是主文件；profile 名按该文件 stem 派生，避免不同配置文件串用 profile。
///
/// 返回：配置了主文件、profile pattern 和 32 MiB 单文件硬门的加载器。
pub(crate) fn loader(path: &Path) -> YmlLoader {
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    let stem = path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("config");
    let pattern = dir.join(format!("{stem}-{{profile}}"));
    YmlLoader::standard()
        .base_file(path)
        .profile_file_pattern(pattern.to_string_lossy().to_string())
        .max_file_bytes(MAX_FINGERPRINT_FILE_BYTES)
}

/// 业务作用：以主配置目录解析声明式文件引用，同时保留显式绝对路径的部署语义。
///
/// 参数说明：
/// - `main_cfg`：是相对路径根
/// - `rel`：是配置中声明的文件路径。
///
/// 返回：绝对路径原样返回，相对路径返回与主配置父目录拼接后的路径。
pub(crate) fn resolve_relative(main_cfg: &Path, rel: &str) -> PathBuf {
    let p = Path::new(rel);
    if p.is_absolute() {
        p.to_path_buf()
    } else {
        main_cfg
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join(rel)
    }
}

/// 业务作用：计算本轮有效配置文件内容指纹，供 reload 去重和集群配置收敛比较。
///
/// 参数说明：
/// - `main_cfg`：是主配置路径；活动 profile 由同一次 naml tracked load 决定。
///
/// 返回：主配置、活动 profile 和声明式依赖均可有界读取时返回内容哈希；任一来源失败时返回错误。
pub(crate) fn config_fingerprint(main_cfg: &Path) -> Result<u64> {
    let mut hasher = DefaultHasher::new();
    let loaded = load_gateway_config_tracked(main_cfg)?;
    hash_yml_sources(&mut hasher, &loaded.sources)?;

    let cfg = loaded.value;
    if let Some(sources) = &cfg.module_sources {
        sources.hash(&mut hasher);
    }
    let guard_path = resolve_relative(main_cfg, &cfg.interface_guard_file);
    hash_yml_sources(&mut hasher, &loader(&guard_path).local_sources()?)?;
    let sentinel_path = resolve_relative(main_cfg, &cfg.sentinel_rules_file);
    hash_yml_sources(&mut hasher, &loader(&sentinel_path).local_sources()?)?;
    let config_dir = main_cfg.parent().unwrap_or_else(|| Path::new("."));
    if let Some(path) = crate::control::kubernetes::generated_dependency(&cfg, config_dir) {
        hash_optional_config_file(&mut hasher, &path)?;
    }
    for secret_file in collect_secret_dependencies(&cfg, config_dir) {
        hash_config_file(&mut hasher, &secret_file)?;
    }
    for geoip_file in collect_geoip_dependencies(&cfg, config_dir) {
        hash_config_file_with_limit(
            &mut hasher,
            &geoip_file,
            crate::security::geoip::MAX_DATABASE_BYTES,
            "GeoIP database",
        )?;
    }
    for snippet_file in &cfg.snippet_files {
        hash_config_file(&mut hasher, snippet_file)?;
    }

    Ok(hasher.finish())
}

/// 业务作用：从已解析候选收集 watcher 精确目标，使观察范围与即将发布的配置模型保持一致。
///
/// 参数说明：
/// - `main_cfg`：是相对路径根
/// - `cfg`：是已展开候选
/// - `config_dir`：是共同目录
/// - `auxiliary_sources`：是 guard 与 Sentinel tracked load 返回的基础文件和 profile 候选。
///
/// 返回：guard、规则、Kubernetes 物化文件、SecretSource、schema、扩展和 snippet 的排序去重路径。
fn config_watch_dependencies<'a>(
    main_cfg: &Path,
    cfg: &GatewayConfig,
    config_dir: &Path,
    auxiliary_sources: impl IntoIterator<Item = &'a YmlLocalSources>,
) -> Vec<PathBuf> {
    let mut paths = vec![
        resolve_relative(main_cfg, &cfg.interface_guard_file),
        resolve_relative(main_cfg, &cfg.sentinel_rules_file),
    ];
    if let Some(path) = crate::control::kubernetes::generated_dependency(cfg, config_dir) {
        paths.push(path);
    }
    paths.extend(collect_secret_dependencies(cfg, config_dir));
    paths.extend(collect_geoip_dependencies(cfg, config_dir));
    paths.extend(cfg.snippet_files.iter().cloned());
    if let Some(sources) = &cfg.module_sources {
        paths.extend_from_slice(sources.watch());
    }
    for sources in auxiliary_sources {
        paths.extend(sources.watch_files().map(Path::to_path_buf));
    }
    paths.sort();
    paths.dedup();
    paths
}

/// 业务作用：收集当前配置实际依赖的文件型 secret/document，供指纹、reload watcher 与审计同源。
///
/// 参数说明：
/// - `cfg`：是已解析配置
/// - `config_dir`：是尚未规范化相对路径的共同基准。
///
/// 返回：去重前的依赖路径集合；调用方按各自需要排序去重，函数不读取文件内容。
fn collect_secret_dependencies(cfg: &model::GatewayConfig, config_dir: &Path) -> Vec<PathBuf> {
    let mut paths = crate::security::upstream_credential::dependency_paths(cfg, config_dir);
    // 仅安装的制品也参与同源观察，替换文件只能触发重新验签，不能改变已经冻结的字节。
    if let Some(extensions) = &cfg.extensions {
        paths.extend(
            extensions
                .artifacts
                .iter()
                .map(|artifact| config_dir.join(&artifact.file)),
        );
        #[cfg(feature = "native-plugins")]
        if extensions
            .installations
            .iter()
            .any(|item| item.native.is_some())
        {
            // 运行器和许可独立部署，任一变化均须重新核对摘要、隔离档和进程预算。
            paths.push(config_dir.join("naway-native.json"));
            paths.extend(naway_plugin::native::Runner::path());
        }
        // 部署锁独立于制品。信任锚或节点变化后重新协商，不能默默改变在途调用的服务身份。
        if extensions
            .installations
            .iter()
            .any(|item| item.service_ref.is_some())
        {
            paths.push(config_dir.join("naway-processors.json"));
            #[cfg(feature = "plugin-processor")]
            paths.extend(crate::extensions::platform::signing_dependencies(
                config_dir,
            ));
        }
    }
    paths.extend(crate::security::blacklist::notification::dependencies(
        cfg.runtime_state.blacklist.notifications.as_ref(),
        config_dir,
    ));
    paths.extend(management::dependencies(&cfg.admin.management, config_dir));
    if cfg.admin.operations.enabled {
        paths.extend(crate::security::secret::dependency_path(
            &cfg.admin.operations.database_url,
            config_dir,
        ));
        if cfg.admin.operations.certificates.enabled {
            for source in cfg.admin.operations.certificates.keys.values() {
                paths.extend(crate::security::secret::dependency_path(source, config_dir));
            }
        }
    }
    #[cfg(feature = "xds-server")]
    paths.extend(crate::control::xds_server::security::dependencies(
        cfg.xds_server.as_ref(),
        config_dir,
    ));
    #[cfg(feature = "scg-compat")]
    paths.extend(scg::dependencies(cfg, config_dir));
    #[cfg(feature = "config-providers")]
    paths.extend(crate::control::providers::dependency_paths(
        &cfg.providers,
        config_dir,
    ));
    // 本地模板可由动态来源选择；即便当前没有路由引用，也必须观察其 SecretSource 轮换。
    for snippet in cfg.snippets.definitions.values() {
        for filter in &snippet.filters {
            paths.extend(crate::security::secret::filter_dependency_paths(
                filter, config_dir,
            ));
        }
    }
    paths.extend(crate::security::external_crypto::dependency_paths(
        &cfg.crypto_providers,
        config_dir,
    ));
    for tls in cfg
        .server
        .as_ref()
        .and_then(|server| server.tls.as_ref())
        .into_iter()
        .chain(cfg.proxies.iter().filter_map(|proxy| proxy.tls.as_ref()))
    {
        if let Some(auth) = &tls.client_auth {
            paths.extend(auth.crl_files.iter().map(|path| {
                let path = Path::new(path);
                if path.is_absolute() {
                    path.to_path_buf()
                } else {
                    config_dir.join(path)
                }
            }));
        }
        paths.extend(ocsp_dependency_paths(
            tls.ocsp_stapling.iter().chain(
                tls.certs
                    .iter()
                    .filter_map(|cert| cert.ocsp_stapling.as_ref()),
            ),
            config_dir,
        ));
        if let Some(tickets) = &tls.session_tickets {
            paths.extend(
                tickets.keys.iter().filter_map(|source| {
                    crate::security::secret::dependency_path(source, config_dir)
                }),
            );
        }
    }
    for listener in &cfg.stream.listeners {
        let Some(tls) = &listener.tls else {
            continue;
        };
        if let Some(auth) = &tls.client_auth {
            paths.extend(auth.crl_files.iter().map(|path| {
                let path = Path::new(path);
                if path.is_absolute() {
                    path.to_path_buf()
                } else {
                    config_dir.join(path)
                }
            }));
        }
        paths.extend(ocsp_dependency_paths(
            tls.ocsp_stapling.iter().chain(
                tls.certs
                    .iter()
                    .filter_map(|cert| cert.ocsp_stapling.as_ref()),
            ),
            config_dir,
        ));
        if let Some(tickets) = &tls.session_tickets {
            paths.extend(
                tickets.keys.iter().filter_map(|source| {
                    crate::security::secret::dependency_path(source, config_dir)
                }),
            );
        }
    }
    if cfg.control_plane.xds.enabled {
        // xDS trust/identity 虽是不可由远端修改的 bootstrap authority，仍必须进入配置指纹和
        // 文件 watcher；明文 loopback profile 没有 PEM，不能把空路径误当工作目录依赖。
        // HTTPS 内容轮换不改变 owner/path，下一次 ADS reconnect 会有界读取新 PEM。
        paths.extend(
            [
                cfg.control_plane.xds.tls.ca.file.as_str(),
                cfg.control_plane.xds.tls.cert.file.as_str(),
                cfg.control_plane.xds.tls.key.file.as_str(),
            ]
            .into_iter()
            .filter(|path| !path.is_empty())
            .map(PathBuf::from),
        );
    }
    for raw in [
        cfg.admin.auth.bearer_token.as_str(),
        cfg.admin.auth.basic_password.as_str(),
    ] {
        if let Some(path) = crate::security::secret::dependency_path(raw, config_dir) {
            paths.push(path);
        }
    }
    for principal in &cfg.admin.rbac.principals {
        for raw in [
            principal.bearer_token.as_str(),
            principal.basic_password.as_str(),
        ] {
            if let Some(path) = crate::security::secret::dependency_path(raw, config_dir) {
                paths.push(path);
            }
        }
    }
    for raw in [
        cfg.admin.audit.signing_key.as_str(),
        cfg.admin.audit.authorization.as_str(),
    ] {
        if let Some(path) = crate::security::secret::dependency_path(raw, config_dir) {
            paths.push(path);
        }
    }
    for raw in [
        cfg.discovery.nacos.password.as_str(),
        cfg.discovery.consul.token.as_str(),
        cfg.discovery.eureka.password.as_str(),
        cfg.discovery.kubernetes.bearer_token.as_str(),
        cfg.discovery.kubernetes.ca_certificate.as_str(),
    ] {
        if let Some(path) = crate::security::secret::dependency_path(raw, config_dir) {
            paths.push(path);
        }
    }
    if let Some(path) = crate::security::secret::dependency_path(
        &cfg.developer_portal.key_applications.authorization_token,
        config_dir,
    ) {
        paths.push(path);
    }
    for proxy in &cfg.proxies {
        let Some(dns) = proxy
            .tls
            .as_ref()
            .and_then(|tls| tls.acme.as_ref())
            .and_then(|acme| acme.dns01.as_ref())
        else {
            continue;
        };
        for raw in [
            dns.cloudflare_api_token.as_str(),
            dns.rfc2136_tsig_secret.as_str(),
            dns.vault_token.as_str(),
        ] {
            if let Some(path) = crate::security::secret::dependency_path(raw, config_dir) {
                paths.push(path);
            }
        }
    }
    for product in &cfg.developer_portal.products {
        for version in &product.versions {
            for document in &version.documents {
                let path = Path::new(&document.file);
                paths.push(if path.is_absolute() {
                    path.to_owned()
                } else {
                    config_dir.join(path)
                });
            }
        }
    }
    if let Some(meter) = &cfg.usage_plans.meter {
        for source in [&meter.authorization, &meter.ca_certificate] {
            if let Some(path) = crate::security::secret::dependency_path(source, config_dir) {
                paths.push(path);
            }
        }
    }
    if let Some(management) = &cfg.developer_portal.management {
        paths.extend(crate::portal::management::dependencies(
            management, config_dir,
        ));
    }
    for policy in &cfg.usage_plans.policies {
        for filter in &policy.authentication {
            paths.extend(crate::security::secret::filter_dependency_paths(
                filter, config_dir,
            ));
        }
    }
    for catalog in &cfg.developer_portal.catalogs {
        let path = Path::new(&catalog.openapi_file);
        paths.push(if path.is_absolute() {
            path.to_path_buf()
        } else {
            config_dir.join(path)
        });
    }
    for route in cfg
        .routes
        .iter()
        .chain(cfg.proxies.iter().flat_map(|proxy| proxy.routes.iter()))
    {
        if let Some(agent) = &route.agent {
            paths.extend(crate::ai::agent::dependency_paths(agent, config_dir));
        }
        if let Some(waf) = &route.waf {
            paths.extend(crate::security::waf::dependency_paths(config_dir, waf));
        }
        if let Some(bot) = &route.bot {
            for trusted in &bot.trusted_search_bots {
                if let Some(path) = crate::security::secret::dependency_path(
                    trusted.signature_secret.as_str(),
                    config_dir,
                ) {
                    paths.push(path);
                }
            }
        }
        if let Some(csrf) = &route.csrf {
            paths.extend(crate::security::csrf::dependency_paths(config_dir, csrf));
        }
        if let Some(ca_file) = route
            .webtransport
            .as_ref()
            .and_then(|policy| policy.ca_file.as_deref())
            .filter(|path| !path.trim().is_empty())
        {
            paths.push(crate::protocols::masque::resolve_webtransport_path(
                config_dir, ca_file,
            ));
        }
        if let Some(transcoding) = &route.grpc_transcoding {
            let path = Path::new(&transcoding.descriptor_set_file);
            paths.push(if path.is_absolute() {
                path.to_path_buf()
            } else {
                config_dir.join(path)
            });
        }
        for filter in &route.filters {
            paths.extend(crate::security::secret::filter_dependency_paths(
                filter, config_dir,
            ));
        }
        if let Some(validation) = &route.request_validation {
            for file in [
                validation.head_schema_file.as_deref(),
                validation.body_schema_file.as_deref(),
                validation.openapi_file.as_deref(),
            ]
            .into_iter()
            .flatten()
            {
                let path = Path::new(file);
                paths.push(if path.is_absolute() {
                    path.to_path_buf()
                } else {
                    config_dir.join(path)
                });
            }
        }
        paths.extend(crate::proxy::response_contract::dependency_paths(
            config_dir,
            route.response_contract.as_ref(),
            route.request_transform.as_ref(),
            route.response_transform.as_ref(),
        ));
        if let Some(opa) = &route.opa_authorization {
            paths.extend(crate::security::opa::dependency_paths(config_dir, opa));
        }
        if let Some(casbin) = &route.casbin_authorization {
            paths.extend(crate::security::casbin_auth::dependency_paths(
                config_dir, casbin,
            ));
        }
        #[cfg(feature = "proxy-wasm")]
        for plugin in &route.wasm_plugins {
            paths.extend(crate::extensions::wasm::dependency_paths(
                config_dir, plugin,
            ));
        }
        for plugin in &route.script_plugins {
            paths.push(config_dir.join(&plugin.source_file));
        }
        for plugin in &route.external_plugins {
            if let Some(path) =
                crate::extensions::external_plugin::dependency_path(config_dir, plugin)
            {
                paths.push(path);
            }
        }
        if let Some(ws) = &route.ws_frame {
            for plugin in ws.client_plugins.iter().chain(ws.server_plugins.iter()) {
                if let model::WsMessagePluginCfg::External {
                    authorization,
                    ca_certificate,
                    ..
                } = plugin
                {
                    for source in [authorization, ca_certificate] {
                        if let Some(path) =
                            crate::security::secret::dependency_path(source, config_dir)
                        {
                            paths.push(path);
                        }
                    }
                }
            }
        }
        if let Some(ext_proc) = &route.ext_proc {
            if let Some(path) = crate::extensions::ext_proc::dependency_path(config_dir, ext_proc) {
                paths.push(path);
            }
        }
        if let Some(dubbo) = &route.dubbo {
            for raw in dubbo.attachments.values() {
                if let Some(path) = crate::security::secret::dependency_path(raw, config_dir) {
                    paths.push(path);
                }
            }
        }
        if let Some(llm) = &route.llm {
            if let Some(governance) = &llm.governance {
                paths.extend(crate::ai::governance::dependency_paths(
                    governance, config_dir,
                ));
            }
            for model in &llm.models {
                if let Some(path) =
                    crate::security::secret::dependency_path(&model.api_key, config_dir)
                {
                    paths.push(path);
                }
            }
            if let Some(cache) = &llm.semantic_cache {
                if let Some(path) =
                    crate::security::secret::dependency_path(&cache.embedding.api_key, config_dir)
                {
                    paths.push(path);
                }
            }
            if let Some(moderation) = &llm.moderation {
                if let Some(path) =
                    crate::security::secret::dependency_path(&moderation.api_key, config_dir)
                {
                    paths.push(path);
                }
            }
        }
    }
    for sink in &cfg.access_log.sinks {
        for raw in sink.headers.values() {
            if let Some(path) = crate::security::secret::dependency_path(raw, config_dir) {
                paths.push(path);
            }
        }
    }
    paths.sort();
    paths.dedup();
    paths
}

/// 业务作用：收集 OCSP response 与显式 issuer 文件，确保其更新参与配置指纹和精确热换。
///
/// 参数说明：
/// - `configs`：是默认证书与 SNI 证书的 OCSP 声明
/// - `config_dir`：是相对路径根。
///
/// 返回：返回未去重的绝对或基准拼接路径，不读取响应或证书内容。
fn ocsp_dependency_paths<'a>(
    configs: impl IntoIterator<Item = &'a model::OcspStaplingCfg>,
    config_dir: &Path,
) -> Vec<PathBuf> {
    let resolve = |raw: &str| {
        let path = Path::new(raw);
        if path.is_absolute() {
            path.to_path_buf()
        } else {
            config_dir.join(path)
        }
    };
    let mut paths = Vec::new();
    for cfg in configs {
        paths.push(resolve(&cfg.response_file));
        if let Some(issuer) = cfg.issuer_file.as_deref() {
            paths.push(resolve(issuer));
        }
    }
    paths
}

/// 业务作用：收集 GeoIP 策略声明的 MMDB 文件，使较大的地理数据库使用独立读取上限，
/// 不会扩大 Secret、schema 和扩展文件的通用指纹预算。
///
/// 参数说明：
/// - `cfg`：是已解析配置
/// - `config_dir`：是相对路径的共同基准。
///
/// 返回：返回去重前的 MMDB 依赖路径，调用方负责排序与内容读取。
fn collect_geoip_dependencies(cfg: &model::GatewayConfig, config_dir: &Path) -> Vec<PathBuf> {
    cfg.routes
        .iter()
        .chain(cfg.proxies.iter().flat_map(|proxy| proxy.routes.iter()))
        .filter_map(|route| route.geoip.as_ref())
        .flat_map(|geoip| crate::security::geoip::dependency_paths(config_dir, geoip))
        .collect()
}

/// 业务作用：把一次 naml tracked load 实际读取的基础文件和活动 profile 按稳定顺序加入配置指纹。
///
/// 参数说明：
/// - `hasher`：是当前候选摘要
/// - `sources`：必须来自与该候选相同 loader 约定。
///
/// 返回：全部实际来源均可有界读取时成功；缺失、超限或读取失败时返回错误。
fn hash_yml_sources(hasher: &mut DefaultHasher, sources: &YmlLocalSources) -> Result<()> {
    for source in sources.loaded_files() {
        hash_config_file(hasher, source)?;
    }
    Ok(())
}

/// 业务作用：有界读取单个声明式依赖并把内容加入配置指纹，部署绝对路径不参与集群收敛比较。
///
/// 参数说明：
/// - `hasher`：是当前候选摘要
/// - `path`：是已按固定业务角色排序的文件。
///
/// 返回：文件可在硬上限内完整读取时成功；缺失、超限或读取失败时返回错误。
fn hash_config_file(hasher: &mut DefaultHasher, path: &Path) -> Result<()> {
    hash_config_file_with_limit(
        hasher,
        path,
        MAX_FINGERPRINT_FILE_BYTES,
        "config dependency",
    )
}

/// 业务作用：在调用方声明的硬上限内读取依赖内容并加入配置指纹，部署绝对路径不参与比较。
///
/// 参数说明：
/// - `hasher`：是当前候选摘要
/// - `path`：是依赖文件
/// - `max_bytes`：是独立读取硬门
/// - `kind`：用于错误定位且不得包含敏感值。
///
/// 返回：文件可完整有界读取时更新摘要并成功；缺失、超限或读取失败时返回错误。
fn hash_config_file_with_limit(
    hasher: &mut DefaultHasher,
    path: &Path,
    max_bytes: usize,
    kind: &str,
) -> Result<()> {
    // 集群收敛比较的是配置内容，不是每台机器的部署目录。调用方已经按固定业务角色顺序
    // 喂入文件；把绝对路径也哈希进去会让内容相同、目录不同的节点永久显示 diverged。
    crate::io::bounded_io::read_file(path, max_bytes, kind)?.hash(hasher);
    Ok(())
}

/// 业务作用：把可选物化配置的存在状态和内容加入指纹，使创建、删除和内容变化均能触发 reload。
///
/// 参数说明：
/// - `hasher`：是当前候选摘要
/// - `path`：是允许暂时缺失的声明式依赖。
///
/// 返回：缺失时写入稳定空标记，存在且可有界读取时写入内容；其它读取失败返回错误。
fn hash_optional_config_file(hasher: &mut DefaultHasher, path: &Path) -> Result<()> {
    match crate::io::bounded_io::read_optional_file(
        path,
        MAX_FINGERPRINT_FILE_BYTES,
        "optional config dependency",
    )? {
        Some(bytes) => bytes.hash(hasher),
        None => 0_u8.hash(hasher),
    }
    Ok(())
}
