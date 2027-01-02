//! 安装声明、执行许可与路由引用独立建模。反序列化不实例化运行时或触发外呼。

use naway_plugin::{empty_object, Projection};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Extensions {
    /// 按发布命名空间固定的 Ed25519 公钥，与包文件分开管理。
    pub publishers: BTreeMap<String, String>,
    /// 仅部署方可配置的离线导入和仓库读取许可，按已登记的发布命名空间分配。
    pub imports: BTreeMap<String, ImportRule>,
    pub artifacts: Vec<Artifact>,
    pub installations: Vec<Installation>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub parameter_sources: Vec<ParameterSource>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub parameter_documents: Vec<DocumentParameterSource>,
    pub grants: Vec<Grant>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub rate_domains: Vec<RateDomain>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub operation_domains: Vec<OperationDomain>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub response_seals: Vec<ResponseSeal>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub subrequest_policies: Vec<SubrequestPolicy>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub usage_settlements: Vec<UsageSettlement>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub session_policies: Vec<SessionPolicy>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub pre_auth_policies: Vec<PreAuthPolicy>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub dependency_policies: Vec<DependencyPolicy>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub body_work_policies: Vec<BodyWorkPolicy>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub tunnel_policies: Vec<TunnelPolicy>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub fanout_policies: Vec<FanoutPolicy>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub delivery_policies: Vec<DeliveryPolicy>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub cache_miss_policies: Vec<CacheMissPolicy>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub pressure_policies: Vec<PressurePolicy>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub protocol_operation_policies: Vec<ProtocolOperationPolicy>,
    pub bindings: Vec<Binding>,
    pub route_requirements: Vec<RouteRequirement>,
    pub revocations: Vec<Revocation>,
    pub diagnostics: Diagnostics,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub templates: Vec<super::templates::Template>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub template_links: Vec<super::templates::Link>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ImportRule {
    pub prefixes: Vec<String>,
    #[serde(default)]
    pub upload: bool,
    #[serde(default)]
    pub repositories: Vec<String>,
    #[serde(default)]
    pub expires_at_ms: Option<u64>,
    #[serde(default)]
    pub blocked: Vec<String>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Diagnostics {
    pub warn_on_err: bool,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Artifact {
    pub namespace: String,
    pub plugin: String,
    pub artifact: String,
    pub file: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Installation {
    pub id: String,
    pub workspace: String,
    pub namespace: String,
    pub plugin: String,
    pub artifact: String,
    pub grants: Vec<String>,
    #[serde(default = "empty_object")]
    pub config: Value,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub parameter_bindings: Vec<ParameterBinding>,
    #[serde(default)]
    pub service_ref: Option<String>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub native: Option<NativeInstallation>,
    #[serde(default)]
    pub warn_on_err: Option<bool>,
}

/// 工作区显式提供的只读业务配置，安装只使用批准导出的字段。
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ParameterSource {
    pub id: String,
    pub workspace: String,
    pub exports: Projection,
    pub values: Value,
}

impl std::fmt::Debug for ParameterSource {
    /// 业务作用: 在候选诊断中保留来源归属，避免记录尚未投影的业务文档。
    ///
    /// 参数说明:
    /// - `formatter`：接收配置诊断信息的格式化器。
    ///
    /// 返回: 只输出来源标识和工作区。
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ParameterSource")
            .field("id", &self.id)
            .field("workspace", &self.workspace)
            .finish_non_exhaustive()
    }
}

/// 安装将一个来源字段映射到制品 Schema 中的确定位置。
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ParameterBinding {
    pub source: String,
    pub source_path: String,
    pub target_path: String,
}

/// 由部署方审阅原文摘要的工作区配置文件。
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DocumentParameterSource {
    pub id: String,
    pub workspace: String,
    pub exports: Projection,
    pub document: ParameterDocument,
}

/// 原文位置和经部署方批准的精确字节摘要。
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ParameterDocument {
    pub file: String,
    pub sha256: String,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Grant {
    pub id: String,
    pub workspace: String,
    pub artifact: String,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub expires_at_ms: Option<u64>,
    /// 权威失联后仍可使用已签发许可的最长时间，独立于单次调用和绝对有效期。
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub max_offline_seconds: Option<u32>,
    pub phase: String,
    pub entry: String,
    pub scope: Scope,
    pub capabilities: Vec<String>,
    #[serde(default)]
    pub services: Vec<String>,
    /// 将节点选择权固定在一个已批准的具名来源及连接内服务。
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub registry_source: Option<crate::config::model::RegistryServiceRef>,
    /// 两阶段选址入口在当前业务服务中获准查看和提议的来源。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub registry_sources: Vec<crate::config::model::RegistryServiceRef>,
    #[serde(default)]
    pub prepare: Option<Preparation>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub native: Option<NativeGrant>,
    #[serde(default)]
    pub target_fields: Vec<String>,
    #[serde(default)]
    pub audiences: Vec<String>,
    #[serde(default)]
    pub principal: Option<Issuance>,
    #[serde(default)]
    pub principal_read: Option<Projection>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub principal_lookup: Option<PrincipalLookup>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub principal_output: Option<PrincipalOutput>,
    #[serde(default)]
    pub admission: Option<AdmissionGrant>,
    #[serde(default)]
    pub signing_templates: Vec<String>,
    #[serde(default)]
    pub read_headers: Vec<String>,
    #[serde(default)]
    pub write_headers: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub read_trailers: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub write_trailers: Vec<String>,
    #[serde(default)]
    pub config_read: Option<Projection>,
    #[serde(default)]
    pub overridable_paths: Vec<String>,
    #[serde(default)]
    pub inputs: Vec<String>,
    #[serde(default)]
    pub outputs: Vec<String>,
    #[serde(default)]
    pub log_templates: Vec<String>,
    pub limits: Limits,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub max_retry_delay_ms: Option<u32>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub rate: Option<RateGrant>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Preparation {
    pub allow_describe: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub allow_rate_check: bool,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NativeGrant {
    pub isolation_profile: String,
    pub max_workers: usize,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NativeInstallation {
    pub isolation_profile: String,
    pub workers: usize,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AdmissionGrant {
    pub policy: String,
    pub min_cost: u32,
    pub max_cost: u32,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PrincipalOutput {
    pub issuer: String,
    pub kind: String,
    pub audience: String,
    pub service: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Issuance {
    pub issuer: String,
    pub kinds: Vec<String>,
    pub audience_from_config: String,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub lookup: Option<LookupGrant>,
    pub data: Projection,
    pub max_age_ms: u64,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct LookupGrant {
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub resume: Option<ResumeGrant>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub choose: Option<LookupChoiceGrant>,
    pub alias: String,
    pub resource: String,
    pub revision: String,
    pub max_bytes: usize,
    pub timeout_ms: u64,
}

/// 授权入口只读取指定认证生产者已确认的当前查询，读取字段仍由独立主体投影限制。
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PrincipalLookup {
    pub binding: String,
    pub service_ref: String,
    pub transport: String,
    pub alias: String,
    pub resource: String,
    pub revision: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct LookupChoiceGrant {
    pub max_nodes: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attributes: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sources: Vec<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ResumeGrant {
    pub max_suspended: usize,
    pub max_exchange_bytes: usize,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Scope {
    pub proxy: String,
    pub routes: Vec<String>,
    pub methods: Vec<String>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Limits {
    pub timeout_ms: u64,
    pub max_in_flight: usize,
    pub max_input_bytes: usize,
    pub max_output_bytes: usize,
    #[serde(default)]
    pub max_memory_bytes: Option<usize>,
    #[serde(default)]
    pub max_instructions: Option<u32>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Binding {
    pub id: String,
    pub workspace: String,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub builtin: Option<Builtin>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub installation: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub grant: String,
    #[serde(default)]
    pub methods: Vec<String>,
    pub phase: String,
    pub entry: String,
    #[serde(default)]
    pub order: i32,
    /// 当前绑定必须先于这些同阶段绑定执行。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub before: Vec<String>,
    /// 这些同阶段绑定必须先于当前绑定执行。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub after: Vec<String>,
    pub failure_mode: FailureMode,
    pub timeout_ms: u64,
    #[serde(default = "empty_object")]
    pub config: Value,
    #[serde(default)]
    pub inputs: BTreeMap<String, Input>,
    #[serde(
        default,
        deserialize_with = "crate::config::model::deserialize_plugin_when"
    )]
    pub when: Option<Value>,
    #[serde(default)]
    pub warn_on_err: Option<bool>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FailureMode {
    Closed,
    Open,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Input {
    pub installation: String,
    pub entry: String,
    pub output: String,
    #[serde(default)]
    pub binding: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Reference {
    pub binding: String,
    pub enabled: bool,
}

/// 独立于代理展示名的部署身份。只有固定的本地目录决定可以授权使用此身份。
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CatalogIdentity {
    pub owner_uid: String,
    pub proxy_uid: String,
    pub source_uid: String,
}

/// 完整目录修订与预批准声明集合。空方案可作为显式撤回。
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PluginCatalog {
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub identity: Option<CatalogIdentity>,
    pub revision: u64,
    pub variants: BTreeMap<String, Vec<String>>,
    pub plugins: References,
}

pub type References = BTreeMap<String, Vec<Reference>>;

/// 同一路由唯一的配置校验入口，以及其可选择的已启用绑定集合。
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct VariantPlan {
    pub selector: String,
    pub always: Vec<String>,
    pub cases: BTreeMap<String, Vec<String>>,
}

/// 部署方对同一路由的独立只读出口批准。
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SubrequestPolicy {
    pub id: String,
    pub workspace: String,
    pub proxy: String,
    pub route: String,
    pub binding: String,
    pub targets: Vec<SubrequestTarget>,
}

/// 由目标身份绑定的固定原点和最小字段集合。
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SubrequestTarget {
    pub id: String,
    pub uri: String,
    pub path: String,
    #[serde(default)]
    pub headers: Vec<String>,
}

/// 绑定本地响应字节预留的结算口径。
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct UsageSettlement {
    pub id: String,
    pub workspace: String,
    pub proxy: String,
    pub route: String,
    pub binding: String,
    pub surcharge_units: u64,
}

/// 已协商会话的独立复验策略与绝对寿命。
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SessionPolicy {
    pub id: String,
    pub workspace: String,
    pub proxy: String,
    pub route: String,
    pub binding: String,
    pub interval_ms: u64,
    pub max_age_ms: u64,
}

/// 公开路由在读取正文和认证之前执行的独立保护。
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PreAuthPolicy {
    pub id: String,
    pub workspace: String,
    pub proxy: String,
    pub route: String,
    pub binding: String,
    pub methods: Vec<String>,
    #[serde(default)]
    pub deny: bool,
    #[serde(default)]
    pub max_body_bytes: Option<u64>,
    #[serde(default)]
    pub challenge_realm: Option<String>,
}

/// 由部署方批准的外部 OPA 依赖受众及尝试期限。
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DependencyPolicy {
    pub id: String,
    pub workspace: String,
    pub proxy: String,
    pub route: String,
    pub binding: String,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub uri: Option<String>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub path: Option<String>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub redis_lookup: Option<DependencyLookup>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub http_lookup: Option<DependencyLookup>,
    pub timeout_ms: u64,
    #[serde(default)]
    pub deny: bool,
}

/// 独立依赖许可锁定认证入口实际采用的受管资源和修订。
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DependencyLookup {
    pub alias: String,
    pub resource: String,
    pub revision: String,
}

/// 请求实体解码的独立工作预算。
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BodyWorkPolicy {
    pub id: String,
    pub workspace: String,
    pub proxy: String,
    pub route: String,
    pub binding: String,
    pub max_encoded_bytes: u64,
    pub max_decoded_bytes: u64,
    pub timeout_ms: u64,
    #[serde(default)]
    pub deny: bool,
}

/// WebTransport 会话及应用子流的独立出口下限。
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TunnelPolicy {
    pub id: String,
    pub workspace: String,
    pub proxy: String,
    pub route: String,
    pub binding: String,
    pub upstream: String,
    pub allow_session: bool,
    pub allow_uni: bool,
    pub allow_upstream: bool,
    pub max_lifetime_ms: u64,
}

/// 同一节点内冻结的接收方数量与负载放大预算。
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FanoutPolicy {
    pub id: String,
    pub workspace: String,
    pub proxy: String,
    pub route: String,
    pub binding: String,
    pub max_members: usize,
    pub max_payload_bytes: usize,
    pub max_delivery_bytes: usize,
}

/// 普通 HTTP 响应的独立分段窗口预算。
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProtocolOperationPolicy {
    pub id: String,
    pub workspace: String,
    pub listener: String,
    pub binding: String,
    pub max_filters: usize,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PressurePolicy {
    pub id: String,
    pub workspace: String,
    pub proxy: String,
    pub route: String,
    pub binding: String,
    pub window_ms: u64,
    pub threshold: u64,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CacheMissPolicy {
    pub id: String,
    pub workspace: String,
    pub proxy: String,
    pub route: String,
    pub binding: String,
    pub approved: bool,
    pub max_in_flight: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub methods: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bypass: Option<CacheMissBypassMode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stale: Option<StaleCacheFill>,
}

/// 公共请求不使用已有缓存时允许的受控回源路径。
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CacheMissBypassMode {
    Deny,
    Revalidate,
}

/// 旧表示的交付和独立刷新分别使用当前缓存与回填权威。
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct StaleCacheFill {
    pub refresh_approved: bool,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DeliveryPolicy {
    pub id: String,
    pub workspace: String,
    pub proxy: String,
    pub route: String,
    pub binding: String,
    pub max_total_bytes: u64,
    pub window_bytes: u64,
    pub window_timeout_ms: u64,
}

/// 路由保护由独立记录持有，删除路由上的引用不能静默释放保护要求。
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RouteRequirement {
    pub id: String,
    pub workspace: String,
    pub target: Target,
    #[serde(default)]
    pub required_bindings: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub required_rates: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub required_queues: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub required_concurrency: Vec<String>,
    #[serde(default)]
    pub required_circuits: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation_claim: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response_seal: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subrequest_policy: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usage_settlement: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_policy: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pre_auth_policy: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dependency_policy: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body_work_policy: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tunnel_policy: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fanout_policy: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delivery_policy: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_miss_policy: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pressure_policy: Option<String>,
    #[serde(default)]
    pub resource: Option<Resource>,
    #[serde(default)]
    pub authentication: Option<Authentication>,
    #[serde(default)]
    pub authorization: Option<Authorization>,
    #[serde(default)]
    pub quota: Option<Quota>,
    #[serde(default)]
    pub signing: Option<Signing>,
    #[serde(default)]
    pub upstream_identity: Option<UpstreamIdentity>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Signing {
    pub binding: String,
    pub templates: Vec<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Resource {
    pub proxy: String,
    pub methods: Vec<String>,
    pub path_prefix: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Authentication {
    pub mode: String,
    pub issuer: String,
    pub kind: String,
    pub audience: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Authorization {
    pub source: String,
    pub path: String,
    pub contains_all: Vec<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Quota {
    pub policy: String,
    pub key: String,
    pub limit: u64,
    pub window_ms: u64,
    pub scope: QuotaScope,
    #[serde(default)]
    pub timeout_ms: Option<u64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum QuotaScope {
    Local,
    Cluster,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct UpstreamIdentity {
    pub service: String,
    pub subject_header: String,
    pub forward_bearer: bool,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Target {
    pub proxy: String,
    pub route: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Revocation {
    pub workspace: String,
    pub grant: String,
}

/// 业务作用：区分未配置的入口与显式空值，防止错误的声明悄然移除执行计划。
///
/// 参数说明:
/// - `deserializer`：实际出现在原文中的扩展节点。
///
/// 返回：明确的对象或类型错误，省略字段由外层默认规则处理。
pub(crate) fn present<'de, D: serde::Deserializer<'de>, T: Deserialize<'de>>(
    deserializer: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(deserializer).map(Some)
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Builtin {
    pub id: String,
    pub api: u32,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RateDomain {
    pub id: String,
    pub workspace: String,
    pub scope: String,
    pub max_active_keys: usize,
    pub max_state_bytes: usize,
    pub max_pending: usize,
    pub max_receipts: usize,
    pub max_receipt_bytes: usize,
    pub receipt_ttl_ms: u64,
    pub max_snapshot_age_ms: u64,
    pub max_retry_ms: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub postgres: Option<RatePostgres>,
}

/// 共享计量的部署批准坐标。连接凭据从节点环境取得。
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RatePostgres {
    pub authority: String,
    pub database_env: String,
    pub grant: String,
    pub writer_epoch: i64,
    pub grant_epoch: i64,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct OperationDomain {
    pub id: String,
    pub workspace: String,
    pub proxy: String,
    pub route: String,
    pub binding: String,
    pub authority: String,
    pub max_body_bytes: usize,
    pub max_in_flight: usize,
    pub max_records: usize,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ResponseSeal {
    pub id: String,
    pub workspace: String,
    pub proxy: String,
    pub route: String,
    pub binding: String,
    pub key_id: String,
    pub public_key: String,
    pub audience: String,
    pub max_body_bytes: usize,
    pub max_in_flight: usize,
    pub valid_for_ms: u64,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RateGrant {
    pub targets: Vec<RateTarget>,
    pub max_state_bytes: usize,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RateTarget {
    pub route: String,
    pub method: String,
    pub domain: String,
    pub policy: String,
    pub mode: String,
    /// 受批准许的计量维度。省略时沿用路由维度。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
}
