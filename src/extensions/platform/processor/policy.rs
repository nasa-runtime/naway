//! 独立审阅的保护策略覆盖入口、方法与路径，不能仅凭一条绑定声明授予身份写入资格。

use super::{Binding, Bound, Deployment, FailureMode, Grant, Provider, RouteRequirement};
use crate::config::model::RouteCfg;
use anyhow::{ensure, Context, Result};
use http::HeaderName;
use naway_plugin::{
    headers::Contract, identifier, schema, unique, Hook, Manifest, Package, Runtime,
};
use naway_processor::v1::Phase;
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

pub(in crate::extensions::platform) struct Decision {
    pub(super) provider: Provider,
    pub(super) entries: BTreeMap<String, Phase>,
    pub(super) hook: Hook,
    pub(super) minimum_input: usize,
    pub(super) https: bool,
    audience: Option<String>,
}

pub(in crate::extensions::platform) struct Protection {
    pub(super) proxy: String,
    pub(super) route: String,
    pub(super) service: String,
    pub(super) destination: String,
    pub(in crate::extensions::platform) requirement: RouteRequirement,
    pub(super) header: Option<HeaderName>,
    pub(super) exports: Vec<HeaderName>,
    pub(super) usage: super::quota::Usage,
    pub(in crate::extensions::platform) attempts: Arc<super::invoke::Attempts>,
}

/// 业务作用：为裁决入口只构建已批准的诊断合同，不授予任何请求头或响应头变更能力。
///
/// 参数说明:
/// - `manifest`：含模板的完整签名声明。
/// - `hook`：本次选定的入口。
/// - `grant`：专属于该入口的授权。
///
/// 返回：日志资格与模板逐一匹配才冻结模板，任何多余授权都被拒绝。
pub(in crate::extensions::platform) fn diagnostic_contract(
    manifest: &Manifest,
    hook: &Hook,
    grant: &Grant,
) -> Result<Contract> {
    unique(&grant.log_templates, 64)?;
    ensure!(
        hook.requires.iter().any(|name| name == "log.emit") != grant.log_templates.is_empty(),
        "diagnostic template grant mismatch"
    );
    let mut diagnostics = BTreeMap::new();
    for name in &grant.log_templates {
        let definition = manifest
            .diagnostics
            .get(name)
            .context("unknown processor diagnostic")?;
        diagnostics.insert(name.clone(), definition.clone());
    }
    Ok(Contract {
        principal: None,
        read_status: false,
        read_headers: BTreeSet::new(),
        write_headers: BTreeSet::new(),
        read_trailers: BTreeSet::new(),
        write_trailers: BTreeSet::new(),
        inputs: BTreeMap::new(),
        outputs: BTreeMap::new(),
        diagnostics,
        read_target: BTreeSet::new(),
        read_attempt: false,
        read_terminal: false,
        read_result: false,
        retry_decide: false,
        read_error: false,
        read_lifecycle: false,
        read_body: false,
        write_body: false,
        read_frame: false,
        error_codes: Default::default(),
        field_error_contract: None,
        stop_retry: false,
        skip_cache: false,
        limit_cache_ttl: false,
        handle: false,
        select_upstream: false,
        source_only: false,
        read_zone: false,
        grpc_start: false,
        grpc_end: false,
        event: None,
        event_choice: false,
        prefix: false,
        udp_open: false,
        udp_datagram: false,
        udp_close: false,
        edge: false,
        edge_tenant: false,
        edge_size: false,
        sse_event: false,
        stream_end: false,
        ws_message: false,
        ws_close: false,
        ws_protocols: BTreeSet::new(),
        cache_partitions: BTreeSet::new(),
        reject: false,
    })
}

/// 业务作用：核对每条裁决授权的执行资格、必需能力、可见目标和候选主体合同，禁止拼接不同批准。
///
/// 参数说明:
/// - `grant`：当前工作区授予的输入、输出和资源上限。
/// - `package`：固定摘要的已验签制品。
/// - `entry`：授权明确选中的签名入口。
///
/// 返回：单份授权足以执行该入口才成功，未知阶段、未协商的副作用与越界字段均拒绝。
pub(in crate::extensions::platform) fn check_grant(
    grant: &Grant,
    package: &Package,
    entry: &Hook,
) -> Result<()> {
    let native = matches!(package.manifest.runtime, Runtime::Native { .. });
    let https = package.manifest.runtime.https_decision();
    ensure!(
        (native
            || https
            || matches!(&package.manifest.runtime,Runtime::Grpc{protocol,..} if protocol=="naway.extensions.v1.Processor"))
            && entry.effects == ["read_only"]
            && entry.inputs.is_empty()
            && entry.outputs.is_empty()
            && grant.read_headers.is_empty()
            && grant.write_headers.is_empty()
            && grant.limits.max_memory_bytes.is_none()
            && grant.limits.max_instructions.is_none(),
        "unsupported processor effect, field or budget"
    );
    // HTTPS 账户输入来自一次已确认的固定读取。恢复、选址和主动诊断另有协议与授权。
    ensure!(
        !https
            || (matches!(
                entry.phase.as_str(),
                "authenticate" | "authorize" | "admit" | "sign_attempt"
            ) && grant.principal.as_ref().is_none_or(|issuer| issuer
                .lookup
                .as_ref()
                .is_none_or(|lookup| { lookup.resume.is_none() && lookup.choose.is_none() }))
                && grant.log_templates.is_empty()),
        "unsupported HTTPS decision grant"
    );
    unique(&grant.services, 16)?;
    unique(&grant.target_fields, 6)?;
    unique(&grant.audiences, 32)?;
    for id in grant.services.iter().chain(&grant.audiences) {
        identifier(id)?;
    }
    ensure!(
        native == grant.services.is_empty()
            && grant.prepare.as_ref().is_some_and(|p| p.allow_describe),
        "processor placement and preparation grant required"
    );
    ensure!(
        entry.reads.target.len() == grant.target_fields.len()
            && entry
                .reads
                .target
                .iter()
                .all(|name| grant.target_fields.contains(name)),
        "target field grant mismatch"
    );
    let has = |cap: &str| grant.capabilities.iter().any(|s| s == cap);
    let authenticate = entry.phase == "authenticate";
    ensure!(
        grant.capabilities.iter().all(|cap| match cap.as_str() {
            "native.execute" => native && entry.phase == "authorize",
            "config.read" | "request.target.read" | "log.emit" => true,
            "credential.bearer.read" | "principal.propose" => authenticate,
            "service.call" | "service.call.resume" | "service.choose" => authenticate,
            "lookup.consume" => !native && entry.phase == "authorize",
            "redis.lookup" | "redis.lookup.resume" =>
                authenticate && cfg!(feature = "redis-runtime"),
            "principal.read" =>
                matches!(entry.phase.as_str(), "authorize" | "admit" | "sign_attempt"),
            "authorization.decide" => entry.phase == "authorize",
            "admission.propose" => entry.phase == "admit",
            "signature.select" => entry.phase == "sign_attempt",
            _ => false,
        }),
        "capability not available for processor phase"
    );
    ensure!(
        (entry.phase == "admit") == grant.admission.is_some(),
        "admission grant phase mismatch"
    );
    ensure!(
        has("lookup.consume") == grant.principal_lookup.is_some(),
        "managed lookup consumer capability and grant disagree"
    );
    if let Some(lookup) = &grant.principal_lookup {
        for value in [
            &lookup.binding,
            &lookup.service_ref,
            &lookup.alias,
            &lookup.resource,
            &lookup.revision,
        ] {
            identifier(value)?;
        }
        ensure!(
            entry.reads.lookup.as_deref() == Some(lookup.alias.as_str())
                && entry.reads.principal.is_some()
                && grant.principal_read.is_some()
                && matches!(lookup.transport.as_str(), "https" | "redis"),
            "managed lookup consumer requires its own principal projection"
        );
    } else if !authenticate {
        ensure!(
            entry.reads.lookup.is_none(),
            "missing managed lookup consumer grant"
        );
    }
    unique(&grant.signing_templates, 16)?;
    ensure!(
        (entry.phase == "sign_attempt") != grant.signing_templates.is_empty(),
        "signature template grant phase mismatch"
    );
    for id in &grant.signing_templates {
        identifier(id)?;
    }
    if let Some(admission) = &grant.admission {
        identifier(&admission.policy)?;
        ensure!(
            admission.min_cost > 0
                && admission.min_cost <= admission.max_cost
                && admission.max_cost <= 1_000_000,
            "invalid cost grant"
        );
    }
    if authenticate {
        ensure!(
            u8::from(has("credential.bearer.read"))
                + u8::from(has("redis.lookup"))
                + u8::from(has("service.call"))
                == 1
                && has("principal.propose")
                && grant.principal_read.is_none(),
            "authentication requires a dedicated bearer and principal grant"
        );
        let issuance = grant
            .principal
            .as_ref()
            .context("principal grant required")?;
        ensure!(
            entry.reads.lookup.as_ref() == issuance.lookup.as_ref().map(|g| &g.alias)
                && (!has("service.call.resume") || has("service.call"))
                && (!has("redis.lookup.resume") || has("redis.lookup"))
                && (!has("service.choose") || has("service.call.resume"))
                && has("service.choose")
                    == issuance.lookup.as_ref().is_some_and(|g| g.choose.is_some())
                && (has("redis.lookup.resume") || has("service.call.resume"))
                    == issuance.lookup.as_ref().is_some_and(|g| g.resume.is_some()),
            "lookup input and grant disagree"
        );
        if let Some(read) = &issuance.lookup {
            if let Some(choice) = &read.choose {
                unique(&choice.attributes, 3)?;
                unique(&choice.sources, 8)?;
                for alias in &choice.sources {
                    identifier(alias)?;
                }
                ensure!(
                    choice.max_nodes <= 32
                        && (choice.max_nodes != 0
                            || (!choice.sources.is_empty() && choice.attributes.is_empty()))
                        && choice
                            .attributes
                            .iter()
                            .all(|name| { matches!(name.as_str(), "region" | "zone" | "subzone") }),
                    "invalid HTTPS account choice scope"
                );
            }
            if let Some(resume) = &read.resume {
                ensure!(
                    (1..=grant.limits.max_in_flight).contains(&resume.max_suspended)
                        && (1024..=524288).contains(&resume.max_exchange_bytes)
                        && grant.limits.max_output_bytes >= 192,
                    "invalid lookup continuation limits"
                );
            }
            identifier(&read.resource)?;
            identifier(&read.revision)?;
            ensure!(
                (has("redis.lookup") || has("service.call"))
                    && issuance.kinds.len() == 1
                    && grant.audiences.len() == 1
                    && (1..=65536).contains(&read.max_bytes)
                    && (1..=grant.limits.timeout_ms).contains(&read.timeout_ms),
                "invalid managed lookup grant"
            );
        }
        identifier(&issuance.issuer)?;
        unique(&issuance.kinds, 16)?;
        for kind in &issuance.kinds {
            identifier(kind)?;
        }
        ensure!(
            !issuance.kinds.is_empty()
                && (1..=86400000).contains(&issuance.max_age_ms)
                && !grant.audiences.is_empty()
                && schema::at(&package.schema, &issuance.audience_from_config)?["type"] == "string",
            "invalid principal limits or audience"
        );
        let proposal = entry.proposes.as_ref().context("missing proposal schema")?;
        schema::check_projection(&proposal.schema, &issuance.data)?;
        proposal.data.covered_by(Some(&issuance.data))?;
    } else {
        ensure!(
            (entry.phase == "authorize" && has("authorization.decide")
                || entry.phase == "admit" && has("admission.propose")
                || entry.phase == "sign_attempt" && has("signature.select"))
                && grant.principal.is_none()
                && grant.audiences.is_empty()
                && entry.reads.principal.is_some() == grant.principal_read.is_some(),
            "unsupported processor phase or identity grant"
        );
        if let Some(read) = &entry.reads.principal {
            read.covered_by(grant.principal_read.as_ref())?;
        }
    }
    diagnostic_contract(&package.manifest, entry, grant)?;
    Ok(())
}

impl Decision {
    /// 试跑只接受发行合同允许的合成主体，不能通过样本向读取者补入发行者未获准的字段。
    pub(in crate::extensions::platform) fn accepts_sample(&self, data: &Value) -> bool {
        self.hook.proposes.as_ref().is_some_and(|p| {
            schema::validate(&p.schema, data, false).is_ok()
                && p.data.project(data).is_ok_and(|view| view == *data)
        })
    }

    /// 业务作用：要求依赖服务部署锁的操作显式核对执行方式，原生入口不得取用远端签名材料。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：只对具名远端通道提供同代部署记录，其他执行方式拒绝。
    pub(super) fn deployment(&self) -> Result<&Deployment> {
        match &self.provider {
            Provider::Remote(record) => Ok(record),
            #[cfg(feature = "native-plugins")]
            Provider::Native(_) => anyhow::bail!("remote processor required"),
        }
    }

    /// 业务作用：在参数覆盖完成后锁定受众和可协商入口，阻止绑定通过参数切换到未批准受众。
    ///
    /// 参数说明:
    /// - `provider`：节点独立确认的服务身份或专用原生进程计划。
    /// - `grant`：单个入口的完整授权。
    /// - `manifest`：包内应当由目标服务实现的入口表。
    /// - `entry`：当前绑定唯一调用的入口。
    /// - `binding`：安装方的生效方法和失败行为。
    /// - `config`：通过参数合同检查的可见字段。
    ///
    /// 返回：冻结绑定的裁决投影与最小输入预算，条件跳过和失败开放均不能用于裁决。
    pub(in crate::extensions::platform) fn new(
        provider: Provider,
        grant: &Grant,
        manifest: &Manifest,
        entry: &Hook,
        binding: &Binding,
        config: &Value,
    ) -> Result<Self> {
        ensure!(
            binding.failure_mode == FailureMode::Closed && binding.when.is_none(),
            "processor decisions must fail closed"
        );
        let audience = if let Some(issuance) = &grant.principal {
            let value = config
                .pointer(&issuance.audience_from_config)
                .and_then(Value::as_str)
                .context("audience must be projected")?;
            ensure!(
                grant.audiences.iter().any(|s| s == value),
                "unapproved authentication audience"
            );
            Some(value.to_owned())
        } else {
            None
        };
        let mut entries = BTreeMap::new();
        for hook in &manifest.hooks {
            let phase = match hook.phase.as_str() {
                "authenticate" => Phase::Authenticate,
                "authorize" => Phase::Authorize,
                "admit" => Phase::Admit,
                "sign_attempt" => Phase::SignAttempt,
                _ => anyhow::bail!("unknown processor phase"),
            };
            entries.insert(hook.entry.clone(), phase);
        }
        let lookup = grant.principal.as_ref().and_then(|g| g.lookup.as_ref());
        let https = manifest.runtime.https_decision();
        let minimum_input = if https || lookup.is_some_and(|g| g.resume.is_some()) {
            256
        } else {
            64
        } + serde_json::to_vec(config)?.len()
            + binding.id.len()
            + binding.entry.len()
            + manifest.plugin().len()
            + lookup.and_then(|g| g.choose.as_ref()).map_or(0, |scope| {
                let nodes = scope.max_nodes * (40 + 68 * scope.attributes.len());
                let sources = scope.sources.len() * 172;
                nodes.max(sources)
            });
        ensure!(
            grant.limits.max_input_bytes >= minimum_input
                && grant.limits.max_output_bytes
                    >= if https {
                        128
                    } else {
                        64
                    },
            "processor grant cannot carry required fields"
        );
        if let Some(issuer) = grant.principal.as_ref().filter(|g| g.lookup.is_some()) {
            #[cfg(not(feature = "native-plugins"))]
            let Provider::Remote(record) = &provider;
            #[cfg(feature = "native-plugins")]
            let record = match &provider {
                Provider::Remote(record) => record,
                // 查询许可必须绑定远端部署的资源版本，原生执行方式没有相应的部署记录。
                Provider::Native(_) => anyhow::bail!("lookup requires gRPC"),
            };
            let read = issuer.lookup.as_ref().context("missing lookup grant")?;
            let approved = if super::http_accounts::selected(grant) {
                record
                    .http_lookup
                    .as_ref()
                    .context("managed HTTPS lookup resource missing")?
                    .accepts(read, issuer, audience.as_deref())
            } else {
                #[cfg(feature = "redis-runtime")]
                {
                    record
                        .lookup
                        .as_ref()
                        .context("managed Redis lookup resource missing")?
                        .accepts(read, issuer, audience.as_deref())
                }
                #[cfg(not(feature = "redis-runtime"))]
                {
                    anyhow::bail!("managed Redis lookup requires redis-runtime")
                }
            };
            ensure!(
                approved && read.timeout_ms <= binding.timeout_ms,
                "managed lookup outside grant"
            );
        }
        Ok(Self {
            provider,
            entries,
            minimum_input,
            https,
            hook: entry.clone(),
            audience,
        })
    }
}

/// 业务作用：只用规范化后不改变路径含义的字面量证明资源范围。
///
/// 参数说明:
/// - `path`：路由或保护规则中的绝对路径。
///
/// 返回：可逐段比较且不含编码、父级引用或空段歧义时成立。
pub(super) fn literal(path: &str) -> bool {
    path.starts_with('/')
        && !path.contains("//")
        && !path.split('/').any(|part| matches!(part, "." | ".."))
        && path
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.' | b'~'))
}

/// 业务作用：将独立资源保护与同一代理下的全部路由交叉核对，避免仅按路由名覆盖同一路径。
///
/// 参数说明:
/// - `proxy`：资源真正接收请求的入口。
/// - `routes`：该入口已物化的全部路由。
/// - `requirements`：尚待消费的工作区保护要求。
///
/// 返回：每个保护目标都有明确的路径与方法，其他路由无法命中同一资源时成功；不确定的重叠拒绝发布。
pub(in crate::extensions::platform) fn check_resources<'a>(
    proxy: &str,
    routes: &[RouteCfg],
    requirements: impl Iterator<Item = &'a RouteRequirement>,
) -> Result<()> {
    for rule in requirements.filter(|rule| {
        rule.target.proxy == proxy
            && (rule.authentication.is_some()
                || !rule.required_rates.is_empty()
                || !rule.required_queues.is_empty()
                || !rule.required_concurrency.is_empty()
                || rule.subrequest_policy.is_some()
                || rule.usage_settlement.is_some()
                || rule.session_policy.is_some()
                || rule.pre_auth_policy.is_some()
                || rule.dependency_policy.is_some()
                || rule.body_work_policy.is_some()
                || rule.tunnel_policy.is_some()
                || rule.fanout_policy.is_some()
                || rule.delivery_policy.is_some()
                || rule.pressure_policy.is_some()
                || rule.cache_miss_policy.is_some())
    }) {
        let Some(resource) = rule.resource.as_ref() else {
            anyhow::bail!("identity protection requires a resource range");
        };
        unique(&resource.methods, 32)?;
        ensure!(
            resource.proxy == proxy
                && !resource.methods.is_empty()
                && literal(&resource.path_prefix),
            "invalid protected resource"
        );
        let expected = resource
            .methods
            .iter()
            .map(String::as_str)
            .collect::<BTreeSet<_>>();
        for route in routes {
            let target = route.id == rule.target.route;
            let mut methods = route
                .predicates
                .iter()
                .filter_map(|item| item.strip_prefix("Method="));
            let selected = methods
                .next()
                .map(|list| list.split(',').map(str::trim).collect::<BTreeSet<_>>());
            if !target
                && selected
                    .as_ref()
                    .is_some_and(|set| set.is_disjoint(&expected))
            {
                continue;
            }
            let mut paths = route
                .predicates
                .iter()
                .filter_map(|item| item.strip_prefix("PathExact="));
            // 不能证明重写、通配或兜底路径不覆盖保护资源时，不能只信任当前的匹配优先级。
            let path = paths
                .next()
                .context("cannot prove protected path disjointness")?;
            ensure!(
                paths.next().is_none() && literal(path),
                "ambiguous protected resource path"
            );
            if target {
                ensure!(
                    path.starts_with(&resource.path_prefix)
                        && selected.as_ref() == Some(&expected)
                        && methods.next().is_none(),
                    "protected route no longer covers declared resource"
                );
            } else {
                ensure!(
                    !path.starts_with(&resource.path_prefix),
                    "overlapping route on protected resource"
                );
            }
        }
    }
    Ok(())
}

impl Protection {
    /// 业务作用：为普通业务路由冻结一个主体发行者、后续授权链和最终身份头，拒绝不可证明的分支。
    ///
    /// 参数说明:
    /// - `proxy`：实际入口。
    /// - `route`：实际业务目标与匹配声明。
    /// - `requirement`：独立持有的保护下限。
    /// - `active`：已显式启用的绑定。
    ///
    /// 返回：没有裁决时不创建保护上下文。缺少必需发行者、字段越权或业务目标不一致均导致整代拒绝。
    pub(in crate::extensions::platform) fn compile(
        proxy: &str,
        route: &RouteCfg,
        requirement: Option<&RouteRequirement>,
        active: &BTreeMap<String, Arc<Bound>>,
    ) -> Result<Option<Self>> {
        let decisions = active.values().filter(|bound| bound.decision.is_some());
        if decisions.clone().next().is_none()
            && requirement.is_none_or(|rule| rule.authentication.is_none())
        {
            ensure!(
                active.values().all(|b| b.grant.principal_output.is_none()),
                "principal export requires authentication"
            );
            return Ok(None);
        }
        let rule = requirement.context("processor requires an independent route policy")?;
        let auth = rule
            .authentication
            .as_ref()
            .context("authentication policy missing")?;
        ensure!(auth.mode == "required", "unsupported authentication mode");
        identifier(&auth.kind)?;
        identifier(&auth.issuer)?;
        identifier(&auth.audience)?;
        // 两套账本不能联合提交。拒绝把分别生效的扣减误作一次全有或全无的主体准入。
        ensure!(
            rule.quota.is_none()
                || route
                    .traffic_limit
                    .as_ref()
                    .is_none_or(|traffic| traffic.quota.is_none()),
            "processor quota and traffic_limit quota cannot charge the same route"
        );
        // 身份在最终发送点写入。无法证明经过该边界的本地响应、镜像和多协议路径不可使用该策略。
        direct_route(route)?;
        let uri = route.uri.parse::<http::Uri>()?;
        ensure!(
            matches!(uri.scheme_str(), Some("http" | "https" | "lb"))
                && uri.query().is_none()
                && matches!(uri.path(), "" | "/"),
            "processor must target a stable HTTP service"
        );
        let service = uri
            .authority()
            .context("processor route service missing")?
            .as_str()
            .to_owned();
        ensure!(!service.contains('@'), "invalid processor route service");
        let mut issuers = decisions
            .clone()
            .filter(|bound| bound.binding.phase == "authenticate");
        let issuer = issuers.next().context("required authentication missing")?;
        ensure!(
            issuers.next().is_none(),
            "multiple plugin principal issuers"
        );
        let grant = issuer
            .grant
            .principal
            .as_ref()
            .context("issuer grant missing")?;
        let decision = issuer.decision.as_ref().context("issuer runtime missing")?;
        ensure!(
            grant.issuer == auth.issuer
                && grant.kinds.contains(&auth.kind)
                && decision.audience.as_deref() == Some(&auth.audience),
            "authentication does not meet route policy"
        );
        let proposal = decision
            .hook
            .proposes
            .as_ref()
            .context("principal contract missing")?;
        let mut priced = false;
        let mut signer = false;
        for bound in decisions {
            if let Some(consumer) = &bound.grant.principal_lookup {
                let transport = if super::http_accounts::selected(&issuer.grant) {
                    "https"
                } else {
                    "redis"
                };
                // 逻辑别名可能在不同部署中重名，先复验实际生产者、传输和资源修订再允许复用。
                ensure!(
                    rule.required_bindings.contains(&bound.binding.id)
                        && consumer.binding == issuer.binding.id
                        && consumer.service_ref == decision.deployment()?.id
                        && consumer.transport == transport
                        && grant.lookup.as_ref().is_some_and(|lookup| {
                            consumer.alias == lookup.alias
                                && consumer.resource == lookup.resource
                                && consumer.revision == lookup.revision
                        }),
                    "managed lookup consumer does not match the required authentication source"
                );
            }
            if bound.binding.phase == "sign_attempt" {
                let signing = rule
                    .signing
                    .as_ref()
                    .context("missing mandatory signing policy")?;
                // 输出槽只允许一个决定者。删掉入口或将同名绑定改作其他阶段都不能降级为无签名发送。
                ensure!(
                    !signer
                        && signing.binding == bound.binding.id
                        && rule.required_bindings.contains(&signing.binding)
                        && signing.templates == bound.grant.signing_templates
                        && rule.upstream_identity.is_some()
                        && !route.preserve_host,
                    "ambiguous or unapproved request signing"
                );
                let path = route
                    .predicates
                    .iter()
                    .find_map(|item| item.strip_prefix("PathExact="))
                    .context("signing requires an exact path")?;
                bound
                    .decision
                    .as_ref()
                    .context("missing signature decision")?
                    .check_templates(&bound.grant, &service, path)?;
                signer = true;
            }
            if let Some(admission) = &bound.grant.admission {
                // 每个强制策略只有一个成本来源，移除该绑定不能隐式改成固定单次成本。
                ensure!(
                    !priced
                        && rule.required_bindings.contains(&bound.binding.id)
                        && rule
                            .quota
                            .as_ref()
                            .is_some_and(|quota| quota.policy == admission.policy
                                && quota.limit >= u64::from(admission.max_cost)),
                    "ambiguous, optional or mismatched admission provider"
                );
                priced = true;
            }
            if let Some(read) = bound
                .decision
                .as_ref()
                .and_then(|entry| entry.hook.reads.principal.as_ref())
            {
                schema::check_projection(&proposal.schema, read)?;
                read.covered_by(Some(&proposal.data))?;
                if let Some(limit) = &bound.grant.principal_read {
                    schema::check_projection(&proposal.schema, limit)?;
                }
            }
        }
        ensure!(
            rule.signing.is_some() == signer,
            "mandatory request signing unavailable"
        );
        if let Some(check) = &rule.authorization {
            unique(&check.contains_all, 64)?;
            let definition = schema::at(&proposal.schema, &check.path)?;
            ensure!(
                check.source == "principal"
                    && !check.contains_all.is_empty()
                    && check
                        .contains_all
                        .iter()
                        .all(|value| !value.is_empty() && value.len() <= 256)
                    && definition["type"] == "array"
                    && definition["items"]["type"] == "string",
                "permission check requires a declared string list"
            );
            naway_plugin::Projection {
                mode: "paths".into(),
                paths: vec![check.path.clone()],
                subtrees: Vec::new(),
            }
            .covered_by(Some(&proposal.data))?;
        }
        let header = if let Some(output) = &rule.upstream_identity {
            let name = HeaderName::from_bytes(output.subject_header.as_bytes())?;
            ensure!(
                output.service == service
                    && !output.forward_bearer
                    && name.as_str().starts_with("x-")
                    && !naway_plugin::headers::protected(name.as_str())
                    && !matches!(
                        name.as_str(),
                        "x-real-ip"
                            | "x-request-id"
                            | "x-client-ip"
                            | "x-original-uri"
                            | "x-http-method-override"
                    ),
                "invalid identity header or target"
            );
            ensure!(
                active.values().all(|bound| {
                    // 业务端可能合并头与尾部，宿主主体字段在两个方向都必须保持专用。
                    !bound.contract.read_trailers.contains(name.as_str())
                        && !bound.contract.write_trailers.contains(name.as_str())
                        && (bound.binding.phase != "request_headers"
                            || (!bound.contract.write_headers.contains(name.as_str())
                                && !bound.contract.read_headers.contains(name.as_str())))
                }),
                "reserved identity header cannot be a plugin field"
            );
            Some(name)
        } else {
            None
        };
        // 读者、发行者、受众、业务目的地和唯一出口按同一条实际路由联合审批。
        let mut exports = Vec::new();
        for (id, bound) in active {
            let Some(output) = &bound.grant.principal_output else {
                continue;
            };
            let read = bound
                .contract
                .principal
                .as_ref()
                .context("missing principal projection")?;
            schema::check_projection(&proposal.schema, read)?;
            read.covered_by(Some(&proposal.data))?;
            let name = bound
                .contract
                .write_headers
                .first()
                .context("missing principal output header")?;
            ensure!(
                output.issuer==auth.issuer && output.kind==auth.kind && output.audience==auth.audience
                && uri.scheme_str()==Some("lb") && output.service==service
                && rule.required_bindings.contains(id)
                && naway_plugin::headers::trailer_field(name)
                && header.as_ref().is_none_or(|h|h.as_str()!=name)
                && active.iter().all(|(other,reader)| {
                    !reader.contract.read_headers.contains(name)
                    && (other==id||!reader.contract.write_headers.contains(name))
                    && !reader.contract.read_trailers.contains(name)
                    && !reader.contract.write_trailers.contains(name)
                }),"principal export must be mandatory, isolated and approved for this identity and upstream"
            );
            exports.push(HeaderName::from_bytes(name.as_bytes())?);
        }
        Ok(Some(Self {
            exports,
            proxy: proxy.to_owned(),
            route: route.id.clone(),
            service,
            destination: route.uri.clone(),
            requirement: rule.clone(),
            header,
            usage: Default::default(),
            attempts: Arc::default(),
        }))
    }
}

/// 业务作用: 限制身份与计量保护只使用支持最终发送复验的转发形态。
///
/// 参数说明:
/// - `route`：将附加保护要求的候选路由。
///
/// 返回: 普通固定回源满足约束时通过。改派、重试或协议组合无法证明时拒绝。
pub(super) fn direct_route(route: &RouteCfg) -> Result<()> {
    ensure!(
        route.filters.is_empty(),
        "processor requires a direct HTTP route"
    );
    check_direct_target(route)
}

/// 业务作用: 让受保护的回源只复用具有单一请求归属的新鲜本机缓存。
/// 参数说明:
/// - `route`：宣布普通回源及可选本机缓存的路由。
///
/// 返回: 精确回源及单一本机缓存通过，后台刷新、共享缓存和其它过滤器使候选失败。
pub(super) fn direct_route_with_cache(route: &RouteCfg) -> Result<()> {
    check_direct_target(route)?;
    match route.filters.as_slice() {
        [] => Ok(()),
        [filter] => {
            ensure!(
                filter.split_ascii_whitespace().next() == Some("proxy_cache")
                    && crate::routing::parse_proxy_cache(filter)?
                        .is_some_and(|cache| { !cache.l2_enabled() && !cache.stale_enabled() }),
                "protected forwarding allows only one fresh local cache filter"
            );
            Ok(())
        }
        _ => anyhow::bail!("protected forwarding allows only one fresh local cache filter"),
    }
}

/// 业务作用: 确认请求只交付到已经批准的普通固定目标。
/// 参数说明:
/// - `route`：附加受管保护的候选目标。
///
/// 返回: 排除会改变交付方式或并行发送的路由形态。
pub(super) fn check_direct_target(route: &RouteCfg) -> Result<()> {
    ensure!(
        route.layer.is_none()
            && route.serve.is_none()
            && route.cgi.is_none()
            && route.webdav.is_none()
            && route.media.is_none()
            && route.gateway_redirect.is_none()
            && route.hedge.is_none()
            && route.upstream_credentials.is_empty()
            && route.inference_pool.is_none()
            && route.bff_aggregation.is_none()
            && route.dubbo.is_none()
            && route.mock_response.is_none()
            && route.forward_proxy.is_none()
            && route.ws_frame.is_none()
            && route.webtransport.is_none()
            && route.agent.is_none()
            && route.grpc_edge.is_none()
            && route.grpc_transcoding.is_none()
            && route.llm.is_none()
            && route.degraphql.is_none(),
        "processor requires a direct HTTP route"
    );
    Ok(())
}
