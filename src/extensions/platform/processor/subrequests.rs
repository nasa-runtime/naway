//! 子请求按冻结的受众、路径和字段授权。每份许可只能在传输交接时使用一次。

use super::super::{
    compile, lifecycle::Lease, model, trace::Trace, Bound, Catalog, HeaderPermit, Plan,
};
use crate::{
    config::model::{GatewayConfig, RouteCfg},
    control::ownership::OwnershipCatalog,
    routing::{BffAggregationPolicy, BffTargetPolicy},
};
use anyhow::{ensure, Context, Result};
use http::{HeaderName, Method, Uri};
use naway_builtin_boundary_policy::SUBREQUEST;
use naway_plugin::{digest, identifier, subrequest::Target};
use serde_json::json;
use std::{
    collections::BTreeMap,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, OnceLock,
    },
};

type Key = (String, String);

pub(in crate::extensions::platform) struct Rules(BTreeMap<Key, model::SubrequestPolicy>);

pub(in crate::extensions::platform) struct Operation {
    position: usize,
    recipients: BTreeMap<String, Recipient>,
}

struct Recipient {
    origin: String,
    path: String,
    destination: Uri,
    headers: Vec<HeaderName>,
}

impl Rules {
    /// 业务作用: 收集部署方声明的子目标授权，确保每个绑定只有一个来源。
    ///
    /// 参数说明:
    /// - `spec`：本候选的独立插件目录。
    ///
    /// 返回: 成功时得到路由编译所需的声明索引。重复身份或超出数量上限时拒绝候选。
    pub(in crate::extensions::platform) fn new(spec: &model::Extensions) -> Result<Self> {
        ensure!(
            spec.subrequest_policies.len() <= 128,
            "too many subrequest policies"
        );
        let mut policies = BTreeMap::new();
        for policy in &spec.subrequest_policies {
            for id in [&policy.id, &policy.proxy, &policy.route, &policy.binding] {
                identifier(id)?;
            }
            ensure!(
                (1..=16).contains(&policy.targets.len())
                    && policies
                        .insert(
                            (policy.workspace.clone(), policy.binding.clone()),
                            policy.clone()
                        )
                        .is_none(),
                "invalid subrequest policy count or binding"
            );
        }
        Ok(Self(policies))
    }

    /// 业务作用: 由宿主签发固定只读聚合入口的本地处理器权限。
    ///
    /// 参数说明:
    /// - `binding`：部署方显式启用的内置阶段。
    /// - `cfg`：实际代理和路由目录。
    /// - `catalog`：当前待批准的权限目录。
    /// - `ownership`：工作区和路由归属权威。
    ///
    /// 返回: 同一工作区拥有目标且插件身份及失败语义正确时，生成 GET 绑定。
    pub(in crate::extensions::platform) fn builtin(
        &self,
        binding: &model::Binding,
        cfg: &GatewayConfig,
        catalog: &Catalog,
        ownership: &OwnershipCatalog,
    ) -> Result<Bound> {
        let policy = self
            .0
            .get(&(binding.workspace.clone(), binding.id.clone()))
            .context("subrequest policy missing")?;
        let source = binding
            .builtin
            .as_ref()
            .context("subrequest builtin missing")?;
        let route = if cfg.proxies.is_empty() && policy.proxy == "default" {
            &cfg.routes
        } else {
            &cfg.proxies
                .iter()
                .find(|proxy| proxy.id == policy.proxy)
                .context("subrequest proxy missing")?
                .routes
        }
        .iter()
        .find(|route| route.id == policy.route)
        .context("subrequest route missing")?;
        ensure!(
            source.id == SUBREQUEST.id
                && source.api == SUBREQUEST.api
                && binding.entry == SUBREQUEST.entry
                && binding.installation.is_empty()
                && binding.grant.is_empty()
                && binding.config == json!({})
                && binding.inputs.is_empty()
                && binding.order == 0
                && binding.when.is_none()
                && binding.failure_mode == model::FailureMode::Closed
                && (1..=5000).contains(&binding.timeout_ms)
                && (binding.methods.is_empty() || binding.methods == ["GET"])
                && route.bff_aggregation.is_some()
                && compile::owner(ownership, &policy.proxy, &policy.route)? == binding.workspace,
            "invalid builtin subrequest authorization"
        );
        let artifact = digest(SUBREQUEST.implementation);
        let grant = Arc::new(model::Grant {
            id: format!("@builtin.{}", binding.id),
            workspace: binding.workspace.clone(),
            artifact: artifact.clone(),
            phase: binding.phase.clone(),
            entry: binding.entry.clone(),
            scope: model::Scope {
                proxy: policy.proxy.clone(),
                routes: vec![policy.route.clone()],
                methods: vec!["GET".to_owned()],
            },
            limits: model::Limits {
                timeout_ms: binding.timeout_ms,
                max_in_flight: 64,
                ..Default::default()
            },
            ..Default::default()
        });
        let access = catalog.control.issue(
            grant.clone(),
            "naway",
            ownership
                .binding(&binding.workspace)
                .map(|value| value.owner),
        )?;
        let identity = digest(&serde_json::to_vec(&(binding, &*grant, policy))?);
        Ok(Bound {
            binding: binding.clone(),
            grant,
            access,
            slot: OnceLock::new(),
            plugin: source.id.clone(),
            artifact,
            methods: ["GET".to_owned()].into(),
            when: None,
            config: json!({}),
            contract: Default::default(),
            decision: None,
            remote_headers: None,
            rate: None,
            claim: false,
            response_seal: false,
            input_contracts: Default::default(),
            output_contracts: Default::default(),
            warn_on_err: binding.warn_on_err.unwrap_or_default(),
            revoked: false,
            identity,
        })
    }

    /// 业务作用: 把独立要求与实际聚合目标、字段投影和入口精确路径一起冻结。
    ///
    /// 参数说明:
    /// - `route`：物化后的路由声明。
    /// - `requirement`：独立于插件启用引用的保护要求。
    /// - `plan`：当前路由待发布的插件执行计划。
    ///
    /// 返回: 同一范围只有一个授权入口，且每个批准的受众都能安全投影时登记操作。
    pub(in crate::extensions::platform) fn link(
        &mut self,
        route: &RouteCfg,
        requirement: Option<&model::RouteRequirement>,
        plan: &mut Plan,
    ) -> Result<()> {
        let expected = requirement.and_then(|rule| rule.subrequest_policy.as_deref());
        let mut matches = plan
            .steps
            .iter()
            .enumerate()
            .filter(|(_, step)| step.binding.binding.phase == "authorize_subrequest");
        let Some((position, step)) = matches.next() else {
            ensure!(
                expected.is_none(),
                "required subrequest authorization missing"
            );
            return Ok(());
        };
        let binding = &step.binding.binding;
        let policy = self
            .0
            .remove(&(binding.workspace.clone(), binding.id.clone()))
            .context("subrequest authorization has no approved policy")?;
        let resource = requirement
            .and_then(|rule| rule.resource.as_ref())
            .context("subrequest route resource missing")?;
        let path = route
            .predicates
            .iter()
            .find_map(|predicate| predicate.strip_prefix("PathExact="))
            .context("subrequest route requires an exact path")?;
        let config = route
            .bff_aggregation
            .as_ref()
            .context("BFF route missing")?;
        // 禁止额外发送路径和转发头改写，以免派发后的字段或受众与许可不同。
        ensure!(
            binding.builtin.is_some()
                && expected == Some(policy.id.as_str())
                && matches.next().is_none()
                && route.predicates.len() == 2
                && route
                    .predicates
                    .iter()
                    .any(|predicate| predicate == "Method=GET")
                && super::policy::literal(path)
                && resource.path_prefix == path
                && resource.proxy == policy.proxy
                && resource.methods == ["GET"]
                && route.filters.is_empty()
                && route.upstream_credentials.is_empty()
                && !route.preserve_host
                && route.grpc_transcoding.is_none()
                && route.early_data.is_none()
                && route.entry_group.is_none()
                && route.layer.is_none()
                && route.hedge.is_none()
                && plan.steps.iter().all(|step| matches!(
                    step.binding.binding.phase.as_str(),
                    "route_matched"
                        | "request_headers"
                        | "response_headers"
                        | "on_error"
                        | "complete"
                        | "authorize_subrequest"
                )),
            "subrequest authorization requires an exact BFF GET route"
        );
        let bff = BffAggregationPolicy::build(config)?;
        let mut recipients = BTreeMap::new();
        for approved in &policy.targets {
            let actual = bff
                .targets
                .iter()
                .find(|target| target.id.as_ref() == approved.id)
                .context("approved subrequest recipient unavailable")?;
            let origin = approved.uri.trim_end_matches('/');
            let uri: Uri = origin
                .parse()
                .context("invalid approved subrequest origin")?;
            let allow = Target {
                id: &approved.id,
                origin,
                path: &approved.path,
            };
            let candidate = Target {
                id: &actual.id,
                origin: &actual.uri,
                path: &actual.path,
            };
            ensure!(
                matches!(uri.scheme_str(), Some("http" | "https"))
                    && uri
                        .authority()
                        .is_some_and(|authority| !authority.as_str().contains('@'))
                    && uri.query().is_none()
                    && uri.path() == "/"
                    && !approved.path.contains('?')
                    && (SUBREQUEST.authorize)(&allow, &candidate)
                    && approved.headers.len() <= 32,
                "approved subrequest destination differs from fixed direct target"
            );
            let mut headers = Vec::with_capacity(approved.headers.len());
            for raw in &approved.headers {
                let name: HeaderName = raw.parse().context("invalid subrequest field name")?;
                ensure!(
                    actual.forward_headers.contains(&name)
                        && !headers.contains(&name)
                        && !matches!(
                            name.as_str(),
                            "forwarded"
                                | "traceparent"
                                | "tracestate"
                                | "baggage"
                                | "b3"
                                | "content-type"
                                | "grpc-timeout"
                                | "proxy-connection"
                                | "keep-alive"
                        )
                        && !name.as_str().starts_with("x-forwarded-")
                        && !name.as_str().starts_with("x-client-cert")
                        && !name.as_str().starts_with("x-b3-")
                        && !matches!(
                            name.as_str(),
                            "x-real-ip" | "x-request-id" | "x-original-request-id"
                        ),
                    "subrequest field is outside the approved projection"
                );
                headers.push(name);
            }
            ensure!(
                recipients
                    .insert(
                        approved.id.clone(),
                        Recipient {
                            origin: origin.to_owned(),
                            path: approved.path.clone(),
                            destination: format!("{origin}{}", approved.path).parse()?,
                            headers,
                        }
                    )
                    .is_none(),
                "duplicate subrequest recipient"
            );
        }
        plan.digest = digest(&serde_json::to_vec(&(&plan.digest, &policy, config))?);
        plan.required.insert(binding.id.clone());
        plan.subrequests = Some(Operation {
            position,
            recipients,
        });
        Ok(())
    }

    /// 业务作用: 防止未生效的独立子目标策略进入活动计划。
    ///
    /// 参数说明: 无。
    ///
    /// 返回: 所有规则均已挂载时通过，遗留孤立规则时拒绝候选。
    pub(in crate::extensions::platform) fn finish(&self) -> Result<()> {
        ensure!(self.0.is_empty(), "subrequest policy not attached");
        Ok(())
    }
}

pub(crate) struct ContextPermit {
    lease: Arc<Lease>,
    used: Vec<bool>,
    trace: Trace,
}

impl ContextPermit {
    /// 业务作用: 捕获完成父请求检查后的同代许可边界，供子目标分别派发。
    ///
    /// 参数说明:
    /// - `lease`：已冻结的路由许可。
    /// - `used`：父请求已进入的插件步骤。
    /// - `trace`：宿主继续使用的本机诊断上下文。
    ///
    /// 返回: 路由启用子目标授权时提供上下文，否则返回空。
    pub(in crate::extensions::platform) fn capture(
        lease: &Arc<Lease>,
        used: &[bool],
        trace: &Trace,
    ) -> Option<Self> {
        let operation = lease.plan.subrequests.as_ref()?;
        let mut used = used.to_vec();
        used[operation.position] = true;
        Some(Self {
            lease: lease.clone(),
            used,
            trace: trace.clone(),
        })
    }

    /// 业务作用: 每个子目标单独核验批准范围，让发送许可与批准的字段绑定。
    ///
    /// 参数说明:
    /// - `target`：BFF 已物化的只读目标。
    ///
    /// 返回: 允许时给出字段名单和一次发送资格；失权或未批准时禁止该目标派发。
    pub(crate) fn authorize(&self, target: &BffTargetPolicy) -> Result<Selection<'_>> {
        let operation = self
            .lease
            .plan
            .subrequests
            .as_ref()
            .context("subrequest plan missing")?;
        let step = &self.lease.plan.steps[operation.position];
        let span = self.trace.span("binding", Some(operation.position), None);
        span.dispatched();
        step.metrics.calls.fetch_add(1, Ordering::Relaxed);
        let result = (|| {
            // 先检查同代授权，再执行受众比对。局部裁决与真正发送各自复验权限。
            let _gate = self.lease.validate_submission(&self.used)?;
            let slot = self.lease.slots[operation.position]
                .as_ref()
                .context("subrequest grant missing")?;
            let _capacity = slot
                .permit()
                .map_err(|_| anyhow::anyhow!("subrequest capacity exhausted"))?;
            let recipient = operation
                .recipients
                .get(target.id.as_ref())
                .context("recipient denied")?;
            let approved = Target {
                id: &target.id,
                origin: &recipient.origin,
                path: &recipient.path,
            };
            let candidate = Target {
                id: &target.id,
                origin: &target.uri,
                path: &target.path,
            };
            ensure!(
                (SUBREQUEST.authorize)(&approved, &candidate),
                "subrequest destination denied"
            );
            Ok(Selection {
                headers: &recipient.headers,
                receipt: Receipt {
                    permit: HeaderPermit {
                        lease: self.lease.clone(),
                        send: self.lease.send_permissions(&self.used),
                    },
                    destination: recipient.destination.clone(),
                    submitted: Arc::new(AtomicBool::new(false)),
                },
            })
        })();
        if result.is_ok() {
            step.metrics.continued.fetch_add(1, Ordering::Relaxed);
            span.finish("continued");
        } else {
            step.metrics.denied.fetch_add(1, Ordering::Relaxed);
            span.finish("denied");
        }
        result
    }
}

pub(crate) struct Selection<'a> {
    pub headers: &'a [HeaderName],
    pub receipt: Receipt,
}

#[derive(Clone)]
pub(crate) struct Receipt {
    pub permit: HeaderPermit,
    destination: Uri,
    submitted: Arc<AtomicBool>,
}

impl Receipt {
    /// 业务作用: 确认授权子请求经过同一代路由和原始固定出口。
    ///
    /// 参数说明:
    /// - `plan`：当前转发使用的路由计划。
    /// - `method`：本次实际的方法。
    /// - `origin`：调用者提交的固定目标。
    /// - `path`：调用者提交的固定路径。
    ///
    /// 返回: 同一路由、GET、受众及路径均相符时允许进入传输准备。
    pub(crate) fn matches(
        &self,
        plan: &Arc<Plan>,
        method: &Method,
        origin: Option<&str>,
        path: Option<&str>,
    ) -> bool {
        Arc::ptr_eq(&self.permit.lease.plan, plan)
            && method == Method::GET
            && path == Some(self.destination.path())
            && origin
                .and_then(|value| value.parse::<Uri>().ok())
                .is_some_and(|value| {
                    value.authority() == self.destination.authority()
                        && value.scheme() == self.destination.scheme()
                        && value.query().is_none()
                        && value.path() == "/"
                })
    }

    /// 业务作用: 在传输持有复验读门期间登记一次真实子请求发送。
    ///
    /// 参数说明:
    /// - `uri`：最终发送的 URI。
    ///
    /// 返回: 固定完整目的地址一致且凭据首次使用时允许移交。
    pub(crate) fn submit(&self, uri: &Uri) -> bool {
        *uri == self.destination && !self.submitted.swap(true, Ordering::AcqRel)
    }
}
