//! 每次回源尝试借用同一次请求的属性，在独立副本中执行逐次字段策略。

use super::{AttemptFacts, Call, Lease};
use anyhow::{ensure, Result};
use http::HeaderMap;
use naway_plugin::headers::{Candidate, SourceChoice, UpstreamSelection};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

mod result;

#[derive(Clone)]
pub(in crate::extensions::platform) struct AttemptHooks {
    call: Arc<Call>,
    results: Option<Arc<Lease>>,
    source: Option<Arc<OnceLock<String>>>,
}

/// 本次选择共享的部署批准、锁定来源和排他截止点。
pub(crate) struct SourceScope<'a> {
    pub approved: &'a [crate::config::model::RegistryServiceRef],
    pub pinned: Option<&'a str>,
    pub deadline: Instant,
    pub selects_nodes: bool,
}

impl AttemptHooks {
    /// 业务作用: 在请求级入口结束后冻结属性和授权位置，重试与并发尝试都从同一原值开始。
    ///
    /// 参数说明:
    /// - `call`：已完成请求级字段和主体裁决的运行上下文。
    ///
    /// 返回: 冻结的执行依据和可选的请求级来源槽，逐次节点句柄仍各自独立。
    pub(in crate::extensions::platform) fn new(call: &Call) -> Self {
        let results = call
            .plan
            .attempt_result
            .then(|| {
                call.plan
                    .generation
                    .acquire_results(&call.plan, &call.method)
                    .ok()
            })
            .flatten()
            .map(Arc::new);
        let source = call
            .plan
            .steps
            .iter()
            .any(|step| step.binding.contract.selects_source())
            .then(|| Arc::new(OnceLock::new()));
        Self {
            call: Arc::new(call.clone()),
            results,
            source,
        }
    }

    /// 业务作用: 读取来源选择批准和本请求已确定的来源，保留独立的节点选择权与共用时间上限。
    ///
    /// 参数说明:
    /// - `expires`：当前主体授权的截止点。
    ///
    /// 返回: 具备选源许可时提供允许列表、原来源、节点权限及整个选址步骤的截止时间。
    pub(in crate::extensions::platform) fn source_scope(
        &self,
        expires: Instant,
    ) -> Option<SourceScope<'_>> {
        let source = self.source.as_ref()?;
        let entry = self
            .call
            .plan
            .steps
            .iter()
            .find(|step| step.binding.contract.selects_source())?;
        Some(SourceScope {
            approved: &entry.binding.grant.registry_sources,
            pinned: source.get().map(String::as_str),
            deadline: expires
                .min(Instant::now() + Duration::from_millis(entry.binding.binding.timeout_ms)),
            selects_nodes: !entry.binding.contract.source_only,
        })
    }

    /// 业务作用: 在首次尝试向插件投影来源句柄，后续重试锁定原来源并更新本次的关联句柄。
    ///
    /// 参数说明:
    /// - `ordinal`：本次业务尝试序号。
    /// - `aliases`：宿主证明仍有可选节点、且属于实际批准范围的来源。
    ///
    /// 返回: 本请求第一次确定的来源对应的新鲜句柄。未知句柄、失权或冲突不能进入节点阶段。
    pub(in crate::extensions::platform) async fn choose_source(
        &self,
        ordinal: usize,
        aliases: &[&str],
    ) -> Result<SourceChoice> {
        use anyhow::Context;
        let pin = self
            .source
            .as_ref()
            .context("source selection unavailable")?;
        if let Some(alias) = pin.get() {
            return source_choice(alias);
        }
        ensure!(
            (1..=16).contains(&aliases.len()),
            "invalid source choice count"
        );
        let mut call = self.call.as_ref().clone();
        let choices;
        {
            // 不得把来源清单交给已失权的执行器，也不持许可等执行进程返回。
            let _gate = call.lease.validate(&call.used)?;
            choices = aliases
                .iter()
                .map(|alias| source_choice(alias))
                .collect::<Result<Vec<_>>>()?;
            call.candidates = choices
                .iter()
                .map(|source| Candidate {
                    handle: source.handle.clone(),
                    zone: None,
                })
                .collect();
            call.event = Some(selection_event(UpstreamSelection::Sources {
                choices: choices.clone(),
            })?);
        }
        call.attempt = Some(AttemptFacts {
            ordinal: u32::try_from(ordinal)?,
            trace: None,
        });
        call.phase("select_upstream", None, &mut HeaderMap::new())
            .await?;
        let _gate = call.lease.validate(&call.used)?;
        let selected = choices
            .get(call.selected.context("no source selected")?)
            .context("unknown source selection")?;
        // 原来源一旦确定便供整个请求使用，绝不因后续健康结果或另一回包而切换。
        ensure!(
            pin.get_or_init(|| selected.alias.clone()) == &selected.alias,
            "request already pinned another source",
        );
        Ok(selected.clone())
    }

    /// 业务作用: 在固定来源的可用层内投影一次性句柄，由同一次调用将返回值解析回宿主实例。
    ///
    /// 参数说明:
    /// - `ordinal`：从一开始的本次业务尝试序号。
    /// - `nodes`：宿主排除历史、失效和越界目标后冻结的有序候选。
    /// - `source`：两阶段选择在本次调用确定的来源。宿主直接选源时保持隐式。
    ///
    /// 返回: 本次获准的唯一实例。失权、无候选或句柄不匹配时不分派。
    pub(in crate::extensions::platform) async fn choose(
        &self,
        ordinal: usize,
        nodes: &[Arc<crate::upstream::UpstreamInstance>],
        source: Option<&SourceChoice>,
    ) -> Result<Arc<crate::upstream::UpstreamInstance>> {
        use anyhow::Context;
        let mut call = self.call.as_ref().clone();
        let entry = call
            .plan
            .steps
            .iter()
            .find(|step| step.binding.contract.select_upstream)
            .context("missing selection binding")?;
        ensure!((1..=32).contains(&nodes.len()), "invalid candidate count");
        {
            // 不向失权执行器投影服务拓扑，等待异步结果期间不持有许可锁。
            let _gate = call.lease.validate(&call.used)?;
            for node in nodes {
                call.candidates.push(Candidate {
                    handle: selection_handle()?,
                    zone: if entry.binding.contract.read_zone {
                        node.zone.as_deref().map(str::to_owned)
                    } else {
                        None
                    },
                });
            }
            if let Some(source) = source {
                call.event = Some(selection_event(UpstreamSelection::Nodes {
                    source: source.clone(),
                })?);
            }
        }
        call.attempt = Some(AttemptFacts {
            ordinal: u32::try_from(ordinal)?,
            trace: None,
        });
        call.phase("select_upstream", None, &mut HeaderMap::new())
            .await?;
        let _gate = call.lease.validate(&call.used)?;
        Ok(nodes[call.selected.context("no upstream selected")?].clone())
    }

    /// 业务作用: 判断业务副本是否需要单独处理普通请求头。
    /// 参数说明: 无。
    /// 返回: 绑定了逐次普通字段策略时为真。
    pub(in crate::extensions::platform) fn has_headers(&self) -> bool {
        self.call.plan.before_attempt
    }

    /// 业务作用: 判断传输结束后是否需要投递独立的结果。
    /// 参数说明: 无。
    /// 返回: 路由绑定结果观察入口时为真。
    pub(in crate::extensions::platform) fn has_results(&self) -> bool {
        self.results.is_some()
    }

    /// 业务作用: 只处理本次选址后的普通字段，并把使用过的许可交给后续签名与同步交付门复验。
    ///
    /// 参数说明:
    /// - `ordinal`：宿主统计的业务尝试编号，从 1 开始。
    /// - `trace`：本次尝试的可选诊断位置。
    /// - `headers`：独立的上游请求头副本。
    ///
    /// 返回: 处理成功后的完整许可使用集合。失权、预算耗尽或协议错误时不允许交付。
    pub(in crate::extensions::platform) async fn write(
        &self,
        ordinal: usize,
        trace: Option<u32>,
        headers: &mut HeaderMap,
    ) -> Result<Vec<bool>> {
        let ordinal = u32::try_from(ordinal)?;
        ensure!(ordinal != 0, "attempt ordinal missing");
        let mut call = self.call.as_ref().clone();
        call.attempt = Some(AttemptFacts {
            ordinal,
            trace,
        });
        call.phase("before_attempt", None, headers).await?;
        Ok(call.used)
    }
}

/// 业务作用: 生成只在本次来源或节点候选表内有效的宿主句柄。
///
/// 参数说明: 无。
///
/// 返回: 取得独立随机值时返回定长标识，系统随机源不可用时阻断选址。
fn selection_handle() -> Result<String> {
    let mut nonce = [0u8; 16];
    getrandom::getrandom(&mut nonce).map_err(|_| anyhow::anyhow!("candidate nonce unavailable"))?;
    Ok(format!("{:032x}", u128::from_be_bytes(nonce)))
}

/// 业务作用: 为已证实可用的来源构造当次执行可见的关联值。
///
/// 参数说明:
/// - `alias`：当前业务服务获准投影的来源别名。
///
/// 返回: 保留别名和短期句柄，不复制连接、地址或注册配置。
fn source_choice(alias: &str) -> Result<SourceChoice> {
    Ok(SourceChoice {
        alias: alias.to_owned(),
        handle: selection_handle()?,
    })
}

/// 业务作用: 在已有选址入口内标识当前步骤，保持旧单源入口的视图不变。
///
/// 参数说明:
/// - `selection`：本步骤已完成授权过滤的来源数据。
///
/// 返回: 与现有事件投影逻辑兼容的选址事实。
fn selection_event(selection: UpstreamSelection) -> Result<serde_json::Value> {
    Ok(serde_json::json!({
        "phase": "select_upstream",
        "selection": serde_json::to_value(selection)?,
    }))
}
