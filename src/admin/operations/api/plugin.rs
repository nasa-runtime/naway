//! 管理节点保留短期插件草稿，持久提案只接受同一主体在原作用域内提交的草稿引用。

use super::{
    execution::Context, BoxBody, Candidate, Domain, Error, Query, Response, StatusCode, Submission,
};
use crate::{
    admin::{
        management::FRESHNESS,
        operations::model::{hex, Target},
        plugins::change::{Change, Origin, Selection},
    },
    config::{operations::MAX_TARGETS, GatewaySnapshot},
};
use parking_lot::Mutex;
use serde::Deserialize;
use std::{
    collections::BTreeMap,
    time::{Duration, Instant},
};

const LIFETIME: Duration = Duration::from_secs(300);
const MAX_DRAFTS: usize = 24;

#[derive(Default)]
pub(in crate::admin::operations) struct Drafts(Mutex<BTreeMap<String, Entry>>);

struct Entry {
    created: Instant,
    scope: String,
    creator: String,
    version: u64,
    candidate: Candidate,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Draft {
    domain: Domain,
    admission_epoch: i64,
    ttl_seconds: u32,
    plugin_change: Selection,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Submit {
    domain: Domain,
    plugin_change: Reference,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Reference {
    draft_id: String,
}

/// 业务作用：仅识别结构化插件草稿，不改变普通原文编辑的解析和候选预算。
///
/// 参数说明:
/// - `context`：从本次认证请求取得的当前持久提案范围。
/// - `bytes`：有界请求体，不能携带候选主文档或客户端提供的节点基线。
///
/// 返回：普通文档请求交给原编辑器。插件草稿仅返回引用、意图摘要与已冻结目标。
pub(super) fn draft(
    context: &Context<'_>,
    bytes: &[u8],
) -> Option<Result<Response<BoxBody>, Error>> {
    if bytes.len() > 128 * 1024 {
        return None;
    }
    let input = serde_json::from_slice::<Draft>(bytes).ok()?;
    Some(freeze(context, input))
}

/// 业务作用：从同一管理计划下的新鲜报告逐台选择原目标，不允许客户端提供替代基线或移除失联节点。
///
/// 参数说明:
/// - `context`：当前发布域、节点观察和主体身份。
/// - `input`：调用者声明的业务动作、分批顺序与提案期限。
///
/// 返回：每个原目标均具备持久文档身份和插件修订时，登记一份限时且不可变的本机引用。
fn freeze(context: &Context<'_>, input: Draft) -> Result<Response<BoxBody>, Error> {
    // 尚未显式迁移的存储不接收无法持久化审阅依据的插件提案。
    if !context.store.plugin_reviews_installed {
        return Err(Error::Unavailable);
    }
    let query = context.query;
    let snapshot = context.snapshot;
    if input.domain != Domain::Gateway
        || query.domain != input.domain
        || input.admission_epoch <= 0
        || input.plugin_change.batches.is_empty()
        || input.plugin_change.batches.len() > MAX_TARGETS
    {
        return Err(Error::Invalid);
    }
    let cluster = &context.store.plan.config.cluster_id;
    // 工作区的操作员只能选择显式成员。平台入口另需读取节点观察的资格。
    if !super::preview::allows(snapshot, query, context.principal)
        || query.scope.workspace.is_none()
            && !snapshot.admin_auth.principals.iter().any(|entry| {
                entry.id.as_ref() == context.principal
                    && entry.allows(
                        crate::config::model::AdminResource::Cluster,
                        crate::config::model::AdminAction::Read,
                    )
            })
    {
        return Err(Error::Denied);
    }
    let plan = snapshot
        .admin_management
        .as_ref()
        .filter(|plan| {
            plan.can_issue(cluster)
                && plan
                    .receiver
                    .as_ref()
                    .is_some_and(|receiver| receiver.plugins)
        })
        .ok_or(Error::Unavailable)?;
    let observations = context.state.management.observations(plan);
    let mut originals = BTreeMap::new();
    let mut targets = Vec::new();
    for (i, members) in input.plugin_change.batches.iter().enumerate() {
        if members.is_empty() || targets.len() + members.len() > MAX_TARGETS {
            return Err(Error::Invalid);
        }
        let batch = (i + 1) as u16;
        for id in members {
            if originals.contains_key(id) || !crate::config::operations::token(id, 128) {
                return Err(Error::Invalid);
            }
            if let Some(workspace) = &query.scope.workspace {
                if !snapshot
                    .ownership
                    .cluster_scope(workspace)
                    .is_some_and(|(scope, _)| scope.cluster_nodes.contains(id))
                {
                    return Err(Error::Denied);
                }
            }
            // 不以健康、最近一次成功或同名节点替代本轮报告，缺少任何一份证据时整组失败。
            let observation = observations
                .iter()
                .find(|item| {
                    item.id == *id
                        && item.availability == "available"
                        && item.at.is_some_and(|at| at.elapsed() < FRESHNESS)
                        && item.action_baseline.availability == "available"
                })
                .ok_or(Error::Conflict)?;
            let facts = observation
                .facts
                .as_ref()
                .filter(|value| value.ready)
                .ok_or(Error::Conflict)?;
            let baseline = observation
                .action_baseline
                .node_baseline
                .as_deref()
                .filter(|value| value.cluster_id == *cluster && value.valid())
                .ok_or(Error::Conflict)?;
            let revision = observation
                .plugins
                .as_ref()
                .and_then(|plugin| plugin.revision())
                .ok_or(Error::Conflict)?;
            originals.insert(
                id.clone(),
                Origin {
                    revision,
                    batch,
                },
            );
            targets.push(Target {
                node_id: id.clone(),
                boot_id: facts.boot_id.clone(),
                base_version: facts.config_version,
                base_fingerprint: facts.config_fingerprint.clone().ok_or(Error::Conflict)?,
                node_baseline: Some(baseline.clone()),
                plugin_batch: Some(batch),
            });
        }
    }
    let change = Change::freeze(
        snapshot,
        &query.scope.key,
        context.principal,
        input.plugin_change,
        originals,
    )
    .map_err(|_| Error::Denied)?;
    let candidate = Candidate::plugin(
        Submission {
            domain: input.domain,
            admission_epoch: Some(input.admission_epoch),
            ttl_seconds: input.ttl_seconds,
            targets,
            candidate: change.encode().map_err(|_| Error::Invalid)?,
        },
        (context.store.plan.config.max_candidate_bytes as usize).min(256 * 1024),
    )?;
    let mut key = [0u8; 16];
    getrandom::getrandom(&mut key).map_err(|_| Error::Unavailable)?;
    let id = hex(&key);
    let frozen: Vec<Target> =
        serde_json::from_slice(&candidate.target_bytes).map_err(|_| Error::Unavailable)?;
    let response = serde_json::json!({
        "draft_id": id, "scope": query.scope.key, "domain": "gateway", "cluster_id": cluster,
        "change_sha256": hex(&candidate.digest), "targets": frozen,
        "rollout_policy": change.rollout,
        "expires_in_seconds": LIFETIME.as_secs(), "published": false, "inspection_required": true
    });
    let mut drafts = context.store.plugin_drafts.0.lock();
    drafts.retain(|_, entry| entry.created.elapsed() < LIFETIME);
    if drafts.len() >= MAX_DRAFTS
        || drafts.contains_key(&id)
        || drafts
            .values()
            .filter(|entry| entry.creator == context.principal && entry.scope == query.scope.key)
            .count()
            >= 4
    {
        return Err(Error::Capacity);
    }
    drafts.insert(
        id,
        Entry {
            created: Instant::now(),
            scope: query.scope.key.clone(),
            creator: context.principal.to_owned(),
            version: snapshot.version,
            candidate,
        },
    );
    Ok(crate::admin::json(StatusCode::OK, response))
}

impl Drafts {
    /// 业务作用：将提交请求解析为服务器保存的原始意图，同一草稿允许按原幂等键查询结果。
    ///
    /// 参数说明:
    /// - `query`：本次请求已经授权的领域和作用域。
    /// - `principal`：经过当前权限代认证的提交主体。
    /// - `snapshot`：用于复核原有插件职责、成员关系和配置代的快照。
    /// - `bytes`：唯一允许包含领域和草稿引用的请求体。
    ///
    /// 返回：仍在期限内且所有者完全一致的冻结候选，拒绝修改的节点清单、换代或过期引用。
    pub(super) fn resolve(
        &self,
        query: &Query,
        principal: &str,
        snapshot: &GatewaySnapshot,
        bytes: &[u8],
    ) -> Result<Candidate, Error> {
        let submission: Submit = serde_json::from_slice(bytes).map_err(|_| Error::Invalid)?;
        if submission.domain != Domain::Gateway || query.domain != submission.domain {
            return Err(Error::Invalid);
        }
        let candidate = {
            let mut drafts = self.0.lock();
            drafts.retain(|_, entry| entry.created.elapsed() < LIFETIME);
            let entry = drafts
                .get(&submission.plugin_change.draft_id)
                .filter(|entry| entry.creator == principal && entry.scope == query.scope.key)
                .ok_or(Error::Missing)?;
            if entry.version != snapshot.version {
                return Err(Error::Conflict);
            }
            entry.candidate.clone()
        };
        // 引用本身没有执行权。落库前复查发起人的当前权限，禁止使用草稿时的历史授权。
        Change::decode(&candidate.bytes)
            .map_err(|_| Error::Unavailable)?
            .ok_or(Error::Unavailable)?
            .validate(snapshot, &query.scope.key, principal)
            .map_err(|_| Error::Denied)?;
        Ok(candidate)
    }
}
