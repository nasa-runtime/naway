//! 节点以连续签名水位恢复永久阻断，以独立短租约决定当前能否执行。

mod checkpoint;

use super::super::{model::Extensions, Catalog};
use super::{clock::Clock, stream, Files, Grant, Target};
use crate::{
    admin::management::{RevocationSyncRequest, RevocationSyncResponse},
    config::management::Config,
    control::ownership::Owner,
};
use anyhow::{ensure, Context, Result};
use checkpoint::Prefix;
use parking_lot::Mutex;
use serde_json::{json, Value};
use std::{collections::BTreeMap, path::Path, sync::Arc, time::Instant};

type Markers = BTreeMap<String, i64>;

#[derive(PartialEq, Eq)]
pub(in crate::extensions::platform) struct Deployment {
    node: String,
    cluster: String,
    seconds: u32,
}

impl Deployment {
    /// 业务作用：把本节点所有插件约束在同一持久发行域及不超过任何授权上限的租期内。
    ///
    /// 参数说明:
    /// - `cfg`：管理面的节点、目标和受信发行者。
    /// - `spec`：本次候选的完整授权集合。
    ///
    /// 返回：独立同步启用时返回不可跨配置更换的身份。缺少受信来源或期限超出授权时拒绝。
    pub(in crate::extensions::platform) fn resolve(
        cfg: &Config,
        spec: &Extensions,
    ) -> Result<Option<Self>> {
        let mut targets = cfg
            .reporter
            .iter()
            .flat_map(|reporter| &reporter.targets)
            .filter(|target| target.plugin_revocation_address.is_some());
        let seconds = cfg
            .reporter
            .as_ref()
            .and_then(|reporter| reporter.plugin_lease_seconds);
        let Some(first) = targets.next() else {
            // 只承担签发职责的管理节点可持有待分发的授权定义，普通节点不得无同步地接受离线授权。
            ensure!(
                seconds.is_none()
                    && (spec
                        .grants
                        .iter()
                        .all(|grant| grant.max_offline_seconds.is_none())
                        || (cfg.enabled
                            && cfg
                                .receiver
                                .as_ref()
                                .is_some_and(|receiver| receiver.plugin_revocations))),
                "plugin offline limits require a revocation authority"
            );
            return Ok(None);
        };
        let seconds = seconds.unwrap_or(15);
        let cluster = &first.issuer.cluster_id;
        ensure!(
            cfg!(unix)
                && cfg.enabled
                && !cfg.node_id.is_empty()
                && first.issuer.enabled
                && !cluster.is_empty()
                && targets
                    .all(|target| target.issuer.enabled && &target.issuer.cluster_id == cluster)
                && (3..=60).contains(&seconds)
                && spec
                    .grants
                    .iter()
                    .all(|grant| grant.max_offline_seconds.unwrap_or(15) >= seconds),
            "plugin revocation source or lease differs from grants"
        );
        Ok(Some(Self {
            node: cfg.node_id.clone(),
            cluster: cluster.clone(),
            seconds,
        }))
    }
}

pub(in crate::extensions::platform) struct Replica {
    pub(super) deployment: Deployment,
    pub(in crate::extensions::platform) clock: Arc<Clock>,
    state: Mutex<Local>,
}

struct Local {
    prefix: Prefix,
    snapshot_end: i64,
    observed: Option<(String, i64, String)>,
}

/// 业务作用：把许可覆盖的每个撤权目标转换为与发行端相同的项目或平台摘要，避免传输其他项目明文。
///
/// 参数说明:
/// - `grant`：实例使用的精确授权。
/// - `namespace`：已验签的发布者名称空间。
/// - `owner`：完整项目归属，平台许可为空。
///
/// 返回：撤销其中任一目标均覆盖该许可，编码失败时拒绝签发。
pub(super) fn markers(
    grant: &Grant,
    namespace: &str,
    owner: Option<&Owner>,
) -> Result<Vec<String>> {
    let mut targets = vec![
        Target::Workspace {
            workspace: grant.workspace.clone(),
        },
        Target::Grant {
            workspace: grant.workspace.clone(),
            grant: grant.id.clone(),
        },
        Target::Artifact {
            artifact: grant.artifact.clone(),
        },
        Target::Publisher {
            namespace: namespace.to_owned(),
        },
    ];
    targets.extend(
        grant
            .services
            .iter()
            .cloned()
            .map(|service| Target::Service {
                service,
            }),
    );
    let mut result = Vec::new();
    for scope in std::iter::once(None).chain(owner.map(Some)) {
        let domain = stream::domain(scope)?;
        for target in &targets {
            result.push(stream::marker(&domain, target)?);
        }
    }
    Ok(result)
}

impl Replica {
    /// 业务作用：启动时只恢复已经确认的阻断，任何历史文件都不能赋予接流资格。
    ///
    /// 参数说明:
    /// - `directory`：当前节点的配置目录。
    /// - `files`：已取得排他写锁的本机权威目录，首次接入可为空。
    /// - `key`：本机管理审计验证材料。
    /// - `deployment`：候选节点的固定身份和发行域。
    ///
    /// 返回：尚未取得新租约的副本和阻断索引。旧身份、缺失目录及截断记录都拒绝启动。
    pub(super) fn restore(
        directory: &Path,
        files: Option<&Files>,
        key: &str,
        deployment: Option<Deployment>,
    ) -> Result<(Option<Self>, Markers)> {
        let bytes = Files::cluster(directory)?;
        // 目录内保留同步源却找不到独立水位时，不能把已撤权的节点当成首次接入。
        if bytes.is_none() {
            ensure!(
                !super::super::storage::clustered(directory)?,
                "plugin revocation checkpoint missing"
            );
        }
        let Some(deployment) = deployment else {
            // 即使换回较早的配置，也不能绕过已落盘的集群水位。
            ensure!(bytes.is_none(), "plugin revocation source removed");
            return Ok((None, Markers::new()));
        };
        ensure!(
            !key.is_empty() && (bytes.is_none() || files.is_some()),
            "plugin revocation checkpoint missing lock"
        );
        let prefix = Prefix::restore(&deployment, bytes.as_deref(), key)?;
        let markers = prefix.index()?;
        if !prefix.source_id.is_empty() {
            // 崩溃可能发生在根水位已持久而独立来源尚未确认之间，只允许按已验签内容补齐。
            files
                .context("plugin authority lock missing")?
                .pin_cluster(&prefix.source_id)?;
        }
        let replica = Self {
            deployment,
            clock: Arc::default(),
            state: Mutex::new(Local {
                prefix,
                snapshot_end: 0,
                observed: None,
            }),
        };
        Ok((Some(replica), markers))
    }

    /// 业务作用：把已有集群阻断纳入配置审批基线，首次空同步保持清单一致。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：有记录时给出总数和最后摘要，无记录时保留本机独立水位。
    pub(super) fn head(&self) -> Option<(u64, String)> {
        let local = self.state.lock();
        local
            .prefix
            .entries
            .last()
            .map(|entry| (entry.position as u64, entry.digest.clone()))
    }
}

impl Catalog {
    /// 业务作用：由本机持久前缀和仍在占用的资源形成下一次确认，不把停止接流等同于子进程退出。
    ///
    /// 参数说明:
    /// - `boot`：当前进程启动身份。
    /// - `challenge`：本次请求独占的随机挑战。
    ///
    /// 返回：启用集群撤权时给出稳定游标和已完全释放的连续位置。未启用时不产生网络请求。
    pub(crate) fn revocation_cursor(
        &self,
        boot: &str,
        challenge: Vec<u8>,
    ) -> Option<RevocationSyncRequest> {
        let replica = self.control.replica.as_ref()?;
        let local = replica.state.lock();
        let prefix = &local.prefix;
        let position = prefix.position();
        let mut reclaimed = position;
        if position != 0 {
            let memory = self.control.memory.lock();
            for permit in &memory.issued {
                if let Some(first) = permit
                    .markers
                    .iter()
                    .filter_map(|target| memory.markers.get(target))
                    .min()
                {
                    if *first <= reclaimed && !permit.reclaimed() {
                        reclaimed = *first - 1;
                    }
                }
            }
        }
        Some(RevocationSyncRequest {
            node_id: replica.deployment.node.clone(),
            boot_id: boot.to_owned(),
            challenge,
            source_id: prefix.source_id.clone(),
            position,
            digest: prefix.digest().to_owned(),
            snapshot_end: local.snapshot_end,
            reclaimed_through: reclaimed,
            detected_ms: prefix.detected_ms,
            blocked_ms: prefix.blocked_ms,
            offline_seconds: replica.deployment.seconds,
        })
    }

    /// 业务作用：展示当前可核验的水位与租约，绝不暴露其他项目的撤权目标。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：本机模式为空。同步模式区分正在追赶、等待权威、启动恢复和有效许可。
    pub(in crate::extensions::platform) fn sync_status(&self) -> Option<Value> {
        let replica = self.control.replica.as_ref()?;
        let local = replica.state.lock();
        let until = replica.clock.until();
        Some(json!({
            "position":local.prefix.position(),
            "snapshot_end":local.snapshot_end,
            "authority_known":!local.prefix.source_id.is_empty(),
            "lease_until_ms":until,
            "offline_seconds":replica.deployment.seconds,
            "status":if local.snapshot_end>0 {
                "catching_up"
            } else if until.is_some() && !self.startup_open() {
                "recovering"
            } else if until.is_some() {
                "leased"
            } else {
                "waiting"
            }
        }))
    }
}

pub(crate) struct Delivery {
    pub request: RevocationSyncRequest,
    pub answer: RevocationSyncResponse,
    pub sent: Instant,
    pub wall: u64,
}

impl Catalog {
    /// 业务作用：串行推进本机副本，已签名但不连续的响应不得保留旧执行资格。
    ///
    /// 参数说明:
    /// - `delivery`：从独立管理通道验签通过的挑战、应答与本机计时起点。
    /// - `key`：当前配置持有的本机确认材料。
    /// - `current`：确认在途请求仍属于当前管理和插件快照。
    ///
    /// 返回：仍需追赶时为真。校验或持久化失败时停止接流，不向管理端确认失败位置。
    pub(crate) fn accept_revocations(
        &self,
        delivery: Delivery,
        key: &str,
        current: impl Fn() -> bool,
    ) -> Result<bool> {
        let replica = self
            .control
            .replica
            .as_ref()
            .context("plugin replica not configured")?;
        let mut local = replica.state.lock();
        ensure!(current(), "plugin synchronization plan changed");
        let result = self.apply_revocations(replica, &mut local, delivery, key, current);
        if result.is_err() {
            // 已经发现但未能完全验收的水位不可通过沿用上次许可来忽略。
            let _gate = self.control.commit.write();
            replica.clock.close();
        }
        result
    }

    /// 业务作用：先发布不可撤销的拒绝信号，再持久化已核对前缀，最后才可签发本机新资格。
    ///
    /// 参数说明:
    /// - `replica`：本机固定权威和租约时钟。
    /// - `local`：当前独占的同步游标。
    /// - `delivery`：一次已验证发行者的同步结果。
    /// - `key`：本机检查点签名材料。
    /// - `current`：在最终发布处复核配置和身份。
    ///
    /// 返回：分页时要求马上继续追赶，空页的当前水位才可更新租期。
    fn apply_revocations(
        &self,
        replica: &Replica,
        local: &mut Local,
        delivery: Delivery,
        key: &str,
        current: impl Fn() -> bool,
    ) -> Result<bool> {
        let Delivery {
            request,
            answer,
            sent,
            wall,
        } = delivery;
        let detected = i64::try_from(super::now())?;
        ensure!(
            request.snapshot_end == local.snapshot_end
                && request.offline_seconds == replica.deployment.seconds,
            "plugin revocation cursor changed"
        );
        local.prefix.check(&request, &answer)?;
        // 切换发行节点或上次落盘失败后，新的应答也不得倒退到已见过的水位之前。
        if let Some((source, highest, digest)) = &local.observed {
            ensure!(
                *source == answer.source_id
                    && *highest <= answer.watermark
                    && (*highest != answer.watermark || *digest == answer.digest),
                "plugin revocation source regressed"
            );
        }
        local.observed = Some((
            answer.source_id.clone(),
            answer.watermark,
            answer.digest.clone(),
        ));
        let catching_up = !answer.entries.is_empty();
        let control = &self.control;
        if local.prefix.source_id.is_empty() || catching_up {
            let mut next = local.prefix.clone();
            next.source_id = answer.source_id;
            for item in answer.entries {
                next.entries.push(stream::Entry {
                    position: item.position,
                    domain: item.domain,
                    sequence: item.sequence,
                    target: item.target,
                    committed_ms: item.committed_ms,
                    digest: item.digest,
                });
            }
            let index = next.index()?;
            let position = next.position();
            ensure!(
                position < answer.watermark || next.digest() == answer.digest,
                "plugin revocation head differs"
            );
            if catching_up {
                next.detected_ms = detected;
                let affected = {
                    let mut memory = control.memory.lock();
                    let _gate = control.commit.write();
                    // 目录尚未追平时不能证明余下域的新鲜度。完整页只阻断命中目标，其他项目沿用有界租约。
                    if position < answer.watermark {
                        replica.clock.close();
                    }
                    memory.remote = Some((position as u64, next.digest().to_owned()));
                    let affected = memory
                        .issued
                        .iter()
                        .filter(|permit| {
                            permit.markers.iter().any(|target| {
                                index.contains_key(target) && !memory.markers.contains_key(target)
                            })
                        })
                        .cloned()
                        .collect::<Vec<_>>();
                    memory.markers.extend(index);
                    // 先禁止新的签发和迟到的提交，再让异步资源退出，不能等进程结束后才设阻断。
                    for permit in &affected {
                        permit.block();
                    }
                    next.blocked_ms = i64::try_from(super::now())?;
                    affected
                };
                for permit in affected {
                    permit.release();
                }
            }
            let bytes = next.encode(key)?;
            // 不持有接流锁等待磁盘。写入失败保留内存拒绝信号，用原持久位置重新请求同一页。
            let mut writer = control.writer.lock();
            ensure!(
                writer.key_id == naway_plugin::digest(key.as_bytes()),
                "plugin authority material changed"
            );
            if writer.files.is_none() {
                writer.files = Files::authority(&writer.directory, true)?;
            }
            let files = writer
                .files
                .as_ref()
                .context("missing plugin authority directory")?;
            files.commit_cluster(&writer.directory, &bytes)?;
            files.pin_cluster(&next.source_id)?;
            local.prefix = next;
            local.snapshot_end = if position < answer.snapshot_end {
                answer.snapshot_end
            } else {
                0
            };
        }
        if !catching_up {
            let _gate = control.commit.write();
            // 刷盘和网络期间发生的换代不得接收旧配置获得的许可。
            ensure!(current(), "plugin synchronization plan changed");
            replica
                .clock
                .renew(sent, wall, answer.checked_ms, answer.offline_seconds)?;
        }
        Ok(catching_up)
    }
}
