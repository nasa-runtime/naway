//! 取证和双人封闭共用同一文件事实。不把当前健康、相同文档或空槽转换成业务成功。

use crate::{
    config::{
        candidate::{dependencies, Documents},
        GatewaySnapshot,
    },
    control::{
        actions::{
            definition,
            recovery::{hex, Baseline, Disposition, Evidence},
            release::Release,
        },
        journal::{
            local::{self, Direction},
            storage, Journal,
        },
    },
};
use anyhow::{ensure, Context, Result};
use sha2::{Digest, Sha256};

impl Journal {
    /// 业务作用：在正常发布和持久确认两端验证同一反向计划，原工作流的效果不随补偿而改变。
    ///
    /// 参数说明:
    /// - `action`：唯一原操作中保存的文件和依赖身份。
    /// - `pending`：代替正向写权的独立复核决定。
    /// - `snapshot`：本次发布实际使用的完整执行代。
    ///
    /// 返回：原始文档、依赖、资源、归属与当前撤权水位一致时通过。证据失效时保持原占位。
    pub(super) fn require_restored(
        &self,
        action: &super::model::Record,
        pending: &storage::restore::Pending,
        snapshot: &GatewaySnapshot,
    ) -> Result<()> {
        let plan = pending.plan(action)?;
        local::require_snapshot(&plan, snapshot)?;
        local::apply::preflight(&self.root, &plan)?;
        local::apply::require_goal(&plan)?;
        let source = &snapshot.source_config_path;
        let dependencies = dependencies::capture(
            snapshot,
            Documents {
                gateway: source,
                sidecars: None,
            },
        )?;
        // 文件指纹只说明落位身份，不能越过当前投运资格与依赖复验。
        ensure!(
            snapshot.config_fingerprint == Some(action.intent.base_fingerprint)
                && crate::config::config_fingerprint(source).ok() == snapshot.config_fingerprint
                && snapshot.plugins.prepared()
                && &Baseline::prove(&action.intent, &pending.request, snapshot, dependencies)?
                    == pending.baseline()?,
            "plugin restoration differs from reviewed baseline"
        );
        Ok(())
    }

    /// 业务作用：核实原决定、效果与未决项。双人批准的补偿和封闭分别复验，不得转换用途。
    ///
    /// 参数说明:
    /// - `release`：已经通过独立发行签名、当前会话和用途权限复验的有限请求。
    /// - `snapshot`：与本次文件事务同时固定的活动或受限管理快照。
    /// - `original`：正向决定仍保留的反向正文静态重建结果及其依赖，不能用操作者提交的文档替代。
    /// - `authority`：本次项目权限的承诺，人员或委派调整后不能沿用旧证据。
    /// - `authorize`：在持久关闭前复验当前会话、租约窗口及双方资格。
    ///
    /// 返回：查询给出脱敏事实，处置只在持久完成后返回原收据。空表示反向文件需经正常发布后再查。
    pub(crate) fn recover_plugin(
        &self,
        release: &Release,
        snapshot: &GatewaySnapshot,
        original: Option<(&GatewaySnapshot, [u8; 32])>,
        authority: &[u8; 32],
        mut authorize: impl FnMut() -> Result<()>,
    ) -> Result<Option<Evidence>> {
        let request = release
            .recovery()
            .context("missing plugin recovery purpose")?;
        let intent = &release.intent;
        let definition = definition::cached(intent.target_count as usize)?;
        let checked = release.validate(&definition)?;
        let boot = self.action_boot.get().context("node boot missing")?;
        self.validate_snapshot(snapshot)?;
        let mut storage = self.storage.lock();
        self.verify_expected(storage.as_ref())?;
        let current = storage.as_ref().context("node journal not initialized")?;
        // 即使同名节点和文件都未变化，新的受理代际也不能替旧操作生成证据。
        ensure!(
            intent.node_id == self.identity.node_id
                && intent.baseline.cluster_id == self.identity.cluster_id
                && intent.baseline.store_id == self.identity.store_id
                && release.delivery.receiving_boot_id == *boot
                && snapshot.plugins.unified(),
            "recovery target identity differs"
        );
        let epoch = intent.baseline.node_admission_epoch.parse::<u64>()?;
        if epoch < current.admission_epoch() {
            // 回执丢失后只重查原封闭，不清理材料、不触碰后续持有者，也不借新代际推断旧结果。
            let prior = current
                .closure()
                .context("plugin closure receipt unavailable")?;
            prior.digest(intent)?;
            if request.close.is_some() {
                prior.require_receipt(intent, request, release.delivery.fence)?;
            }
            authorize()?;
            return Ok(Some(prior.clone()));
        }
        let pending = current.restoration();
        if pending.is_none() {
            current.require_no_material()?;
        }
        ensure!(
            epoch == current.admission_epoch() && current.local().is_none(),
            "plugin recovery epoch unavailable"
        );
        let action = current.action();
        if let Some(record) = action {
            ensure!(
                record.intent == *intent && record.intent_sha256 == checked.intent_sha256,
                "recovery target belongs to another operation"
            );
        }
        let reverse = pending
            .map(|decision| decision.plan(action.context("original action missing")?))
            .transpose()?;
        let files = reverse.as_ref().or_else(|| {
            action
                .and_then(|record| record.files.as_ref())
                .filter(|plan| plan.direction != Direction::Preparing)
        });
        let forward = files.is_some_and(|plan| plan.direction == Direction::Forward);
        let documents = snapshot
            .document_identity
            .as_ref()
            .context("missing node documents")?;
        let revision = snapshot.plugins.revision().digest();
        let source = &snapshot.source_config_path;
        let matches = || {
            snapshot.config_fingerprint.is_some()
                && crate::config::config_fingerprint(source).ok() == snapshot.config_fingerprint
        };
        let stable = matches();
        if !stable && pending.is_some_and(|decision| &decision.request == request) {
            // 上次可能在一组文件落位途中中断。仅原决定可补齐相同方向，绝不能自动核销原执行。
            let plan = reverse.as_ref().context("missing restoration direction")?;
            authorize()?;
            local::apply::run(&self.root, plan)?;
            return Ok(None);
        }
        let actual = dependencies::capture(
            snapshot,
            Documents {
                gateway: source,
                sidecars: None,
            },
        )?;
        // 文件已决定时必须连同真实路径和对应的正文证明一起核对，不能只读管理快照。
        let documents_match = stable
            && intent.require_documents(snapshot, forward).is_ok()
            && files.is_none_or(|plan| {
                local::require_snapshot(plan, snapshot).is_ok()
                    && local::apply::require_goal(plan).is_ok()
            });
        let dependencies_match = action.map_or(
            snapshot.config_fingerprint == Some(intent.base_fingerprint),
            |record| {
                if forward {
                    actual == record.dependencies_sha256
                } else {
                    actual == record.baseline_dependencies_sha256
                }
            },
        );
        let published = action.and_then(|record| record.publication.as_ref());
        // 已经选定正向文件时，必须独立重建原代的材料，不能把当前文件误认成旧基线。
        let previous = if forward {
            original.filter(|(candidate, digest)| {
                action.is_some_and(|record| *digest == record.baseline_dependencies_sha256)
                    && crate::control::reload::shared_bootstrap_change(snapshot, candidate)
                        .is_none()
            })
        } else {
            Some((snapshot, actual))
        };
        let baseline = previous
            .filter(|_| {
                documents_match && dependencies_match && published.is_none_or(|value| value.owned)
            })
            .and_then(|(candidate, digest)| {
                Baseline::prove(intent, request, candidate, digest).ok()
            });
        let stage = match action {
            Some(_) if pending.is_some() => "restoring".to_owned(),
            Some(record) => serde_json::to_value(record.stage)?
                .as_str()
                .context("invalid recovery stage")?
                .to_owned(),
            None => "vacant".to_owned(),
        };
        let mut evidence = Evidence {
            journal_revision: current.revision(),
            stage,
            direction: files.map(|_| {
                if forward {
                    "forward".into()
                } else {
                    "backward".into()
                }
            }),
            published: published.is_some(),
            owned: published.is_some_and(|value| value.owned),
            pending: action.map_or(0, |record| record.admissions.len() as u8),
            receipts: action.map_or(0, |record| record.receipts.len() as u8),
            effects: action
                .map(|record| super::release::effects(record, &definition))
                .transpose()?
                .unwrap_or([None; 4]),
            documents_match,
            dependencies_match,
            plan_matches: intent.require_plan(snapshot, forward).is_ok(),
            grants_blocked: snapshot.plugins.grants_blocked(&request.workspace),
            document_sha256: hex(documents.digest()),
            revision_sha256: hex(&revision),
            record_sha256: format!("{:x}", Sha256::digest(serde_json::to_vec(&action)?)),
            authority_sha256: hex(authority),
            baseline,
            closed: None,
        };
        // 不拼接取证期间不同水位、手工替换过的文件或另一份持久记录。
        self.verify_expected(storage.as_ref())?;
        ensure!(
            matches() && snapshot.plugins.revision().digest() == revision,
            "plugin recovery facts changed"
        );
        evidence.digest(intent)?;
        if let Some(approval) = &request.close {
            let restoring = approval.disposition == Disposition::Restore;
            if restoring && forward {
                // 只准从仍持有的正向文件退回经新审批的旧基线，反向决定必须先于任何文件替换。
                let decision = storage::restore::Pending {
                    request: request.clone(),
                    evidence,
                };
                let plan = decision.plan(action.context("missing original action")?)?;
                local::apply::preflight(&self.root, &plan)?;
                let (candidate, deps) = previous.context("original plugin documents missing")?;
                local::require_snapshot(&plan, candidate)?;
                ensure!(
                    &Baseline::prove(intent, request, candidate, deps)? == decision.baseline()?
                        && matches()
                        && snapshot.plugins.revision().digest() == revision,
                    "plugin compensation changed before decision"
                );
                authorize()?;
                let next = storage::restore::decide(
                    &self.root,
                    &self.identity,
                    current,
                    release,
                    decision,
                )?;
                *storage = Some(next);
                local::apply::run(&self.root, &plan)?;
                return Ok(None);
            }
            if restoring {
                if let Some(decision) = pending.filter(|decision| &decision.request == request) {
                    // 完成的条件是原审批所指的执行代已经发布，不能把文件准备当成投运。
                    self.require_restored(
                        action.context("missing original action")?,
                        decision,
                        snapshot,
                    )?;
                    evidence = decision.evidence.clone();
                }
                ensure!(
                    snapshot.startup_open()
                        && snapshot.plugins.traffic_ready()
                        && snapshot.config_fingerprint == Some(intent.base_fingerprint)
                        && evidence.baseline.as_ref()
                            == Some(&Baseline::prove(intent, request, snapshot, actual)?),
                    "plugin baseline is not active"
                );
            }
            evidence.seal(intent, request, release.delivery.fence)?;
            if let Some(plan) = reverse
                .as_ref()
                .or_else(|| action.and_then(|record| record.files.as_ref()))
            {
                local::apply::cleanup(&self.root, plan)?;
            }
            // 清理已失去作用的同目录暂存后再复验原文件和写权。正式正文仍由原 head 保留。
            ensure!(
                matches()
                    && snapshot.plugins.revision().digest() == revision
                    && if restoring {
                        snapshot.plugins.traffic_ready()
                            && snapshot.plugins.baseline_allowed(&request.workspace)
                    } else {
                        snapshot.plugins.grants_blocked(&request.workspace)
                    },
                "plugin closure facts changed"
            );
            authorize()?;
            let next = storage::closure::commit_recovery(
                &self.root,
                &self.identity,
                current,
                release,
                evidence.clone(),
            )?;
            // 原代际、封闭证据和租约水位已共同持久化，才允许回收正文。
            *storage = Some(next);
            local::bodies::clear(&self.root)?;
        }
        Ok(Some(evidence))
    }
}
