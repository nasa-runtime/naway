//! 取证只读真实提交的原方向与文件。不把当前健康、相同文档或空槽转换成业务成功。

use crate::{
    config::{
        candidate::{dependencies, Documents},
        GatewaySnapshot,
    },
    control::{
        actions::{
            definition,
            recovery::{hex, Evidence},
            release::Release,
        },
        journal::{
            local::{self, Direction},
            Journal,
        },
    },
};
use anyhow::{ensure, Context, Result};
use sha2::{Digest, Sha256};

impl Journal {
    /// 业务作用：按本节点唯一持久意图读取原决定、最后可证效果、阻断水位与未决项。
    ///
    /// 参数说明:
    /// - `release`：已经通过发行签名、当前会话和独立取证权限复验的有限请求。
    /// - `snapshot`：与本次文件事务同时固定的活动或受限管理快照。
    /// - `authority`：本次项目权限的承诺，人员或委派调整后不能沿用旧证据。
    ///
    /// 返回：原节点、存储和受理代际均成立时给出脱敏事实，不修改 head、租约或业务收据。
    pub(crate) fn recovery_evidence(
        &self,
        release: &Release,
        snapshot: &GatewaySnapshot,
        authority: &[u8; 32],
    ) -> Result<Evidence> {
        let request = release
            .recovery()
            .context("missing plugin recovery purpose")?;
        let intent = &release.intent;
        let checked =
            release.validate(definition::cached(intent.target_count as usize)?.as_ref())?;
        let boot = self.action_boot.get().context("node boot missing")?;
        self.validate_snapshot(snapshot)?;
        let storage = self.storage.lock();
        self.verify_expected(storage.as_ref())?;
        let current = storage.as_ref().context("node journal not initialized")?;
        current.require_no_material()?;
        // 即使同名节点和文件都未变化，新的受理代际也不能替旧操作生成证据。
        ensure!(
            intent.node_id == self.identity.node_id
                && intent.baseline.cluster_id == self.identity.cluster_id
                && intent.baseline.store_id == self.identity.store_id
                && intent.baseline.node_admission_epoch == current.admission_epoch().to_string()
                && release.delivery.receiving_boot_id == *boot
                && current.local().is_none()
                && snapshot.plugins.unified(),
            "recovery target identity differs"
        );
        let action = current.action();
        if let Some(record) = action {
            ensure!(
                record.intent == *intent && record.intent_sha256 == checked.intent_sha256,
                "recovery target belongs to another operation"
            );
        }
        let files = action
            .and_then(|record| record.files.as_ref())
            .filter(|plan| plan.direction != Direction::Preparing);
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
        let stage = match action {
            Some(record) => serde_json::to_value(record.stage)?
                .as_str()
                .context("invalid recovery stage")?
                .to_owned(),
            None => "vacant".to_owned(),
        };
        let evidence = Evidence {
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
            documents_match,
            dependencies_match,
            plan_matches: intent.require_plan(snapshot, forward).is_ok(),
            grants_blocked: snapshot.plugins.grants_blocked(&request.workspace),
            document_sha256: hex(documents.digest()),
            revision_sha256: hex(&revision),
            record_sha256: format!("{:x}", Sha256::digest(serde_json::to_vec(&action)?)),
            authority_sha256: hex(authority),
        };
        // 不拼接取证期间不同水位、手工替换过的文件或另一份持久记录。
        self.verify_expected(storage.as_ref())?;
        ensure!(
            matches() && snapshot.plugins.revision().digest() == revision,
            "plugin recovery facts changed"
        );
        evidence.digest(intent)?;
        Ok(evidence)
    }
}
