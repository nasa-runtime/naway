//! 终态释放与业务执行共享真实许可，关闭代际的阻塞工作不能被外层取消提前解除互斥。

use super::admission::{Admission, Session};
use crate::{
    admin::{management::protocol, AdminState},
    control::actions::{definition, recovery::Evidence, release::Release},
};
use anyhow::{ensure, Context, Result};
use std::sync::Arc;

pub(super) struct Work {
    release: Release,
    admission: Admission,
    closed: bool,
    pub(super) evidence: Option<Evidence>,
}

impl Work {
    /// 业务作用：在文件工作前固定已验真的释放声明与当前写权，释放不能绕过业务动作的唯一许可。
    ///
    /// 参数说明：
    /// - state：实际节点的管理实例。
    /// - session：本通道已经验证发行者身份的当前会话。
    /// - release：独立终态释放声明。
    /// - signature：该声明的独立域签名。
    ///
    /// 返回：持有真实工作容量的释放权；错误签名、失权、过期或繁忙均无持久副作用。
    pub(super) fn accept(
        state: &AdminState,
        session: Arc<Session>,
        release: Release,
        signature: &str,
    ) -> Result<Self> {
        let admission = Admission::release(state, session, &release, signature)?;
        Ok(Self {
            release,
            admission,
            closed: false,
            evidence: None,
        })
    }

    /// 业务作用：关闭代际与确认之间始终复验原权限，已完成文件提交也不能延长原会话写权。
    ///
    /// 参数说明：
    /// - state：当前节点 owner。
    ///
    /// 返回：原会话、计划实例、双人写权及单调期限仍成立时成功。
    pub(super) fn authorize(&self, state: &AdminState) -> Result<()> {
        self.admission
            .recheck_release(state, &self.release)
            .map(|_| ())
    }

    /// 业务作用：在统一文件事务内读取恢复证据或永久关闭普通终态，实际阻塞闭包持有工作许可。
    ///
    /// 参数说明：
    /// - state：提供当前授权、唯一文件事务及永久 journal 的节点。
    ///
    /// 返回：普通终态和独立处置须确认已持久关闭，查询只返回证据。等待反向发布期间不返回关闭收据。
    pub(super) async fn close(mut self, state: Arc<AdminState>) -> Result<Self> {
        self.authorize(&state)?;
        tokio::task::spawn_blocking(move || {
            state.config_history.with_node_action(|journal| {
                if let Some(authority) = self.admission.recheck_release(&state, &self.release)? {
                    let snapshot = state.snap.load_full();
                    // 反向材料不完整时仍须报告原操作事实，但绝不把缺失的重建结果当成补偿资格。
                    let previous = journal
                        .recovery_materials(&self.release)
                        .and_then(|files| {
                            crate::admin::candidate::node::recovery_baseline(
                                &state, &snapshot, files,
                            )
                        })
                        .ok();
                    self.authorize(&state)?;
                    // 只有签名中的独立处置目的能改变受理代际，不能根据证据内容自动执行封闭。
                    self.evidence = journal.recover_plugin(
                        &self.release,
                        &snapshot,
                        previous
                            .as_ref()
                            .map(|(candidate, digest)| (candidate, *digest)),
                        &authority,
                        || self.authorize(&state),
                    )?;
                    if self.evidence.is_none() {
                        // 反向决定已经持久，接流只能由正常发布者完成。保留原槽等待同一操作回查。
                        super::execution::request_reload()?;
                        anyhow::bail!("plugin restoration awaits publication");
                    }
                    self.closed = self.release.closes_epoch();
                } else {
                    journal.release_action(&self.release, || self.authorize(&state))?;
                    self.closed = true;
                }
                self.authorize(&state)?;
                Ok(self)
            })
        })
        .await
        .context("node terminal release worker did not complete")?
    }

    /// 业务作用：把取证结果与持久关闭事实分开确认，不把受理或任务创建解释为释放完成。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：绑定原意图、存储、代际与签名摘要的有限回报，证据和用途不一致则拒绝。
    pub(super) fn receipt(&self) -> Result<protocol::ReleaseResultRequest> {
        ensure!(
            self.closed == self.release.closes_epoch()
                && self.evidence.is_some() == self.release.recovery().is_some(),
            "node release evidence missing"
        );
        let definition = definition::cached(self.release.intent.target_count as usize)?;
        let checked = self.release.validate(&definition)?;
        Ok(protocol::ReleaseResultRequest {
            node_id: self.release.intent.node_id.clone(),
            boot_id: self.release.delivery.receiving_boot_id.clone(),
            session: self.release.delivery.session.to_vec(),
            release_id: checked.message,
            intent_sha256: checked.intent_sha256.to_vec(),
            store_id: self.release.intent.baseline.store_id.clone(),
            node_admission_epoch: self.release.intent.baseline.node_admission_epoch.parse()?,
            closed: self.closed,
            plugin_evidence: self
                .evidence
                .as_ref()
                .map(serde_json::to_vec)
                .transpose()?
                .unwrap_or_default(),
        })
    }
}
