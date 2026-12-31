//! 节点访问先于数据库推进锁，事务内只复验同一份短时观察。

use super::{hex, quality, Action, Directive, Error, Gate, Store, Verified};
use crate::{
    admin::{
        management::PluginReader,
        operations::{connection::Reading, execution::authority::Authority},
    },
    config::model::{AdminAction, AdminResource},
    control::ownership::PLATFORM,
};
use futures::{stream::FuturesUnordered, StreamExt};

const MAX_READINGS: usize = 16_384;

pub(super) struct Report {
    review: [u8; 32],
    next_batch: u16,
    requests: Vec<[u8; 16]>,
}

/// 业务作用：仅为确有资格推进的原修订取样，暂停、过期和未完成发布不占用节点查询队列。
///
/// 参数说明:
/// - `store`：本次请求实际绑定的管理存储。
/// - `review`：批准时保存的完整目标与意图。
/// - `revision`：执行人确认的父修订。
///
/// 返回：需要放行的下一批和上一批关闭后已经过的毫秒数，事务内仍须再次核实。
async fn next(store: &Store, review: &Verified, revision: i64) -> Result<(u16, i64), Error> {
    let record = &review.record;
    let row: Option<(i16, i64)> = store.read_query(async {
        let mut connection = Reading::acquire(&store.pool).await?;
        let result = sqlx::query_as(
            "WITH last AS (
                SELECT * FROM naway_plugin_rollouts WHERE cluster_id=$1 AND proposal_id=$2
                ORDER BY revision DESC LIMIT 1
             ) SELECT r.batch, floor(extract(epoch FROM clock_timestamp())*1000)::bigint-e.updated_at_ms
               FROM last r JOIN naway_plugin_rollouts run
                 ON run.cluster_id=r.cluster_id AND run.proposal_id=r.proposal_id
                   AND run.batch=r.batch AND run.operation_id IS NOT NULL
               JOIN naway_delivery_executions e ON e.cluster_id=r.cluster_id AND e.operation_id=run.operation_id
               JOIN saga_instance i ON i.tenant_id=e.cluster_id AND i.saga_id=e.operation_id
               WHERE r.revision=$3 AND r.action NOT IN ('freeze','pause') AND r.batch<r.batch_count
                 AND i.control_state='ACTIVE' AND i.status='COMPLETED'
                 AND e.state='complete' AND floor(extract(epoch FROM clock_timestamp())*1000)::bigint<$4")
            .bind(&record.cluster_id).bind(&record.proposal_id).bind(revision).bind(record.expires_at_ms)
            .fetch_optional(connection.as_mut()).await?;
        connection.release().await;
        Ok(result)
    }).await?;
    let (batch, age) = row.ok_or(Error::Rollout("revision_or_state_changed", None))?;
    Ok((batch as u16 + 1, age))
}

impl<'a> Gate<'a> {
    /// 业务作用：对即将推进的父发布单独请求本轮业务观察，普通重放、暂停和冻结不依赖在线流量。
    ///
    /// 参数说明:
    /// - `authority`：当前请求持有的控制快照和节点接收器。
    /// - `principal`：已通过原领域写入授权的执行主体。
    /// - `store`：实际绑定的集群存储。
    /// - `scope`：原平台或工作区权限域。
    /// - `id`：父提案身份。
    /// - `seal`：执行人确认的原审批摘要。
    /// - `directive`：本次控制动作和读到的修订。
    ///
    /// 返回：绑定原目标和判断的短时凭据。确定的基线漂移改为申请冻结，临时证据缺失或业务未达标只拒绝推进。
    pub(in crate::admin::operations) async fn new(
        authority: &'a Authority<'a>,
        principal: &'a str,
        store: &Store,
        scope: &str,
        id: &str,
        seal: Option<[u8; 32]>,
        directive: Option<Directive>,
    ) -> Result<Self, Error> {
        let mut gate = Self {
            authority,
            principal,
            directive,
            frozen_by: None,
            report: None,
        };
        if let Some(command) = directive.filter(|d| d.action == Action::Advance) {
            if !store.plugin_rollouts_installed {
                return Err(Error::Unavailable);
            }
            let seal = seal.ok_or(Error::Conflict)?;
            let review = store.read_plugin_review(scope, id).await?;
            if review.seal.approved_at_ms.is_none() || review.seal.review_sha256 != hex(&seal) {
                return Err(Error::Conflict);
            }
            let (batch, age) = next(store, &review, command.revision).await?;
            // 先排除已知漂移，避免向与审批无关的新进程发起业务样本查询。
            match authority.check_batches(&review, batch) {
                Ok(()) => {}
                Err(
                    reason @ Error::Rollout(
                        "pending_baseline_changed"
                        | "applied_baseline_changed"
                        | "applied_revision_changed",
                        Some(_),
                    ),
                ) => {
                    // 旧基线失去连续性后，即使文件后来又相同也不得继续这份审批。冻结与正常推进竞争原修订。
                    gate.directive = Some(Directive {
                        action: Action::Freeze,
                        revision: command.revision,
                    });
                    gate.frozen_by = Some(reason);
                    return Ok(gate);
                }
                Err(error) => return Err(error),
            }
            gate.report = Some(gate.collect(&review, seal, batch, age).await?);
        }
        Ok(gate)
    }

    /// 业务作用：在没有持有数据库事务的前提下，并行取得每个原目标的同窗统计并完成逐入口比较。
    ///
    /// 参数说明:
    /// - `review`：原目标、节点计划与工作区业务门槛。
    /// - `seal`：原审批身份，防止观察被借给其他审批。
    /// - `batch`：本次拟创建的唯一批次。
    /// - `age`：上一批持久结束至取证前的数据库毫秒数。
    ///
    /// 返回：只有全部读数有效才保留紧凑查询身份。失败或取消均不会触发节点执行。
    async fn collect(
        &self,
        review: &Verified,
        seal: [u8; 32],
        batch: u16,
        age: i64,
    ) -> Result<Report, Error> {
        let snapshot = &self.authority.snapshot;
        let record = &review.record;
        let who = review
            .change
            .identity(snapshot, self.principal)
            .map_err(|_| Error::Denied)?;
        if !who.allows(AdminResource::Plugins, AdminAction::Read)
            || !who.allows(AdminResource::Plugins, AdminAction::Write)
            || (record.scope == PLATFORM && !who.allows(AdminResource::Cluster, AdminAction::Read))
        {
            return Err(Error::Denied);
        }
        let policy = review
            .change
            .rollout
            .ok_or(Error::Rollout("rollout_policy_missing", None))?;
        let workspace = review.change.workspace();
        let domain = if record.scope == PLATFORM {
            None
        } else {
            let (membership, digest) = snapshot
                .ownership
                .cluster_scope(workspace)
                .ok_or(Error::Denied)?;
            if record
                .targets
                .iter()
                .any(|item| !membership.cluster_nodes.contains(&item.target.node_id))
            {
                return Err(Error::Denied);
            }
            Some(*digest)
        };
        let manager = &self.authority.state.management;
        let mut pending = FuturesUnordered::new();
        for (index, row) in record.targets.iter().enumerate() {
            let reader = PluginReader {
                node: row.target.node_id.clone(),
                principal: self.principal.into(),
                workspace: workspace.into(),
                authority: domain,
                filter: String::new(),
                local_generation: snapshot.version,
                rollout_window_seconds: policy.window_seconds,
                trace: None,
            };
            pending.push(async move {
                (
                    index,
                    manager.plugin_inventory(snapshot, reader, None).await,
                )
            });
        }
        let mut reports = Vec::new();
        let mut requests = vec![[0; 16]; record.targets.len()];
        while let Some((index, page)) = pending.next().await {
            let (view, _) = page.map_err(|reason| Error::Rollout(reason, Some(index as u16)))?;
            let row = &record.targets[index];
            let proof = row
                .diff
                .plugin_change
                .as_deref()
                .ok_or(Error::Unavailable)?;
            let applied = proof.batch < batch;
            requests[index] = view
                .rollout_id()
                .ok_or(Error::Rollout("node_not_ready", Some(index as u16)))?;
            // 单次诊断不具备灰度样本窗口，必须取得本次签发的目录证据。
            let directory = view.directory().ok_or(Error::Unavailable)?;
            let values = quality::capture(directory, proof, index as u16, applied)?;
            if reports.len() + values.len() > MAX_READINGS {
                return Err(Error::Capacity);
            }
            // 纯安装没有流量需求。已启用入口必须覆盖上批结束后的完整观察期，不能拿准备时间补齐。
            if applied && !values.is_empty() && age < 1000 * i64::from(policy.window_seconds) {
                return Err(Error::Rollout(
                    "observation_window_incomplete",
                    Some(index as u16),
                ));
            }
            reports.extend(values);
        }
        quality::evaluate(&reports, policy)?;
        Ok(Report {
            review: seal,
            next_batch: batch,
            requests,
        })
    }

    /// 业务作用：在原发布事务中复查每个样本的来源、审批和批次，排队、新心跳或节点重启都不能延长有效期。
    ///
    /// 参数说明:
    /// - `review`：事务内重新验证的父提案及审批。
    /// - `batch`：按当前父修订算出的批次。
    ///
    /// 返回：所有目标的计划、观察和原业务政策仍一致时通过。首次启动无需已有业务样本。
    pub(super) fn check(&self, review: &Verified, batch: u16) -> Result<(), Error> {
        self.authority.check_batches(review, batch)?;
        let snapshot = &self.authority.snapshot;
        if review.change.rollout
            != Some(snapshot.ownership.plugin_rollout(review.change.workspace()))
        {
            return Err(Error::Rollout("rollout_policy_changed", None));
        }
        if batch == 1 {
            return Ok(());
        }
        let report = self.report.as_ref().ok_or(Error::Conflict)?;
        if report.next_batch != batch
            || hex(&report.review) != review.seal.review_sha256
            || report.requests.len() != review.record.targets.len()
        {
            return Err(Error::Conflict);
        }
        for (index, (row, request)) in review
            .record
            .targets
            .iter()
            .zip(&report.requests)
            .enumerate()
        {
            if !self.authority.state.management.rollout_current(
                snapshot,
                &row.target.node_id,
                request,
            ) {
                return Err(Error::Rollout("observation_expired", Some(index as u16)));
            }
        }
        Ok(())
    }
}
