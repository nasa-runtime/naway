//! 显式取消和核实只收紧原责任或恢复有限查询，不生成新的业务动作身份。

use super::{advance, model::Frozen, records::Stored, schedule, store::database_error};
use crate::admin::operations::{
    model::Error,
    store::{Store, DATASOURCE},
};

#[derive(Clone, Copy)]
pub(super) enum Control {
    Cancel,
    Recheck,
}

impl Store {
    /// 业务作用：在当前父租约下保存操作者明确取消或核实的决定，未知效果的核实不能恢复原数据面执行。
    ///
    /// 参数说明：
    /// - `operation`：原完整父操作身份。
    /// - `owner`：当前进程固定发送owner；其它活跃Admin仍受原三十秒租约保护。
    /// - `control`：已经独立审计的取消或有限核实请求。
    /// - `authorize`：提交前后复验原主体、精确范围和当前控制权限。
    ///
    /// 返回：原决定明确提交后成功；缺席、其它owner占用、正在投递和未知提交不伪造取消完成。
    pub(super) async fn control_runtime(
        &self,
        operation: &str,
        owner: &[u8; 16],
        control: Control,
        authorize: &(dyn Fn(&Frozen) -> Result<(), Error> + Send + Sync),
    ) -> Result<(), Error> {
        let original = self.read_runtime(operation).await?;
        authorize(&original.frozen)?;
        if original.state == "complete" {
            return Err(Error::Conflict);
        }
        self.transaction(Box::pin(async {
            let mut connection = nasa::tx::pgsql::mandatory_conn_for(DATASOURCE).await.map_err(|_| Error::Unavailable)?;
            schedule::acquire(connection.as_mut(), &original, owner).await?;
            let stored = Stored::load(connection.as_mut(), &self.plan.config.cluster_id, operation, true).await?;
            authorize(&stored.frozen)?;
            let now = advance::now(connection.as_mut()).await?;
            if matches!(control, Control::Recheck) && (stored.queued || stored.state != "unknown" || stored.event_sequence >= 4096) {
                // 仍在投递的工作不另发查询；永久序号耗尽也不能靠清零预算复活旧执行身份。
                return Err(Error::Conflict);
            }
            for (index, target) in stored.targets.iter().enumerate() {
                if let Some(progress) = target.progress.as_ref().filter(|progress| !progress.released) {
                    let progress = if matches!(control, Control::Recheck) { progress.recheck() } else { progress.clone() };
                    advance::save(connection.as_mut(), &stored, index, &progress, now, now, None).await?;
                }
            }
            let all_settled = stored.targets.iter().all(|target| target.progress.as_ref().is_none_or(|progress| progress.terminal.is_some()));
            let state = if all_settled { "settling" } else { "running" };
            // 先保存每个原目标的只恢复查询记录，再开放父调度；取消位始终单向，不能被核实请求撤销。
            sqlx::query("UPDATE naway_runtime_parents SET cancel_requested = cancel_requested OR $3, state=$4, next_at_ms=$5, updated_at_ms=greatest(updated_at_ms,$5) WHERE cluster_id=$1 AND operation_id=$2")
                .bind(&stored.frozen.cluster).bind(operation).bind(matches!(control, Control::Cancel)).bind(state).bind(now as i64)
                .execute(connection.as_mut()).await.map_err(database_error)?;
            authorize(&stored.frozen)?;
            Ok(())
        })).await
    }
}
