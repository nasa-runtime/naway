//! 短期节点收据只记原请求决定，未知动作不重做，解析结果不能延长采集或下载权威。

use super::{model::Command, native::Reply};
use anyhow::{ensure, Result};
use std::{
    collections::BTreeMap,
    sync::Arc,
    time::{Duration, Instant},
};

const MAX_RECEIPTS: usize = 128;
const MAX_BYTES: usize = 16 * 1024 * 1024;
const RETAIN: Duration = Duration::from_secs(120);

#[derive(Default)]
pub(in crate::admin) struct Receipts {
    entries: BTreeMap<String, Entry>,
}

struct Entry {
    command: Command,
    until: Instant,
    decision: Decision,
}

enum Decision {
    Running,
    Complete(Arc<Reply>),
    Unknown,
}

pub(in crate::admin) enum Admission {
    Execute,
    Known(Arc<Reply>),
    Unknown,
}

impl Receipts {
    /// 业务作用：复用唯一节点上报周期撤下已失效原文，权限或任务到期后不能继续把样本留在结果缓存。
    ///
    /// 参数说明：
    /// - `state`：实际节点当前权限、来源及诊断任务权威。
    /// - `now`：当前节点单调时刻。
    ///
    /// 返回：到期身份回收，失权正文转未知且清零；原唯一决定槽保留到首次期限，恢复权限也不能重做。
    pub(in crate::admin) fn sweep(&mut self, state: &crate::admin::AdminState, now: Instant) {
        self.prune(now);
        for entry in self.entries.values_mut() {
            let invalid = match &entry.decision {
                Decision::Complete(reply) => {
                    super::native::authorize(state, &entry.command, reply.task.as_deref()).is_err()
                }
                _ => false,
            };
            if invalid {
                entry.decision = Decision::Unknown;
            }
        }
    }

    /// 业务作用：实际等待取消后保留未知决定而归还未使用正文预算，同一原命令仍不能再次获得执行权。
    ///
    /// 参数说明：
    /// - `command`：本次首次执行者持有的完整原命令。
    ///
    /// 返回：只将同一仍在执行的决定转未知；已知结果、其它身份或明确核实不会被覆盖。
    pub(in crate::admin) fn abandon(&mut self, command: &Command) {
        if let Some(entry) = self.entries.get_mut(&command.request_id) {
            if entry.command == *command && matches!(entry.decision, Decision::Running) {
                entry.decision = Decision::Unknown;
            }
        }
    }

    /// 业务作用：在原生副作用前留下唯一决定槽，重传相同命令只能读决定，不能重复申请或消耗下载额度。
    ///
    /// 参数说明：
    /// - `command`：已验签并独立通过当前节点权限的完整原声明。
    /// - `now`：节点单调时刻，收据保留不依赖客户端时间。
    /// - `now_ms`：已经抵抗本进程时钟回拨的绝对时刻。
    ///
    /// 返回：唯一首次执行权、原已知结果或未知；错身份、过期和实际容量不足拒绝，不驱逐仍有效收据。
    pub(in crate::admin) fn begin(
        &mut self,
        command: &Command,
        now: Instant,
        now_ms: u64,
    ) -> Result<Admission> {
        command.validate()?;
        ensure!(
            !matches!(command.purpose, super::model::Purpose::Resolve { .. }),
            "console lookup cannot acquire execution"
        );
        ensure!(
            super::model::decimal(&command.issued_at_ms)? <= now_ms
                && super::model::decimal(&command.expires_at_ms)? > now_ms,
            "console original window expired"
        );
        self.prune(now);
        if let Some(entry) = self.entries.get(&command.request_id) {
            ensure!(
                entry.command == *command,
                "console original request identity differs"
            );
            return Ok(match &entry.decision {
                Decision::Complete(reply) => Admission::Known(reply.clone()),
                _ => Admission::Unknown,
            });
        }
        // 先保留最坏完整响应容量；不能在原生下载已计数后才发现无处保留结果。
        let bytes = self
            .entries
            .values()
            .map(|entry| match &entry.decision {
                Decision::Complete(reply) => reply.body.len(),
                Decision::Running => super::model::MAX_REPLY,
                Decision::Unknown => 0,
            })
            .sum::<usize>();
        ensure!(
            self.entries.len() < MAX_RECEIPTS
                && bytes
                    .checked_add(super::model::MAX_REPLY)
                    .is_some_and(|bytes| bytes <= MAX_BYTES),
            "console receipt capacity exhausted"
        );
        self.entries.insert(
            command.request_id.clone(),
            Entry {
                command: command.clone(),
                until: now + RETAIN,
                decision: Decision::Running,
            },
        );
        Ok(Admission::Execute)
    }

    /// 业务作用：原生调用只提交一次决定；取消或审计终态未知保留未知槽，不能重新获得执行权。
    ///
    /// 参数说明：
    /// - `command`：与首次受理逐字段一致的原命令。
    /// - `reply`：一次原生调用的完整决定；异常不伪造为未执行。
    ///
    /// 返回：成功缓存的共享原文；身份、阶段或正文预算冲突均拒绝，不覆盖已知结果。
    pub(in crate::admin) fn finish(
        &mut self,
        command: &Command,
        reply: Result<Reply>,
    ) -> Result<Option<Arc<Reply>>> {
        let entry = self
            .entries
            .get_mut(&command.request_id)
            .ok_or_else(|| anyhow::anyhow!("console original receipt absent"))?;
        ensure!(
            entry.command == *command && matches!(entry.decision, Decision::Running),
            "console original decision differs"
        );
        entry.decision = Decision::Unknown;
        let Ok(reply) = reply else {
            return Ok(None);
        };
        ensure!(
            reply.body.len() <= super::model::MAX_REPLY,
            "console receipt body exceeds budget"
        );
        let reply = Arc::new(reply);
        entry.decision = Decision::Complete(reply.clone());
        Ok(Some(reply))
    }

    /// 业务作用：明确核实只取原请求决定，不能以新的解析声明重做原用途或延长原任务TTL。
    ///
    /// 参数说明：
    /// - `command`：当前重新验真、重新授权的解析声明。
    /// - `original_request`：需要核实的原随机请求身份。
    /// - `now`：当前节点单调时刻。
    ///
    /// 返回：仅同集群、主体、范围、原节点启动及配置、同领域的已知原决定；缺失或未知保持未知。
    pub(in crate::admin) fn resolve(
        &mut self,
        command: &Command,
        original_request: &str,
        now: Instant,
    ) -> Result<Option<(Command, Arc<Reply>)>> {
        command.validate()?;
        ensure!(
            matches!(&command.purpose, super::model::Purpose::Resolve { original_request: original, .. } if original == original_request),
            "console lookup purpose differs"
        );
        self.prune(now);
        let Some(entry) = self.entries.get(original_request) else {
            return Ok(None);
        };
        let original = &entry.command;
        ensure!(
            original.cluster == command.cluster
                && original.principal == command.principal
                && original.scope == command.scope
                && original.scope_authority == command.scope_authority
                && original.target == command.target
                && original.purpose.family() == command.purpose.family(),
            "console original receipt authority differs"
        );
        Ok(match &entry.decision {
            Decision::Complete(reply) => Some((original.clone(), reply.clone())),
            _ => None,
        })
    }

    /// 业务作用：只按首次受理的单调期限回收短期结果，查询、重传和多管理节点访问都不续期。
    ///
    /// 参数说明：
    /// - `now`：本节点单调时刻。
    ///
    /// 返回：释放到期原文与身份；仍有发送者借用的原文只存活到该有界发送者释放。
    fn prune(&mut self, now: Instant) {
        self.entries.retain(|_, entry| now < entry.until);
    }
}
