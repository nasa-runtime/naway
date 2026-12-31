//! 管理观察只读取已发布快照和执行槽位，不能装载制品或取得业务处理器的调用权。

pub(super) mod details;

use super::{Catalog, Kind};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;

pub(super) struct Layout {
    inventory: [u8; 32],
    plan: [u8; 32],
    grants: [u8; 32],
    absent: u32,
}

/// 发布前后共用的静态计划凭据，进程健康和排空计数不参与批准。
#[cfg(feature = "node-actions")]
pub(crate) struct Revision {
    pub inventory: [u8; 32],
    pub plan: [u8; 32],
    pub grants: [u8; 32],
    pub revocations: [u8; 32],
    pub watermark: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Evidence {
    pub(crate) unified: bool,
    pub(crate) inventory: [u8; 32],
    pub(crate) plan: [u8; 32],
    pub(crate) grants: [u8; 32],
    pub(crate) readiness: [u8; 32],
    pub(crate) revocations: [u8; 32],
    pub(crate) watermark: u64,
    pub(crate) installations: u32,
    pub(crate) bindings: u32,
    pub(crate) routes: u32,
    pub(crate) unavailable: u32,
    pub(crate) draining: u32,
}

impl Catalog {
    /// 业务作用：为尚未启动执行器的审阅计划和已接流计划取得相同口径的静态身份。
    /// 参数说明: 无。
    /// 返回：同一份不可变计划和一次撤权观察的摘要，不把未运行的进程描述为就绪。
    #[cfg(feature = "node-actions")]
    pub(crate) fn revision(&self) -> Revision {
        let layout = self.layout.get_or_init(|| self.layout());
        let (watermark, revocations) = self.revocation_evidence();
        Revision {
            inventory: layout.inventory,
            plan: layout.plan,
            grants: layout.grants,
            revocations,
            watermark,
        }
    }

    /// 业务作用：为不可变快照建立相互独立的目录、逐路由计划和授权摘要。
    /// 参数说明: 无。
    /// 返回：按完整对象键确定性聚合的三份摘要，以及编译时已被禁止创建执行槽位的启用绑定数。
    fn layout(&self) -> Layout {
        let mut inventory = Sha256::new();
        let mut plan = Sha256::new();
        let mut grants = Sha256::new();
        for (key, value) in &self.inventory.hashes {
            let material = serde_json::to_vec(&(key, value)).expect("plugin identity");
            inventory.update(&material);
            match key.kind {
                Kind::Grant | Kind::Revocation | Kind::Publisher => {
                    grants.update(&material);
                }
                Kind::Route | Kind::Requirement | Kind::Binding | Kind::Installation => {
                    plan.update(&material);
                }
                Kind::Diagnostics | Kind::Artifact => {}
            }
        }
        // 同一绑定可被多条路由共用，拒绝创建的槽位按工作区和绑定去重。
        let absent = self
            .routes
            .iter()
            .flat_map(|route| &route.plan.steps)
            .filter(|step| step.binding.slot.get().is_none())
            .map(|step| (&step.binding.binding.workspace, &step.binding.binding.id))
            .collect::<BTreeSet<_>>()
            .len() as u32;
        Layout {
            inventory: inventory.finalize().into(),
            plan: plan.finalize().into(),
            grants: grants.finalize().into(),
            absent,
        }
    }

    /// 业务作用：把可变授权、执行池和排空状态与当前安装计划绑定，避免把不同读点的状态拼成就绪。
    /// 参数说明: 无。
    /// 返回：两次观察都稳定时返回有界摘要。换代、撤权、依赖或排空状态改变时放弃本次采样。
    pub(crate) fn fleet_evidence(&self) -> Option<Evidence> {
        let layout = self.layout.get_or_init(|| self.layout());
        let authority = self.revocation_evidence();
        let blocked = || {
            self.accesses
                .values()
                .map(|access| access.blocked())
                .collect::<Vec<_>>()
        };
        let denied = blocked();
        let runtime = self.generation.evidence()?;
        // 先完成读取再逆序复验，期间不跨账本和执行池嵌套加锁，避免与换代及撤权争用提交门禁。
        if runtime != self.generation.evidence()?
            || denied != blocked()
            || authority != self.revocation_evidence()
        {
            return None;
        }
        let unavailable =
            layout.absent + runtime.0.iter().filter(|pool| !pool.ready).count() as u32;
        let readiness =
            Sha256::digest(serde_json::to_vec(&(&runtime, denied, unavailable)).ok()?).into();
        Some(Evidence {
            unified: self.unified,
            inventory: layout.inventory,
            plan: layout.plan,
            grants: layout.grants,
            readiness,
            revocations: authority.1,
            watermark: authority.0,
            installations: self.installations.len() as u32,
            bindings: self.bindings.len() as u32,
            routes: self.routes.len() as u32,
            unavailable,
            draining: runtime.1,
        })
    }
}
