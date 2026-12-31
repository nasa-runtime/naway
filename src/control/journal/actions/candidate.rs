//! 跨步骤动作的实际语义构建必须被同一冻结依赖证明夹住。

use super::{model::Stage, publication::expected_dependencies};
use crate::{
    config::{
        candidate::{dependencies, Documents},
        GatewaySnapshot,
    },
    control::journal::{storage, Journal},
};
use crate::{
    control::{actions::command::Intent, journal::local::Direction},
    extensions::platform::Authority,
};
use anyhow::{ensure, Context, Result};

struct Guard {
    revision: u64,
    dependencies: [u8; 32],
    required: bool,
    goal: Option<(Intent, bool)>,
    restoration: Option<[u8; 32]>,
}

impl Guard {
    /// 业务作用：从本次唯一方向取得已批准的执行计划，禁止新进程按磁盘内容重新推导许可。
    ///
    /// 参数说明:
    /// - `start`：首次静态验证为假，文件和依赖吻合后才允许正式准备。
    ///
    /// 返回：插件命令给出对应方向的精确执行资格，普通文件动作沿用原加载语义。
    fn authority(&self, start: bool) -> Option<Authority<'static>> {
        let (intent, forward) = self.goal.as_ref()?;
        let approval = intent.plugin.as_ref()?;
        Some(Authority::Decision {
            revision: if let Some(revision) = self.restoration {
                revision
            } else if *forward {
                approval.revision
            } else {
                approval.previous_revision
            },
            start,
        })
    }

    /// 业务作用：同时检查文件来源、插件计划和所有已有依赖，防止首次启动时用已漂移的环境接流。
    ///
    /// 参数说明:
    /// - `snapshot`：刚刚从本机文件构建的静态或正式快照。
    ///
    /// 返回：计划、原文与依赖均符合持久证明时通过，否则不可继续发布。
    fn matches(&self, snapshot: &GatewaySnapshot) -> bool {
        self.goal.as_ref().is_none_or(|(intent, forward)| {
            if let Some(revision) = self.restoration {
                return !*forward
                    && intent.require_documents(snapshot, false).is_ok()
                    && snapshot.plugins.unified()
                    && snapshot.plugins.revision().digest() == revision;
            }
            intent.require_plan(snapshot, *forward).is_ok()
        }) && capture(snapshot).is_ok_and(|proof| proof == self.dependencies)
    }
}

impl Journal {
    /// 业务作用：保留完整文档动作的自定义构建入口，插件受批结果只能通过支持计划约束的构建器重建。
    ///
    /// 参数说明:
    /// - `build`：同一版本、动态来源与部署根的完整文档构建器，不开放监听。
    ///
    /// 返回：普通文件构建和依赖复验成功时给出快照，缺少逐节点执行资格的构建器不能恢复插件动作。
    pub fn build_action_candidate(
        &self,
        mut build: impl FnMut() -> Result<GatewaySnapshot>,
    ) -> Result<GatewaySnapshot> {
        self.build_guarded_candidate(|authority| {
            ensure!(
                authority.is_none(),
                "plugin action requires a plan-aware loader"
            );
            build()
        })
    }

    /// 业务作用：在进程启动时按 journal 的文件方向重建已决定的插件计划，执行器启动前复查归档身份。
    ///
    /// 参数说明:
    /// - `path`：本机永久存储绑定的主配置路径。
    /// - `dynamic`：首个运行代与后续发现服务共享的动态节点目录。
    ///
    /// 返回：可进入后续启动检查的首个快照，任何未能证明的插件方向均拒绝启动。
    pub fn load_initial_snapshot(
        &self,
        path: &std::path::Path,
        dynamic: std::sync::Arc<crate::upstream::DynamicUpstreamStore>,
    ) -> Result<GatewaySnapshot> {
        self.build_guarded_candidate(|authority| {
            crate::config::load_snapshot_input(
                path,
                1,
                dynamic.clone(),
                authority,
                #[cfg(feature = "config-providers")]
                crate::control::providers::Input::default(),
            )
        })
    }

    /// 业务作用：先取得原操作的方向和计划，再以同一版本重建并复验依赖，文件决定未发布前不开放业务。
    ///
    /// 参数说明:
    /// - `build`：接受插件准备约束的完整语义构建器。
    ///
    /// 返回：业务发布须重建前后均匹配。首次启动仅原插件修订失效时可保留封闭的取证目录。
    pub(crate) fn build_guarded_candidate(
        &self,
        mut build: impl FnMut(Option<Authority<'static>>) -> Result<GatewaySnapshot>,
    ) -> Result<GatewaySnapshot> {
        let Some(guard) = self.action_guard()? else {
            return build(None);
        };
        // 静态检查时尚未获得运行资格，失败时不得将这份仅供审阅的快照作为可接流配置返回。
        let first = build(guard.authority(false))?;
        if !guard.matches(&first) {
            if self.action_boot.get().is_none() && !first.startup_open() {
                if let Some((intent, forward)) = &guard.goal {
                    // 只允许在本次启动装配管理面。文件方向、依赖或原 head 无法证明时仍须停止。
                    intent.require_documents(&first, *forward)?;
                    ensure!(
                        capture(&first)? == guard.dependencies,
                        "node action recovery dependencies changed"
                    );
                    self.require_revision(guard.revision)?;
                    return Ok(first);
                }
            }
            ensure!(
                !guard.required && guard.goal.is_none(),
                "node action dependencies differ before candidate build"
            );
            self.withdraw_action_ownership(guard.revision)?;
            return Ok(first);
        }
        drop(first);
        self.require_revision(guard.revision)?;
        let candidate = build(guard.authority(true))?;
        if !guard.matches(&candidate) {
            ensure!(
                !guard.required && guard.goal.is_none(),
                "node action dependencies changed during candidate build"
            );
            self.withdraw_action_ownership(guard.revision)?;
        } else {
            self.require_revision(guard.revision)?;
        }
        Ok(candidate)
    }

    /// 业务作用：在启动接纳旧覆盖权或提交未决方向时复制不可变证据，耗时的准备过程不占用存储锁。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：需要按原操作复验的方向和依赖，无持久决定时为空，存储事实不完整时拒绝。
    fn action_guard(&self) -> Result<Option<Guard>> {
        let storage = self.storage.lock();
        self.verify_expected(storage.as_ref())?;
        let Some(current) = storage.as_ref() else {
            return Ok(None);
        };
        let Some(action) = current.action() else {
            return Ok(None);
        };
        if let Some(pending) = current.restoration() {
            // 只替换反向运行资格。原目标身份和历史撤权顺序仍从原工作流验证，不重写原审批。
            return Ok(Some(Guard {
                revision: current.revision(),
                dependencies: action.baseline_dependencies_sha256,
                required: true,
                goal: Some((action.intent.clone(), false)),
                restoration: Some(pending.baseline()?.revision),
            }));
        }
        let required = matches!(action.stage, Stage::Forward | Stage::Backward);
        let adopting = self.action_boot.get().is_none()
            && matches!(action.stage, Stage::Applied | Stage::Reverted)
            && action.publication.as_ref().is_some_and(|value| value.owned);
        if !required && !adopting {
            return Ok(None);
        }
        let direction = action
            .files
            .as_ref()
            .context("node action files unavailable")?
            .direction;
        Ok(Some(Guard {
            revision: current.revision(),
            dependencies: expected_dependencies(action)?,
            restoration: None,
            required,
            goal: action
                .intent
                .plugin
                .as_ref()
                .map(|_| (action.intent.clone(), direction == Direction::Forward)),
        }))
    }

    /// 业务作用：防止构建期间发生的方向或存储换代沿用前一次静态校验。
    ///
    /// 参数说明:
    /// - `revision`：取得计划约束时的 journal 修订。
    ///
    /// 返回：当前持久事实与原修订相同才允许继续，不一致时重新按真实决定处理。
    fn require_revision(&self, revision: u64) -> Result<()> {
        let storage = self.storage.lock();
        self.verify_expected(storage.as_ref())?;
        ensure!(
            storage.as_ref().map(storage::Snapshot::revision) == Some(revision),
            "node action changed during candidate build"
        );
        Ok(())
    }

    /// 业务作用：启动重建不能证实原效果的依赖时先持久撤销所有权，不允许稍后文件恢复原值重新取得覆盖资格。
    ///
    /// 参数说明：
    /// - `revision`：开始候选重建时冻结的唯一提交序号。
    ///
    /// 返回：精确同一动作的覆盖权撤销并同步后成功；并发换代或提交未知拒绝。
    fn withdraw_action_ownership(&self, revision: u64) -> Result<()> {
        let mut storage = self.storage.lock();
        self.verify_expected(storage.as_ref())?;
        let current = storage
            .as_ref()
            .context("node action storage disappeared")?;
        ensure!(
            current.revision() == revision,
            "node action changed during candidate build"
        );
        let mut next = current.action().context("node action disappeared")?.clone();
        next.publication
            .as_mut()
            .context("node action publication disappeared")?
            .owned = false;
        self.advance_action(&mut storage, next)
    }
}

/// 业务作用：从正常部署文件布局获取候选依赖证明，三个 base 已由持久文件计划独立覆盖。
///
/// 参数说明：
/// - `snapshot`：本次实际构建的完整快照。
///
/// 返回：固定预算内的依赖摘要；读取或身份变化拒绝。
fn capture(snapshot: &GatewaySnapshot) -> Result<[u8; 32]> {
    dependencies::capture(
        snapshot,
        Documents {
            gateway: &snapshot.source_config_path,
            sidecars: None,
        },
    )
}
