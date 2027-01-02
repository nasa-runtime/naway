//! 冷启动只冻结已验证的材料；首份有效撤权水位到达之前不启动任何业务执行器。

use super::{lifecycle::Executor, Catalog};
use anyhow::Result;
use naway_plugin::Package;
use std::{
    collections::BTreeMap,
    sync::Arc,
    time::{Duration, Instant},
};

#[derive(Default)]
pub(super) struct Deferred {
    #[cfg(any(feature = "lua-scripts", all(unix, feature = "wasm-plugins")))]
    sources: BTreeMap<(String, String), super::worker::Source>,
    retry: Option<Instant>,
}

impl Catalog {
    /// 业务作用：为各个尚未撤权的入口预留独立槽位，仅保留已经核实的执行材料。
    ///
    /// 参数说明:
    /// - `_packages`：当前配置已完成签名和内容校验的制品集合。
    ///
    /// 返回：本代路由可以完成链接，但取得许可并完成全部预热之前不得签发请求。
    pub(super) fn reserve(&mut self, _packages: &BTreeMap<String, Package>) -> Result<()> {
        #[cfg(any(feature = "lua-scripts", all(unix, feature = "wasm-plugins")))]
        let mut sources = BTreeMap::new();
        for step in self.routes.iter().flat_map(|route| &route.plan.steps) {
            let bound = &step.binding;
            if bound.blocked() || bound.slot.get().is_some() {
                continue;
            }
            #[cfg(any(feature = "lua-scripts", all(unix, feature = "wasm-plugins")))]
            if bound.binding.builtin.is_none() {
                let package = _packages
                    .get(&bound.artifact)
                    .ok_or_else(|| anyhow::anyhow!("plugin warmup artifact unavailable"))?;
                if let Some(source) =
                    super::worker::Source::from_package(package, &bound.binding.entry)?
                {
                    sources.entry(bound.worker_key()).or_insert(source);
                }
            }
            self.generation.register(bound, Executor::Waiting)?;
        }
        self.deferred = Some(Arc::new(tokio::sync::Mutex::new(Deferred {
            #[cfg(any(feature = "lua-scripts", all(unix, feature = "wasm-plugins")))]
            sources,
            retry: None,
        })));
        Ok(())
    }

    /// 业务作用：在同步驱动外执行耗时准备，首次追平前不开业务入口，后续续租不被握手阻塞。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：同一代至多启动一份预热任务，失权或失败时保持关闭并限速重试。
    pub(crate) fn warm_if_waiting(self: &Arc<Self>) {
        let Some(deferred) = &self.deferred else {
            return;
        };
        if self.publication_blocked() {
            // 已决定的文件在离线期间失去执行资格，连未直接被撤权的同代插件也不提前装载。
            return;
        }
        let Some(epoch) = self.generation.pending() else {
            return;
        };
        let Ok(mut job) = deferred.clone().try_lock_owned() else {
            return;
        };
        if job.retry.is_some_and(|until| Instant::now() < until) {
            return;
        }
        let catalog = self.clone();
        tokio::task::spawn_blocking(move || {
            let result = job.prepare(&catalog, &epoch);
            if result.is_err() {
                // 清除整批未发布通道，避免重复尝试越过本代工作进程预算。
                catalog.generation.discard_pending();
                job.retry = Some(Instant::now() + Duration::from_secs(3));
                tracing::warn!("plugin preparation pending after revocation synchronization");
            } else {
                #[cfg(any(feature = "lua-scripts", all(unix, feature = "wasm-plugins")))]
                job.sources.clear();
            }
        });
    }
}

impl Deferred {
    /// 业务作用：按原始绑定与授权准备受限进程和已批准的外部处理器。
    ///
    /// 参数说明:
    /// - `catalog`：等待首次接流的同代目录。
    /// - `epoch`：启动预热时确认的连续租约。
    ///
    /// 返回：仅在原租约仍有效且所有未撤权的通道就绪时开放整代接流。
    fn prepare(&self, catalog: &Catalog, epoch: &super::revocation::clock::Epoch) -> Result<()> {
        #[cfg(any(feature = "lua-scripts", all(unix, feature = "wasm-plugins")))]
        {
            let mut visited = std::collections::BTreeSet::new();
            for step in catalog.routes.iter().flat_map(|route| &route.plan.steps) {
                let bound = &step.binding;
                // 新取得发布租约后仍须完成显式检查，失权的准备结果不能用来开启业务路由。
                anyhow::ensure!(
                    bound.binding.phase != "prepare" || !bound.blocked(),
                    "plugin preparation grant unavailable"
                );
                if bound.blocked() || !visited.insert((&bound.binding.workspace, &bound.binding.id))
                {
                    continue;
                }
                let Some(source) = self.sources.get(&bound.worker_key()) else {
                    continue;
                };
                // 每批进程创建前重新核实原凭据，不能借后一次重新接流延长旧准备任务。
                anyhow::ensure!(epoch.valid(), "plugin preparation lease expired");
                let opening = bound.access.preparing()?;
                let pool = super::worker::prepare_source(bound, source)?;
                opening.validate()?;
                catalog.generation.register(bound, Executor::Worker(pool))?;
            }
        }
        #[cfg(feature = "plugin-processor")]
        {
            anyhow::ensure!(epoch.valid(), "processor preparation lease expired");
            super::processor::prepare(catalog, true)?;
        }
        catalog.generation.activate(epoch)
    }
}
