//! 永久共享域维护在自举和监听之前运行，不能触发普通服务启动。

use super::cli::Args;
use anyhow::Result;
use std::path::Path;

/// 业务作用：将显式CLI维护目标映射到完整配置内的真实共享后端，不接收任意物理键或文档地址。
///
/// 参数说明：
/// - `args`：原CLI目标、集群、状态令牌和离线声明。
/// - `path`：已经存在的实际主配置路径，不自动创建配置。
///
/// 返回：维护完成时为true；未选择维护时无副作用；配置、能力、状态或后端未知拒绝并退出。
pub(super) async fn prepare(args: &Args, path: &Path) -> Result<bool> {
    if !args.runtime_domain_status && args.runtime_domain_init_expected.is_none() {
        return Ok(false);
    }
    #[cfg(not(feature = "node-actions"))]
    {
        let _ = path;
        anyhow::bail!("runtime domain maintenance requires node-actions");
    }
    #[cfg(feature = "node-actions")]
    {
        use anyhow::{ensure, Context};
        use gateway::runtime::domains::{Request, Target};
        let target = match args.runtime_domain_target.as_deref() {
            Some("blacklist") => Target::Blacklist,
            Some("interfaces") => Target::Interfaces,
            Some("cache") => Target::Cache {
                proxy: args
                    .runtime_domain_proxy
                    .clone()
                    .context("runtime cache domain requires proxy")?,
                route: args
                    .runtime_domain_route
                    .clone()
                    .context("runtime cache domain requires route")?,
            },
            _ => anyhow::bail!("runtime domain target is required"),
        };
        let cache_target = match &target {
            Target::Cache {
                ..
            } => true,
            Target::Blacklist | Target::Interfaces => false,
        };
        ensure!(
            cache_target
                || (args.runtime_domain_proxy.is_none() && args.runtime_domain_route.is_none()),
            "runtime fact target cannot carry a cache route"
        );
        let snapshot = gateway::config::load_snapshot_with_dynamic(
            path,
            1,
            gateway::upstream::DynamicUpstreamStore::new(),
        )?;
        let status = gateway::runtime::domains::maintain(
            &snapshot,
            path,
            Request {
                target,
                cluster: args
                    .runtime_domain_cluster
                    .clone()
                    .context("runtime domain cluster is required")?,
                expected: args.runtime_domain_init_expected.clone(),
                offline: args.runtime_domain_offline,
                nacos_upgraded: args.runtime_domain_nacos_upgraded,
            },
        )
        .await?;
        println!("{}", serde_json::to_string(&status)?);
        Ok(true)
    }
}
