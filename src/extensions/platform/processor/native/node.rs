//! 节点批准的程序与原生发布者独立于候选业务配置，进程名额跨代计费。

use super::{NativeInstallation, GENERATION_LIMIT};
use anyhow::{ensure, Context, Result};
use naway_plugin::{
    native::{self, Image, Runner},
    Package,
};
use parking_lot::Mutex;
use serde::Deserialize;
use serde_json::{json, Value};
use std::{collections::BTreeMap, path::Path, sync::Arc};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Approval {
    enabled: bool,
    target: String,
    runner: String,
    runner_digest: String,
    isolation_profile: String,
    publishers: BTreeMap<String, String>,
    workspaces: BTreeMap<String, usize>,
}

pub(in crate::extensions::platform) struct Cache<'a> {
    directory: &'a Path,
    publishers: &'a BTreeMap<String, String>,
    node: Option<(Approval, Arc<Runner>)>,
    images: BTreeMap<String, Arc<Image>>,
}

#[derive(Clone)]
pub(in crate::extensions::platform) struct Material {
    pub(super) runner: Arc<Runner>,
    pub(super) image: Arc<Image>,
    pub(super) budget: Budget,
}

#[derive(Clone)]
pub(super) struct Budget {
    name: String,
    pub(super) limit: usize,
}

pub(super) struct Permit(String);

static USAGE: Mutex<BTreeMap<String, usize>> = Mutex::new(BTreeMap::new());

impl Budget {
    /// 业务作用：以工作区为边界累计旧代排空、新代预热及准备中的进程。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：保留一个跨代名额，达到两代总容量时禁止创建进程。
    pub(super) fn acquire(&self) -> Result<Permit> {
        let mut counts = USAGE.lock();
        let used = counts.entry(self.name.clone()).or_default();
        // 即使候选被反复取消，未被操作系统回收的进程仍然占有原来的名额。
        ensure!(*used < 2 * self.limit, "native_workspace_occupied");
        *used += 1;
        Ok(Permit(self.name.clone()))
    }
}

impl Drop for Permit {
    /// 业务作用：启动失败或监督线程确认子进程退出后归还跨代额度。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：仅在最后一个名额归还后清除工作区计数。
    fn drop(&mut self) {
        let mut counts = USAGE.lock();
        if let Some(remaining) = counts.get_mut(&self.0) {
            *remaining -= 1;
            if *remaining == 0 {
                counts.remove(&self.0);
            }
        }
    }
}

impl Approval {
    /// 业务作用：从固定的节点文件确认运行器身份、隔离档和允许加载原生代码的发布者。
    ///
    /// 参数说明:
    /// - `directory`：受部署方管理的节点配置目录。
    ///
    /// 返回：节点许可和已经核对摘要的程序句柄，开关关闭、材料不全或部署不匹配时阻断安装。
    fn load(directory: &Path) -> Result<(Self, Arc<Runner>)> {
        ensure!(native::supported(), "isolation_unavailable");
        let bytes = crate::io::bounded_io::read_file(
            &directory.join("naway-native.json"),
            64 * 1024,
            "native deployment",
        )
        .context("native_deployment_missing")?;
        // JSON 对象中的同名工作区和命名空间不能按最后一项覆盖前项。
        naway_plugin::document(&bytes).context("native_deployment_invalid")?;
        let node: Self = serde_json::from_slice(&bytes).context("native_deployment_invalid")?;
        ensure!(node.enabled, "native_disabled");
        ensure!(
            node.target == native::TARGET
                && node.runner == native::RUNNER
                && node.isolation_profile == native::PROFILE,
            "isolation_unavailable"
        );
        ensure!(
            (1..=128).contains(&node.publishers.len())
                && (1..=512).contains(&node.workspaces.len()),
            "native_deployment_invalid"
        );
        for (namespace, key) in &node.publishers {
            naway_plugin::identifier(namespace)?;
            naway_plugin::public_key(key)?;
        }
        for (workspace, limit) in &node.workspaces {
            naway_plugin::identifier(workspace)?;
            ensure!(
                (1..=GENERATION_LIMIT).contains(limit),
                "native_deployment_invalid"
            );
        }
        // 程序路径由宿主决定，候选与业务制品都不能选择另一个加载器。
        let runner = Runner::installed(Some(&node.runner_digest))?;
        Ok((node, runner))
    }
}

impl<'a> Cache<'a> {
    /// 业务作用：把本代发布者清单与部署目录固定在同一次准备中，纯脚本节点不读取运行器。
    ///
    /// 参数说明:
    /// - `directory`：存放部署锁的节点目录。
    /// - `publishers`：用于校验本代制品签名的命名空间与公钥。
    ///
    /// 返回：不含已加载库、许可或业务进程的候选缓存。
    pub(in crate::extensions::platform) fn new(
        directory: &'a Path,
        publishers: &'a BTreeMap<String, String>,
    ) -> Self {
        Self {
            directory,
            publishers,
            node: None,
            images: BTreeMap::new(),
        }
    }

    /// 业务作用：在登记安装时执行节点的第二重发布者校验，按制品摘要共享只读切片。
    ///
    /// 参数说明:
    /// - `package`：归属与签名均已核实的制品。
    /// - `settings`：预定义隔离档和安装规模。
    /// - `workspace`：负责本次安装的工作区。
    ///
    /// 返回：可离线准备的材料和预算，无资格、平台不匹配或依赖不可用时拒绝。
    pub(in crate::extensions::platform) fn select(
        &mut self,
        package: &Package,
        settings: &NativeInstallation,
        workspace: &str,
    ) -> Result<Material> {
        ensure!(
            settings.isolation_profile == native::PROFILE && (1..=16).contains(&settings.workers),
            "invalid native installation profile or capacity"
        );
        let (node, runner) = match &self.node {
            Some(value) => value,
            None => self.node.insert(Approval::load(self.directory)?),
        };
        // 即使候选同时修改公钥与制品，仍须通过独立的原生发布者许可。
        let key = node
            .publishers
            .get(&package.namespace)
            .context("native_publisher_denied")?;
        ensure!(
            self.publishers.get(&package.namespace) == Some(key),
            "native_publisher_denied"
        );
        let limit = *node
            .workspaces
            .get(workspace)
            .context("native_workspace_denied")?;
        ensure!(settings.workers <= limit, "native_workspace_capacity");
        let image = match self.images.get(&package.artifact) {
            Some(image) => image.clone(),
            None => {
                let image = Arc::new(Image::inspect(package)?);
                self.images.insert(package.artifact.clone(), image.clone());
                image
            }
        };
        Ok(Material {
            runner: runner.clone(),
            image,
            budget: Budget {
                name: workspace.to_owned(),
                limit,
            },
        })
    }
}

/// 业务作用：为候选身份和可见安装清单提供相同的节点选片证据，不能将静态材料解释为握手成功。
///
/// 参数说明:
/// - `material`：核准部署与制品的交集。
///
/// 返回：实际目标、程序与主库摘要、预算和系统依赖，不含公钥、进程标识或文件位置。
pub(in crate::extensions::platform) fn selection(material: &Material) -> Value {
    json!({
        "target":native::TARGET,"runner":native::RUNNER,"abi":material.image.version(),
        "runner_digest":material.runner.digest(),"workspace_limit":material.budget.limit,
        "digest":material.image.digest(),"dependencies":material.image.dependencies(),
    })
}
