//! 节点主动管理的独立开关、静态接入和证书身份声明。

use serde::Deserialize;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub enabled: bool,
    pub node_id: String,
    pub receiver: Option<Receiver>,
    pub reporter: Option<Reporter>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Receiver {
    /// 在受信管理成员之间签发插件撤权水位，独立于普通动作与提案受理开关。
    #[serde(default)]
    pub plugin_revocations: bool,
    /// 仅接收插件撤权同步的独立 TLS 地址，不能与普通节点管理监听共用端口。
    #[serde(default)]
    pub plugin_revocation_listen: Option<std::net::SocketAddr>,
    /// 允许经当前管理会话接收插件摘要并按需读取清单。
    #[serde(default)]
    pub plugins: bool,
    #[serde(default)]
    pub metrics: bool,
    #[serde(default)]
    /// 允许本管理节点发行固定用途的集群来源读取与候选验证，默认关闭。
    pub sources: bool,
    #[serde(default)]
    /// 允许本管理节点发行固定节点的受控诊断用途，默认关闭。
    pub diagnostics: bool,
    pub listen: String,
    pub tls: Tls,
    pub nodes: BTreeMap<String, Member>,
    #[serde(default)]
    pub issuer: Issuer,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Member {
    pub certificate_sha256: String,
    #[serde(default)]
    /// 将该受信成员纳入运行态动作的固定目标集合，离线时仍保留在操作分母中。
    pub runtime_target: bool,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Reporter {
    /// 使用独立同步时的整机离线运行上限。必须不长于任一插件许可允许的窗口。
    #[serde(default)]
    pub plugin_lease_seconds: Option<u32>,
    /// 仅向配置了受信签发方的管理端提供插件清单证据。
    #[serde(default)]
    pub plugins: bool,
    #[serde(default)]
    /// 独立同意受信发行者访问本节点来源；不允许发布候选或改写事实源，默认关闭。
    pub sources: bool,
    #[serde(default)]
    /// 独立同意受信发行者使用本节点原生限时诊断和下载额度，默认关闭。
    pub diagnostics: bool,
    #[serde(default)]
    pub actions: bool,
    #[serde(default)]
    /// 允许受信发行者投递类型化运行态动作，独立于配置和材料动作且默认关闭。
    pub runtime_actions: bool,
    #[serde(default)]
    /// 允许受信发行者只读构建原提案候选，独立于持久动作开关且默认关闭。
    pub previews: bool,
    #[serde(default)]
    /// 允许受信发行者查询原目标材料条件，独立于 YAML 预览与持久执行且默认关闭。
    pub material_previews: bool,
    #[serde(default)]
    /// 允许受信发行者读取实际监听材料归属，独立于文件条件、候选预检和持久执行且默认关闭。
    pub material_installations: bool,
    #[serde(default)]
    /// 允许受信发行者执行已批准的整批证书材料，独立于配置动作、观察与预检且默认关闭。
    pub material_actions: bool,
    #[serde(default)]
    pub metrics: bool,
    pub tls: Tls,
    pub targets: Vec<Target>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Target {
    /// 该发行者的撤权专用地址，沿用同一 TLS 身份与固定发行公钥。
    #[serde(default)]
    pub plugin_revocation_address: Option<std::net::SocketAddr>,
    pub address: String,
    pub authority: String,
    #[serde(default)]
    pub issuer: TrustedIssuer,
}

#[derive(Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Issuer {
    pub enabled: bool,
    pub cluster_id: String,
    pub private_key: String,
    pub public_key: String,
}

impl std::fmt::Debug for Issuer {
    /// 业务作用：配置诊断只展示发行身份开关与集群，避免将字面私钥或秘密来源带入日志。
    ///
    /// 参数说明：
    /// - `formatter`：调用方的诊断输出目标。
    ///
    /// 返回：写入不含密钥字段的诊断结构，格式器失败向上传播。
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Issuer")
            .field("enabled", &self.enabled)
            .field("cluster_id", &self.cluster_id)
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TrustedIssuer {
    pub enabled: bool,
    pub cluster_id: String,
    pub node_id: String,
    pub public_key: String,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Tls {
    pub ca_file: String,
    pub cert_file: String,
    pub key_file: String,
}

/// 业务作用：把启用管理通道的全部证书材料纳入同代配置指纹和精确文件观察。
///
/// 参数说明：
/// - `cfg`：未经运行态展开的管理声明。
/// - `root`：主配置文件的解析根目录。
///
/// 返回：关闭时为空；开启时返回确定的文件路径，不读取凭据或创建连接。
pub(crate) fn dependencies(cfg: &Config, root: &Path) -> Vec<PathBuf> {
    if !cfg.enabled {
        return Vec::new();
    }
    let mut paths: Vec<_> = cfg
        .receiver
        .iter()
        .map(|receiver| &receiver.tls)
        .chain(cfg.reporter.iter().map(|reporter| &reporter.tls))
        .flat_map(|tls| [&tls.ca_file, &tls.cert_file, &tls.key_file])
        .map(|path| root.join(path))
        .collect();
    for issuer in cfg
        .receiver
        .iter()
        .map(|receiver| &receiver.issuer)
        .filter(|issuer| issuer.enabled)
    {
        paths.extend(
            [&issuer.private_key, &issuer.public_key]
                .into_iter()
                .filter_map(|value| crate::security::secret::dependency_path(value, root)),
        );
    }
    for issuer in cfg
        .reporter
        .iter()
        .flat_map(|reporter| &reporter.targets)
        .map(|target| &target.issuer)
        .filter(|issuer| issuer.enabled)
    {
        paths.extend(crate::security::secret::dependency_path(
            &issuer.public_key,
            root,
        ));
    }
    paths
}
