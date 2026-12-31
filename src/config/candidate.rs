//! 原文候选的物理读取位置与真实部署依赖根。

use super::*;
use crate::extensions::platform::{Authority as PluginAuthority, Preparation};

#[cfg(feature = "node-actions")]
pub(crate) mod dependencies;

/// 本次构建的实际文档来源；显式规则来源只用于尚未发布的文档集。
#[derive(Clone, Copy)]
pub(crate) struct Documents<'a> {
    pub(crate) gateway: &'a Path,
    pub(crate) sidecars: Option<Sidecars<'a>>,
}

/// 两份规则的候选 base，profile 仍由合并后主配置中的真实声明路径决定。
#[derive(Clone, Copy)]
pub(crate) struct Sidecars<'a> {
    pub(crate) guard: &'a Path,
    pub(crate) sentinel: &'a Path,
}

/// 已完成主配置合并的真实文档目标；隔离工作区路径不得参与文件发布。
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Paths {
    pub(crate) gateway: PathBuf,
    pub(crate) guard: PathBuf,
    pub(crate) sentinel: PathBuf,
}

impl Paths {
    /// 业务作用：冻结本次语义构建使用的部署路径，避免发布时借用另一份配置推导规则位置。
    ///
    /// 参数说明：
    /// - `main`：真实主配置路径，决定相对根。
    /// - `config`：已合并profile和环境覆盖的配置。
    ///
    /// 返回：主文档与两份规则的声明目标，不创建文件或解析原文。
    pub(crate) fn new(main: &Path, config: &GatewayConfig) -> Self {
        Self {
            gateway: main.to_path_buf(),
            guard: resolve_relative(main, &config.interface_guard_file),
            sentinel: resolve_relative(main, &config.sentinel_rules_file),
        }
    }

    /// 业务作用：固定依赖先于主文档的提交次序，使所有原文发布共享相同目标排列。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：guard、Sentinel、主配置三个借用路径。
    pub(crate) fn ordered(&self) -> [&Path; 3] {
        [&self.guard, &self.sentinel, &self.gateway]
    }
}

/// 业务作用：从隔离主文档验证候选，并保留真实主配置的 profile 和相对依赖根。
///
/// 参数说明：
/// - `cfg_path`：真实部署主配置路径。
/// - `candidate_path`：有界候选主文档路径。
/// - `version`：用于推演的候选版本。
///
/// 返回：完整候选快照或拒绝原因，不覆盖活动文档或发布快照。
pub fn load_candidate_snapshot(
    cfg_path: &Path,
    candidate_path: &Path,
    version: u64,
) -> Result<GatewaySnapshot> {
    load_documents(
        cfg_path,
        Documents {
            gateway: candidate_path,
            sidecars: None,
        },
        version,
        None,
    )
}

/// 业务作用：把原文候选送入唯一语义构建链，物理 base 替换不能改变部署中的 profile 和依赖根。
///
/// 参数说明：
/// - `cfg_path`：真实主配置路径，决定主 profile 和相对依赖。
/// - `documents`：本次读取的主文档与可选规则 base。
/// - `version`：候选版本。
/// - `active`：管理入口已发布的快照，用于复核执行资格并沿用动态来源目录。
///
/// 返回：完整构建但尚未发布的快照；缺失、超限、来源或规则非法时拒绝，不写原始文件。
pub(crate) fn load_documents(
    cfg_path: &Path,
    documents: Documents<'_>,
    version: u64,
    active: Option<&GatewaySnapshot>,
) -> Result<GatewaySnapshot> {
    load_with_plugins(cfg_path, documents, version, active, Preparation::Current)
}

/// 业务作用：对管理候选显式传递插件准备权限，共用主配置合并、依赖解析及原文身份检查。
///
/// 参数说明:
/// - `cfg_path`：部署主文档的真实路径。
/// - `documents`：待验证的隔离文档组。
/// - `version`：候选快照的本地版本。
/// - `active`：已发布目录与来源，独立的本机加载可不提供此项。
/// - `preparation`：本次管理操作允许的插件执行范围。
///
/// 返回：解析成功的快照，静态审阅不会启动执行器，来源或审批不符时拒绝。
pub(crate) fn load_with_plugins(
    cfg_path: &Path,
    documents: Documents<'_>,
    version: u64,
    active: Option<&GatewaySnapshot>,
    preparation: Preparation,
) -> Result<GatewaySnapshot> {
    // 三文档归档与回滚不拥有模块目录，不能把入口覆盖为单份配置或承诺未归档模块的回滚。
    anyhow::ensure!(
        !super::modules::is_manifest(cfg_path) && !super::modules::is_manifest(documents.gateway),
        "named configuration requires a module-aware publication operation"
    );
    let main = super::source_identity::Document::read(documents.gateway)?;
    // 与启动和在线重载共用原文检查，不能在解码为空列表后丢失旧插件字段的声明事实。
    let loaded = load_gateway_documents(cfg_path, documents.gateway, &[])
        .context("load candidate configuration")?;
    let cfg = &loaded.value;
    anyhow::ensure!(
        cfg.module_sources.is_none(),
        "named configuration requires a module-aware publication operation"
    );
    let identity =
        super::source_identity::Prepared::new(Paths::new(cfg_path, cfg), documents, main)?;
    let snapshot = build_snapshot_from_config(
        cfg_path,
        documents,
        version,
        DynamicUpstreamStore::new(),
        loaded,
        active.map(|snapshot| PluginAuthority::Active(&snapshot.plugins, preparation)),
        #[cfg(feature = "config-providers")]
        crate::control::providers::Input {
            previous: active.and_then(|snapshot| snapshot.providers.clone()),
            observation: None,
        },
    )?;
    identity.finish(snapshot)
}

/// 业务作用：用单个具名模块候选重建完整配置，沿用真实入口、路径根、profile 与规则归属。
/// 参数说明：
/// - `active`：授权、实际加载路径与其它模块原文基线。
/// - `module`：已从活动模块清单选取的目标。
/// - `input`：独占工作区中候选 YAML 的物理位置。
///
/// 返回：经过统一构建及来源复验的候选。任何目标、归属或来源漂移均拒绝。
pub(crate) fn load_named_module(
    active: &GatewaySnapshot,
    module: &super::modules::ActiveDocument,
    input: &Path,
) -> Result<GatewaySnapshot> {
    load_named_modules(active, &[(module, input)])
}

/// 业务作用：用一组具名原文重建完整候选，按原入口解析各模块、活动 profile 和规则。
/// 参数说明：
/// - `active`：授权、实际加载路径与模块清单基线。
/// - `inputs`：从活动清单选出的文档和隔离输入，每个目标只有一份原文。
///
/// 返回：所有目标和启动依赖同代时返回候选，规则归属或来源漂移时拒绝。
pub(crate) fn load_named_modules(
    active: &GatewaySnapshot,
    inputs: &[(&super::modules::ActiveDocument, &Path)],
) -> Result<GatewaySnapshot> {
    let entry = &active.source_config_path;
    let version = active
        .version
        .checked_add(1)
        .context("configuration version exhausted")?;
    let main = source_identity::Document::read(entry)?;
    let replacements = inputs
        .iter()
        .map(|(module, input)| modules::Replacement {
            target: &module.path,
            input,
        })
        .collect::<Vec<_>>();
    let loaded = load_gateway_documents(entry, entry, &replacements)?;
    let paths = Paths::new(entry, &loaded.value);
    // 具名候选只能覆盖已授权的原文，通过声明改写其它领域的规则路径会绕过授权。
    anyhow::ensure!(
        paths == active.document_paths,
        "named module cannot change rule sources"
    );
    let mut sidecars = Sidecars {
        guard: &paths.guard,
        sentinel: &paths.sentinel,
    };
    for (module, input) in inputs {
        let rule = match module.domain {
            DocumentDomain::InterfaceGuard => &mut sidecars.guard,
            DocumentDomain::Sentinel => &mut sidecars.sentinel,
            DocumentDomain::Configuration => continue,
        };
        // 原文通过别名绑定时，替换受管文件不能保证被规则加载路径实际采用。
        anyhow::ensure!(
            std::path::absolute(*rule)? == module.path,
            "rule alias requires editing the declared source"
        );
        *rule = input;
    }
    let documents = Documents {
        gateway: entry,
        sidecars: Some(sidecars),
    };
    let identity = source_identity::Prepared::new(paths.clone(), documents, main)?;
    let sources = loaded
        .value
        .module_sources
        .clone()
        .context("named module sources unavailable")?;
    let snapshot = build_snapshot_from_config(
        entry,
        documents,
        version,
        DynamicUpstreamStore::new(),
        loaded,
        Some(PluginAuthority::Active(
            &active.plugins,
            Preparation::Current,
        )),
        #[cfg(feature = "config-providers")]
        crate::control::providers::Input {
            previous: active.providers.clone(),
            observation: None,
        },
    )?;
    sources.revalidate()?;
    identity.finish(snapshot)
}

/// 业务作用：以本地部署根构建集群候选，并从真实入口清单分配每份共享原文的目标。
/// 参数说明：
/// - `active`：当前活动配置，用于保留进程和节点专有引导事实。
/// - `entry_input`：对端入口原文的隔离文件，不参与路径定位。
/// - `inputs`：按规范名称映射到隔离文件的完整业务 YAML。
///
/// 返回：完整语义候选及可写目标。越过配置根、缺文档或角色不匹配时拒绝。
#[cfg(feature = "admin-grpc")]
pub(crate) fn load_replicated_named(
    active: &GatewaySnapshot,
    entry_input: &Path,
    inputs: &std::collections::BTreeMap<super::replication::Name, std::path::PathBuf>,
) -> Result<(
    GatewaySnapshot,
    std::collections::BTreeMap<super::replication::Name, std::path::PathBuf>,
)> {
    use super::replication::Name;
    use std::collections::BTreeMap;

    let entry = std::path::absolute(&*active.source_config_path)?;
    let root = entry
        .parent()
        .context("local named configuration root missing")?;
    let main = source_identity::Document::read(entry_input)?;
    let tree = loader(&entry, Some(entry_input))
        .preserve_unresolved_placeholders(true)
        .load_tree()?;
    let imports = naml::strict::parse_imports_checked(&tree, root)?;
    let mut paths = BTreeMap::new();
    paths.insert(Name::Entry, entry.clone());
    for import in imports {
        let naml::YmlImport::File {
            path,
            optional,
        } = import
        else {
            anyhow::bail!("replicated manifest requires only local YAML");
        };
        let filename = path
            .file_name()
            .and_then(|name| name.to_str())
            .context("invalid replicated module filename")?;
        let name = Name::new(false, filename.to_owned())?;
        // 对端通过程序或环境给出的路径不能扩大接收节点的目录写权。
        anyhow::ensure!(
            path == root.join(filename),
            "replicated module must be in the application directory"
        );
        if optional && !inputs.contains_key(&name) && !path.try_exists()? {
            continue;
        }
        anyhow::ensure!(
            inputs.contains_key(&name),
            "replicated manifest document missing"
        );
        anyhow::ensure!(
            paths.insert(name, path).is_none(),
            "duplicate replicated manifest target"
        );
    }
    anyhow::ensure!(
        paths.len() == inputs.len() + 1,
        "replicated manifest has unexpected YAML"
    );
    let replacements = inputs
        .iter()
        .map(|(name, input)| modules::Replacement {
            target: &paths[name],
            input,
        })
        .collect::<Vec<_>>();
    let loaded = load_gateway_documents(&entry, entry_input, &replacements)?;
    let documents = Paths::new(&entry, &loaded.value);
    let configured_rule = |path: &Path| {
        let normalized = std::path::absolute(path)?;
        let name = paths
            .iter()
            .find(|(_, path)| **path == normalized)
            .and_then(|(name, _)| inputs.get(name))
            .context("replicated rule file must be declared in yml.imports")?;
        Ok::<_, anyhow::Error>(name.as_path())
    };
    let physical = Documents {
        gateway: entry_input,
        sidecars: Some(Sidecars {
            guard: configured_rule(&documents.guard)?,
            sentinel: configured_rule(&documents.sentinel)?,
        }),
    };
    let identity = source_identity::Prepared::new(documents, physical, main)?;
    let sources = loaded
        .value
        .module_sources
        .clone()
        .context("named module sources unavailable")?;
    let version = active
        .version
        .checked_add(1)
        .context("configuration version exhausted")?;
    let snapshot = build_snapshot_from_config(
        &entry,
        physical,
        version,
        DynamicUpstreamStore::new(),
        loaded,
        Some(PluginAuthority::Active(
            &active.plugins,
            Preparation::Current,
        )),
        #[cfg(feature = "config-providers")]
        crate::control::providers::Input {
            previous: active.providers.clone(),
            observation: None,
        },
    )?;
    sources.revalidate()?;
    let snapshot = identity.finish(snapshot)?;
    anyhow::ensure!(
        snapshot.config_bundle_digest.is_none(),
        "Nacos configuration cannot be replicated"
    );
    Ok((snapshot, paths))
}

/// 业务作用：只替换 naml 的本次 base 输入，防止主 profile 把候选规则换回活动文件。
///
/// 参数说明：
/// - `declared`：完成主配置合并后声明的真实规则或主文档路径。
/// - `candidate`：本次隔离 base；为空时读取声明路径。
///
/// 返回：保留真实 profile、环境覆盖及读取预算的加载器，不解析或重编码正文。
pub(super) fn loader(declared: &Path, candidate: Option<&Path>) -> YmlLoader {
    super::loader(declared).base_file(candidate.unwrap_or(declared))
}
