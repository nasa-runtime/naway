//! 发布来源由部署方登记。导入、启动和回滚共用相同的内容身份与签名校验。

use super::{
    model::{Extensions, ImportRule},
    Catalog,
};
use anyhow::{ensure, Context, Result};
use naway_plugin::{digest, identifier, public_key, unique, Package};
use serde_json::{json, Value};
use std::{collections::BTreeMap, path::Path};

pub(crate) const STORE: &str = "naway-packages";

pub(crate) struct Trust {
    pub(crate) namespace: String,
    key: String,
    rule: ImportRule,
    pub(crate) identity: String,
}

/// 业务作用：将制品内容标识约束为单段小写十六进制文件名的来源。
///
/// 参数说明:
/// - `value`：带算法名的制品摘要。
///
/// 返回：固定长度的小写十六进制部分，其他算法、路径字符或非规范编码一律拒绝。
pub(crate) fn hex(value: &str) -> Result<&str> {
    let raw = value
        .strip_prefix("sha256:")
        .context("missing digest algorithm")?;
    ensure!(
        raw.len() == 64
            && raw
                .bytes()
                .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f')),
        "invalid artifact digest"
    );
    Ok(raw)
}

/// 业务作用：为受管制品生成唯一配置引用，用户不能在登记动作中指定本地文件。
///
/// 参数说明:
/// - `artifact`：已验证的索引摘要。
///
/// 返回：可持久化的配置相对路径，非法摘要不会进入文件 API。
pub(crate) fn managed_path(artifact: &str) -> Result<String> {
    Ok(format!("{STORE}/{}.nwp", hex(artifact)?))
}

/// 业务作用：将已验签的清单投影到制品目录，隔离二进制载荷、签名原文和部署路径。
///
/// 参数说明:
/// - `package`：所有文件均已通过签名索引验证的制品。
///
/// 返回：足以比较入口、参数约束和权限要求的公开材料。
pub(crate) fn describe(package: &Package) -> Value {
    json!({
        "namespace":package.namespace,"plugin":package.manifest.plugin(),"artifact":package.artifact,
        "runtime":package.manifest.runtime,"hooks":package.manifest.hooks,"schema":package.schema,
        "overridable_paths":package.manifest.overridable_paths,
        "diagnostics":package.manifest.diagnostics,
    })
}

impl Trust {
    /// 业务作用：只为受信命名空间建立显式的包名前缀和允许来源，导入权限不能跨命名空间使用。
    ///
    /// 参数说明:
    /// - `spec`：主配置中由部署方维护的公钥和来源规则。
    ///
    /// 返回：每个命名空间的一份稳定策略，规则无归属、名称不合法或限制矛盾时拒绝候选。
    pub(super) fn compile(spec: &Extensions) -> Result<BTreeMap<String, Self>> {
        let mut records = BTreeMap::new();
        for (namespace, rule) in &spec.imports {
            let key = spec
                .publishers
                .get(namespace)
                .context("unknown import publisher")?;
            ensure!(
                !rule.prefixes.is_empty()
                    && (rule.upload || !rule.repositories.is_empty())
                    && rule.expires_at_ms != Some(0),
                "invalid import rule"
            );
            unique(&rule.prefixes, 32)?;
            unique(&rule.repositories, 16)?;
            unique(&rule.blocked, 256)?;
            for name in rule.prefixes.iter().chain(&rule.repositories) {
                identifier(name)?;
            }
            for item in &rule.blocked {
                hex(item)?;
            }
            let identity = digest(&serde_json::to_vec(&(namespace, key, rule))?);
            records.insert(
                namespace.clone(),
                Self {
                    namespace: namespace.clone(),
                    key: key.clone(),
                    rule: rule.clone(),
                    identity,
                },
            );
        }
        Ok(records)
    }

    /// 业务作用：在首次读取和提交前重新检查当前来源与导入许可期限。
    ///
    /// 参数说明:
    /// - `repository`：预登记的仓库别名，缺省表示直接上传。
    /// - `now`：节点当前 Unix 毫秒时间。
    ///
    /// 返回：上传或该仓库在当前时刻可用时为真，过期不自动延长。
    pub(crate) fn allows(&self, repository: Option<&str>, now: u128) -> bool {
        self.rule
            .expires_at_ms
            .is_none_or(|at| now < u128::from(at))
            && match repository {
                Some(id) => self.rule.repositories.iter().any(|entry| entry == id),
                None => self.rule.upload,
            }
    }

    /// 业务作用：验证包的完整签名、文件锁与授权名称范围，禁止导入期间调用任何插件入口。
    ///
    /// 参数说明:
    /// - `bytes`：单个有界签名封套的原始字节。
    ///
    /// 返回：来自指定发布者、名称获准且摘要未被封禁的包，任何一项不符合时拒绝。
    pub(crate) fn verify(&self, bytes: &[u8]) -> Result<Package> {
        let package = Package::verify(bytes, &self.namespace, &public_key(&self.key)?)?;
        ensure!(
            self.permits(&package.manifest.metadata.name, &package.artifact),
            "artifact outside import policy"
        );
        Ok(package)
    }

    /// 业务作用：在显示或使用既有导入时复核实际包名和制品封禁，不让缓存跳过策略变化。
    ///
    /// 参数说明:
    /// - `name`：签名清单声明的不含版本的包名。
    /// - `artifact`：签名索引摘要。
    ///
    /// 返回：命中允许前缀且没有显式封禁时为真。
    pub(crate) fn permits(&self, name: &str, artifact: &str) -> bool {
        self.rule
            .prefixes
            .iter()
            .any(|prefix| name.starts_with(prefix))
            && !self.rule.blocked.iter().any(|entry| entry == artifact)
    }
}

impl Catalog {
    /// 业务作用：仅向制品目录读取流程提供当前已登记的脱敏清单。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：本代所有签名已验证的版本，不附带业务包字节。
    pub(crate) fn artifacts(&self) -> &[Value] {
        &self.artifacts
    }

    /// 业务作用：复核登记或回滚的制品身份，受管文件必须与其签名索引和当前名称授权一致。
    ///
    /// 参数说明:
    /// - `package`：按当前发布者公钥验证的完整制品。
    /// - `path`：主配置为本条制品指定的相对路径。
    ///
    /// 返回：路径、内容与部署策略一致才可继续登记。导入期限只限制新取件。
    pub(super) fn check_artifact(&self, package: &Package, path: &Path) -> Result<()> {
        let trust = self.imports.get(&package.namespace);
        ensure!(
            !trust.is_some_and(|issuer| issuer.rule.blocked.contains(&package.artifact)),
            "artifact blocked"
        );
        if path.starts_with(STORE) {
            // 暂存文件和任务记录不能成为安装来源，已验签制品也只能从其规范位置进入安装锁。
            ensure!(
                path == Path::new(&managed_path(&package.artifact)?)
                    && trust
                        .is_some_and(|issuer| issuer
                            .permits(&package.manifest.metadata.name, &package.artifact)),
                "unapproved managed artifact"
            );
        }
        Ok(())
    }

    /// 业务作用：只允许管理操作选择当前配置中已有的发布命名空间。
    ///
    /// 参数说明:
    /// - `namespace`：请求中的发布归属。
    ///
    /// 返回：本代有效的来源声明，未显式开放导入时没有结果。
    pub(crate) fn importer(&self, namespace: &str) -> Option<&Trust> {
        self.imports.get(namespace)
    }

    /// 业务作用：为有制品读取权的管理员列出可选来源，不返回签名公钥和本地路径。
    ///
    /// 参数说明:
    /// - `now`：判断当前可否受理导入的 Unix 毫秒时间。
    ///
    /// 返回：按命名空间排序的来源、前缀与可用期限。
    pub(crate) fn import_sources(&self, now: u128) -> Vec<Value> {
        self.imports.values().map(|trust|json!({
            "namespace":trust.namespace, "upload":trust.allows(None,now),
            "prefixes":trust.rule.prefixes,"expires_at_ms":trust.rule.expires_at_ms,
            "repositories":trust.rule.repositories.iter().filter(|id|trust.allows(Some(id),now)).collect::<Vec<_>>(),
        })).collect()
    }

    /// 业务作用：对照活动版本目录，防止导入同一命名空间同一版本的不同内容。
    ///
    /// 参数说明:
    /// - `package`：准备入库的签名包。
    ///
    /// 返回：从未登记该版本或其内容与已登记版本完全相同时为真。
    pub(crate) fn accepts_version(&self, package: &Package) -> bool {
        let name = package.manifest.plugin();
        self.artifacts.iter().all(|item| {
            item["namespace"] != package.namespace
                || item["plugin"] != name
                || item["artifact"] == package.artifact
        })
    }
}
