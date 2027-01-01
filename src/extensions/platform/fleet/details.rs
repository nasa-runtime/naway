//! 节点明细是固定字段的管理投影，不允许将参数、部署地址或进程句柄透传给控制端。

use super::super::{inventory::Object, observation::Samples, Catalog, Kind};
use crate::control::ownership::Owner;
use anyhow::{ensure, Context, Result};
use naway_plugin::identifier;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::Ordering;

const MAX_LINKS: usize = 2048;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Directory {
    pub(crate) installations: Vec<Installed>,
    pub(crate) draining: Vec<Draining>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Installed {
    pub(crate) workspace: String,
    pub(crate) id: String,
    namespace: String,
    pub(crate) plugin: String,
    artifact: String,
    pub(crate) lock_digest: String,
    runtime: Runtime,
    pub(crate) routes: Vec<Route>,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Runtime {
    Lua,
    Grpc,
    Http,
    Native,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Route {
    pub(crate) proxy: String,
    pub(crate) route: String,
    pub(crate) binding: String,
    phase: String,
    entry: String,
    plan_digest: String,
    required: bool,
    pub(crate) enabled: bool,
    pub(crate) prepared: bool,
    pub(crate) revoked: bool,
    reservations: u64,
    pub(crate) calls: u64,
    skipped: u64,
    errors: u64,
    denied: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) observation: Option<Observation>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Observation {
    pub(crate) recent: Samples,
    pub(crate) in_flight: usize,
    pub(crate) limit: usize,
    pub(crate) quota: Option<(String, Samples)>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Draining {
    pub(in crate::extensions::platform) workspace: String,
    pub(in crate::extensions::platform) installation: String,
    pub(in crate::extensions::platform) binding: String,
    pub(in crate::extensions::platform) plugin: String,
    pub(in crate::extensions::platform) artifact: String,
    pub(in crate::extensions::platform) revoked: bool,
    pub(in crate::extensions::platform) routes: Vec<Held>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::extensions::platform) struct Held {
    pub(in crate::extensions::platform) proxy: String,
    pub(in crate::extensions::platform) route: String,
    pub(in crate::extensions::platform) plan_digest: String,
    pub(in crate::extensions::platform) reservations: u64,
}

/// 业务作用：确认节点声明的摘要可参与全长比较。
///
/// 参数说明:
/// - `text`：外部节点发送的带算法标识的内容摘要。
///
/// 返回：仅接受固定长度的小写 SHA-256。
fn digest(text: &str) -> bool {
    text.strip_prefix("sha256:").is_some_and(|hex| {
        hex.len() == 64
            && hex
                .bytes()
                .all(|ch| ch.is_ascii_digit() || (b'a'..=b'f').contains(&ch))
    })
}

/// 业务作用：检查发行名称与不可变语义版本，防止显示没有版本锁的安装项。
///
/// 参数说明:
/// - `name`：当前或排空中的插件名称和版本组合。
///
/// 返回：名称和版本均能按产品合同完整解析时为真。
fn version(name: &str) -> bool {
    name.rsplit_once('@').is_some_and(|(id, version)| {
        identifier(id).is_ok() && version.len() <= 128 && semver::Version::parse(version).is_ok()
    })
}

impl Directory {
    /// 业务作用：从整个工作区快照复验逐实例和逐路由证据，避免分页后才发现混入别的工作区。
    ///
    /// 参数说明:
    /// - `workspace`：签名请求固定的工作区。
    ///
    /// 返回：身份、数量和状态均一致时接受整个清单，越界、缺条件或重复引用使整份取证失败。
    pub(crate) fn validate(&self, workspace: &str) -> Result<()> {
        ensure!(
            self.installations.len() <= 512 && self.draining.len() <= MAX_LINKS,
            "plugin inventory capacity"
        );
        let mut seen = BTreeSet::new();
        let mut uses = BTreeSet::new();
        let mut links = 0;
        for item in &self.installations {
            ensure!(
                item.workspace == workspace
                    && seen.insert(&item.id)
                    && version(&item.plugin)
                    && digest(&item.artifact)
                    && digest(&item.lock_digest),
                "plugin inventory item"
            );
            identifier(&item.id)?;
            identifier(&item.namespace)?;
            for link in &item.routes {
                links += 1;
                if let Some(view) = &link.observation {
                    // 允许切换容量时实际占用暂时超过新上限，由发布门禁判为没有余量。
                    ensure!(
                        link.prepared
                            && view.recent.valid()
                            && view.limit > 0
                            && view.quota.as_ref().is_none_or(|(key, samples)| {
                                digest(key)
                                    && samples.valid()
                                    && samples.window_seconds == view.recent.window_seconds
                            }),
                        "plugin observation invalid"
                    );
                }
                ensure!(
                    uses.insert((&link.proxy, &link.route, &link.binding))
                        && digest(&link.plan_digest)
                        && (!link.prepared || (link.enabled && !link.revoked))
                        && (!link.required || link.enabled),
                    "plugin inventory reference"
                );
                for name in [
                    &link.proxy,
                    &link.route,
                    &link.binding,
                    &link.entry,
                    &link.phase,
                ] {
                    identifier(name)?;
                }
            }
        }
        for held in &self.draining {
            ensure!(
                held.workspace == workspace
                    && version(&held.plugin)
                    && digest(&held.artifact)
                    && !held.routes.is_empty(),
                "plugin inventory retiring reference"
            );
            identifier(&held.installation)?;
            identifier(&held.binding)?;
            for link in &held.routes {
                links += 1;
                identifier(&link.proxy)?;
                identifier(&link.route)?;
                ensure!(
                    link.reservations > 0 && digest(&link.plan_digest),
                    "plugin inventory lease"
                );
            }
        }
        ensure!(links <= MAX_LINKS, "plugin inventory route capacity");
        Ok(())
    }
}

impl Installed {
    /// 业务作用：根据真实引用、依赖和授权状态汇总单个安装，保留逐路由差异和独立的命中计数。
    ///
    /// 参数说明:
    /// - `ready`：该次节点观察时的数据面整体接流状态。
    ///
    /// 返回：已验证的安装与路由视图，缺少启用引用的安装不标记为接流。
    pub(crate) fn describe(&self, ready: bool) -> Value {
        let enabled = self.routes.iter().filter(|row| row.enabled).count();
        let prepared = self.routes.iter().filter(|row| row.prepared).count();
        let state = if self.routes.is_empty() {
            "unbound"
        } else if enabled == 0 {
            "disabled"
        } else if prepared == enabled {
            "enabled"
        } else if prepared != 0 {
            "mixed"
        } else if self
            .routes
            .iter()
            .filter(|row| row.enabled)
            .all(|row| row.revoked)
        {
            "revoked"
        } else {
            "unavailable"
        };
        let mut row = json!(self);
        row["state"] = json!(state);
        row["accepting"] = Value::Bool(ready && prepared > 0);
        row
    }
}

impl Catalog {
    /// 业务作用：为已经过目标端授权的单个工作区建立限量只读清单，保留停用引用与真实旧代租约。
    ///
    /// 参数说明:
    /// - `workspace`：签名读取的唯一工作区。
    /// - `owner`：委托读取时必须吻合的租户和环境，平台读取为空。
    /// - `seconds`：已签名的业务观测窗，普通清单使用零值。
    ///
    /// 返回：只含该域的完整观察，超量、缺少安装锁或执行代失效时拒绝交付，不返回部分结果。
    pub(crate) fn plugin_directory(
        &self,
        workspace: &str,
        owner: Option<&Owner>,
        seconds: u32,
    ) -> Result<Directory> {
        let (pools, _, _) = self
            .generation
            .evidence()
            .context("plugin generation retired")?;
        let mut items = BTreeMap::new();
        for row in self
            .installations
            .iter()
            .filter(|row| row["workspace"] == workspace)
        {
            let id = row["id"].as_str().context("plugin installation missing")?;
            let lock = self
                .inventory
                .hashes
                .get(&Object {
                    kind: Kind::Installation,
                    workspace: workspace.to_owned(),
                    proxy: String::new(),
                    id: id.to_owned(),
                })
                .context("installation lock missing")?;
            let runtime = if !row["native"].is_null() {
                Runtime::Native
            } else if !row["service_ref"].is_null() {
                let artifact = self
                    .artifacts
                    .iter()
                    .find(|item| item["artifact"] == row["artifact"])
                    .context("missing remote artifact")?;
                match artifact["runtime"]["kind"].as_str() {
                    Some("http") => Runtime::Http,
                    Some("grpc") => Runtime::Grpc,
                    _ => anyhow::bail!("invalid remote runtime"),
                }
            } else {
                Runtime::Lua
            };
            items.insert(
                id,
                Installed {
                    workspace: workspace.into(),
                    id: id.into(),
                    namespace: row["namespace"]
                        .as_str()
                        .context("namespace missing")?
                        .into(),
                    plugin: row["plugin"].as_str().context("plugin missing")?.into(),
                    artifact: row["artifact"].as_str().context("artifact missing")?.into(),
                    lock_digest: lock.clone(),
                    runtime,
                    routes: Vec::new(),
                },
            );
        }
        let bindings = self
            .bindings
            .iter()
            .filter(|row| row["workspace"] == workspace)
            .filter_map(|row| Some((row["id"].as_str()?, row)))
            .collect::<BTreeMap<_, _>>();
        let mut remaining = MAX_LINKS;
        for record in self
            .routes
            .iter()
            .filter(|record| record.workspace == workspace)
        {
            for reference in &record.plan.references {
                // 限制整个视图而非单个实例，超量时不把前缀误报为完整清单。
                remaining = remaining
                    .checked_sub(1)
                    .context("plugin reference capacity")?;
                let id = reference["binding"].as_str().context("missing reference")?;
                let binding = bindings.get(id).context("missing binding")?;
                let item = items
                    .get_mut(
                        binding["installation"]
                            .as_str()
                            .context("installation missing")?,
                    )
                    .context("binding installation missing")?;
                let step = record
                    .plan
                    .steps
                    .iter()
                    .find(|step| step.binding.binding.id == id);
                let grant = binding["grant"].as_str().context("missing authority")?;
                let blocked = binding["revoked"] == true
                    || self
                        .accesses
                        .get(&(workspace.to_owned(), grant.into()))
                        .is_none_or(|access| access.blocked());
                let prepared = !blocked
                    && step
                        .and_then(|step| step.binding.slot.get())
                        .and_then(|index| pools.get(*index))
                        .is_some_and(|pool| pool.ready);
                let observation = if prepared && seconds > 0 {
                    let active = step.context("missing active plugin")?;
                    let (in_flight, limit) = self
                        .generation
                        .capacity(&active.binding)
                        .context("missing active plugin capacity")?;
                    #[cfg(feature = "plugin-processor")]
                    let quota = record
                        .plan
                        .protection
                        .as_ref()
                        .and_then(|p| p.quota_samples(seconds));
                    #[cfg(not(feature = "plugin-processor"))]
                    let quota = None;
                    Some(Observation {
                        recent: active.metrics.recent.samples(seconds),
                        in_flight,
                        limit,
                        quota,
                    })
                } else {
                    None
                };
                item.routes.push(Route {
                    proxy: record.proxy.clone(),
                    route: record.route.clone(),
                    binding: id.into(),
                    phase: binding["phase"].as_str().context("phase missing")?.into(),
                    entry: binding["entry"].as_str().context("entry missing")?.into(),
                    plan_digest: record.plan.digest.clone(),
                    required: record.plan.required.contains(id),
                    enabled: reference["enabled"] == true,
                    prepared,
                    observation,
                    revoked: blocked,
                    reservations: step.map_or(0, |s| s.reservations.load(Ordering::Acquire) as u64),
                    calls: step.map_or(0, |s| s.metrics.calls.load(Ordering::Relaxed)),
                    skipped: step.map_or(0, |s| s.metrics.skipped.load(Ordering::Relaxed)),
                    denied: step.map_or(0, |s| s.metrics.denied.load(Ordering::Relaxed)),
                    errors: step.map_or(0, |s| s.metrics.errors.load(Ordering::Relaxed)),
                });
            }
        }
        Ok(Directory {
            installations: items.into_values().collect(),
            draining: self
                .generation
                .plugin_draining(workspace, owner, remaining)?,
        })
    }
}
