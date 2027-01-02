//! 从 Nacos 读取一整代具名业务 YAML 后提交给唯一重载任务。

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, DirBuilder, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{ensure, Context, Result};
use arc_swap::ArcSwap;
use futures::future::try_join_all;
use naml::YmlImport;
use nasa::config::nacos::{ConfigBundle, ConfigRef, NacosConfigClient, WatchGuard};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::sync::{oneshot, Notify};

use crate::config::{bootstrap::module_template, document, loader, GatewaySnapshot};
use crate::control::history::ConfigHistory;
use crate::control::reload::{nacos_config_props, ReloadHandle};

#[cfg(feature = "node-journal")]
mod parameter_state;
mod parameters;
mod rollback;

const READ_TIMEOUT: Duration = Duration::from_secs(12);
const SIMULTANEOUS_READS: usize = 4;
const RECHECK: Duration = Duration::from_secs(2);
/// 与现存配置的所有 MD5 都不匹配，用于将首次发布与覆盖已有配置分开。
pub(crate) const MISSING_CAS: &str = "naway-create-only";
const MAX_REVISION_BYTES: usize = 64 * 1024;
const REVISION_CLAIM_VISIBILITY_TIMEOUT: Duration = Duration::from_secs(3);
const PARAMETER_DOCUMENTS: &str = "plugin_parameter_documents";

#[derive(Debug)]
struct UnsettledRead(&'static str);

impl std::fmt::Display for UnsettledRead {
    /// 业务作用：区分普通读取漂移与配置中心连接异常。
    ///
    /// 参数说明：
    /// - `formatter`：接收固定原因的错误输出端。
    ///
    /// 返回：写入不含远端原文的错误原因。
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.0)
    }
}

impl std::error::Error for UnsettledRead {}

/// Nacos 引导连接和已校验的业务文档清单。
struct Plan {
    connection: crate::config::model::NacosConfigSourceCfg,
    refs: Vec<ConfigRef>,
    guard: String,
    sentinel: String,
    application: String,
    schema_version: Option<u32>,
    revision: Option<String>,
    parameter_documents: parameters::Documents,
    parameter_state_directory: Option<PathBuf>,
}

struct ApprovedBundle {
    raw: ConfigBundle,
    parameters: parameters::Verified,
}

#[derive(Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct Revision {
    schema_version: u32,
    documents: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pending: Option<PendingRevision>,
}

/// 受理意图仅能提交已经冻结的原文集合，不自动过期或替换。
#[derive(Deserialize, Eq, PartialEq, Serialize)]
#[serde(untagged)]
enum PendingRevision {
    Single(PendingModule),
    Batch(PendingBatch),
}

#[derive(Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct PendingModule {
    id: String,
    document: String,
    sha256: String,
}

#[derive(Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct PendingBatch {
    id: String,
    replacements: BTreeMap<String, String>,
}

struct RevisionEdit {
    id: String,
    group: String,
    refs: Vec<ConfigRef>,
    expected_md5: String,
    claimed: bool,
    head: Revision,
    next: Revision,
}

/// 持有启动时已取到的 Nacos 配置和该进程的独占物化目录。
pub struct NamedNacos {
    entry: PathBuf,
    active_plan: ArcSwap<Plan>,
    storage: Arc<Storage>,
    #[cfg(feature = "node-journal")]
    parameter_state: Option<parameter_state::Store>,
}

/// 最近读取并复验的远端单文档比较交换条件。
pub(crate) struct Edit {
    client: NacosConfigClient,
    group: String,
    name: String,
    md5: Option<String>,
    generation: String,
    revision: Option<RevisionEdit>,
}

/// 与单个提交标记关联的一组写操作，每条保留各自的服务端比较条件。
pub(crate) struct Rollback {
    client: NacosConfigClient,
    revision: RevisionEdit,
    generation: String,
    writes: Vec<RollbackWrite>,
}

struct RollbackWrite {
    name: String,
    group: String,
    md5: String,
    body: String,
}

/// 用于关闭后台 Nacos 订阅及其运行线程。
pub struct Subscription {
    stop: oneshot::Sender<()>,
    thread: std::thread::JoinHandle<()>,
}

struct Storage {
    home: PathBuf,
    selector: PathBuf,
}

impl NamedNacos {
    /// 业务作用：显式登记自动发布的远端签名起点，普通启动不得重新创建或清空已经取得的下限。
    /// 参数说明：
    /// - `entry`：部署方在本机批准的 Nacos 引导入口。
    ///
    /// 返回：已签名且完整提交的业务修订持久登记后成功，此入口不物化业务配置或开放监听。
    pub async fn initialize_parameter_state(entry: &Path) -> Result<()> {
        #[cfg(feature = "node-journal")]
        {
            ensure!(
                cfg!(feature = "nacos-sdk"),
                "Nacos parameter revision initialization requires nacos-sdk"
            );
            let plan = Plan::load(&entry.canonicalize()?)?
                .context("Nacos parameter revision initialization requires a named bootstrap")?;
            let directory = plan
                .parameter_state_directory
                .as_deref()
                .context("Nacos parameter_state_directory is required")?;
            ensure!(
                plan.parameter_documents.has_automatic(),
                "no automatic Nacos parameters to initialize"
            );
            let bundle = fetch(&connect(&plan).await?, &plan).await?;
            parameter_state::Store::open(
                directory,
                plan.parameter_state_identity()?,
                Some(bundle.parameters.revisions),
            )?;
            Ok(())
        }
        #[cfg(not(feature = "node-journal"))]
        {
            let _ = entry;
            anyhow::bail!("Nacos parameter revision initialization requires node-journal")
        }
    }

    /// 业务作用：在打开业务监听前读取、补齐并物化完整具名 Nacos 配置。
    ///
    /// 参数说明：
    /// - `entry`：由 CLI 选定的本地引导入口。
    ///
    /// 返回：具名 Nacos 模式返回路径权威，普通入口返回空。远端读取或完整性检查失败时不启动业务。
    pub async fn prepare(entry: &Path) -> Result<Option<Self>> {
        let entry = entry.canonicalize()?;
        let Some(plan) = Plan::load(&entry)? else {
            return Ok(None);
        };
        ensure!(
            cfg!(feature = "nacos-sdk"),
            "named Nacos imports require the nacos-sdk feature"
        );
        #[cfg(feature = "node-journal")]
        let parameter_state = plan
            .parameter_state_directory
            .as_deref()
            .map(|directory| {
                parameter_state::Store::open(directory, plan.parameter_state_identity()?, None)
            })
            .transpose()?;
        let client = connect(&plan).await?;
        tokio::time::timeout(READ_TIMEOUT, seed(&client, &plan))
            .await
            .context("Nacos module initialization deadline exceeded")??;
        let bundle = fetch(&client, &plan).await?;
        #[cfg(feature = "node-journal")]
        if let Some(state) = &parameter_state {
            // 首次接流前确认已签名提交的下限，重启不能用远端旧版本重新建立发布资格。
            state.confirm(&bundle.parameters.revisions, &bundle.parameters.pinned)?;
        }
        let storage = Arc::new(Storage::create(&entry)?);
        storage.stage(&plan, &bundle)?;
        Ok(Some(Self {
            entry,
            active_plan: ArcSwap::from_pointee(plan),
            storage,
            #[cfg(feature = "node-journal")]
            parameter_state,
        }))
    }

    /// 业务作用：提供已完整物化的入口，令全体业务共享原来的语义构建与发布门禁。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：进程专属的合成入口路径。真实引导与运维 YAML 不是写回目标。
    pub fn candidate_path(&self) -> &Path {
        &self.storage.selector
    }

    /// 业务作用：报告启动时是否绑定可协调具名回滚的提交标记。
    /// 参数说明: 无。
    /// 返回：配置了同一命名空间内的提交标记时为真。
    pub(crate) fn has_revision(&self) -> bool {
        self.active_plan.load().revision.is_some()
    }

    /// 业务作用：为单个模块绑定同一 Nacos 权威和完整活动代，再取得 Data ID 的 CAS 条件。
    /// 参数说明：
    /// - `active`：完成本地校验和权限判断时的活动快照。
    /// - `name`：活动清单中的具名模块，不能选额外的远端对象。
    /// - `content`：已经完整构建验证的候选原文。
    ///
    /// 返回：当前远端状态与校验基线一致时返回待提交条件，配置已变化时为空。
    pub(crate) async fn prepare_edit(
        &self,
        active: &GatewaySnapshot,
        name: &str,
        content: &str,
    ) -> Result<Option<Edit>> {
        let plan = self.active_plan.load_full();
        // 业务参数文档由独立批准固定原文，网关模块的编辑权不能用于写回该文档。
        ensure!(
            !plan.parameter_documents.includes(name),
            "Nacos plugin parameter document is read only"
        );
        let client = connect(&plan).await?;
        let Some(mut current) = read_edit_baseline(&client, &plan).await? else {
            return Ok(None);
        };
        let revision = if let Some(id) = plan.revision.clone() {
            let Some(revision) =
                prepare_revision_edit(&client, id, &plan, active, name, content, &mut current)
                    .await?
            else {
                return Ok(None);
            };
            Some(revision)
        } else {
            None
        };
        if self.storage.active_directory_for(active).as_ref()
            != Some(&self.storage.generation(&plan, &current))
        {
            return Ok(None);
        }
        let document = current
            .documents
            .iter_mut()
            .find(|doc| doc.source.data_id == name)
            .context("named source is no longer declared")?;
        let group = document
            .source
            .group
            .clone()
            .context("Nacos module is missing a group")?;
        let latest =
            tokio::time::timeout(READ_TIMEOUT, client.fetch_optional_with_md5(name, &group))
                .await
                .context("Nacos module baseline read deadline exceeded")??;
        let Some((baseline, md5)) = latest else {
            return Ok(None);
        };
        let already_written = revision.as_ref().is_some_and(|revision| revision.claimed);
        let expected = if already_written {
            content
        } else {
            document.content.as_str()
        };
        if baseline != expected {
            return Ok(None);
        }
        document.content = content.to_owned();
        let generation = self
            .storage
            .generation(&plan, &current)
            .file_name()
            .and_then(|name| name.to_str())
            .context("invalid Nacos configuration generation")?
            .to_owned();
        Ok(Some(Edit {
            client,
            group,
            name: name.to_owned(),
            md5: (!already_written).then_some(md5),
            generation,
            revision,
        }))
    }

    /// 业务作用：按初始引导权限开启 Nacos 订阅、记录完整候选并通知发布任务。
    ///
    /// 参数说明：
    /// - `reload`：唯一配置发布任务的受限通知句柄。
    /// - `history`：保护候选文件与编译事务的共享锁。
    /// - `snapshot`：只读活动快照，用于保留仍在使用的原文代。
    ///
    /// 返回：拥有停止权的观察句柄，线程初始化失败返回错误。
    pub fn subscribe(
        self: Arc<Self>,
        reload: ReloadHandle,
        history: ConfigHistory,
        snapshot: Arc<ArcSwap<GatewaySnapshot>>,
    ) -> Result<Subscription> {
        let (stop, stopped) = oneshot::channel();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        let thread = std::thread::Builder::new()
            .name("named-nacos-config".to_owned())
            .spawn(move || {
                runtime.block_on(async move {
                    tokio::select! {
                        _ = stopped => {}
                        _ = self.observe(reload, history, snapshot) => {}
                    }
                })
            })?;
        Ok(Subscription {
            stop,
            thread,
        })
    }

    /// 业务作用：失联后重连并保持本地已发布代，禁止引导身份变化隐式获取远端权限。
    ///
    /// 参数说明：
    /// - `reload`：受限修改通知。
    /// - `history`：共享物化和构建文件锁。
    /// - `snapshot`：当前活动配置。
    ///
    /// 返回：持续观察，只有上层撤销观察任务才退出。
    async fn observe(
        &self,
        reload: ReloadHandle,
        history: ConfigHistory,
        snapshot: Arc<ArcSwap<GatewaySnapshot>>,
    ) {
        loop {
            if let Err(error) = self.watch(&reload, &history, &snapshot).await {
                tracing::warn!(error = %error, "named Nacos watch will reconnect");
            }
            tokio::time::sleep(RECHECK).await;
        }
    }

    /// 业务作用：重读订阅事件和定期对账的完整集合，安全切换模块清单及源文档。
    ///
    /// 参数说明：
    /// - `reload`：目标发布队列。
    /// - `history`：物化发布使用的共享文件锁。
    /// - `snapshot`：为已发布文档提供精确回读身份。
    ///
    /// 返回：持续消费活动清单的变更；连接失败时保留活动清单供重新订阅。
    async fn watch(
        &self,
        reload: &ReloadHandle,
        history: &ConfigHistory,
        snapshot: &ArcSwap<GatewaySnapshot>,
    ) -> Result<()> {
        let mut plan = self.active_plan.load_full();
        let (reader, watcher) = tokio::try_join!(connect(&plan), connect(&plan))?;
        let changed = Arc::new(Notify::new());
        let mut subscriptions = watch_sources(&watcher, &plan, &changed).await?;
        let mut interval = tokio::time::interval(RECHECK);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut rejected = None;
        loop {
            tokio::select! {
                _ = changed.notified() => {}
                _ = interval.tick() => {}
            }
            match plan.current(&self.entry) {
                Ok(next) if !plan.same_inventory(&next) => match fetch(&reader, &next).await {
                    Ok(bundle) => {
                        if self
                            .publish(&next, &bundle, reload, history, snapshot, &mut rejected)
                            .await?
                        {
                            // 只有实际发布的清单才拥有读写权限。新订阅就绪前一直保留旧句柄，
                            // 此处连接失败也从已发布清单重连，不再向被替换的清单取数。
                            let refs_changed = plan.refs != next.refs;
                            plan = Arc::new(next);
                            self.active_plan.store(plan.clone());
                            if refs_changed {
                                let next_subscriptions =
                                    watch_sources(&watcher, &plan, &changed).await?;
                                drop(std::mem::replace(&mut subscriptions, next_subscriptions));
                            }
                            continue;
                        }
                    }
                    Err(error) => {
                        tracing::debug!(%error, "named Nacos inventory is not readable yet")
                    }
                },
                Ok(_) => {}
                Err(error) => {
                    tracing::warn!(%error, "named Nacos inventory rejected; retaining active subscriptions")
                }
            }
            match fetch(&reader, &plan).await {
                Ok(bundle) => {
                    self.publish(&plan, &bundle, reload, history, snapshot, &mut rejected)
                        .await?;
                }
                Err(error) if error.is::<UnsettledRead>() => {
                    // 双读漂移和未提交的批次都意味着事实仍在收敛。保持原客户端，
                    // 继续接收完成变更的推送，并由定期读取兜底。
                    tracing::debug!(%error, "named Nacos read will retry in place");
                }
                Err(error) => return Err(error),
            }
        }
    }

    /// 业务作用：用同一次构建结果约束远端清单换代，拒绝后恢复最后一次可服务的选择器。
    ///
    /// 参数说明：
    /// - `plan`：本轮仅读取和验证的候选清单。
    /// - `bundle`：经过一致性校验的远端原文。
    /// - `reload`：应用并返回结果的唯一发布任务。
    /// - `history`：配置文件对账与写入共用的排他锁。
    /// - `snapshot`：当前对外生效的配置快照。
    /// - `rejected`：最近一次被拒绝的配置代及时间，用于限制重复构建。
    ///
    /// 返回：该原文已在活动快照发布时为真；拒绝或退避时为假，发布链异常时返回错误。
    async fn publish(
        &self,
        plan: &Plan,
        bundle: &ApprovedBundle,
        reload: &ReloadHandle,
        history: &ConfigHistory,
        snapshot: &ArcSwap<GatewaySnapshot>,
        rejected: &mut Option<(PathBuf, std::time::Instant)>,
    ) -> Result<bool> {
        let desired = self.storage.generation(plan, &bundle.raw);
        let previous_active = self.storage.active_directory(snapshot);
        if previous_active.as_ref() == Some(&desired) {
            return Ok(true);
        }
        if rejected
            .as_ref()
            .is_some_and(|(path, last)| path == &desired && last.elapsed() < RECHECK * 4)
        {
            return Ok(false);
        }
        #[cfg(feature = "node-journal")]
        if let Some(state) = &self.parameter_state {
            // 持久记录的是发布方已签名且远端已提交的读取事实。候选稍后拒绝时，旧代继续服务而下限不会回落。
            if let Err(error) =
                state.confirm(&bundle.parameters.revisions, &bundle.parameters.pinned)
            {
                tracing::warn!(%error, "Nacos parameter revision is unavailable for publication");
                *rejected = Some((desired, std::time::Instant::now()));
                return Ok(false);
            }
        }
        let previous = history.with_exclusive_local_files(|| {
            let previous = fs::read_to_string(&self.storage.selector)?;
            // 完整原文落盘后才能交给发布任务；原活动目录保留至结果确认。
            self.storage.stage(plan, bundle)?;
            Ok(previous)
        })?;
        let applied = reload.trigger_named_nacos(&self.storage.selector).await;
        let active = self.storage.active_directory(snapshot);
        if active.as_ref() == Some(&desired) {
            history.with_exclusive_local_files(|| {
                self.storage.reap(&desired, previous_active.as_deref());
                Ok(())
            })?;
            return Ok(true);
        }
        // 候选未发布时，显式重读和后台文件事件都应重新看到已生效的选择器。
        history.with_exclusive_local_files(|| {
            self.storage.write_selector(&previous)?;
            if let Some(active) = active.as_deref() {
                self.storage.reap(active, None);
            }
            Ok(())
        })?;
        *rejected = Some((desired, std::time::Instant::now()));
        applied.map(|_| false)
    }
}

/// 业务作用：让源文档推送直接唤醒唯一的整组读取任务，SDK 回调只提供通知。
/// 参数说明：
/// - `watcher`：本配置权威的订阅客户端。
/// - `plan`：当前业务文档和提交标记清单。
/// - `changed`：同一观察循环使用的合并通知。
///
/// 返回：所有监听均登记成功时返回持有权，失败释放本次已登记的监听。
async fn watch_sources(
    watcher: &NacosConfigClient,
    plan: &Plan,
    changed: &Arc<Notify>,
) -> Result<Vec<WatchGuard>> {
    tokio::time::timeout(READ_TIMEOUT, async {
        let mut guards = Vec::new();
        for reference in plan.subscriptions() {
            let group = reference.group.as_deref().unwrap_or(&plan.connection.group);
            let changed = changed.clone();
            guards.push(
                watcher
                    .watch(&reference.data_id, group, move |_| changed.notify_one())
                    .await?,
            );
        }
        Ok(guards)
    })
    .await
    .context("Nacos configuration listener deadline exceeded")?
}

impl Edit {
    /// 业务作用：只写已经复验的 Data ID，并在启用提交标记时持有该标记的写入权。
    /// 参数说明：
    /// - `content`：构建时冻结的模块 YAML。
    ///
    /// 返回：服务端确认后返回预期生效代，冲突返回空，超时不能判定远端是否已提交。
    pub(crate) async fn commit(self, content: &str) -> Result<Option<String>> {
        let revision_md5 = match &self.revision {
            Some(revision) => {
                let Some(md5) = revision.claim(&self.client).await? else {
                    return Ok(None);
                };
                Some(md5)
            }
            None => None,
        };
        if let Some(md5) = &self.md5 {
            // 数据文档 CAS 在标记受理之后执行，任一迟到写者都不能覆盖不同正文。
            let committed = publish_cas(&self.client, &self.name, &self.group, content, md5)
                .await
                .context("Nacos module write unconfirmed")?;
            if !committed && self.revision.is_none() {
                return Ok(None);
            }
        }
        if let (Some(revision), Some(md5)) = (self.revision, revision_md5) {
            revision.finish(&self.client, &md5).await?;
        }
        Ok(Some(self.generation))
    }
}

impl RevisionEdit {
    /// 业务作用：以提交标记 CAS 冻结单模块写入意图，续办时复验同一个未完成意图。
    /// 参数说明：
    /// - `client`：固定分组所在的命名空间客户端。
    ///
    /// 返回：读回原意图后返回提交标记的 MD5；明确的 CAS 冲突返回空，无法确认写入权时返回错误。
    async fn claim(&self, client: &NacosConfigClient) -> Result<Option<String>> {
        let write_error = if self.claimed {
            None
        } else {
            let body = document::encode(&serde_json::to_value(&self.head)?, MAX_REVISION_BYTES)?;
            match publish_cas(client, &self.id, &self.group, &body, &self.expected_md5).await {
                Ok(true) => None,
                Ok(false) => return Ok(None),
                Err(error) => Some(error),
            }
        };
        // 确认超时时，服务端仍可能已保存本次随机意图。只通过读回复验，禁止重发领取或借用其它意图写入。
        let observed = tokio::time::timeout(REVISION_CLAIM_VISIBILITY_TIMEOUT, async {
            loop {
                if let Ok((head, md5)) = read_revision(client, &self.id, &self.group).await {
                    if head == self.head {
                        return Ok(md5);
                    }
                    // 仍可见原摘要时允许等待传播；已观测到别的权威时立即放弃后续文档写入。
                    ensure!(
                        !self.claimed && md5 == self.expected_md5,
                        "Nacos revision claim is no longer current"
                    );
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await;
        match observed {
            Ok(result) => result.map(Some),
            Err(deadline) => match write_error {
                Some(error) => Err(error).context("Nacos revision claim write unconfirmed"),
                None => Err(deadline).context("Nacos revision claim is not visible"),
            },
        }
    }

    /// 业务作用：仅当所有业务原文与候选集合的摘要一致时发布提交标记。
    /// 参数说明：
    /// - `client`：原写入所用的命名空间客户端。
    /// - `md5`：持有的写入意图摘要，用于拒绝替代标记。
    ///
    /// 返回：提交得到确认时成功；候选不匹配、整组读回超时或提交未获确认时返回错误。
    async fn finish(self, client: &NacosConfigClient, md5: &str) -> Result<()> {
        let mut last_observation = "no complete read";
        // 两轮完整读回共用与常规整组读取相同的截止时间。超时仍保留待办，不重发已发出的写入。
        // 同组其它文档被运维改动时保留原活动代，并留下待办供同一意图恢复。
        tokio::time::timeout(READ_TIMEOUT, async {
            loop {
                last_observation = match read_stable_documents(client, &self.refs).await {
                    Ok(bundle) => {
                        let documents = bundle_digests(&bundle);
                        if documents == self.next.documents {
                            return Ok(());
                        }
                        // 只等待本次意图允许的旧摘要与目标摘要收敛。第三种原文意味着写入权威已变化。
                        ensure!(
                            documents.len() == self.head.documents.len()
                                && documents.iter().all(|(name, digest)| {
                                    self.head.documents.get(name) == Some(digest)
                                        || self.next.documents.get(name) == Some(digest)
                                }),
                            "Nacos configuration changed while the revision was pending"
                        );
                        "prior document digests are still visible"
                    }
                    Err(error) if error.is::<UnsettledRead>() => "document reads diverged",
                    // 仅记录固定类别，底层错误可能携带远端输入。
                    Err(_) => "document read failed",
                };
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .with_context(|| {
            format!("Nacos revision candidate is not visible ({last_observation})")
        })??;
        // 只有完整候选的摘要匹配后才能推进标记；CAS 防止覆盖确认期间出现的其它标记。
        let body = document::encode(&serde_json::to_value(&self.next)?, MAX_REVISION_BYTES)?;
        let initial = publish_cas(client, &self.id, &self.group, &body, md5).await;
        if matches!(initial, Ok(true)) {
            return Ok(());
        }
        // 只有最终标记可用同一次待办身份重试。领取待办和业务文档写入都可能被迟到请求覆盖，不能重发。
        let recovery = tokio::time::timeout(READ_TIMEOUT, async {
            let (observed, observed_md5) = read_revision(client, &self.id, &self.group).await?;
            if observed == self.next {
                return Ok(());
            }
            // 写入已被接手或权威发生变化时停止，不能用新摘要重新取得提交权。
            ensure!(
                observed == self.head && observed_md5 == md5,
                "Nacos revision intent changed before commit confirmation"
            );
            let current = fetch_bundle(client, &self.refs).await?;
            ensure!(
                bundle_digests(&current) == self.next.documents,
                "Nacos revision documents changed before commit confirmation"
            );
            // 待办的随机身份及原摘要只允许一次推进。原请求迟到成功时，本次 CAS 不会覆盖它。
            let retried = publish_cas(client, &self.id, &self.group, &body, md5).await;
            if matches!(retried, Ok(true)) {
                return Ok(());
            }
            let (observed, _) = read_revision(client, &self.id, &self.group).await?;
            if observed == self.next {
                return Ok(());
            }
            retried.context("Nacos revision retry write unconfirmed")?;
            anyhow::bail!("Nacos revision commit is unconfirmed");
        })
        .await;
        match recovery {
            Ok(Ok(())) => Ok(()),
            failed => match initial {
                Err(error) => Err(error).context("Nacos revision commit write unconfirmed"),
                Ok(_) => failed.context("Nacos revision commit confirmation deadline exceeded")?,
            },
        }
    }
}

impl Subscription {
    /// 业务作用：停止订阅并等线程放弃物化目录，避免关停后继续写入。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：工作线程退出后返回。
    pub async fn close(self) {
        let _ = self.stop.send(());
        let _ = tokio::task::spawn_blocking(move || self.thread.join()).await;
    }
}

impl Plan {
    /// 业务作用：观察业务文档及提交标记，使提交元数据更新也能唤醒重读。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：按配置权威分组的完整远端订阅集合。
    fn subscriptions(&self) -> Vec<ConfigRef> {
        let mut refs = self.refs.clone();
        if let Some(id) = &self.revision {
            refs.push(
                ConfigRef::required(id.clone())
                    .with_group(self.connection.group.clone())
                    .with_file_extension("yaml"),
            );
        }
        refs
    }

    /// 业务作用：严格解释本地引导连接、业务 Data ID 和完整性提交标记。
    ///
    /// 参数说明：
    /// - `entry`：真实引导入口。
    ///
    /// 返回：包含业务文档审批的全量 Nacos 清单或普通本地入口。冲突、非法名称或错误的分组绑定会拒绝。
    fn load(entry: &Path) -> Result<Option<Self>> {
        let tree = loader(entry)
            .preserve_unresolved_placeholders(true)
            .load_tree()?;
        let base = entry
            .parent()
            .context("Nacos bootstrap entry needs a directory")?;
        let imports = naml::strict::parse_imports_checked(&tree, base)?;
        if !imports
            .iter()
            .any(|import| matches!(import, YmlImport::Nacos(_)))
        {
            return Ok(None);
        }
        ensure!(imports.len() <= 64, "too many named Nacos documents");
        let mut config = tree
            .get("nacos")
            .cloned()
            .context("named Nacos imports require a nacos bootstrap mapping")?;
        let root = config
            .as_object_mut()
            .context("invalid nacos bootstrap mapping")?;
        let revision = root
            .remove("revision_data_id")
            .map(serde_json::from_value::<String>)
            .transpose()?;
        let parameter_input = root.remove(PARAMETER_DOCUMENTS);
        let parameter_state_directory = root
            .remove("parameter_state_directory")
            .map(serde_json::from_value::<PathBuf>)
            .transpose()?;
        ensure!(
            parameter_state_directory
                .as_ref()
                .is_none_or(|path| !path.as_os_str().is_empty()),
            "Nacos parameter_state_directory cannot be empty"
        );
        let parameter_state_directory = parameter_state_directory.map(|path| base.join(path));
        let connection: crate::config::model::NacosConfigSourceCfg =
            serde_json::from_value(config)?;
        ensure!(
            !connection.server_addr.trim().is_empty() && !connection.group.trim().is_empty(),
            "named Nacos imports require server_addr and group"
        );
        let application = tree
            .pointer("/application/name")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("naway")
            .to_owned();
        let schema_version = tree
            .get("schema_version")
            .cloned()
            .map(serde_json::from_value::<u32>)
            .transpose()?;
        let guard = document_id(tree.get("interface_guard_file"), "interface-guard.yml")?;
        let sentinel = document_id(tree.get("sentinel_rules_file"), "sentinel-rules.yml")?;
        let mut names = BTreeSet::new();
        let mut refs = Vec::new();
        for import in imports {
            let YmlImport::Nacos(import) = import else {
                anyhow::bail!("file and Nacos module imports cannot share an entry");
            };
            let id = import.data_id;
            ensure!(
                valid_file_name(&id),
                "Nacos dataId must be an exact YAML filename"
            );
            ensure!(
                id != "application.yml" && names.insert(id.to_ascii_lowercase()),
                "duplicate or reserved Nacos dataId"
            );
            ensure!(
                import
                    .file_extension
                    .as_deref()
                    .is_none_or(|ext| matches!(ext, "yml" | "yaml")),
                "named Nacos modules must use YAML"
            );
            refs.push(ConfigRef {
                group: Some(import.group.unwrap_or_else(|| connection.group.clone())),
                data_id: id,
                optional: import.optional,
                file_extension: Some("yaml".to_owned()),
            });
        }
        ensure!(
            guard != sentinel
                && [&guard, &sentinel].into_iter().all(|role| refs
                    .iter()
                    .any(|source| &source.data_id == role && !source.optional)),
            "required Nacos guard and Sentinel documents must be declared"
        );
        if let Some(id) = revision.as_deref() {
            ensure!(
                valid_id(id) && !names.contains(&id.to_ascii_lowercase()),
                "invalid or conflicting Nacos revision_data_id"
            );
        }
        let parameter_documents = parameters::Documents::compile(
            parameter_input,
            &refs,
            &guard,
            &sentinel,
            &connection,
            &application,
            revision.as_deref(),
        )?;
        ensure!(
            !parameter_documents.has_automatic() || parameter_state_directory.is_some(),
            "automatic Nacos parameters require parameter_state_directory"
        );
        ensure!(
            parameter_state_directory.is_none()
                || (cfg!(feature = "node-journal") && revision.is_some()),
            "Nacos parameter revision state requires node-journal and revision_data_id"
        );
        ensure!(
            parameter_documents.identity.is_none() || schema_version == Some(5),
            "Nacos plugin parameter documents require bootstrap schema_version: 5"
        );
        Ok(Some(Self {
            connection,
            refs,
            guard,
            sentinel,
            application,
            schema_version,
            revision,
            parameter_documents,
            parameter_state_directory,
        }))
    }

    /// 业务作用：将永久下限绑定到固定配置权威，防止其它应用或提交分组沿用其受理进度。
    /// 参数说明: 无。
    /// 返回：受信地址、应用、命名空间和提交标记的完整身份摘要，不包含认证凭据。
    #[cfg(feature = "node-journal")]
    fn parameter_state_identity(&self) -> Result<String> {
        let authority = serde_json::to_vec(&(
            &self.connection.server_addr,
            &self.connection.namespace,
            &self.connection.group,
            &self.revision,
            &self.application,
        ))?;
        Ok(format!("{:x}", Sha256::digest(authority)))
    }

    /// 业务作用：重新读取共享清单，同时固定本次启动已验证的远端身份。
    ///
    /// 参数说明：
    /// - `entry`：原始引导入口。
    ///
    /// 返回：连接权威一致且保留文档角色时接受清单，变更远端权威时要求重新启动。
    fn current(&self, entry: &Path) -> Result<Self> {
        let next = Self::load(entry)?
            .context("named Nacos source cannot change to local files during reload")?;
        ensure!(
            crate::config::centers::same_nacos_config_bootstrap(&self.connection, &next.connection),
            "Nacos connection authority changed and requires restart"
        );
        // 运行中改用另一标记或取消标记，可能绕过原写入意图并曝光部分提交的原文。
        ensure!(
            self.revision == next.revision,
            "Nacos revision authority changed and requires restart"
        );
        ensure!(
            self.parameter_state_directory == next.parameter_state_directory
                && (self.parameter_state_directory.is_none()
                    || self.application == next.application),
            "Nacos parameter revision authority changed and requires restart"
        );
        // 仍在清单中的业务 Data ID 不得因移除批准声明而取得合并网关模块的权限。
        ensure!(
            !next.refs.iter().any(|source| {
                self.parameter_documents.includes(&source.data_id)
                    && !next.parameter_documents.includes(&source.data_id)
            }),
            "read-only Nacos parameter document cannot become a gateway module"
        );
        Ok(next)
    }

    /// 业务作用：判断具名清单是否需要一次独立于业务原文变动的权威切换。
    ///
    /// 参数说明：
    /// - `next`：连接、命名空间和提交标记已复验一致的清单。
    ///
    /// 返回：文档引用、角色、业务字段批准和应用身份均相同时为真。
    fn same_inventory(&self, next: &Self) -> bool {
        self.refs == next.refs
            && self.guard == next.guard
            && self.sentinel == next.sentinel
            && self.application == next.application
            && self.schema_version == next.schema_version
            && self.parameter_documents.identity == next.parameter_documents.identity
    }
}

/// 业务作用：解析守卫或 Sentinel 对应的确切 Data ID。
///
/// 参数说明：
/// - `value`：引导入口中可选的角色文件名。
/// - `fallback`：角色的默认 Data ID。
///
/// 返回：映射到单一文件名的合法 YAML Data ID。
fn document_id(value: Option<&serde_json::Value>, fallback: &str) -> Result<String> {
    let name = match value {
        Some(value) => value
            .as_str()
            .context("named Nacos role must be a string")?,
        None => fallback,
    };
    ensure!(valid_file_name(name), "invalid named Nacos role Data ID");
    Ok(name.to_owned())
}

/// 业务作用：约束映射到私有目录的标识，避免穿越和跨文件身份重叠。
///
/// 参数说明：
/// - `name`：外部提供的配置标识。
///
/// 返回：仅允许有限长度的 ASCII 名称。
fn valid_id(name: &str) -> bool {
    (1..=128).contains(&name.len())
        && name.as_bytes()[0].is_ascii_alphanumeric()
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_'))
}

/// 业务作用：限制 Nacos 业务原文只能使用明确的 YAML 名称。
///
/// 参数说明：
/// - `name`：Data ID。
///
/// 返回：单一合法 YAML 文件名时为真。
fn valid_file_name(name: &str) -> bool {
    valid_id(name) && (name.ends_with(".yml") || name.ends_with(".yaml"))
}

/// 业务作用：连接同一启动权威下固定 namespace 的 Nacos 客户端。
///
/// 参数说明：
/// - `plan`：已验证的引导配置。
///
/// 返回：成功建立连接或返回带截止时间的错误。
async fn connect(plan: &Plan) -> Result<NacosConfigClient> {
    tokio::time::timeout(
        READ_TIMEOUT,
        NacosConfigClient::connect(&nacos_config_props(&plan.connection)),
    )
    .await
    .context("Nacos connection deadline exceeded")?
}

/// 业务作用：发送一份凭服务端原摘要保护的 Nacos 条件写入。
/// 参数说明：
/// - `client`：所属命名空间的客户端。
/// - `name`：已验证的 Data ID。
/// - `group`：Data ID 所属分组。
/// - `content`：已准备的原文。
/// - `md5`：权威端提供的比较条件。
///
/// 返回：明确确认、冲突或结果未知的错误；超时后不重发写入。
async fn publish_cas(
    client: &NacosConfigClient,
    name: &str,
    group: &str,
    content: &str,
    md5: &str,
) -> Result<bool> {
    tokio::time::timeout(
        Duration::from_secs(3),
        client.publish_cas(name, group, content, md5),
    )
    .await?
}

/// 业务作用：取得提交标记的严格结构及对应服务端 CAS 条件。
/// 参数说明：
/// - `client`：远端事实读取客户端。
/// - `id`：部署配置指定的提交标记。
/// - `group`：提交标记所在分组。
///
/// 返回：有效标记和其 MD5；标记缺失、版本不受支持或读超时会拒绝。
async fn read_revision(
    client: &NacosConfigClient,
    id: &str,
    group: &str,
) -> Result<(Revision, String)> {
    let (raw, md5) = tokio::time::timeout(READ_TIMEOUT, client.fetch_optional_with_md5(id, group))
        .await
        .context("Nacos revision read deadline exceeded")??
        .context("Nacos revision is missing")?;
    let head = document::decode::<Revision>(raw.as_bytes(), MAX_REVISION_BYTES)?;
    ensure!(
        head.schema_version == 1,
        "unsupported Nacos revision schema"
    );
    if let Some(pending) = &head.pending {
        let valid_digest =
            |value: &str| value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit());
        let valid = match pending {
            PendingRevision::Single(pending) => {
                valid_digest(&pending.id)
                    && valid_digest(&pending.sha256)
                    && head.documents.contains_key(&pending.document)
            }
            PendingRevision::Batch(pending) => {
                valid_digest(&pending.id)
                    && !pending.replacements.is_empty()
                    && pending.replacements.iter().all(|(name, digest)| {
                        valid_digest(digest) && head.documents.contains_key(name)
                    })
            }
        };
        ensure!(valid, "invalid Nacos pending revision");
    }
    Ok((head, md5))
}

/// 业务作用：创建不会因原文恢复到旧值而复用的提交意图身份。
/// 参数说明: 无。
/// 返回：适合提交标记的随机十六进制标识，随机源失败时拒绝领取写入权。
fn revision_intent_id() -> Result<String> {
    let mut nonce = [0u8; 16];
    getrandom::getrandom(&mut nonce).map_err(|error| anyhow::anyhow!("{error}"))?;
    Ok(format!("{:x}", Sha256::digest(nonce)))
}

/// 业务作用：按业务 Data ID 绑定完整远端原文，供提交和读取方使用同一摘要口径。
/// 参数说明：
/// - `bundle`：一个读回一致的业务文档集合。
///
/// 返回：每份实际存在文档的 SHA-256，原文换行参与摘要。
fn bundle_digests(bundle: &ConfigBundle) -> BTreeMap<String, String> {
    bundle
        .documents
        .iter()
        .map(|doc| {
            (
                doc.source.data_id.clone(),
                format!("{:x}", Sha256::digest(doc.content.as_bytes())),
            )
        })
        .collect()
}

/// 业务作用：结合已发布原文、稳定远端集合和提交标记检查是否可受理具名写入或续办。
/// 参数说明：
/// - `client`：固定为当前部署权威的客户端。
/// - `id`：提交标记 Data ID。
/// - `plan`：本机生效配置来源的清单。
/// - `active`：仍然持有授权并完成候选校验的活动快照。
/// - `name`：本次请求写入的模块。
/// - `content`：完整验证过的候选原文。
/// - `current`：稳定读回的实际集合；续办时恢复一份旧原文用于活动代复验。
///
/// 返回：可按同一标记提交时返回比较条件；其它待办或原文漂移时不产生副作用。
async fn prepare_revision_edit(
    client: &NacosConfigClient,
    id: String,
    plan: &Plan,
    active: &GatewaySnapshot,
    name: &str,
    content: &str,
    current: &mut ConfigBundle,
) -> Result<Option<RevisionEdit>> {
    let group = &plan.connection.group;
    let (mut head, expected_md5) = read_revision(client, &id, group).await?;
    let actual = bundle_digests(current);
    let digest = format!("{:x}", Sha256::digest(content.as_bytes()));
    let mut documents = head.documents.clone();
    let Some(prior) = documents.get_mut(name) else {
        return Ok(None);
    };
    *prior = digest.clone();
    let claimed = if let Some(pending) = &head.pending {
        let PendingRevision::Single(pending) = pending else {
            return Ok(None);
        };
        // 续办只允许提交已完整写入的候选，避免发出第二次能够在旧正文复现后迟到生效的业务写入。
        if pending.document != name || pending.sha256 != digest || actual != documents {
            return Ok(None);
        }
        let Some(prior) = active
            .named_documents
            .iter()
            .find(|doc| doc.name == name)
            .and_then(|doc| doc.content.as_deref())
        else {
            return Ok(None);
        };
        // 用本机旧原文核对续办者仍基于已提交代。
        let document = current
            .documents
            .iter_mut()
            .find(|doc| doc.source.data_id == name)
            .context("pending Nacos module is missing")?;
        document.content = prior.to_owned();
        if bundle_digests(current) != head.documents {
            return Ok(None);
        }
        true
    } else {
        if actual != head.documents {
            return Ok(None);
        }
        head.pending = Some(PendingRevision::Single(PendingModule {
            id: revision_intent_id()?,
            document: name.to_owned(),
            sha256: digest,
        }));
        false
    };
    Ok(Some(RevisionEdit {
        id,
        group: group.clone(),
        refs: plan.refs.clone(),
        expected_md5,
        claimed,
        head,
        next: Revision {
            schema_version: 1,
            documents,
            pending: None,
        },
    }))
}

/// 业务作用：启动前只补齐缺失的标准网关模块，保留业务文档只读权威与并发运维写入。
///
/// 参数说明：
/// - `client`：同一 namespace 的远端客户端。
/// - `plan`：已验证的模块声明。
///
/// 返回：标准模块可读或已安装适合主入口的缺省值；业务文档缺席、非缺失读取错误或写入未确认时拒绝启动。
async fn seed(client: &NacosConfigClient, plan: &Plan) -> Result<()> {
    for source in &plan.refs {
        let group = source
            .group
            .as_deref()
            .expect("named import has resolved group");
        if source.optional
            || client
                .fetch_optional_with_md5(&source.data_id, group)
                .await?
                .is_some()
        {
            continue;
        }
        // 缺失的业务文档没有可用的审批内容，自举不能借同名模板向它写入。
        ensure!(
            !plan.parameter_documents.includes(&source.data_id),
            "approved Nacos plugin parameter document is missing"
        );
        let initial = module_template(&source.data_id)
            .with_context(|| format!("missing required Nacos configuration {}", source.data_id))?;
        let initial = if plan.schema_version == Some(5)
            && source.data_id != plan.guard
            && source.data_id != plan.sentinel
        {
            std::borrow::Cow::Owned(initial.replacen(
                "\nschema_version: 1\n",
                "\nschema_version: 5\n",
                1,
            ))
        } else {
            std::borrow::Cow::Borrowed(initial)
        };
        // 服务端 CAS 在现存记录上比较真实 md5。该值不能匹配任何 md5，并发插入只允许一个胜者。
        let result = client
            .publish_cas(&source.data_id, group, &initial, MISSING_CAS)
            .await;
        let mut visible = false;
        for _ in 0..20 {
            if client
                .fetch_optional_with_md5(&source.data_id, group)
                .await?
                .is_some()
            {
                visible = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        if !visible {
            result?;
            anyhow::bail!("could not confirm Nacos default {}", source.data_id);
        }
    }
    Ok(())
}

/// 业务作用：读回稳定完整的配置集合，并在开启提交标记时严格绑定每个文档的 SHA-256。
///
/// 参数说明：
/// - `client`：专用远端事实读取客户端。
/// - `plan`：完整文档清单与可选提交标记。
///
/// 返回：两次观测一致且满足参数文档审批的完整集合。失联、未提交或未获批准的批次拒绝。
async fn fetch(client: &NacosConfigClient, plan: &Plan) -> Result<ApprovedBundle> {
    let bundle = fetch_bundle(client, &plan.refs).await?;
    let parameters = plan.parameter_documents.verify(&bundle)?;
    if let Some(id) = &plan.revision {
        let (head, _) = read_revision(client, id, &plan.connection.group).await?;
        // 未完成写入只保留之前已经提交的摘要集合。候选在提交标记完成前不能进活动代。
        if head.documents != bundle_digests(&bundle) {
            return Err(
                UnsettledRead("Nacos configuration does not match its committed revision").into(),
            );
        }
    }
    Ok(ApprovedBundle {
        raw: bundle,
        parameters,
    })
}

/// 业务作用：重新读取同一业务清单并确认字节预算及两次观测的一致性。
/// 参数说明：
/// - `client`：该清单所属的事实权威。
/// - `refs`：固定的业务 Data ID 与分组。
///
/// 返回：两次读取一致的完整集合；缺席必需文档或观测漂移时拒绝。
async fn fetch_bundle(client: &NacosConfigClient, refs: &[ConfigRef]) -> Result<ConfigBundle> {
    tokio::time::timeout(READ_TIMEOUT, read_stable_documents(client, refs))
        .await
        .context("Nacos configuration read deadline exceeded")?
}

/// 业务作用：用两轮完整观测排除跨 Data ID 读取时的配置漂移，由调用方控制整组预算。
/// 参数说明：
/// - `client`：该清单所属的事实权威。
/// - `refs`：固定业务 Data ID 与分组。
///
/// 返回：两轮一致时返回完整文档；观测漂移、文档缺席、超限或读取失败时返回错误。
async fn read_stable_documents(
    client: &NacosConfigClient,
    refs: &[ConfigRef],
) -> Result<ConfigBundle> {
    let first = read_documents(client, refs).await?;
    let second = read_documents(client, refs).await?;
    if first != second {
        return Err(UnsettledRead("Nacos configuration changed during the complete read").into());
    }
    Ok(first)
}

/// 业务作用：读取管理写入的整代比较条件，区分已证实的正文漂移与事实读取失败。
///
/// 参数说明：
/// - `client`：当前启动权威的专用读写客户端。
/// - `plan`：当前活动 Data ID 集合。
///
/// 返回：稳定且通过参数原文核对时返回集合，内容漂移或未获批准时返回空，读取失败时返回错误。
async fn read_edit_baseline(
    client: &NacosConfigClient,
    plan: &Plan,
) -> Result<Option<ConfigBundle>> {
    let result = async {
        let bundle = fetch_bundle(client, &plan.refs).await?;
        plan.parameter_documents.verify(&bundle)?;
        Ok::<_, anyhow::Error>(bundle)
    }
    .await;
    match result {
        Ok(bundle) => Ok(Some(bundle)),
        // 同一组原文在准备期间实际发生变化，必须撤销这次基线而非继续领取写入权。
        Err(error) if error.is::<UnsettledRead>() => Ok(None),
        Err(error) => Err(error),
    }
}

/// 业务作用：保持声明顺序和整体字节预算，同时限制单轮读取对连接和调度的占用。
/// 参数说明：
/// - `client`：已绑定本组配置权威的 Nacos 客户端。
/// - `refs`：此次必须复验的原文件清单。
///
/// 返回：按声明顺序收集全部文档，任一必需文档缺席、超限或远端失败时拒绝整轮。
async fn read_documents(client: &NacosConfigClient, refs: &[ConfigRef]) -> Result<ConfigBundle> {
    let mut result = ConfigBundle::default();
    let mut budget = document::MAX_DOCUMENT_BYTES;
    for chunk in refs.chunks(SIMULTANEOUS_READS) {
        let mut reads = Vec::with_capacity(chunk.len());
        for reference in chunk {
            reads.push(client.fetch_many(std::slice::from_ref(reference)));
        }
        for read in try_join_all(reads).await? {
            for document in read.documents {
                budget = budget
                    .checked_sub(document.content.len())
                    .context("named Nacos configuration exceeds total byte limit")?;
                result.documents.push(document);
            }
        }
    }
    Ok(result)
}

/// 业务作用：从本机物化入口和已验证规则路径恢复远端配置代摘要，供集群读回。
///
/// 参数说明：
/// - `entry`：已参与候选构建的内部选择器。
/// - `guard`：本轮实际校验的规则文件。
///
/// 返回：两个路径确属同一份私有物化布局时返回共享内容摘要。
pub(super) fn materialized_revision(entry: &Path, guard: &Path) -> Option<String> {
    let owner = entry.file_stem()?.to_str()?;
    let nonce = owner.strip_prefix(".naway-center-")?;
    if nonce.len() != 32 || !nonce.bytes().all(|value| value.is_ascii_hexdigit()) {
        return None;
    }
    let directory = guard.parent()?;
    let deploy = entry.parent()?;
    let home = deploy.join(owner);
    if directory.parent()? != home {
        return None;
    }
    let digest = directory.file_name()?.to_str()?;
    (digest.len() == 64 && digest.bytes().all(|value| value.is_ascii_hexdigit()))
        .then(|| digest.to_owned())
}

/// 业务作用: 将内部入口批准的文档读权加入插件配置，同时保持网关业务模块的唯一归属。
///
/// 参数说明:
/// - `path`：本进程物化的主配置入口。
/// - `entry`：加载模块之前读取的本地入口树。
/// - `combined`：将进入候选解析的完整网关配置树。
///
/// 返回: 返回同一物化入口的文档批准。合并值漂移或模块自行设置清单时拒绝。
pub(super) fn attach_parameter_documents(
    path: &Path,
    entry: &serde_json::Value,
    combined: &mut serde_json::Value,
) -> Result<Vec<crate::extensions::platform::model::DocumentParameterSource>> {
    let Some(mut selected) = combined
        .as_object_mut()
        .and_then(|map| map.remove(PARAMETER_DOCUMENTS))
    else {
        return Ok(Vec::new());
    };
    let guard = entry
        .get("interface_guard_file")
        .and_then(serde_json::Value::as_str)
        .context("Nacos parameter document source identity is unavailable")?;
    // 文档引用只能来自本次私有入口。普通模块不能通过合并取得独立业务文件的读权。
    ensure!(
        entry.get(PARAMETER_DOCUMENTS) == Some(&selected)
            && materialized_revision(path, Path::new(guard)).is_some(),
        "Nacos parameter documents require a matching materialized bootstrap"
    );
    let approved = serde_json::from_value(selected.clone())
        .context("invalid materialized Nacos parameter document approval")?;
    let root = combined
        .as_object_mut()
        .context("invalid gateway configuration object")?;
    let extensions = root
        .entry("extensions")
        .or_insert_with(naway_plugin::empty_object);
    let documents = extensions
        .as_object_mut()
        .context("invalid gateway extensions object")?
        .entry("parameter_documents")
        .or_insert_with(|| serde_json::json!([]));
    documents
        .as_array_mut()
        .context("invalid plugin parameter document inventory")?
        .append(
            selected
                .as_array_mut()
                .context("invalid Nacos parameter document inventory")?,
        );
    Ok(approved)
}

impl Storage {
    /// 业务作用：建立单进程专用目录和同部署根下的内部入口，不与运维原文共享写目标。
    ///
    /// 参数说明：
    /// - `entry`：真实引导入口。
    ///
    /// 返回：本进程独占物化权，名称冲突或创建失败时拒绝。
    fn create(entry: &Path) -> Result<Self> {
        let parent = entry
            .parent()
            .context("Nacos bootstrap entry needs a directory")?;
        let mut random = [0u8; 16];
        getrandom::getrandom(&mut random).map_err(|error| anyhow::anyhow!("{error}"))?;
        let label = format!(".naway-center-{:032x}", u128::from_be_bytes(random));
        let home = parent.join(&label);
        let selector = parent.join(format!("{label}.yml"));
        DirBuilder::new().mode(0o700).create(&home)?;
        Ok(Self {
            home,
            selector,
        })
    }

    /// 业务作用：从声明、实际正文和参数审批计算物化身份，重复拉取不会造成无效文件换代。
    ///
    /// 参数说明：
    /// - `plan`：本轮已验证的清单。
    /// - `bundle`：Nacos 完整读取结果。
    ///
    /// 返回：本进程私有代目录的精确路径。
    fn generation(&self, plan: &Plan, bundle: &ConfigBundle) -> PathBuf {
        let mut digest = Sha256::new();
        if let Some(version) = plan.schema_version {
            digest.update(b"gateway-schema");
            digest.update(version.to_be_bytes());
        }
        if let Some(identity) = plan.parameter_documents.identity {
            // 正文相同也须区分不同的导出批准，不能让旧代许可继续投影更多字段。
            digest.update(b"plugin-parameter-documents");
            digest.update(identity);
        }
        for field in [&plan.application, &plan.guard, &plan.sentinel]
            .into_iter()
            .map(String::as_str)
            .chain(bundle.documents.iter().flat_map(|doc| {
                [
                    doc.source.data_id.as_str(),
                    doc.source.group.as_deref().unwrap_or_default(),
                    doc.content.as_str(),
                ]
            }))
        {
            digest.update((field.len() as u64).to_be_bytes());
            digest.update(field.as_bytes());
        }
        self.home.join(format!("{:x}", digest.finalize()))
    }

    /// 业务作用：完整持久化原文后一次切换入口，将业务文档指向不执行配置求值的读路径。
    ///
    /// 参数说明：
    /// - `plan`：已验证的模块清单与规则角色。
    /// - `bundle`：本轮完整的原文。
    ///
    /// 返回：选择器已原子指向完整目录时成功，失败保留原选择器。
    fn stage(&self, plan: &Plan, bundle: &ApprovedBundle) -> Result<()> {
        let current = self.generation(plan, &bundle.raw);
        let parameter_sources = plan
            .parameter_documents
            .sources(&current, &bundle.parameters)?;
        if !current.exists() {
            DirBuilder::new().mode(0o700).create(&current)?;
            for doc in &bundle.raw.documents {
                let result = private_write(&current.join(&doc.source.data_id), &doc.content);
                if let Err(error) = result {
                    // 未发布的目录完全属于本进程，移除半写内容后不能成为下轮有效缓存。
                    let _ = fs::remove_dir_all(&current);
                    return Err(error);
                }
            }
        }
        let imports = bundle
            .raw
            .documents
            .iter()
            .filter(|doc| !plan.parameter_documents.includes(&doc.source.data_id))
            .map(|doc| {
                serde_json::json!({
                    "file": current.join(&doc.source.data_id),
                    "optional": false,
                })
            })
            .collect::<Vec<_>>();
        let mut selector = serde_json::json!({
            "application": {"name": plan.application},
            "interface_guard_file": current.join(&plan.guard),
            "sentinel_rules_file": current.join(&plan.sentinel),
            "yml": {"imports": imports},
        });
        if let Some(version) = plan.schema_version {
            selector["schema_version"] = version.into();
        }
        if !parameter_sources.is_empty() {
            selector[PARAMETER_DOCUMENTS] = serde_json::to_value(parameter_sources)?;
        }
        let yaml = document::encode(&selector, 64 * 1024)?;
        self.write_selector(&yaml)
    }

    /// 业务作用：一次性提交或恢复已完整写入的业务原文入口。
    ///
    /// 参数说明：
    /// - `yaml`：只指向本进程具名原文代的入口文本。
    ///
    /// 返回：入口原子替换成功时返回；写入失败保留原入口。
    fn write_selector(&self, yaml: &str) -> Result<()> {
        let temporary = self.home.join("selector.next");
        if temporary.exists() {
            fs::remove_file(&temporary)?;
        }
        private_write(&temporary, yaml)?;
        fs::rename(temporary, &self.selector)?;
        Ok(())
    }

    /// 业务作用：从真实发布时间点读取活动远端原文目录，禁止回收正在服务的配置代。
    ///
    /// 参数说明：
    /// - `snapshot`：唯一快照指针。
    ///
    /// 返回：活动配置来自本进程的物化目录时返回该目录。
    fn active_directory(&self, snapshot: &ArcSwap<GatewaySnapshot>) -> Option<PathBuf> {
        let active = snapshot.load();
        self.active_directory_for(&active)
    }

    /// 业务作用：用冻结活动配置验证远端写入所基于的完整内容代。
    /// 参数说明：
    /// - `active`：只读活动配置。
    ///
    /// 返回：快照确属此进程物化权威时为其完整代路径。
    fn active_directory_for(&self, active: &GatewaySnapshot) -> Option<PathBuf> {
        let parent = active.document_paths.guard.parent()?;
        (parent.parent() == Some(self.home.as_path())).then(|| parent.to_path_buf())
    }

    /// 业务作用：清理已经脱离选择器和活动代的独占模块原文，控制长期存储空间。
    ///
    /// 参数说明：
    /// - `desired`：当前选择器的完整代。
    /// - `active`：当前仍在提供服务的代。
    ///
    /// 返回：不移除这两代；回收失败记录并留待下轮处理。
    fn reap(&self, desired: &Path, active: Option<&Path>) {
        let Ok(entries) = fs::read_dir(&self.home) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path == desired
                || Some(path.as_path()) == active
                || !entry.file_type().is_ok_and(|kind| kind.is_dir())
            {
                continue;
            }
            if let Err(error) = fs::remove_dir_all(path) {
                tracing::warn!(%error, "retired Nacos configuration directory could not be reclaimed");
            }
        }
    }
}

impl Drop for Storage {
    /// 业务作用：停止远端配置消费后回收本进程生成的目录和合成入口。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：只回收独占文件，保留真实部署入口和原始配置。
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.selector);
        let _ = fs::remove_dir_all(&self.home);
    }
}

/// 业务作用：严格写入本进程的私有配置原文，禁止复用已有文件、硬链接或符号链接。
///
/// 参数说明：
/// - `path`：锁定在本进程私有工作区的目标。
/// - `content`：Nacos 原文或完整选择器文本。
///
/// 返回：文件完整写入并刷盘时返回成功；路径已经存在或 I/O 失败时返回错误。
fn private_write(path: &Path, content: &str) -> Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(content.as_bytes())?;
    file.sync_all()?;
    Ok(())
}
