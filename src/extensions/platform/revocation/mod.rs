//! 节点撤权独立于配置代。管理事务、预热候选和实际接流都引用同一个阻断集合。

mod access;
#[cfg(feature = "admin-grpc")]
pub(super) mod clock;
mod journal;
#[cfg(feature = "admin-grpc")]
pub(crate) mod stream;
#[cfg(feature = "admin-grpc")]
pub(crate) mod sync;

pub(super) use access::Access;
#[cfg(any(
    feature = "lua-scripts",
    all(unix, feature = "wasm-plugins"),
    feature = "plugin-processor"
))]
pub(super) use access::Channels;
use journal::Journal;
pub(crate) use journal::{Command, Receipt};

use super::{model::Grant, storage::Files};
use anyhow::{ensure, Context, Result};
use naway_plugin::identifier;
use parking_lot::{Mutex, RwLock};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    sync::{Arc, LazyLock, Weak},
    time::{SystemTime, UNIX_EPOCH},
};

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq, Ord, PartialOrd)]
#[serde(rename_all = "snake_case", tag = "kind", deny_unknown_fields)]
pub(crate) enum Target {
    Workspace {
        workspace: String,
    },
    Publisher {
        namespace: String,
    },
    Artifact {
        artifact: String,
    },
    Grant {
        workspace: String,
        grant: String,
    },
    Service {
        service: String,
    },
}

impl Target {
    /// 业务作用：只接受不可歧义的整域或精确许可，不能用前缀、空字段或路径代替身份。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：目标符合发布与安装时使用的同一标识约束才成功。
    pub(crate) fn validate(&self) -> Result<()> {
        match self {
            Self::Workspace {
                workspace,
            } => identifier(workspace),
            Self::Publisher {
                namespace,
            } => identifier(namespace),
            Self::Artifact {
                artifact,
            } => super::distribution::hex(artifact).map(|_| ()),
            Self::Grant {
                workspace,
                grant,
            } => {
                identifier(workspace)?;
                identifier(grant)
            }
            Self::Service {
                service,
            } => identifier(service),
        }
    }

    /// 业务作用：按许可完整身份判定影响范围，服务身份撤销覆盖仍允许访问该服务的整份授权。
    ///
    /// 参数说明:
    /// - `grant`：单个已批准的入口授权。
    /// - `namespace`：该制品签名所对应的发布命名空间。
    ///
    /// 返回：任一匹配的阻断记录均禁止这份许可接流。
    fn covers(&self, grant: &Grant, namespace: &str) -> bool {
        match self {
            Self::Workspace {
                workspace,
            } => workspace == &grant.workspace,
            Self::Publisher {
                namespace: name,
            } => name == namespace,
            Self::Artifact {
                artifact,
            } => artifact == &grant.artifact,
            Self::Grant {
                workspace,
                grant: id,
            } => workspace == &grant.workspace && id == &grant.id,
            Self::Service {
                service,
            } => grant.services.contains(service),
        }
    }
}

/// 业务作用：取得本机观测时间，时钟无法确认时拒绝继续使用带期限的许可。
///
/// 参数说明: 无。
///
/// 返回：Unix 毫秒。时钟异常时返回最大值，让许可立即到期。
pub(super) fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|value| value.as_millis().try_into().ok())
        .unwrap_or(u64::MAX)
}

type DirectoryMap = BTreeMap<PathBuf, Weak<Control>>;
static DIRECTORIES: LazyLock<Mutex<DirectoryMap>> = LazyLock::new(Mutex::default);

#[derive(Default)]
pub(super) struct Control {
    #[cfg(feature = "admin-grpc")]
    pub(super) replica: Option<sync::Replica>,
    pub(super) commit: Arc<RwLock<()>>,
    writer: Mutex<Writer>,
    memory: Mutex<Memory>,
}

#[derive(Default)]
struct Memory {
    #[cfg(feature = "admin-grpc")]
    remote: Option<(u64, String)>,
    #[cfg(feature = "admin-grpc")]
    markers: BTreeMap<String, i64>,
    journal: Journal,
    issued: Vec<Arc<Access>>,
}

#[derive(Default)]
struct Writer {
    directory: PathBuf,
    files: Option<Files>,
    key_id: String,
}

impl Control {
    /// 业务作用：在所有执行器预热之前核对本机持久水位，配置重建不能创建另一份可回退的权威。
    ///
    /// 参数说明:
    /// - `directory`：节点主配置的实际目录。
    /// - `signing_key`：本机管理审计的签名材料，仅用于确认记录和权威一致性。
    /// - `deployment`：启用管理同步时必须保持一致的节点、发行域和离线期限。
    ///
    /// 返回：同一节点目录共享一个顺序源；已存在的撤权记录缺失、损坏或签名不可确认时拒绝启动。
    pub(super) fn open(
        directory: &Path,
        signing_key: &str,
        #[cfg(feature = "admin-grpc")] deployment: Option<sync::Deployment>,
    ) -> Result<Arc<Self>> {
        if !cfg!(unix) {
            return Ok(Arc::default());
        }
        let directory = std::fs::canonicalize(if directory.as_os_str().is_empty() {
            Path::new(".")
        } else {
            directory
        })?;
        let key_id = naway_plugin::digest(signing_key.as_bytes());
        let mut roots = DIRECTORIES.lock();
        roots.retain(|_, holder| holder.strong_count() > 0);
        if let Some(existing) = roots.get(&directory).and_then(Weak::upgrade) {
            // 配置候选不可撤销强制同步、切换集群或扩大失联期限后沿用本进程的旧许可。
            #[cfg(feature = "admin-grpc")]
            ensure!(
                existing.replica.as_ref().map(|replica| &replica.deployment) == deployment.as_ref(),
                "plugin revocation deployment requires restart"
            );
            // 审计密钥的替换不能把同一个撤权域拆成两个相互不可见的执行代。
            let writer = existing.writer.lock();
            if writer.key_id == key_id {
                drop(writer);
                return Ok(existing);
            }
            anyhow::bail!("plugin authority key changed");
        }
        let mut writer = Writer {
            directory: directory.clone(),
            key_id,
            files: None,
        };
        let mut journal = Journal::default();
        let present = Files::authority(&directory, false)?;
        ensure!(
            present.is_some() || Files::checkpoint(&directory)?.is_none(),
            "plugin authority directory missing"
        );
        if let Some(files) = present {
            // 存在受管目录即要求完整证明。另一个进程尚持有它时不能作为独立节点启动。
            ensure!(!signing_key.is_empty(), "plugin authority key missing");
            journal = Journal::read(&directory, &files, signing_key)?;
            writer.files = Some(files);
        }
        #[cfg(feature = "admin-grpc")]
        let (replica, markers) =
            sync::Replica::restore(&directory, writer.files.as_ref(), signing_key, deployment)?;
        #[cfg(feature = "admin-grpc")]
        let remote = replica.as_ref().and_then(sync::Replica::head);
        let control = Arc::new(Self {
            #[cfg(feature = "admin-grpc")]
            replica,
            commit: Arc::default(),
            writer: Mutex::new(writer),
            memory: Mutex::new(Memory {
                #[cfg(feature = "admin-grpc")]
                remote,
                #[cfg(feature = "admin-grpc")]
                markers,
                journal,
                issued: Vec::new(),
            }),
        });
        roots.insert(directory, Arc::downgrade(&control));
        Ok(control)
    }

    /// 业务作用：在同一阻断集合下登记候选许可，消除已完成静态检查与撤权并发时的遗漏窗口。
    ///
    /// 参数说明:
    /// - `grant`：已核对制品、入口和范围的完整许可。
    /// - `namespace`：该制品的发布域。
    /// - `owner`：独立于工作区名称的原租户和环境，平台许可不携带。
    ///
    /// 返回：新许可受全部历史撤权与时限约束，撤权命中时只允许保留静态声明。
    pub(super) fn issue(
        &self,
        grant: Arc<Grant>,
        namespace: &str,
        owner: Option<crate::control::ownership::Owner>,
    ) -> Result<Arc<Access>> {
        let mut memory = self.memory.lock();
        if memory.issued.len() >= 1024 {
            memory
                .issued
                .retain(|permit| Arc::strong_count(permit) > 1 || !permit.reclaimed());
        }
        ensure!(memory.issued.len() < 16384, "plugin authority capacity");
        let blocked = memory.journal.denies(&grant, namespace, owner.as_ref());
        #[cfg(feature = "admin-grpc")]
        let markers = if self.replica.is_some() {
            sync::markers(&grant, namespace, owner.as_ref())?
        } else {
            Vec::new()
        };
        #[cfg(feature = "admin-grpc")]
        let blocked = blocked
            || markers
                .iter()
                .any(|target| memory.markers.contains_key(target));
        let access = Access::new(
            grant,
            namespace,
            owner,
            blocked,
            self.commit.clone(),
            #[cfg(feature = "admin-grpc")]
            markers,
            #[cfg(all(
                feature = "admin-grpc",
                any(
                    feature = "lua-scripts",
                    all(unix, feature = "wasm-plugins"),
                    feature = "plugin-processor"
                )
            ))]
            self.replica.as_ref().map(|replica| replica.clock.clone()),
        );
        memory.issued.push(access.clone());
        Ok(access)
    }
}

pub(crate) enum Refusal {
    Stale,
    Changed,
    Unknown,
    Unavailable,
}

impl From<anyhow::Error> for Refusal {
    /// 业务作用：持久化与密钥错误只能对外报告权威不可用，隔离本机路径和底层材料。
    ///
    /// 参数说明:
    /// - `error`：本地事务的实际失败，仅保留在服务端日志。
    ///
    /// 返回：不含持久记录内容的稳定拒绝类别。
    fn from(error: anyhow::Error) -> Self {
        tracing::error!(%error,"plugin revocation unavailable");
        Self::Unavailable
    }
}

impl super::Catalog {
    /// 业务作用：在影响图尚不完整时允许按已知制品摘要阻断，其它目标只认明确信任或已签发许可。
    ///
    /// 参数说明:
    /// - `command`：已校验主体、归属和目标的应急动作。
    ///
    /// 返回：固定摘要、已信任发布者或当前目录中的授权与目标相符时为真。
    pub(crate) fn recognizes_revocation(&self, command: &Command) -> bool {
        matches!(command.target, Target::Artifact { .. })
            || matches!(&command.target,Target::Publisher {namespace} if self.imports.contains_key(namespace)
                || self.artifacts.iter().any(|row|row["namespace"]==*namespace))
            || self.accesses.values().any(|permit| permit.matches(command))
    }

    /// 业务作用：在同一账本读点取得已生效的水位及有序撤权对象摘要。
    /// 参数说明: 无。
    /// 返回：同次观察的序号和摘要，不包含签名、操作人或理由。
    #[cfg(feature = "admin-grpc")]
    pub(super) fn revocation_evidence(&self) -> (u64, [u8; 32]) {
        let memory = self.control.memory.lock();
        if let Some((position, head)) = &memory.remote {
            use sha2::{Digest, Sha256};
            let mut hash = Sha256::new();
            hash.update(b"naway.plugin.combined");
            hash.update(memory.journal.observation);
            hash.update(head.as_bytes());
            return (
                memory.journal.watermark() + position,
                hash.finalize().into(),
            );
        }
        (memory.journal.watermark(), memory.journal.observation)
    }

    /// 业务作用：在原基线重建后核对当前项目实际使用的入口，禁止把失联或失效的授权作为补偿方向。
    ///
    /// 参数说明:
    /// - `workspace`：经原审批确认的唯一业务项目。
    ///
    /// 返回：本机撤权顺序已持久确认且所有原本启用的步骤仍可使用时为真，未绑定授权不参与接流。
    #[cfg(feature = "node-actions")]
    pub(crate) fn baseline_allowed(&self, workspace: &str) -> bool {
        let replica = self.control.replica.as_ref();
        let confirmed = replica.and_then(sync::Replica::head);
        let memory = self.control.memory.lock();
        // 不能从未同步的本地旧目录推断共享许可仍有效。
        if !memory.journal.status(memory.journal.watermark()).0
            || memory.remote != confirmed
            || replica.is_some_and(|source| source.clock.ticket().is_err())
        {
            return false;
        }
        self.routes
            .iter()
            .filter(|route| route.workspace == workspace)
            .flat_map(|route| &route.plan.steps)
            .all(|step| {
                let access = &step.binding.access;
                !step.binding.blocked()
                    && !memory.journal.denies(
                        &access.grant,
                        &access.namespace,
                        access.owner.as_ref(),
                    )
                    && !access
                        .markers
                        .iter()
                        .any(|key| memory.markers.contains_key(key))
            })
    }

    /// 业务作用：核实项目现有授权及在途旧代均已被不可回退的阻断记录覆盖。
    ///
    /// 参数说明:
    /// - `workspace`：原插件意图的实际项目名。
    ///
    /// 返回：全部本地与集群水位持久可证且相关执行资源已经退出时为真，过期或暂时失联不算永久封闭。
    #[cfg(feature = "node-actions")]
    pub(crate) fn grants_blocked(&self, workspace: &str) -> bool {
        let replica = self.control.replica.as_ref();
        let confirmed = replica.and_then(sync::Replica::head);
        let memory = self.control.memory.lock();
        // 正在写盘或发生过写入失败时，内存中的阻断可能领先持久前缀，不得据此结束原操作。
        if !memory.journal.status(memory.journal.watermark()).0
            || memory.remote != confirmed
            || replica.is_some_and(|source| source.clock.ticket().is_err())
        {
            return false;
        }
        let durable = |access: &Access| {
            memory
                .journal
                .denies(&access.grant, &access.namespace, access.owner.as_ref())
                || access
                    .markers
                    .iter()
                    .any(|key| memory.markers.contains_key(key))
        };
        // 未启用的授权也可能被旧方向重新引用，不能仅凭当前请求数为零判定已封闭。
        let mut found = false;
        for ((project, _), access) in &self.accesses {
            if project == workspace {
                found = true;
                if !durable(access) {
                    return false;
                }
            }
        }
        found
            && memory.issued.iter().all(|access| {
                access.grant.workspace != workspace || (durable(access) && access.reclaimed())
            })
    }

    /// 业务作用：在独立的撤权顺序中确认原操作或提交新阻断，不排队等待配置审批或外部审计接收。
    ///
    /// 参数说明:
    /// - `command`：带认证主体、原始操作标识、冻结目标和原因摘要的本机操作。
    /// - `key`：本代管理审计签名密钥。
    /// - `current`：提交点复验管理授权与配置代尚未切换。
    ///
    /// 返回：本机阻断收据或明确拒绝；目录同步失败后仍保留阻断，必须按原操作重试。
    pub(crate) fn revoke(
        &self,
        command: Command,
        key: &str,
        current: impl FnOnce() -> bool,
    ) -> Result<Value, Refusal> {
        let control = &self.control;
        let mut writer = control.writer.lock();
        if key.is_empty() || writer.key_id != naway_plugin::digest(key.as_bytes()) {
            return Err(Refusal::Unavailable);
        }
        let id = command.id.clone();
        let original = control.memory.lock().journal.get(&id).cloned();
        if let Some(receipt) = original {
            if receipt.command.binding.as_ref().map(|value| &value.owner)
                != command.binding.as_ref().map(|value| &value.owner)
                || receipt.command.target != command.target
                || receipt.command.reason_digest != command.reason_digest
                || receipt.command.principal != command.principal
            {
                return Err(Refusal::Changed);
            }
            if !current() {
                return Err(Refusal::Stale);
            }
            // 断电或同步失败只允许按原始操作核实，不能重分配第二个水位。
            if !control.memory.lock().journal.status(receipt.sequence).0 {
                let files = writer
                    .files
                    .as_ref()
                    .context("missing authority directory")?;
                let bytes = serde_json::to_vec(&receipt).context("encode revocation checkpoint")?;
                files.confirm_record(&writer.directory, &bytes)?;
                control.memory.lock().journal.confirm();
            }
            return self.revocation(&id, None).ok_or(Refusal::Unavailable);
        }
        let (record, bytes) = {
            let memory = control.memory.lock();
            // 已知摘要即使暂时没有安装关系也能先阻断。其余身份必须有签发或发布事实。
            if !self.recognizes_revocation(&command)
                && !memory.issued.iter().any(|permit| {
                    permit.matches(&command)
                        && permit.held.load(std::sync::atomic::Ordering::Acquire) > 0
                })
            {
                return Err(Refusal::Unknown);
            }
            memory.journal.prepare(command, key)?
        };
        if writer.files.is_none() {
            writer.files = Files::authority(&writer.directory, true)?;
        }
        let files = writer
            .files
            .as_ref()
            .context("plugin authority directory missing")?;
        files.stage("index.next", &bytes)?;
        let affected = {
            let mut memory = control.memory.lock();
            let _gate = control.commit.write();
            // 只有主体权限仍有效才可追加记录。签名、正文写入和刷盘均不占用发送提交门。
            if !current() {
                return Err(Refusal::Stale);
            }
            files.append_record(&record.name())?;
            let affected = memory
                .issued
                .iter()
                .filter(|access| access.matches(&record.command))
                .cloned()
                .collect::<Vec<_>>();
            // 记录可见后先同步关闭全部代，迟到的预热、裁决与发送不能跨过本次阻断。
            memory.journal.append(record);
            for access in &affected {
                access.block();
            }
            affected
        };
        for access in affected {
            access.release();
        }
        // 水位索引和目录均持久后才确认原操作，失败时已施加的阻断不回退。
        files.confirm_record(&writer.directory, &bytes)?;
        control.memory.lock().journal.confirm();
        self.revocation(&id, None).ok_or(Refusal::Unavailable)
    }

    /// 业务作用：分别显示已阻断、持久确认、外送状态与本机资源回收进度。
    ///
    /// 参数说明:
    /// - `id`：按原主体及幂等键生成的操作号。
    /// - `owner`：按完整项目身份限定可见操作，平台不限定。
    ///
    /// 返回：当前本机证据；未知操作返回空，不把本机收据外推为所有节点已确认。
    pub(crate) fn revocation(
        &self,
        id: &str,
        owner: Option<&crate::control::ownership::Owner>,
    ) -> Option<Value> {
        let memory = self.control.memory.lock();
        let receipt = memory.journal.get(id)?;
        if owner
            .is_some_and(|owner| receipt.command.binding.as_ref().map(|b| &b.owner) != Some(owner))
        {
            return None;
        }
        let (durable, reported) = memory.journal.status(receipt.sequence);
        let mut held = 0;
        let mut reclaimed = true;
        for access in memory
            .issued
            .iter()
            .filter(|access| access.matches(&receipt.command))
        {
            held += access.held.load(std::sync::atomic::Ordering::Acquire);
            reclaimed &= access.reclaimed();
        }
        Some(json!({
            "scope":"local","operation_id":id,"sequence":receipt.sequence,"watermark":memory.journal.watermark(),
            "target":receipt.command.target,"issued_at_ms":receipt.command.at_ms,
            "issued_boot_id":receipt.command.boot_id,"generation":receipt.command.generation,
            "blocked":true,"durable":durable,"held":held,"resources_reclaimed":reclaimed,
            "audit":if reported && receipt.command.external_required {"external_confirmed"}
                else if receipt.command.external_required {"external_pending"}
                else if reported {"local_confirmed"} else {"local_pending"},
            "fleet_coverage":"not_observed",
        }))
    }

    /// 业务作用：向已获授权读权的操作者提供有限的本机应急操作入口。
    ///
    /// 参数说明:
    /// - `owner`：限定可见操作的完整项目归属，平台不限定。
    ///
    /// 返回：最新的撤权摘要，具体进度仍需按操作号向原节点确认。
    pub(crate) fn recent_revocations(
        &self,
        owner: Option<&crate::control::ownership::Owner>,
    ) -> Vec<Value> {
        self.control.memory.lock().journal.recent(owner)
    }

    /// 业务作用：为管理审计外送恢复取得最早一项尚未确认的本机撤权。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：原始审计意图或空，不依赖请求连接仍然存活。
    pub(crate) fn pending_revocation(&self) -> Option<Receipt> {
        self.control.memory.lock().journal.pending()
    }

    /// 业务作用：持久确认已完成的管理审计；不触碰已发布的撤权顺序和运行状态。
    ///
    /// 参数说明:
    /// - `receipt`：管理审计已确认的原撤权记录。
    /// - `key`：与该记录绑定的审计密钥。
    ///
    /// 返回：确认写入受管目录后才从待办中移除；失败保留重送资格。
    pub(crate) fn confirm_revocation(&self, receipt: &Receipt, key: &str) -> Result<()> {
        let writer = self.control.writer.lock();
        ensure!(
            writer.key_id == naway_plugin::digest(key.as_bytes()),
            "plugin authority key drift"
        );
        let files = writer
            .files
            .as_ref()
            .context("plugin authority directory unavailable")?;
        let text = receipt.confirmation(key)?;
        let name = receipt.ack_name();
        if let Some(existing) = files.read(&name, 256)? {
            ensure!(
                existing == text.as_bytes(),
                "plugin authority confirmation changed"
            );
            files.sync()?;
        } else {
            files.stage("sent.pending", text.as_bytes())?;
            files.publish("sent.pending", &name)?;
            files.discard("sent.pending")?;
        }
        self.control
            .memory
            .lock()
            .journal
            .delivered(&receipt.command.id)
    }

    /// 业务作用：在本机总览中显示当前权威的连续水位，便于核对重启与换代前后是否一致。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：已阻断的最高顺序号。
    pub(crate) fn revocation_watermark(&self) -> u64 {
        let memory = self.control.memory.lock();
        let watermark = memory.journal.watermark();
        #[cfg(feature = "admin-grpc")]
        let watermark = watermark + memory.remote.as_ref().map_or(0, |entry| entry.0);
        watermark
    }
}
