//! 单机内容索引。已接收、签名有效、登记到配置和已启用是相互独立的事实。

use super::{files::Files, Input};
use crate::{
    admin::{approval_now_ms, AdminState},
    config::GatewaySnapshot,
    extensions::platform::distribution::{hex, Trust},
};
use anyhow::{ensure, Context, Result};
use naway_plugin::{digest, Package, MAX_PACKAGE};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{collections::BTreeMap, sync::Arc};
use tokio::sync::oneshot;

const INDEX_LIMIT: usize = 4 * 1024 * 1024;
const FILE_LIMIT: usize = 512 * 1024 * 1024;
const STAGING: &str = "upload.pending";

#[derive(Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Index {
    pub(super) objects: BTreeMap<String, Record>,
    pub(super) jobs: BTreeMap<String, Job>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Record {
    pub(super) namespace: String,
    pub(super) plugin: String,
    pub(super) repository: Option<String>,
    pub(super) imported_at_ms: u64,
    pub(super) size: usize,
    body: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Job {
    pub(super) namespace: String,
    request: String,
    started_ms: u64,
    finished_ms: Option<u64>,
    repository: Option<String>,
    boot: String,
    state: State,
}

#[derive(Deserialize, Serialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
enum State {
    Verifying,
    Verified {
        artifact: String,
        plugin: String,
    },
    Rejected {
        reason: String,
    },
    Interrupted,
}

pub(super) enum Accepted {
    Job(Value),
    Conflict,
    Full,
}

impl Job {
    /// 业务作用：报告导入任务的持久状态，不把上一次进程中失去执行者的工作描述为仍在推进。
    ///
    /// 参数说明:
    /// - `id`：与受理时操作身份对应的不可逆任务号。
    /// - `boot`：当前服务进程的启动标识。
    /// - `busy`：是否仍有负责此任务的写入事务。
    ///
    /// 返回：包含固定失败类别或制品身份的回执，不交付上传内容、请求指纹或本机位置。
    pub(super) fn describe(&self, id: &str, boot: &str, busy: bool) -> Value {
        let state = if (!busy || self.boot != boot) && matches!(self.state, State::Verifying) {
            &State::Interrupted
        } else {
            &self.state
        };
        let mut item = json!(state);
        item["import_id"] = json!(id);
        item["namespace"] = json!(self.namespace);
        item["repository"] = json!(self.repository);
        item["started_at_ms"] = json!(self.started_ms);
        item["finished_at_ms"] = json!(self.finished_ms);
        item
    }

    /// 业务作用：只有尚未填写终态的回执需要额外复查写锁和最新索引。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：处于待验证状态时为真，已明确结束的任务不占用同步查询。
    pub(super) fn unfinished(&self) -> bool {
        matches!(self.state, State::Verifying)
    }
}

impl Record {
    /// 业务作用：读取制品详情时重算持久包的内容与发布者，不能从旧索引直接推断现在仍然受信。
    ///
    /// 参数说明:
    /// - `files`：已经固定的节点库目录。
    /// - `trust`：当前生效的命名空间信任策略。
    /// - `artifact`：不可变索引摘要。
    ///
    /// 返回：身份、版本、大小、原文和签名全部一致的包，材料缺失或信任变化时失败。
    pub(super) fn verify(&self, files: &Files, trust: &Trust, artifact: &str) -> Result<Package> {
        let name = format!("{}.nwp", hex(artifact)?);
        let data = files
            .read(&name, MAX_PACKAGE)?
            .context("missing artifact")?;
        ensure!(
            self.namespace == trust.namespace
                && data.len() == self.size
                && self.body == digest(&data),
            "stored material differs"
        );
        let package = trust.verify(&data)?;
        ensure!(
            package.artifact == artifact && package.manifest.plugin() == self.plugin,
            "stored version differs"
        );
        Ok(package)
    }
}

impl Index {
    /// 业务作用：读取最近一次完整提交的制品和操作记录，避免把损坏的索引当成空库覆盖。
    ///
    /// 参数说明:
    /// - `files`：固定的制品库目录。
    ///
    /// 返回：符合硬上限且键可解析的账本，仅在尚未初始化时返回空表。
    pub(super) fn load(files: &Files) -> Result<Self> {
        let Some(data) = files.read("index.json", INDEX_LIMIT)? else {
            return Ok(Self::default());
        };
        let index: Self = serde_json::from_slice(&data)?;
        ensure!(
            index.objects.len() <= 256
                && index.jobs.len() <= 2048
                && serde_json::to_vec(&index)? == data,
            "invalid artifact index"
        );
        for key in index.objects.keys().chain(index.jobs.keys()) {
            hex(key)?;
        }
        Ok(index)
    }

    /// 业务作用：将任务变化和内容引用共同提交到单一索引，未发布的临时文件不参与读面查询。
    ///
    /// 参数说明:
    /// - `files`：拥有独占写锁的制品库。
    ///
    /// 返回：索引和父目录同步后成功，持久化结果未确认时不能报告成功。
    fn commit(&self, files: &Files) -> Result<()> {
        let bytes = serde_json::to_vec(self)?;
        ensure!(
            bytes.len() <= INDEX_LIMIT,
            "artifact metadata capacity exceeded"
        );
        files.stage("index.next", &bytes)?;
        files.publish("index.next", "index.json")
    }

    /// 业务作用：按命名空间与逻辑版本防止同版改写，先固化内容再令索引对其可见。
    ///
    /// 参数说明:
    /// - `files`：持有目录排他权的存储。
    /// - `package`：已完成来源、签名和全部条目校验的制品。
    /// - `input`：本次取件原文和不可变来源约束。
    ///
    /// 返回：相同内容可复用。容量不足、内容冲突或落盘失败时不建立新引用。
    fn install(&mut self, files: &Files, package: &Package, input: &Input) -> Result<State> {
        let plugin = package.manifest.plugin();
        let artifact = package.artifact.clone();
        if self.objects.iter().any(|(key, item)| {
            item.namespace == package.namespace && item.plugin == plugin && key != &artifact
        }) {
            return Ok(State::Rejected {
                reason: "version_conflict".into(),
            });
        }
        let body = digest(&input.bytes);
        let name = format!("{}.nwp", hex(&artifact)?);
        let known = self.objects.get(&artifact);
        if known.is_none() {
            let used = self
                .objects
                .values()
                .try_fold(0usize, |size, item| size.checked_add(item.size))
                .context("invalid artifact sizes")?;
            if self.objects.len() >= 256 || input.bytes.len() > FILE_LIMIT.saturating_sub(used) {
                return Ok(State::Rejected {
                    reason: "artifact_capacity".into(),
                });
            }
        }
        if let Some(existing) = files.read(&name, MAX_PACKAGE)? {
            // 进程可能在发布文件后、提交索引前中断。重试只认领字节完全一致的对象。
            ensure!(
                existing == input.bytes && known.is_none_or(|item| item.body == body),
                "stored content changed"
            );
        } else {
            ensure!(known.is_none(), "stored content absent");
            files.publish(STAGING, &name)?;
        }
        self.objects
            .entry(artifact.clone())
            .or_insert_with(|| Record {
                namespace: package.namespace.clone(),
                plugin: plugin.clone(),
                body,
                size: input.bytes.len(),
                repository: input.repository.clone(),
                imported_at_ms: approval_now_ms() as u64,
            });
        Ok(State::Verified {
            artifact,
            plugin,
        })
    }
}

/// 业务作用：将请求和来源锁定到一个任务，持久化受理事实后异步验签，客户端断开也会继续收口。
///
/// 参数说明:
/// - `admin`：用于复核本机启动身份和发布代。
/// - `active`：受理时的配置权威。
/// - `input`：已限量取件的封套和身份。
/// - `accepted`：仅反馈受理或重放结果的通道，不表示安装成功。
///
/// 返回：完成终态提交和暂存清理才成功。无法证明提交时只能按原任务键复查。
pub(super) fn run(
    admin: &AdminState,
    active: &Arc<GatewaySnapshot>,
    input: Input,
    accepted: oneshot::Sender<Accepted>,
) -> Result<()> {
    let root = super::root(active);
    let boot = admin.monitor.boot_id();
    let trust = active
        .plugins
        .importer(&input.namespace)
        .context("publisher unavailable")?;
    let request = digest(&serde_json::to_vec(&(
        &trust.identity,
        &input.repository,
        &input.expected,
        digest(&input.bytes),
    ))?);
    let files = Files::open(root, true)?.context("artifact store unavailable")?;
    let mut index = Index::load(&files)?;
    if let Some(job) = index.jobs.get(&input.id) {
        // 同一操作键不能接受另一份正文，已结束的验证也不能通过重试再次执行。
        if job.request != request {
            let _ = accepted.send(Accepted::Conflict);
            return Ok(());
        }
        if !matches!(job.state, State::Verifying | State::Interrupted) {
            let _ = accepted.send(Accepted::Job(job.describe(&input.id, boot, true)));
            return Ok(());
        }
    } else if index.jobs.len() >= 2048 {
        // 只裁剪已经结束并过了重放保留期的查询回执，永不移除制品或未明确收口的证据。
        let cutoff = (approval_now_ms() as u64).saturating_sub(7 * 24 * 60 * 60 * 1000);
        index
            .jobs
            .retain(|_, job| job.finished_ms.is_none_or(|end| end >= cutoff));
        if index.jobs.len() >= 2048 {
            let _ = accepted.send(Accepted::Full);
            return Ok(());
        }
    }
    ensure!(
        Arc::ptr_eq(active, &admin.snap.load_full())
            && trust.allows(input.repository.as_deref(), approval_now_ms()),
        "import authority changed"
    );
    // 本进程在独占锁内承担整个验证，没有另一个存活的运行任务。中断的任务允许按原请求重投。
    for job in index.jobs.values_mut() {
        if matches!(job.state, State::Verifying) {
            job.state = State::Interrupted;
            job.finished_ms = Some(approval_now_ms() as u64);
        }
    }
    let job = Job {
        namespace: input.namespace.clone(),
        request,
        repository: input.repository.clone(),
        boot: boot.to_owned(),
        started_ms: approval_now_ms() as u64,
        finished_ms: None,
        state: State::Verifying,
    };
    let receipt = job.describe(&input.id, boot, true);
    files.stage(STAGING, &input.bytes)?;
    index.jobs.insert(input.id.clone(), job);
    // 仅用于验证的字节永远不能以暂存文件名进入安装锁。先提交受理回执，再通知客户端。
    index.commit(&files)?;
    let _ = accepted.send(Accepted::Job(receipt));
    let state = match trust.verify(&input.bytes) {
        Err(_) => State::Rejected {
            reason: "verification_failed".into(),
        },
        Ok(package)
            if input
                .expected
                .as_ref()
                .is_some_and(|expected| expected != &package.artifact) =>
        {
            State::Rejected {
                reason: "digest_mismatch".into(),
            }
        }
        Ok(package) if !active.plugins.accepts_version(&package) => State::Rejected {
            reason: "version_conflict".into(),
        },
        // 验证跨过换代或授权到期时禁止引入新版本。已经入库的版本仍需在登记时按当前公钥重验。
        Ok(_)
            if !Arc::ptr_eq(active, &admin.snap.load_full())
                || !trust.allows(input.repository.as_deref(), approval_now_ms()) =>
        {
            State::Rejected {
                reason: "authority_changed".into(),
            }
        }
        Ok(package) => index
            .install(&files, &package, &input)
            .unwrap_or(State::Interrupted),
    };
    let job = index
        .jobs
        .get_mut(&input.id)
        .context("missing import receipt")?;
    job.state = state;
    job.finished_ms = Some(approval_now_ms() as u64);
    index.commit(&files)?;
    files.discard(STAGING)
}
