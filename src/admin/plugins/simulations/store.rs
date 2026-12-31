//! 本机试跑按项目限流并按操作者隔离。完成记录只留有界的展示结果，不保留快照、进程或原始样本。

use super::{AdminState, Suite, Trial};
use crate::admin::approval_now_ms;
use crate::extensions::platform::simulation::Control;
use hyper::StatusCode;
use naway_plugin::digest;
use parking_lot::Mutex;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};
use tokio_util::sync::CancellationToken;

const LIFETIME: Duration = Duration::from_secs(300);
const DEADLINE: Duration = Duration::from_secs(30);
const STORAGE: usize = 1024 * 1024;

#[derive(Default, Clone)]
pub(in crate::admin) struct Store(Arc<Mutex<BTreeMap<String, Arc<Job>>>>);

#[derive(PartialEq, Eq)]
pub(super) struct Owner {
    pub(super) principal: String,
    pub(super) project: Option<String>,
    pub(super) generation: u64,
    pub(super) watermark: u64,
}

pub(super) struct Job {
    pub(super) owner: Owner,
    pub(super) id: String,
    pub(super) workspace: String,
    pub(super) key: String,
    pub(super) input: String,
    created: Instant,
    cancel: CancellationToken,
    names: Vec<String>,
    metadata: Value,
    progress: Mutex<Progress>,
}

struct Progress {
    state: &'static str,
    held: bool,
    bytes: usize,
    rows: Vec<Vec<u8>>,
    summary: Option<String>,
}

impl Store {
    /// 业务作用：按同一进程内的主体、访问入口和请求键识别重试，避免重复派发相同样本。
    ///
    /// 参数说明:
    /// - `job`：已经验证计划和审计的新任务，含独立主体和项目范围。
    ///
    /// 返回：新任务或同键原任务，冲突返回 409，执行或留存容量已满返回 429。
    pub(super) fn reserve(&self, job: Job) -> Result<(Arc<Job>, bool), StatusCode> {
        let mut jobs = self.0.lock();
        // 待回收任务仍占用额度，不能靠过期记录绕过进程上限。
        jobs.retain(|_, item| item.created.elapsed() < LIFETIME || item.progress.lock().held);
        let mut running = 0;
        let mut retained = 0;
        let mut busy = false;
        for other in jobs.values() {
            if other.key == job.key {
                if other.owner == job.owner
                    && other.input == job.input
                    && other.created.elapsed() < LIFETIME
                {
                    return Ok((other.clone(), false));
                }
                return Err(StatusCode::CONFLICT);
            }
            let same = other.workspace == job.workspace;
            retained += usize::from(same);
            if other.progress.lock().held {
                running += 1;
                busy |= same;
            }
        }
        if busy || running >= 4 || retained >= 16 || jobs.len() >= 32 {
            return Err(StatusCode::TOO_MANY_REQUESTS);
        }
        let job = Arc::new(job);
        let id = job.id.clone();
        if jobs.contains_key(&id) {
            return Err(StatusCode::CONFLICT);
        }
        jobs.insert(id.clone(), job.clone());
        let store = Arc::downgrade(&self.0);
        let created = job.created;
        tokio::spawn(async move {
            tokio::time::sleep_until((created + LIFETIME).into()).await;
            if let Some(store) = store.upgrade() {
                let mut jobs = store.lock();
                // 只释放自身这次登记的结果，仍待回收的进程继续占用额度。
                if jobs
                    .get(&id)
                    .is_some_and(|item| item.created == created && !item.progress.lock().held)
                {
                    jobs.remove(&id);
                }
            }
        });
        Ok((job, true))
    }

    /// 业务作用：按实际请求主体及平台或工作区入口定位尚未过期的记录。
    ///
    /// 参数说明:
    /// - `id`：服务端生成的本机任务标识。
    /// - `owner`：当前请求重新核定的权限范围。
    ///
    /// 返回：仅原操作人且授权代未变化时返回任务，其他情况统一隐藏。
    pub(super) fn get(&self, id: &str, owner: &Owner) -> Option<Arc<Job>> {
        self.0
            .lock()
            .get(id)
            .filter(|job| job.created.elapsed() < LIFETIME && &job.owner == owner)
            .cloned()
    }
}

impl Job {
    /// 业务作用：将任务绑定到确切计划、样本、模拟依赖、时钟和授权期限。
    ///
    /// 参数说明:
    /// - `owner`：平台或工作区内授权的主体与配置代。
    /// - `key`：主体和入口隔离的幂等凭据摘要。
    /// - `input`：完整提交内容摘要，防止同键替换样本。
    /// - `workspace`：占用试跑额度的实际工作区。
    /// - `trial`：已核查摘要的冻结计划。
    /// - `suite`：有序样本和模拟时钟。
    ///
    /// 返回：尚未派发的独立任务，随机源不可用时不分配任务号。
    pub(super) fn new(
        owner: Owner,
        key: String,
        input: String,
        workspace: String,
        trial: &Trial,
        suite: &Suite,
    ) -> Option<Self> {
        let mut random = [0u8; 16];
        getrandom::getrandom(&mut random).ok()?;
        let id = digest(&random).strip_prefix("sha256:")?.to_owned();
        let now = approval_now_ms();
        let metadata = json!({
            "id":id,"scope":"local","generation":owner.generation,"workspace":workspace,
            "baseline":trial.manifest,"binding":suite.binding,"revision":suite.revision,
            "now_ms":suite.now_ms,"suite_sha256":digest(&serde_json::to_vec(suite).ok()?),
            "input_sha256":input,"created_at_ms":now,"deadline_ms":now+DEADLINE.as_millis(),
            "expires_at_ms":now+LIFETIME.as_millis(),
        });
        Some(Self {
            id,
            owner,
            key,
            input,
            workspace,
            created: Instant::now(),
            cancel: CancellationToken::new(),
            names: suite
                .samples
                .iter()
                .map(|sample| sample.id.clone())
                .collect(),
            metadata,
            progress: Mutex::new(Progress {
                state: "queued",
                held: true,
                bytes: 0,
                rows: Vec::new(),
                summary: None,
            }),
        })
    }

    /// 业务作用：停止后续样本派发，已投递的进程仍须完成退出确认。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：未完成时转为待回收。重复取消不会改写已终结的结果。
    pub(super) fn cancel(&self) {
        let mut progress = self.progress.lock();
        if matches!(progress.state, "queued" | "running") {
            progress.state = "cancelling";
            self.cancel.cancel();
        }
    }

    /// 业务作用：按样本顺序返回已完成记录、当前派发位置和未运行条目。
    ///
    /// 参数说明:
    /// - `offset`：要查看的首条样本下标。
    /// - `limit`：本次响应最多返回的样本数。
    ///
    /// 返回：固定元数据、进度及分页内容，不将未运行样本计为通过。
    pub(super) fn page(&self, offset: usize, limit: usize) -> Value {
        let progress = self.progress.lock();
        let done = progress.rows.len();
        let list = self
            .names
            .iter()
            .enumerate()
            .skip(offset)
            .take(limit)
            .map(|(index, id)| {
                if let Some(bytes) = progress.rows.get(index) {
                    return serde_json::from_slice::<Value>(bytes)
                        .expect("serialized trial record");
                }
                let state = match progress.state {
                    "running" if index == done => "running",
                    "cancelling" | "cleanup_pending" if index == done => "cleanup_pending",
                    "queued" | "running" => "pending",
                    _ => "not_run",
                };
                json!({"id":id,"state":state})
            })
            .collect::<Vec<_>>();
        let mut response = self.metadata.clone();
        response["state"] = json!(progress.state);
        response["completed"] = json!(done);
        response["total"] = json!(self.names.len());
        response["offset"] = json!(offset);
        response["more"] = json!(offset + list.len() < self.names.len());
        response["samples"] = Value::Array(list);
        response["result_sha256"] = json!(progress.summary);
        response
    }

    /// 业务作用：串行处理已接受的样本，核对权限后逐条发布结果，任务结束时归还独立配额。
    ///
    /// 参数说明:
    /// - `state`：用于检测配置代更替和撤权的弱引用，任务不能阻止管理面退出。
    /// - `suite`：本次提交的有界样本。
    /// - `trial`：只持有本次选择的计划与冻结入口。
    ///
    /// 返回：更新进度、终态和完整结果摘要。子进程未确认退出时保留额度。
    pub(super) async fn execute(
        self: Arc<Self>,
        state: Weak<AdminState>,
        suite: Suite,
        trial: Trial,
    ) {
        let generation = self.owner.generation;
        let watermark = self.owner.watermark;
        let control = Control {
            cancel: self.cancel.clone(),
            deadline: self.created + DEADLINE,
            current: Box::new(move || {
                state.upgrade().is_some_and(|state| {
                    let active = state.snap.load();
                    active.version == generation
                        && active.plugins.revocation_watermark() == watermark
                })
            }),
        };
        {
            let mut progress = self.progress.lock();
            if !self.cancel.is_cancelled() {
                progress.state = "running";
            }
        }
        let mut end = "finished";
        let mut hashes = Vec::new();
        for (index, id) in self.names.iter().enumerate() {
            let result = match trial.run(&suite, index, &control).await {
                Ok(result) => result,
                Err(reason) => {
                    end = reason;
                    break;
                }
            };
            let bytes = serde_json::to_vec(&json!({"id":id,"state":"completed","baseline":result}))
                .expect("trial result");
            let mut progress = self.progress.lock();
            // 取消与单条结果提交共用同一临界区，中断后不公布刚返回的半条样本。
            if let Err(reason) = control.check() {
                end = reason;
                break;
            }
            if bytes.len() > 96 * 1024 || progress.bytes + bytes.len() > STORAGE {
                end = "result_limit";
                break;
            }
            hashes.push(digest(&bytes));
            progress.bytes += bytes.len();
            progress.rows.push(bytes);
        }
        let mut progress = self.progress.lock();
        progress.held = end == "cleanup_pending";
        progress.state = end;
        progress.summary = Some(digest(
            &serde_json::to_vec(&(end, hashes)).expect("result digests"),
        ));
    }
}
