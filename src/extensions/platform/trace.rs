//! 请求轨迹只持有稳定标识和有限结果。结束请求不保留执行器、正文、属性值或身份投影。

use super::{Catalog, Plan};
use crate::{config::GatewaySnapshot, control::ownership::Owner};
use http::StatusCode;
use parking_lot::Mutex;
use serde::Serialize;
use serde_json::{json, Value};
use std::{
    collections::VecDeque,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const SHARDS: usize = 16;
const PER_SHARD: usize = 32;
const MAX_EVENTS: usize = 64;
const MAX_ROWS: usize = 16;
const LIFETIME: Duration = Duration::from_secs(300);

#[derive(Default)]
pub(super) struct Book {
    queues: [Mutex<VecDeque<Arc<Record>>>; SHARDS],
    cursor: AtomicUsize,
}

pub(super) struct Layout {
    digest: String,
    entries: Vec<Value>,
    disabled: Vec<Value>,
}

struct Record {
    id: String,
    generation: u64,
    started: Instant,
    observed_at_ms: u64,
    proxy: String,
    route: String,
    owner: Option<Owner>,
    layout: Option<Arc<Layout>>,
    status: Option<u16>,
    cache_hit: bool,
    upstream_attempts: Option<usize>,
    duration_us: u64,
    progress: Progress,
}

#[derive(Default)]
struct Progress {
    entered: bool,
    truncated: bool,
    attempts: u32,
    events: Vec<Event>,
}

#[derive(Serialize)]
struct Event {
    kind: &'static str,
    position: Option<usize>,
    attempt: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    target_ref: Option<String>,
    started_us: u64,
    elapsed_us: u64,
    dispatched: bool,
    result: &'static str,
}

#[derive(Clone, Default)]
pub(crate) struct Trace(Option<Arc<Tracking>>);

struct Tracking {
    started: Instant,
    progress: Mutex<Progress>,
}

pub(crate) struct Scope {
    book: Arc<Book>,
    live: Arc<Tracking>,
    record: Option<Box<Record>>,
}

#[derive(Default)]
pub(super) struct Span {
    event: Option<(Arc<Tracking>, usize, Instant)>,
}

/// 业务作用：将单调时钟的耗时投影为无符号微秒，避免时间回拨污染同一请求的执行顺序。
///
/// 参数说明:
/// - `duration`：当前事件相对请求或执行入口的单调耗时。
///
/// 返回：以微秒为单位的有界耗时，超出表示范围时封顶。
fn micros(duration: Duration) -> u64 {
    u64::try_from(duration.as_micros()).unwrap_or(u64::MAX)
}

impl Plan {
    /// 业务作用：只复制当前链的声明身份供历史诊断使用，换代后不阻止旧执行池退出。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：同一计划共享只读步骤描述，不包含参数、报文或可复用的授权材料。
    fn layout(&self) -> Arc<Layout> {
        self.trace_layout.get_or_init(|| {
            let entries = self.steps.iter().map(|step| {
                let entry = &step.binding;
                json!({
                    "binding":entry.binding.id,
                    "phase":entry.binding.phase,
                    "entry":entry.binding.entry,
                    "installation":entry.binding.installation,
                    "artifact":entry.artifact
                })
            }).collect();
            let disabled = self.references.iter()
                .filter(|item| item["enabled"] == false)
                .map(|item| json!({"binding":item["binding"],"phase":item["phase"],"result":"disabled"}))
                .collect();
            Arc::new(Layout {
                digest: self.digest.clone(),
                entries,
                disabled,
            })
        }).clone()
    }
}

impl Catalog {
    /// 业务作用：在确定业务路由后建立单次请求的观察范围，入口前置拒绝和未绑定请求也能单独解释。
    ///
    /// 参数说明:
    /// - `snapshot`：请求已经固定的路由与项目目录。
    /// - `proxy`：实际匹配的代理。
    /// - `route`：选中的业务路由标识。
    /// - `plan`：该路由实际使用的执行计划，可能没有绑定。
    /// - `id`：宿主生成的内部请求号。
    /// - `started`：网关开始处理该请求的单调时刻。
    ///
    /// 返回：只在统一插件目录且归属明确时开启观察，常规无插件配置不分配轨迹。
    pub(crate) fn trace_request(
        &self,
        snapshot: &GatewaySnapshot,
        proxy: &str,
        route: &str,
        plan: Option<&Plan>,
        id: &str,
        started: Instant,
    ) -> Option<Scope> {
        if !self.unified || proxy.len() > 256 || route.len() > 256 {
            return None;
        }
        let owner = if snapshot.ownership.enabled() {
            // 开启归属管理时无证据不能回退成平台请求。
            Some(snapshot.ownership.route_owner(proxy, route)?.clone())
        } else {
            None
        };
        let live = Arc::new(Tracking {
            started,
            progress: Mutex::default(),
        });
        let observed_at_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()?
            .saturating_sub(started.elapsed())
            .as_millis()
            .try_into()
            .ok()?;
        Some(Scope {
            live,
            book: self.traces.get_or_init(Default::default).clone(),
            record: Some(Box::new(Record {
                id: id.to_owned(),
                generation: snapshot.version,
                started,
                observed_at_ms,
                proxy: proxy.to_owned(),
                route: route.to_owned(),
                owner,
                layout: plan.map(Plan::layout),
                status: None,
                cache_hit: false,
                upstream_attempts: None,
                duration_us: 0,
                progress: Progress::default(),
            })),
        })
    }

    /// 业务作用：按当时与当前的完整项目身份查阅本进程轨迹，不把已转移的同名路由当作原项目。
    ///
    /// 参数说明:
    /// - `snapshot`：本次查询完成身份校验的发布快照。
    /// - `owner`：工作区的已认证完整归属，空仅供平台读取。
    /// - `request`：可选的内部请求号。
    /// - `plan`：可选的精确计划摘要。
    ///
    /// 返回：最近的有限条可见记录及是否还有更早的匹配项，空集合不能证明请求未发生。
    pub(crate) fn traces(
        &self,
        snapshot: &GatewaySnapshot,
        owner: Option<&Owner>,
        request: Option<&str>,
        plan: Option<&str>,
    ) -> Value {
        let mut rows = Vec::new();
        if let Some(book) = self.traces.get() {
            for queue in &book.queues {
                // 只在短锁内借出有界记录，序列化不占用业务写入分片。
                let retained: Vec<_> = {
                    let mut queue = queue.lock();
                    queue.retain(|row| row.started.elapsed() <= LIFETIME);
                    queue.iter().cloned().collect()
                };
                for row in retained {
                    if row.started.elapsed() > LIFETIME
                        || request.is_some_and(|id| row.id != id)
                        || plan.is_some_and(|digest| {
                            row.layout
                                .as_ref()
                                .is_none_or(|layout| layout.digest != digest)
                        })
                    {
                        continue;
                    }
                    if let Some(scope) = owner {
                        if row.owner.as_ref() != Some(scope)
                            || snapshot.ownership.route_owner(&row.proxy, &row.route) != Some(scope)
                        {
                            continue;
                        }
                    }
                    rows.push(row);
                }
            }
        }
        rows.sort_unstable_by_key(|row| std::cmp::Reverse(row.started));
        let more = rows.len() > MAX_ROWS;
        let records: Vec<_> = rows.iter().take(MAX_ROWS).map(|row| row.view()).collect();
        json!({"records":records,"more":more,"retention_seconds":LIFETIME.as_secs(),"capacity":SHARDS*PER_SHARD})
    }
}

impl Record {
    /// 业务作用：按真实投递时间线解释调用和未到达的步骤，记录截断时绝不把未观察当成未执行。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：只含有限结果、计划描述和用时的单次请求投影，取消的请求没有最终响应码。
    fn view(&self) -> Value {
        let layout = self.layout.as_deref();
        let progress = &self.progress;
        let result = if self.status.is_none() {
            "cancelled"
        } else if layout.is_none() {
            "not_bound"
        } else if layout.is_some_and(|plan| plan.entries.is_empty()) {
            "disabled"
        } else if !progress.entered {
            "rejected_before_chain"
        } else if self.cache_hit {
            "cache_hit"
        } else {
            "completed"
        };
        // 受保护投递可能在发送之前被拒绝，不能把签名预留次数当作转发层的真实尝试。
        let source = if self.cache_hit {
            "http_cache"
        } else if self.upstream_attempts.is_some() {
            "upstream"
        } else if self.status.is_none() {
            "unknown"
        } else {
            "gateway"
        };
        let steps: Vec<_> = layout
            .into_iter()
            .flat_map(|plan| plan.entries.iter())
            .enumerate()
            .map(|(index, entry)| {
                let mut item = entry.clone();
                let mut events = progress
                    .events
                    .iter()
                    .filter(|event| event.position == Some(index));
                let result = if progress.truncated {
                    "unknown"
                } else if let Some(event) = events.next_back() {
                    event.result
                } else if self.status.is_none() {
                    "cancelled"
                } else if !progress.entered {
                    "rejected_before_chain"
                } else if self.cache_hit {
                    "cache_hit"
                } else {
                    "not_reached"
                };
                item["result"] = Value::from(result);
                item
            })
            .collect();
        json!({
            "request_id":self.id, "generation":self.generation.to_string(),
            "observed_at_ms":self.observed_at_ms,"duration_us":self.duration_us,
            "expires_at_ms": self.observed_at_ms.saturating_add(LIFETIME.as_millis() as u64),
            "proxy":self.proxy,"route":self.route,"owner":self.owner,
            "plan_sha256":layout.map(|plan|&plan.digest),
            "result":result,"status":self.status,"cache_hit":self.cache_hit,
            "steps":steps,"disabled":layout.map(|plan|&plan.disabled),
            "source":source,"attempts":self.upstream_attempts,"reservations":progress.attempts,
            "truncated":progress.truncated,"events":progress.events
        })
    }
}

impl Scope {
    /// 业务作用：在同一请求上下文中传递轻量观察句柄，执行器不能接触历史记录。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：只可向当前请求追加有限事件的句柄。
    pub(crate) fn trace(&self) -> Trace {
        Trace(Some(self.live.clone()))
    }

    /// 业务作用：按宿主交付的最终响应头状态结束请求，保留缓存命中与主动拒绝的区别。
    ///
    /// 参数说明:
    /// - `status`：当前请求的最终 HTTP 状态。
    /// - `cache_hit`：缓存实际返回过命中响应。
    /// - `upstream_attempts`：转发层所记录的实际尝试次数，无观察时留空。
    ///
    /// 返回：标记正常结束，后续释放时只归档一次。
    pub(crate) fn complete(
        &mut self,
        status: StatusCode,
        cache_hit: bool,
        upstream_attempts: Option<usize>,
    ) {
        if let Some(record) = &mut self.record {
            record.upstream_attempts = upstream_attempts;
            record.status = Some(status.as_u16());
            record.cache_hit = cache_hit;
        }
    }
}

impl Drop for Scope {
    /// 业务作用：让提前返回和异步取消也留下真实进度，诊断拥塞不能延迟业务响应。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：归档时只移动有界事件，写分片正忙时直接放弃本条，超期记录不再对外可见。
    fn drop(&mut self) {
        let Some(mut record) = self.record.take() else {
            return;
        };
        record.duration_us = micros(record.started.elapsed());
        record.progress = std::mem::take(&mut *self.live.progress.lock());
        for event in &mut record.progress.events {
            if event.result == "pending" {
                event.result = if record.status.is_none() {
                    "cancelled"
                } else {
                    "interrupted"
                };
                event.elapsed_us = record.duration_us.saturating_sub(event.started_us);
            }
        }
        let index = self.book.cursor.fetch_add(1, Ordering::Relaxed) % SHARDS;
        let Some(mut queue) = self.book.queues[index].try_lock() else {
            return;
        };
        if queue.len() == PER_SHARD {
            queue.pop_front();
        }
        queue.push_back(Arc::from(record));
    }
}

impl Trace {
    /// 业务作用：在取得执行许可前标记路由确已进入插件链，与宿主更早的拒绝分开。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：仅改变本条观察状态，不授予业务许可。
    pub(super) fn enter(&self) {
        if let Some(live) = &self.0 {
            live.progress.lock().entered = true;
        }
    }

    /// 业务作用：为执行步骤、主体额度和每次上游尝试创建独立的单调计时记录。
    ///
    /// 参数说明:
    /// - `kind`：宿主定义的固定事件类型。
    /// - `position`：有序插件链中的步骤，宿主操作没有此位置。
    /// - `attempt`：逐次签名与本次业务投递共用的序号。
    ///
    /// 返回：仅在启用观察且事件数未超限时记录，容量不足时标记截断，不取消业务。
    pub(super) fn span(
        &self,
        kind: &'static str,
        position: Option<usize>,
        attempt: Option<u32>,
    ) -> Span {
        let Some(live) = &self.0 else {
            return Span::default();
        };
        let mut progress = live.progress.lock();
        let index = progress.events.len();
        let attempt = if kind == "attempt" {
            progress.attempts = progress.attempts.saturating_add(1);
            Some(progress.attempts)
        } else {
            attempt
        };
        if index >= MAX_EVENTS {
            progress.truncated = true;
            return Span::default();
        }
        let started = Instant::now();
        progress.events.push(Event {
            kind,
            position,
            attempt,
            target_ref: None,
            started_us: micros(started.duration_since(live.started)),
            elapsed_us: 0,
            dispatched: false,
            result: "pending",
        });
        Span {
            event: Some((live.clone(), index, started)),
        }
    }
}

impl Span {
    /// 业务作用：关联逐次签名预留的批准目标，不收集 URI、服务地址或签名材料。
    ///
    /// 参数说明:
    /// - `target`：本次实际选址在签名模板中的公开别名。
    ///
    /// 返回：单次事件仍在观察时登记别名，未采集或请求已经结束时忽略。
    #[cfg(feature = "plugin-processor")]
    pub(super) fn selected(&self, target: &str) {
        if let Some((live, index, _)) = &self.event {
            if let Some(event) = live.progress.lock().events.get_mut(*index) {
                event.target_ref = Some(target.to_owned());
            }
        }
    }

    /// 业务作用：只在实际交给执行器或上游提交边界后记录投递，准备中断不会误报成功。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：事件仍属于本请求时更新状态，已归档则忽略迟到的观察。
    #[cfg(any(
        feature = "lua-scripts",
        all(unix, feature = "wasm-plugins"),
        feature = "plugin-processor"
    ))]
    pub(super) fn dispatched(&self) {
        if let Some((live, index, _)) = &self.event {
            if let Some(event) = live.progress.lock().events.get_mut(*index) {
                event.dispatched = true;
            }
        }
    }

    /// 业务作用：记录宿主可证的结果和耗时，执行器自定义文本不能成为结果标签。
    ///
    /// 参数说明:
    /// - `result`：受宿主约束的有限结果。
    ///
    /// 返回：仅更新本次记录，过晚到达的执行器结果不能修改已结束请求。
    pub(super) fn finish(&self, result: &'static str) {
        if let Some((live, index, started)) = &self.event {
            if let Some(event) = live.progress.lock().events.get_mut(*index) {
                event.elapsed_us = micros(started.elapsed());
                event.result = result;
            }
        }
    }

    /// 业务作用：为逐次签名标明所属的真实投递序号，不使用协议中的随机尝试标识。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：当前投递受观察时返回同一请求内的序号，未采集时为空。
    #[cfg(feature = "plugin-processor")]
    pub(super) fn attempt(&self) -> Option<u32> {
        let (live, index, _) = self.event.as_ref()?;
        let progress = live.progress.lock();
        progress.events.get(*index)?.attempt
    }
}
