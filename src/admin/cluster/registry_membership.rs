//! 具名注册中心提供管理成员观测。观测结果不参与配置发布和管理拨号授权。

use crate::config::model::{DiscoveryCfg, RegistryServiceRef};
use crate::config::GatewaySnapshot;
use crate::observability::metrics::Metrics;
use crate::upstream::discovery::NacosDiscoveryManager;
use crate::upstream::{managed_discovery::same_connections, DynamicUpstreamStore};
use arc_swap::ArcSwap;
use http::StatusCode;
use nasa::discovery::{runtime::Snapshot, Instance};
use serde::Serialize;
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use tokio::{
    sync::{Mutex, Semaphore},
    time::{timeout_at, Instant},
};

const MAX_MEMBERS: usize = 128;
const QUERY_TIMEOUT: Duration = Duration::from_secs(3);

pub(in crate::admin) struct Runtime {
    reader: OnceLock<Arc<NacosDiscoveryManager>>,
    observer: Mutex<Option<Observer>>,
    queries: Semaphore,
}

struct Observer {
    sources: Arc<[RegistryServiceRef]>,
    connections: DiscoveryCfg,
    reader: Arc<NacosDiscoveryManager>,
}

impl Default for Runtime {
    /// 业务作用：限定管理成员观测的并发预算，等待中的请求不能自行建立发现执行者。
    /// 参数说明: 无。
    /// 返回：空执行槽和四次并发观测额度，网关注入执行者，独立 Admin 按实际查询准备执行者。
    fn default() -> Self {
        Self {
            reader: OnceLock::new(),
            observer: Mutex::new(None),
            queries: Semaphore::new(4),
        }
    }
}

impl Runtime {
    /// 业务作用：将只读成员查询固定到同一进程已经准备的连接，管理请求不能另选地址。
    /// 参数说明：
    /// - `reader`：启动期建立且由进程统一关闭的发现管理器。
    ///
    /// 返回：首次注入成功，已有执行者时拒绝覆盖。
    pub(in crate::admin) fn attach(
        &self,
        reader: Arc<NacosDiscoveryManager>,
    ) -> anyhow::Result<()> {
        self.reader
            .set(reader)
            .map_err(|_| anyhow::anyhow!("registry membership reader already attached"))
    }

    /// 业务作用：共用已运行的观察通道，独立 Admin 按实际批准来源惰性建立只读连接。
    /// 参数说明：
    /// - `active`：当前读取绑定的管理来源及连接权威。
    /// - `current`：用于复验连接准备期间未撤掉来源的活动快照。
    /// - `metrics`：供只读执行者沿用的进程指标。
    /// - `deadline`：覆盖建立连接与读取的同一次查询期限。
    ///
    /// 返回：与本次批准范围一致的观察执行者，预算耗尽或连接失效时返回失败。
    async fn reader(
        &self,
        active: &Arc<GatewaySnapshot>,
        current: &ArcSwap<GatewaySnapshot>,
        metrics: &Arc<Metrics>,
        deadline: Instant,
    ) -> anyhow::Result<Arc<NacosDiscoveryManager>> {
        if let Some(reader) = self.reader.get() {
            return Ok(reader.clone());
        }
        timeout_at(deadline, async {
            let mut observer = self.observer.lock().await;
            // 并发读取等待锁时可能跨过发布，不能用已退休配置重开连接。
            anyhow::ensure!(
                Arc::ptr_eq(&current.load_full(), active),
                "registry membership configuration changed"
            );
            // 独立管理进程只持有获准连接的读取材料。配置中的注册目标和共享写权不会传给执行者。
            let mut connections = DiscoveryCfg::default();
            for source in active.admin_registry_membership.iter() {
                let mut connection = active.discovery.connections[&source.qualifier].clone();
                connection.connection.startup_required = false;
                connections
                    .connections
                    .insert(source.qualifier.clone(), connection);
            }
            if let Some(existing) = observer.as_ref().filter(|existing| {
                existing.sources == active.admin_registry_membership
                    && same_connections(&existing.connections, &connections)
            }) {
                return Ok(existing.reader.clone());
            }
            let reader =
                NacosDiscoveryManager::with_metrics(DynamicUpstreamStore::new(), metrics.clone());
            reader.prepare_managed(&connections).await?;
            // 准备完成后再次核对当前许可，阻止迟到的连接覆盖新代的观察者。
            anyhow::ensure!(
                Arc::ptr_eq(&current.load_full(), active),
                "registry membership configuration changed"
            );
            // 换代后只有等当前请求释放旧句柄才能回收连接，其结果仍须通过活动配置检查。
            *observer = Some(Observer {
                sources: active.admin_registry_membership.clone(),
                connections,
                reader: reader.clone(),
            });
            Ok(reader)
        })
        .await?
    }
}

#[derive(Serialize)]
struct SourceReport<'a> {
    alias: &'a str,
    qualifier: &'a str,
    service: &'a str,
    state: &'static str,
    observed: Option<usize>,
    unidentified: usize,
}

#[derive(Serialize)]
struct Member<'a> {
    node_id: &'a str,
    sources: BTreeSet<&'a str>,
}

#[derive(Default)]
struct Identities<'a> {
    nodes: BTreeMap<&'a str, (&'a str, BTreeSet<&'a str>)>,
    writers: BTreeMap<&'a str, &'a str>,
    conflicts: BTreeSet<&'a str>,
    truncated: bool,
}

impl<'a> Identities<'a> {
    /// 业务作用：以已登记节点和写者代联合去重，重复登记不能扩大管理成员数量。
    /// 参数说明：
    /// - `entry`：具名来源当前观察到的一条实例记录。
    /// - `source`：注册来源在当前管理观测中的别名。
    ///
    /// 返回：记录具备可识别身份时为真；同名异代或同代异名保留冲突状态。
    fn include(&mut self, entry: &'a Instance, source: &'a str) -> bool {
        let Some(node) = entry.metadata.get("gateway.node_id").map(String::as_str) else {
            return false;
        };
        let Some(writer) = entry
            .metadata
            .get("gateway.registration.writer")
            .map(String::as_str)
        else {
            return false;
        };
        if naway_plugin::identifier(node).is_err()
            || writer.len() != 32
            || !writer
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return false;
        }
        if !self.nodes.contains_key(node) && self.nodes.len() >= MAX_MEMBERS {
            self.truncated = true;
            return true;
        }
        // 两个方向都登记首次事实，后续无论哪一条中心先返回都能定位全部冲突身份。
        let earlier = self.writers.entry(writer).or_insert(node);
        if *earlier != node {
            self.conflicts.insert(earlier);
            self.conflicts.insert(node);
        }
        if let Some((earlier, sources)) = self.nodes.get_mut(node) {
            if *earlier != writer {
                // 同一个节点出现不同写者代，不能把当前观测解释成稳定的单一成员。
                self.conflicts.insert(node);
            } else {
                sources.insert(source);
            }
        } else {
            self.nodes.insert(node, (writer, BTreeSet::from([source])));
        }
        true
    }

    /// 业务作用：汇总已获证明的节点，冲突项保留在独立诊断中，避免错误合并。
    /// 参数说明: 无。
    /// 返回：每个无冲突身份及其所有可用来源，输出不包含写者令牌或拨号地址。
    fn members(&self) -> Vec<Member<'a>> {
        self.nodes
            .iter()
            .filter(|(node, _)| !self.conflicts.contains(*node))
            .map(|(node, (_, sources))| Member {
                node_id: node,
                sources: sources.clone(),
            })
            .collect()
    }
}

/// 业务作用：报告各个批准注册中心的当前成员观测，禁止用旧目录或未知结果填补缺失来源。
/// 参数说明：
/// - `state`：共享管理状态及同代配置权威。
///
/// 返回：配置代一致时返回去重后的观测结果及独立来源状态；拥塞和配置换代会显式拒绝本次读取。
pub(in crate::admin) async fn read(
    state: &crate::admin::AdminState,
) -> http::Response<crate::BoxBody> {
    let active = state.snap.load_full();
    let sources = &active.admin_registry_membership;
    let runtime = &state.registry_membership;
    if sources.is_empty() {
        // 配置已撤去整个独立观测范围，收回不再使用的专用连接。
        if let Ok(mut observer) = runtime.observer.try_lock() {
            if Arc::ptr_eq(&state.snap.load_full(), &active) {
                observer.take();
            }
        }
        return crate::admin::json(
            StatusCode::CONFLICT,
            json!({"ok":false, "error":"registry membership is not configured"}),
        );
    }
    let Ok(_permit) = runtime.queries.try_acquire() else {
        return crate::admin::json(
            StatusCode::SERVICE_UNAVAILABLE,
            json!({"ok":false, "error":"registry membership observer busy"}),
        );
    };
    let deadline = Instant::now() + QUERY_TIMEOUT;
    let reader = match runtime
        .reader(&active, &state.snap, &state.metrics, deadline)
        .await
    {
        Ok(reader) => reader,
        Err(_) => {
            return crate::admin::json(
                StatusCode::SERVICE_UNAVAILABLE,
                json!({"ok":false, "error":"registry membership observer unavailable"}),
            );
        }
    };
    let observations = futures::future::join_all(
        sources
            .iter()
            .map(|source| reader.registry_membership(source, deadline)),
    )
    .await;
    // 读取等待期间可能撤销部分来源。配置换代后整组丢弃，不能继续公开旧授权获取的记录。
    if !Arc::ptr_eq(&state.snap.load_full(), &active) {
        return crate::admin::json(
            StatusCode::CONFLICT,
            json!({"ok":false, "error":"registry membership configuration changed"}),
        );
    }
    let now = Instant::now();
    let mut identities = Identities::default();
    let reports = sources
        .iter()
        .zip(&observations)
        .map(|(source, evidence)| {
            summarize_source(source, evidence.as_ref().ok(), now, &mut identities)
        })
        .collect::<Vec<_>>();
    let complete = !identities.truncated
        && identities.conflicts.is_empty()
        && reports.iter().all(|report| report.state == "confirmed");
    let response = json!({
        "generation": active.version,
        "complete": complete,
        "truncated": identities.truncated,
        "sources": reports,
        "members": identities.members(),
        "conflicting_node_ids": identities.conflicts,
    });
    super::response(StatusCode::OK, bytes::Bytes::from(response.to_string()), 0)
}

/// 业务作用：以同一观测时刻筛选可披露的后端事实，离线来源和可证明的空集合使用不同状态。
/// 参数说明：
/// - `source`：当前实际请求的确定来源。
/// - `evidence`：同一来源返回的严格发现快照，查询失败时为空。
/// - `now`：整次管理查询完成后统一的复验时间。
/// - `identities`：仅聚合当前查询已确认的节点身份。
///
/// 返回：脱敏的来源状态与数量，缺失、过期或无身份记录时标明证据不完整。
fn summarize_source<'a>(
    source: &'a RegistryServiceRef,
    evidence: Option<&'a Snapshot>,
    now: Instant,
    identities: &mut Identities<'a>,
) -> SourceReport<'a> {
    let mut report = SourceReport {
        alias: source.resolved_alias(),
        qualifier: &source.qualifier,
        service: &source.service,
        state: "unavailable",
        observed: None,
        unidentified: 0,
    };
    let Some(evidence) = evidence.filter(|snapshot| {
        snapshot.connection == source.qualifier
            && snapshot.service == source.service
            && snapshot.valid_until.is_some_and(|end| end > now)
    }) else {
        return report;
    };
    let entries = evidence.instances();
    report.observed = Some(entries.len());
    if entries.len() > MAX_MEMBERS {
        report.state = "capacity";
        return report;
    }
    for entry in entries
        .iter()
        .filter(|entry| nasa::discovery::is_traffic_instance(entry))
    {
        if !identities.include(entry, report.alias) {
            report.unidentified += 1;
        }
    }
    report.state = if report.unidentified == 0 {
        "confirmed"
    } else {
        "incomplete"
    };
    report
}
