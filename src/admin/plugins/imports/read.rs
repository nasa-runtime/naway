//! 当前登记与已验签未登记版本合并展示。读请求不装载业务库，也不触发库写入或任务重试。

use super::{files::Files, ledger::Index, root, AdminState, BoxBody, GatewaySnapshot};
use crate::{
    admin::{approval_now_ms, config_etag, json, plain},
    extensions::platform::distribution::{describe, hex},
};
use anyhow::Result;
use hyper::{Response, StatusCode};
use serde_json::{json, Value};
use std::{collections::BTreeMap, sync::Arc};
use tokio::sync::Semaphore;

static READS: Semaphore = Semaphore::const_new(4);

enum Query {
    Receipt(String),
    Artifact(String),
    List {
        namespace: Option<String>,
        limit: usize,
        after: Option<String>,
    },
}

impl Query {
    /// 业务作用：在访问磁盘前拒绝未知查询条件、重复参数、非规范摘要和无界分页。
    ///
    /// 参数说明:
    /// - `path`：制品或导入回执的管理路径。
    /// - `query`：命名空间和本页范围参数。
    ///
    /// 返回：只持有业务标识的只读操作，不接受客户端路径。
    fn parse(path: &str, query: Option<&str>) -> Option<Self> {
        if path != "/api/plugins/artifacts" {
            if query.is_some() {
                return None;
            }
            if let Some(id) = path.strip_prefix("/api/plugins/imports/") {
                hex(id).ok()?;
                return Some(Self::Receipt(id.to_owned()));
            }
            let digest = path.strip_prefix("/api/plugins/artifacts/")?;
            hex(digest).ok()?;
            return Some(Self::Artifact(digest.to_owned()));
        }
        let mut namespace = None;
        let mut after = None;
        let mut size = None;
        for (name, value) in form_urlencoded::parse(query.unwrap_or_default().as_bytes()) {
            match name.as_ref() {
                "namespace" if namespace.is_none() => {
                    naway_plugin::identifier(&value).ok()?;
                    namespace = Some(value.into_owned());
                }
                "limit" if size.is_none() => {
                    size = Some(
                        value
                            .parse::<usize>()
                            .ok()
                            .filter(|count| (1..=256).contains(count))?,
                    );
                }
                "after" if after.is_none() => {
                    hex(&value).ok()?;
                    after = Some(value.into_owned());
                }
                _ => return None,
            }
        }
        Some(Self::List {
            namespace,
            after,
            limit: size.unwrap_or(256),
        })
    }
}

/// 业务作用：合并本代有效清单与签名包库，登记状态始终来自当前活动配置。
///
/// 参数说明:
/// - `active`：读取时固定的本机快照。
/// - `index`：最近一次完整入库索引。
///
/// 返回：每个摘要仅一条记录，已撤销发布来源的待登记包不可见。
fn versions(active: &GatewaySnapshot, index: &Index) -> BTreeMap<String, Value> {
    let mut rows = BTreeMap::new();
    for item in active.plugins.artifacts() {
        let Some(digest) = item["artifact"].as_str() else {
            continue;
        };
        let mut version = item.clone();
        version["registered"] = Value::Bool(true);
        rows.insert(digest.to_owned(), version);
    }
    for (digest, entry) in &index.objects {
        let Some(trust) = active.plugins.importer(&entry.namespace) else {
            continue;
        };
        let Some((name, _)) = entry.plugin.rsplit_once('@') else {
            continue;
        };
        if !trust.permits(name, digest) {
            continue;
        }
        let version=rows.entry(digest.clone()).or_insert_with(||json!({
            "namespace":entry.namespace,"plugin":entry.plugin,"artifact":digest,"registered":false
        }));
        version["stored"] = json!({
            "size":entry.size,"imported_at_ms":entry.imported_at_ms,"repository":entry.repository,
        });
    }
    rows
}

/// 业务作用：查询一项导入结果、一个签名版本或按摘要排序的一页可见制品。
///
/// 参数说明:
/// - `active`：本次固定的部署权威与版本目录。
/// - `request`：已约束的查询意图。
/// - `boot`：本进程的启动身份。
///
/// 返回：只读投影。读取详情时重验落库版本，缺失或越权项不返回未确认的清单。
fn inspect(active: &GatewaySnapshot, request: Query, boot: &str) -> Result<Option<Value>> {
    let sources = active.plugins.import_sources(approval_now_ms());
    let files = if sources.is_empty() {
        None
    } else {
        Files::open(root(active), false)?
    };
    let index = files
        .as_ref()
        .map(Index::load)
        .transpose()?
        .unwrap_or_default();
    let mut report = json!({
        "generation":active.version,"scope":"local","unified":active.plugins.unified(),
        "etag":active.config_fingerprint.map(config_etag),
    });
    match request {
        Query::Receipt(id) => {
            let Some(job) = index.jobs.get(&id) else {
                return Ok(None);
            };
            if active.plugins.importer(&job.namespace).is_none() {
                return Ok(None);
            }
            let Some(files) = files else {
                return Ok(None);
            };
            if job.unfinished() && !files.busy()? {
                // 写任务可能在读取旧索引和探测文件锁之间刚完成，须先重读最新终态再判断是否中断。
                let latest = Index::load(&files)?;
                let Some(current) = latest.jobs.get(&id) else {
                    return Ok(None);
                };
                report["job"] = current.describe(&id, boot, false);
            } else {
                report["job"] = job.describe(&id, boot, true);
            }
        }
        Query::Artifact(digest) => {
            let Some(mut item) = versions(active, &index).remove(&digest) else {
                return Ok(None);
            };
            if let (Some(files), Some(record)) = (&files, index.objects.get(&digest)) {
                if let Some(trust) = active.plugins.importer(&record.namespace) {
                    // 索引只证明曾经通过，不替代对当前信任和持久原文的重新验证。
                    let package = record.verify(files, trust, &digest)?;
                    let mut verified = describe(&package);
                    verified["registered"] = item["registered"].take();
                    verified["stored"] = item["stored"].take();
                    item = verified;
                }
            }
            report["artifact"] = item;
        }
        Query::List {
            namespace,
            limit,
            after,
        } => {
            let mut rows = versions(active, &index)
                .into_iter()
                .filter(|(key, item)| {
                    namespace
                        .as_ref()
                        .is_none_or(|scope| item["namespace"] == *scope)
                        && after.as_ref().is_none_or(|cursor| key > cursor)
                })
                .map(|(_, value)| value);
            let page: Vec<_> = rows.by_ref().take(limit).collect();
            if rows.next().is_some() {
                report["next_after"] = page
                    .last()
                    .map(|item| item["artifact"].clone())
                    .unwrap_or(Value::Null);
            }
            report["artifacts"] = Value::Array(page);
            report["sources"] = Value::Array(sources);
        }
    }
    Ok(Some(report))
}

/// 业务作用：限制并发证据查询，在异步文件读取期间换代时拒绝交付原权限投影。
///
/// 参数说明:
/// - `state`：管理节点服务状态。
/// - `path`：已验证资源职责的路径。
/// - `params`：用户指定的分页条件。
///
/// 返回：只有仍处于同一配置代的请求才能获得核实后的回执或制品投影。
pub(in crate::admin::plugins) async fn query(
    state: &AdminState,
    path: &str,
    params: Option<&str>,
) -> Response<BoxBody> {
    let Some(request) = Query::parse(path, params) else {
        return plain(StatusCode::BAD_REQUEST, "invalid artifact query\n");
    };
    let Ok(permit) = READS.try_acquire() else {
        return plain(
            StatusCode::SERVICE_UNAVAILABLE,
            "artifact read capacity unavailable\n",
        );
    };
    let active = state.snap.load_full();
    let snapshot = active.clone();
    let boot = state.monitor.boot_id().to_owned();
    let result = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        inspect(&snapshot, request, &boot)
    })
    .await;
    if !Arc::ptr_eq(&active, &state.snap.load_full()) {
        return plain(StatusCode::CONFLICT, "artifact generation changed\n");
    }
    match result {
        Ok(Ok(Some(value))) => json(StatusCode::OK, value),
        Ok(Ok(None)) => plain(StatusCode::NOT_FOUND, "artifact or import unavailable\n"),
        _ => plain(
            StatusCode::SERVICE_UNAVAILABLE,
            "artifact evidence unavailable\n",
        ),
    }
}
