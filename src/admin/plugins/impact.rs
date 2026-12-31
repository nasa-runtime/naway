//! 影响范围区分当前引用、在途租约和可回滚归档。任何一页都不能作为制品删除许可。

use super::{json, plain, AdminAction, AdminIdentity, AdminResource, AdminState, BoxBody};
use crate::extensions::platform::distribution::hex;
use hyper::{Response, StatusCode};
use naway_plugin::{digest, identifier};
use serde_json::Value;
use std::collections::BTreeSet;

enum Subject<'a> {
    Artifact(&'a str),
    Grant(&'a str),
    Installation(&'a str),
}

struct Query<'a> {
    subject: Subject<'a>,
    workspace: Option<String>,
    cursor: Option<String>,
    limit: usize,
}

/// 业务作用：统一遍历当前目录和历史投影的数组，避免历史响应带出完整授权与运行配置。
///
/// 参数说明:
/// - `item`：同一代的投影或目录。
/// - `field`：固定的内部集合名。
///
/// 返回：存在时借用集合，不含该类记录时返回空切片。
pub(super) fn rows<'a>(item: &'a Value, field: &str) -> &'a [Value] {
    item[field]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default()
}

impl<'a> Query<'a> {
    /// 业务作用：对局部 ID 强制指定归属，避免从另一个工作区收集同名对象。
    ///
    /// 参数说明:
    /// - `path`：制品、授权或安装详情路径。
    /// - `query`：工作区和历史读取范围。
    ///
    /// 返回：规范化选择器。拒绝未知、重复、越界或含多段路径的标识。
    fn parse(path: &'a str, query: Option<&str>) -> Option<Self> {
        let subject = if let Some(id) = path.strip_prefix("/api/plugins/artifacts/") {
            let id = id.strip_suffix("/impact")?;
            hex(id).ok()?;
            Subject::Artifact(id)
        } else if let Some(id) = path.strip_prefix("/api/plugins/grants/") {
            let id = id.strip_suffix("/impact")?;
            identifier(id).ok()?;
            Subject::Grant(id)
        } else {
            let id = path.strip_prefix("/api/plugins/installations/")?;
            identifier(id).ok()?;
            Subject::Installation(id)
        };
        let mut workspace = None;
        let mut cursor = None;
        let mut limit = None;
        for (key, value) in form_urlencoded::parse(query.unwrap_or_default().as_bytes()) {
            match key.as_ref() {
                "workspace" if workspace.is_none() => {
                    identifier(&value).ok()?;
                    workspace = Some(value.into_owned());
                }
                "cursor" if cursor.is_none() && value.len() <= 100 => {
                    cursor = Some(value.into_owned());
                }
                "limit" if limit.is_none() => {
                    limit = Some(
                        value
                            .parse::<usize>()
                            .ok()
                            .filter(|n| (1..=16).contains(n))?,
                    );
                }
                _ => return None,
            }
        }
        if workspace.is_none() && !matches!(subject, Subject::Artifact(_)) {
            return None;
        }
        Some(Self {
            subject,
            workspace,
            cursor,
            limit: limit.unwrap_or(8),
        })
    }

    /// 业务作用：只沿目标对象的精确归属关系查找，停用引用、未绑定定义和未授予实例分别保留。
    ///
    /// 参数说明:
    /// - `index`：本机目录或同一代归档索引。
    ///
    /// 返回：最小引用集合。目标不存在时返回空，绝不依赖当前同名对象推断旧代。
    fn references(&self, index: &Value) -> Option<Value> {
        let owned = |row: &&Value| {
            self.workspace
                .as_ref()
                .is_none_or(|name| row["workspace"] == *name)
        };
        let installations: Vec<_> = rows(index, "installations")
            .iter()
            .filter(owned)
            .filter(|row| match self.subject {
                Subject::Artifact(id) => row["artifact"] == id,
                Subject::Grant(id) => rows(row, "grants").iter().any(|value| value == id),
                Subject::Installation(id) => row["id"] == id,
            })
            .collect();
        let grants: Vec<_> = rows(index, "grants").iter().filter(owned).filter(|row| {
            match self.subject {
                Subject::Artifact(id) => row["artifact"] == id,
                Subject::Grant(id) => row["id"] == id,
                Subject::Installation(_) => installations.iter().any(|item| rows(item, "grants").contains(&row["id"])),
            }
        }).map(|row| json!({"workspace":row["workspace"],"id":row["id"],"artifact":row["artifact"]})).collect();
        let registered = matches!(self.subject, Subject::Artifact(id) if rows(index,"artifacts").iter()
            .any(|item| item == id || item["artifact"] == id));
        if !registered && installations.is_empty() && grants.is_empty() {
            return None;
        }
        let installed: BTreeSet<_> = installations
            .iter()
            .map(|row| (row["workspace"].as_str(), row["id"].as_str()))
            .collect();
        let mut ids = BTreeSet::new();
        let bindings: Vec<_> = rows(index, "bindings").iter().filter(owned).filter(|row| {
            installed.contains(&(row["workspace"].as_str(), row["installation"].as_str()))
                && !matches!(self.subject, Subject::Grant(id) if row["grant"] != id)
        }).map(|row| {
            ids.insert((row["workspace"].as_str(), row["id"].as_str()));
            json!({"workspace":row["workspace"],"id":row["id"],"grant":row["grant"],"installation":row["installation"]})
        }).collect();
        let routes: Vec<_> = rows(index, "routes")
            .iter()
            .filter(owned)
            .filter_map(|route| {
                let references: Vec<_> = rows(route, "references")
                    .iter()
                    .filter(|row| {
                        ids.contains(&(route["workspace"].as_str(), row["binding"].as_str()))
                    })
                    .collect();
                (!references.is_empty()).then(|| json!({
                "workspace":route["workspace"],"proxy":route["proxy"],"route":route["route"],
                "references":references,
            }))
            })
            .collect();
        let installations: Vec<_> = installations
            .into_iter()
            .map(|item| {
                json!({
                    "workspace":item["workspace"],"id":item["id"],"artifact":item["artifact"]
                })
            })
            .collect();
        Some(json!({
            "installations":installations,"grants":grants,"bindings":bindings,"routes":routes
        }))
    }

    /// 业务作用：依据旧槽自身的制品锁和授权身份判断在途影响，允许当前定义已经移除。
    ///
    /// 参数说明:
    /// - `row`：仍由请求持有的旧代执行槽。
    ///
    /// 返回：归属和业务标识均匹配时为真。
    fn draining(&self, row: &Value) -> bool {
        self.workspace
            .as_ref()
            .is_none_or(|name| row["workspace"] == *name)
            && match self.subject {
                Subject::Artifact(id) => row["artifact"] == id,
                Subject::Grant(id) => row["grant"] == id,
                Subject::Installation(id) => row["installation"] == id,
            }
    }
}

/// 业务作用：读取已授权的影响范围，分页标识随身份、查询、启动代和活动配置代一起失效。
///
/// 参数说明:
/// - `state`：活动网关、启动身份和归档目录。
/// - `identity`：本次请求重新认证并复核权限的主体。
/// - `path`：固定管理路径和目标业务标识。
/// - `query`：精确归属以及历史分页参数。
///
/// 返回：低敏关系与本页未知代，身份或基线发生变化时拒绝续读。
pub(super) fn inspect(
    state: &AdminState,
    identity: &AdminIdentity,
    path: &str,
    query: Option<&str>,
) -> Response<BoxBody> {
    let Some(selection) = Query::parse(path, query) else {
        return plain(StatusCode::BAD_REQUEST, "invalid plugin impact query\n");
    };
    let active = state.snap.load_full();
    let boot = state.monitor.boot_id();
    let observed = super::super::approval_now_ms();
    let can_read_grants = identity.allows(AdminResource::PluginGrants, AdminAction::Read);
    let can_read_artifacts = identity.allows(AdminResource::PluginArtifacts, AdminAction::Read);
    let cursor = |version: u64| {
        let context = json!([
            boot,
            active.version,
            identity.principal_id.as_ref(),
            can_read_grants,
            can_read_artifacts,
            path,
            selection.workspace,
            version
        ]);
        format!("{version}.{}", digest(context.to_string().as_bytes()))
    };
    let before = match &selection.cursor {
        None => active.version,
        Some(key) => {
            let Some(version) = key
                .split_once('.')
                .and_then(|(value, _)| value.parse::<u64>().ok())
                .filter(|version| *version < active.version && &cursor(*version) == key)
            else {
                return plain(StatusCode::CONFLICT, "plugin impact cursor changed\n");
            };
            version
        }
    };
    let report = active.plugins.describe(active.version, &active.scoped_log);
    let current = selection.references(&report);
    let mut response = json!({
        "scope":"local","boot_id":boot,"generation":active.version,"observed_at_ms":observed,
        "expires_at_ms":observed + 5000,"fleet_coverage":"not_observed","current":current,
        "draining":rows(&report, "draining").iter().filter(|row| selection.draining(row)).collect::<Vec<_>>(),
    });
    if let Subject::Installation(id) = selection.subject {
        let Some(installation) = rows(&report, "installations").iter().find(|row| {
            row["workspace"] == selection.workspace.as_deref().unwrap_or_default()
                && row["id"] == id
        }) else {
            return plain(StatusCode::NOT_FOUND, "installation not found\n");
        };
        response["installation"] = super::inventory::installation(state, &report, installation);
        // 实例引用对插件读者开放，详细资源上限和字段清单仍要求独立授权读取权限。
        if can_read_grants {
            response["permissions"] = json!(rows(&report, "grants")
                .iter()
                .filter(|row| {
                    row["workspace"] == installation["workspace"]
                        && rows(installation, "grants").contains(&row["id"])
                })
                .collect::<Vec<_>>());
        }
    }
    let page = state
        .config_history
        .plugin_archives(before, selection.limit + 1);
    let mut unknown = Vec::new();
    let mut retained = Vec::new();
    let mut last = before;
    let mut budget = 2 * 1024 * 1024;
    for record in page.iter().take(selection.limit) {
        if let Some(bytes) = &record.references {
            if bytes.len() > budget {
                break;
            }
            budget -= bytes.len();
        }
        last = record.version;
        let Some(index) = record
            .references
            .as_ref()
            .and_then(|bytes| serde_json::from_slice::<Value>(bytes).ok())
        else {
            // 缺失证据不能推导出零引用，必须单列已知归档中的未知项。
            unknown.push(record.version);
            continue;
        };
        if let Some(links) = selection.references(&index) {
            retained.push(json!({"generation":record.version,"references":links}));
        }
    }
    response["history"] = json!(retained);
    response["unknown_history"] = json!(unknown);
    response["next_cursor"] = json!(page
        .last()
        .filter(|row| row.version < last)
        .map(|_| cursor(last)));
    // 归档登记和运行快照在发布时共同切换，跨代观察必须从第一页重新取证。
    if state.snap.load().version != active.version {
        return plain(StatusCode::CONFLICT, "plugin generation changed\n");
    }
    json(StatusCode::OK, response)
}
