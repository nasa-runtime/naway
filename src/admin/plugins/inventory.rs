//! 区分本机配置登记、实际接流与旧代占用。无法识别的目标不能继承本机版本。

use super::{
    impact::rows, json, plain, AdminAction, AdminIdentity, AdminResource, AdminState, BoxBody,
    GatewaySnapshot,
};
use hyper::{Response, StatusCode};
use serde_json::Value;
use std::collections::BTreeMap;

#[cfg(feature = "admin-grpc")]
pub(super) mod remote;

#[cfg_attr(feature = "admin-grpc", derive(serde::Serialize))]
#[derive(Default)]
struct Filter {
    workspace: Option<String>,
    proxy: Option<String>,
    route: Option<String>,
    phase: Option<String>,
    method: Option<String>,
    installation: Option<String>,
    node: Option<String>,
    version: Option<String>,
    state: Option<String>,
}

type Key<'a> = (&'a str, &'a str);

struct Links<'a> {
    by_installation: BTreeMap<Key<'a>, Vec<&'a Value>>,
    by_binding: BTreeMap<Key<'a>, Vec<Value>>,
    by_grant: BTreeMap<Key<'a>, &'a Value>,
    artifacts: BTreeMap<Key<'a>, &'a Value>,
}

/// 业务作用：以已校验目录的归属和业务标识组合索引，禁止只按显示名跨工作区关联。
///
/// 参数说明:
/// - `item`：当前配置代中的对象记录。
/// - `field`：按对象种类指定的标识字段。
///
/// 返回：借用同一代的工作区和对象名。
fn key<'a>(item: &'a Value, field: &str) -> Key<'a> {
    (
        item["workspace"].as_str().unwrap_or_default(),
        item[field].as_str().unwrap_or_default(),
    )
}

impl Filter {
    /// 业务作用：按列表种类校验实际支持的过滤条件，路由定位必须同时给出代理和路由。
    ///
    /// 参数说明:
    /// - `query`：原始查询串。
    /// - `bindings`：是否为绑定定义列表。
    /// - `node`：从节点详情路径取得的唯一启动身份。
    ///
    /// 返回：完全受支持的筛选集，未知条件及路径与参数重复选择均拒绝。
    fn parse(query: Option<&str>, bindings: bool, node: Option<&str>) -> Option<Self> {
        let mut result = Self {
            node: node.map(str::to_owned),
            ..Self::default()
        };
        for (name, value) in form_urlencoded::parse(query.unwrap_or_default().as_bytes()) {
            let field = match name.as_ref() {
                "workspace" => &mut result.workspace,
                "proxy" => &mut result.proxy,
                "route" => &mut result.route,
                "phase" if bindings => &mut result.phase,
                "method" if bindings && result.method.is_none() => {
                    if value.len() > 32 || value != value.to_ascii_uppercase() {
                        return None;
                    }
                    http::Method::from_bytes(value.as_bytes()).ok()?;
                    result.method = Some(value.into_owned());
                    continue;
                }
                "installation" if bindings => &mut result.installation,
                "node" if !bindings => &mut result.node,
                "state"
                    if !bindings
                        && matches!(
                            value.as_ref(),
                            "enabled" | "mixed" | "revoked" | "disabled" | "unbound" | "draining"
                        ) =>
                {
                    &mut result.state
                }
                "version" if !bindings => {
                    semver::Version::parse(&value).ok()?;
                    if value.len() > 128 || result.version.replace(value.into_owned()).is_some() {
                        return None;
                    }
                    continue;
                }
                _ => return None,
            };
            naway_plugin::identifier(&value).ok()?;
            if field.replace(value.into_owned()).is_some() {
                return None;
            }
        }
        if result.proxy.is_some() != result.route.is_some()
            || (result.method.is_some() && result.route.is_none())
            || (node.is_some() && result.workspace.is_none())
        {
            return None;
        }
        Some(result)
    }

    /// 业务作用：根据已解析的业务归属和实际挂载关系筛选实例或排空中版本。
    ///
    /// 参数说明:
    /// - `item`：已补充状态与路由引用的同代实例或旧代槽。
    /// - `draining`：是否正在按旧代在途租约筛选。
    ///
    /// 返回：所有有效条件同时满足才保留对象，避免按新代的路由定位旧版本。
    fn includes(&self, item: &Value, draining: bool) -> bool {
        self.workspace
            .as_ref()
            .is_none_or(|id| item["workspace"] == *id)
            && self.state.as_ref().is_none_or(|state| {
                if draining {
                    state == "draining"
                } else {
                    item["state"] == *state
                }
            })
            && self.version.as_ref().is_none_or(|version| {
                item["plugin"]
                    .as_str()
                    .and_then(|name| name.rsplit_once('@'))
                    .is_some_and(|(_, value)| value == version)
            })
            && self.proxy.as_ref().is_none_or(|proxy| {
                rows(item, "routes").iter().any(|link| {
                    link["proxy"] == *proxy && link["route"].as_str() == self.route.as_deref()
                })
            })
    }
}

impl<'a> Links<'a> {
    /// 业务作用：一次建立可复用的绑定反向索引，未启用引用与缺少执行槽的声明不会成为接流证据。
    ///
    /// 参数说明:
    /// - `report`：活动插件目录的单次观察。
    ///
    /// 返回：按工作区和 ID 索引的许可、安装与完整路由关系。
    fn new(report: &'a Value) -> Self {
        let mut result = Self {
            by_installation: BTreeMap::new(),
            by_binding: BTreeMap::new(),
            by_grant: rows(report, "grants")
                .iter()
                .map(|item| (key(item, "id"), item))
                .collect(),
            artifacts: rows(report, "installations")
                .iter()
                .map(|item| (key(item, "id"), &item["artifact"]))
                .collect(),
        };
        for binding in rows(report, "bindings") {
            result
                .by_installation
                .entry(key(binding, "installation"))
                .or_default()
                .push(binding);
        }
        for route in rows(report, "routes") {
            for reference in rows(route, "references") {
                let id = reference["binding"].as_str().unwrap_or_default();
                let step = rows(route, "steps")
                    .iter()
                    .find(|step| step["binding"] == id);
                let prepared = step
                    .is_some_and(|step| step["revoked"] == false && !step["executor"].is_null());
                let owner = route["workspace"].as_str().unwrap_or_default();
                result.by_binding.entry((owner,id)).or_default().push(json!({
                    "proxy":route["proxy"],"route":route["route"],"binding":id,"enabled":reference["enabled"],
                    "prepared":prepared,"plan_digest":route["plan_digest"]
                }));
            }
        }
        result
    }

    /// 业务作用：区分未挂载、停用、局部阻断与可用的安装，不能以已安装代替节点已开放接流。
    ///
    /// 参数说明:
    /// - `item`：安装锁与授权引用。
    /// - `ready`：本机部署角色确实运行数据面并已就绪。
    ///
    /// 返回：带路由证据和启用状态的安装记录，不保证下一次调用一定取得并发额度。
    fn describe(&self, item: &Value, ready: bool) -> Value {
        let mut installation = item.clone();
        let links: Vec<_> = self
            .by_installation
            .get(&key(item, "id"))
            .into_iter()
            .flatten()
            .flat_map(|binding| {
                self.by_binding
                    .get(&key(binding, "id"))
                    .into_iter()
                    .flatten()
            })
            .collect();
        let enabled = links.iter().filter(|row| row["enabled"] == true).count();
        let prepared = links.iter().filter(|row| row["prepared"] == true).count();
        installation["state"] = json!(if links.is_empty() {
            "unbound"
        } else if enabled == 0 {
            "disabled"
        } else if prepared == 0 {
            "revoked"
        } else if prepared < enabled {
            "mixed"
        } else {
            "enabled"
        });
        installation["accepting"] = json!(ready && prepared > 0);
        installation["routes"] = json!(links);
        installation
    }

    /// 业务作用：为路由编辑器筛选可引用的定义；许可范围只决定能否提出复用，完整候选仍需预检。
    ///
    /// 参数说明:
    /// - `item`：已校验绑定声明。
    /// - `filter`：调用方显式指定的对象与路由。
    ///
    /// 返回：匹配的定义及引用和权限分类，不因缺少路由引用而隐藏定义。
    fn binding(&self, item: &Value, filter: &Filter) -> Option<Value> {
        if filter
            .workspace
            .as_ref()
            .is_some_and(|owner| item["workspace"] != *owner)
            || filter
                .installation
                .as_ref()
                .is_some_and(|id| item["installation"] != *id)
            || filter
                .phase
                .as_ref()
                .is_some_and(|phase| item["phase"] != *phase)
        {
            return None;
        }
        let mut row = item.clone();
        let links = self
            .by_binding
            .get(&key(item, "id"))
            .map(Vec::as_slice)
            .unwrap_or_default();
        row["routes"] = json!(links);
        row["artifact"] = (*self.artifacts.get(&key(item, "installation"))?).clone();
        if let (Some(proxy), Some(route)) = (&filter.proxy, &filter.route) {
            let grant = self.by_grant.get(&key(item, "grant"))?;
            // 不允许把停用状态解释成撤权，也不能把其它代理的同名路由纳入许可。
            row["eligibility"] = json!(if grant["revoked"] != false
                || grant["scope"]["proxy"] != *proxy
                || !rows(&grant["scope"], "routes").iter().any(|id| id == route)
                || filter
                    .method
                    .as_ref()
                    .is_some_and(|method| !rows(&grant["scope"], "methods")
                        .iter()
                        .any(|name| name == method))
            {
                "outside_grant"
            } else if filter
                .method
                .as_ref()
                .is_some_and(|method| !rows(item, "methods").iter().any(|name| name == method))
            {
                // 已有绑定主动收窄了方法集，复用不能改变其它路由已批准的调用范围。
                "new_binding_required"
            } else if let Some(link) = links
                .iter()
                .find(|link| link["proxy"] == *proxy && link["route"] == *route)
            {
                if link["enabled"] == true {
                    "enabled"
                } else {
                    "disabled"
                }
            } else {
                "reusable_pending_preflight"
            });
        }
        Some(row)
    }
}

/// 业务作用：按节点角色与就绪信号确定是否可以将已启用安装报告为接流。
///
/// 参数说明:
/// - `state`：本机固定部署角色与数据面就绪门。
///
/// 返回：本进程实际运行数据面且已就绪时为真。
fn ready(state: &AdminState) -> bool {
    state.mode.runs_data() && crate::admin::readiness(state, &state.snap.load()).is_ok()
}

/// 业务作用：在实例详情与节点清单中统一安装状态口径。
///
/// 参数说明:
/// - `state`：当前节点的角色与就绪状态。
/// - `report`：固定代的插件观察。
/// - `item`：已匹配精确归属的安装。
///
/// 返回：单个安装的引用和接流资格。
pub(super) fn installation(state: &AdminState, report: &Value, item: &Value) -> Value {
    Links::new(report).describe(item, ready(state))
}

/// 业务作用：确定路由实际工作区，不能通过指定另一归属查询同名路由的许可。
///
/// 参数说明:
/// - `active`：当前生效的路由表和归属目录。
/// - `proxy`：代理名称。
/// - `route`：固定路由名称。
///
/// 返回：存在且归属确定时返回唯一工作区，其他情况不推断。
fn owner<'a>(active: &'a GatewaySnapshot, proxy: &str, route: &str) -> Option<&'a str> {
    active
        .proxies
        .iter()
        .find(|item| item.id == proxy)?
        .router
        .route_by_id(route)?;
    if active.ownership.enabled() {
        Some(&active.ownership.route_owner(proxy, route)?.workspace)
    } else {
        Some(crate::control::ownership::PLATFORM)
    }
}

/// 业务作用：查询本机安装或绑定定义，不能拿当前节点的运行记录填补失联或重启节点的证据。
///
/// 参数说明:
/// - `state`：本机已发布代和启动身份。
/// - `identity`：已认证管理主体。
/// - `path`：安装、节点或绑定列表路径。
/// - `query`：本次筛选条件。
///
/// 返回：单代、限时观察，目标没有本机证据时只报告未知。
pub(super) fn list(
    state: &AdminState,
    identity: &AdminIdentity,
    path: &str,
    query: Option<&str>,
) -> Response<BoxBody> {
    let bindings = path == "/api/plugins/bindings";
    let node = path
        .strip_prefix("/api/plugins/nodes/")
        .and_then(|tail| tail.strip_suffix("/installations"));
    if !bindings
        && path != "/api/plugins/installations"
        && node.is_none_or(|id| naway_plugin::identifier(id).is_err())
    {
        return plain(StatusCode::NOT_FOUND, "not found\n");
    }
    let Some(mut filter) = Filter::parse(query, bindings, node) else {
        return plain(StatusCode::BAD_REQUEST, "invalid plugin inventory query\n");
    };
    let active = state.snap.load_full();
    let boot = state.monitor.boot_id();
    if let Some(id) = &filter.node {
        if id != boot {
            return json(
                StatusCode::OK,
                json!({
                    "scope":"local","node":id,"status":"unknown","reason":"no_fresh_observation",
                    "installations":null,"draining":null
                }),
            );
        }
    }
    if let (Some(proxy), Some(route)) = (&filter.proxy, &filter.route) {
        if bindings && !identity.allows(AdminResource::PluginGrants, AdminAction::Read) {
            return plain(StatusCode::FORBIDDEN, "grant read permission required\n");
        }
        if bindings {
            // 只有绑定选择需要对目标路由追加授权判断。排空中的路由可能已从新代删除。
            let Some(actual) = owner(&active, proxy, route) else {
                return plain(StatusCode::NOT_FOUND, "route not found\n");
            };
            if filter.workspace.as_ref().is_some_and(|id| id != actual) {
                return plain(StatusCode::NOT_FOUND, "route not found\n");
            }
            filter.workspace = Some(actual.to_owned());
        }
    }
    let observed = super::super::approval_now_ms();
    let report = active.plugins.describe(active.version, &active.scoped_log);
    let links = Links::new(&report);
    let available = ready(state);
    let mut response = json!({
        "scope":"local","generation":active.version,"unified":active.plugins.unified(),
        "boot_id":boot,"observed_at_ms":observed,"expires_at_ms":observed+5000,
        "status":if available {"ready"} else {"not_ready"},
    });
    if bindings {
        response["bindings"] = Value::Array(
            rows(&report, "bindings")
                .iter()
                .filter_map(|item| links.binding(item, &filter))
                .collect(),
        );
    } else {
        response["installations"] = Value::Array(
            rows(&report, "installations")
                .iter()
                .map(|item| links.describe(item, available))
                .filter(|item| filter.includes(item, false))
                .collect(),
        );
        response["draining"] = json!(rows(&report, "draining")
            .iter()
            .filter(|item| filter.includes(item, true))
            .collect::<Vec<_>>());
    }
    json(StatusCode::OK, response)
}
