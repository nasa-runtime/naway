//! 插件对象按工作区登记。只有路由引用跟随路由变动，安装和授权在零引用时仍占用本域配额。

use super::{
    config::{Action, WorkspaceCfg},
    Builder, OwnershipCatalog, PLATFORM,
};
use crate::config::{
    model::{AdminAction as Operation, AdminResource as Resource},
    permission_bit,
};
use crate::extensions::platform::model::{Extensions, References};
use anyhow::{ensure, Result};

const GRANT: &str = "plugin_grant";
const INSTALLATION: &str = "plugin_installation";
const BINDING: &str = "plugin_binding";
const REQUIREMENT: &str = "plugin_requirement";

/// 业务作用：为独立的插件对象生成域内身份，禁止用普通对象归属覆盖插件声明中的工作区。
///
/// 参数说明:
/// - `graph`：已经登记了全部工作区的候选图。
/// - `kind`：对应插件声明的固定对象种类。
/// - `workspace`：授权、安装或绑定所属工作区。
/// - `id`：仅在同一工作区和种类内唯一的名称。
///
/// 返回：已登记的完整对象键，工作区不存在、身份冲突或归属不一致时拒绝候选。
fn register(graph: &mut Builder<'_>, kind: &str, workspace: &str, id: &str) -> Result<String> {
    naway_plugin::identifier(id)?;
    let parent = (workspace != PLATFORM).then(|| format!("workspace:{workspace}"));
    // 不能让不存在的工作区因缺少父对象而落到平台，也不能由平台对象别名替换其所属域。
    ensure!(
        parent
            .as_ref()
            .is_none_or(|key| graph.objects.contains_key(key)),
        "unknown plugin workspace"
    );
    let key = graph.add(kind, &format!("{workspace}/{id}"), parent.as_deref())?;
    ensure!(
        graph.objects[&key].owner.workspace == workspace,
        "plugin owner mismatch"
    );
    Ok(key)
}

/// 业务作用：在任何执行器加载前记录批准范围、安装、数据依赖和保护要求，禁用或未挂载不免除归属核验。
///
/// 参数说明:
/// - `graph`：与路由共享的完整候选图。
/// - `spec`：同一配置代的插件声明。
///
/// 返回：所有插件对象及待复验引用已经登记，缺失的目标在统一解析引用时拒绝。
pub(super) fn collect(graph: &mut Builder<'_>, spec: &Extensions) -> Result<()> {
    for grant in &spec.grants {
        let key = register(graph, GRANT, &grant.workspace, &grant.id)?;
        for route in &grant.scope.routes {
            graph.edge(&key, "route", &format!("{}/{route}", grant.scope.proxy))?;
        }
    }
    for instance in &spec.installations {
        let workspace = &instance.workspace;
        let key = register(graph, INSTALLATION, workspace, &instance.id)?;
        for grant in &instance.grants {
            graph.edge(&key, GRANT, &format!("{workspace}/{grant}"))?;
        }
    }
    for binding in &spec.bindings {
        let workspace = &binding.workspace;
        let key = register(graph, BINDING, workspace, &binding.id)?;
        graph.edge(
            &key,
            INSTALLATION,
            &format!("{workspace}/{}", binding.installation),
        )?;
        graph.edge(&key, GRANT, &format!("{workspace}/{}", binding.grant))?;
        // 输出引用只在本工作区解析，即使同名生产者在其他项目已接流也不能借用。
        for producer in binding.inputs.values() {
            graph.edge(
                &key,
                INSTALLATION,
                &format!("{workspace}/{}", producer.installation),
            )?;
            if let Some(name) = &producer.binding {
                graph.edge(&key, BINDING, &format!("{workspace}/{name}"))?;
            }
        }
    }
    for rule in &spec.route_requirements {
        let workspace = &rule.workspace;
        let key = register(graph, REQUIREMENT, workspace, &rule.id)?;
        let route = format!("{}/{}", rule.target.proxy, rule.target.route);
        // 路由和保护要求互相约束，单独替换任一方都必须重新验证完整引用。
        graph.edge(&key, "route", &route)?;
        graph.edge(
            &format!("route:{route}"),
            REQUIREMENT,
            &format!("{workspace}/{}", rule.id),
        )?;
        for binding in rule
            .required_bindings
            .iter()
            .chain(rule.signing.iter().map(|signing| &signing.binding))
        {
            graph.edge(&key, BINDING, &format!("{workspace}/{binding}"))?;
        }
    }
    Ok(())
}

/// 业务作用：以路由实际归属定位各阶段绑定，关闭的引用也要保留，避免错误认定绑定已无依赖。
///
/// 参数说明:
/// - `graph`：包含该路由身份和所属工作区的候选图。
/// - `route`：刚登记的完整路由键。
/// - `references`：按阶段声明的全部显式引用。
///
/// 返回：每个引用都指向同域对象，超出引用预算时拒绝候选。
pub(super) fn route(graph: &mut Builder<'_>, route: &str, references: &References) -> Result<()> {
    let workspace = graph.objects[route].owner.workspace.clone();
    for reference in references.values().flatten() {
        graph.edge(
            route,
            BINDING,
            &format!("{workspace}/{}", reference.binding),
        )?;
    }
    Ok(())
}

/// 业务作用：把项目内可委派的插件职责与现有成员角色相交，禁止普通成员取得平台签发或跨域操作权。
///
/// 参数说明:
/// - `workspace`：已核实名单和成员角色的工作区。
///
/// 返回：灰度门槛合法且每条委派均指向当前成员时成功，空授权、重复槽和角色越界拒绝整份声明。
pub(super) fn validate_permissions(workspace: &WorkspaceCfg) -> Result<()> {
    if let Some(policy) = workspace.plugin_rollout {
        // 节点只保留最近一分钟的分桶统计，不能靠截短声明窗口或零样本放行。
        ensure!(
            (2..=60).contains(&policy.window_seconds)
                && (1..=10_000_000).contains(&policy.min_samples)
                && policy.max_error_ppm < 1_000_000
                && policy.max_denial_increase_ppm <= 1_000_000
                && (1..=10_000_000).contains(&policy.max_p99_us)
                && policy.max_p99_increase_us <= 10_000_000
                && (1..=100).contains(&policy.min_spare_percent),
            "invalid plugin rollout policy"
        );
    }
    for (name, grants) in &workspace.plugin_permissions {
        let Some(role) = workspace.members.get(name) else {
            anyhow::bail!("plugin delegation requires workspace membership");
        };
        ensure!(!grants.is_empty(), "empty plugin delegation");
        let mut bits = 0_u128;
        for grant in grants {
            ensure!(!grant.actions.is_empty(), "empty plugin delegation actions");
            for &action in &grant.actions {
                // 只允许项目引用平台已批准的制品和授权，不开放登记、签发、保护要求或整份配置编辑。
                let duty = match (grant.resource, action) {
                    (Resource::Plugins, Operation::Read | Operation::DryRun)
                    | (Resource::PluginSimulations, Operation::Read | Operation::DryRun)
                    | (
                        Resource::PluginGrants
                        | Resource::PluginArtifacts
                        | Resource::PluginRecovery
                        | Resource::PluginTraces
                        | Resource::PluginReviews,
                        Operation::Read,
                    ) => Action::Read,
                    (Resource::Plugins | Resource::Routes, Operation::Write) => Action::Write,
                    (Resource::Plugins, Operation::Rollback) => Action::Rollback,
                    (Resource::PluginReviews, Operation::Write) => Action::Review,
                    (Resource::PluginGrants, Operation::EmergencyKill)
                    | (Resource::PluginRecovery, Operation::Write) => Action::Delegate,
                    _ => anyhow::bail!("plugin action cannot be delegated to a workspace"),
                };
                let bit = permission_bit(grant.resource, action);
                ensure!(
                    role.allows(duty) && bits & bit == 0,
                    "invalid workspace plugin delegation"
                );
                bits |= bit;
            }
        }
        // 恢复证据、试跑和请求轨迹含安装与绑定信息，不能借独立授权跨过本项目插件可见范围。
        ensure!(
            bits & (permission_bit(Resource::PluginRecovery, Operation::Read)
                | permission_bit(Resource::PluginSimulations, Operation::Read)
                | permission_bit(Resource::PluginTraces, Operation::Read))
                == 0
                || bits & permission_bit(Resource::Plugins, Operation::Read) != 0,
            "workspace plugin evidence requires plugin read access"
        );
        for (resource, action) in [
            (Resource::Plugins, Operation::DryRun),
            (Resource::PluginSimulations, Operation::DryRun),
            (Resource::Plugins, Operation::Write),
            (Resource::Plugins, Operation::Rollback),
            (Resource::PluginGrants, Operation::EmergencyKill),
            (Resource::PluginReviews, Operation::Write),
            (Resource::PluginRecovery, Operation::Write),
        ] {
            ensure!(
                bits & permission_bit(resource, action) == 0
                    || bits & permission_bit(resource, Operation::Read) != 0,
                "workspace plugin action requires read access"
            );
        }
    }
    Ok(())
}

impl OwnershipCatalog {
    /// 业务作用：按已认证的工作区选择整份灰度规则，平台命名空间也必须执行默认业务门槛。
    ///
    /// 参数说明:
    /// - `workspace`：本次提案或运行观察绑定的工作区。
    ///
    /// 返回：本代配置中的完整阈值。调用方须另外核实读取和执行权。
    #[cfg(feature = "admin-grpc")]
    pub(crate) fn plugin_rollout(&self, workspace: &str) -> super::config::PluginRollout {
        self.workspaces
            .get(workspace)
            .and_then(|domain| domain.plugin_rollout)
            .unwrap_or_default()
    }

    /// 业务作用：仅从已验证的本域声明重建调用方插件资格，不合并平台角色或其它工作区权限。
    ///
    /// 参数说明:
    /// - `workspace`：请求路径明确选择的工作区。
    /// - `principal`：来自本次请求认证的稳定主体。
    ///
    /// 返回：该成员在本域显式获授的动作位，未授权、已离开或未知的主体返回零。
    pub(crate) fn plugin_permissions(&self, workspace: &str, principal: &str) -> u128 {
        let Some(grants) = self
            .workspaces
            .get(workspace)
            .filter(|scope| scope.members.contains_key(principal))
            .and_then(|scope| scope.plugin_permissions.get(principal))
        else {
            return 0;
        };
        let mut bits = 0;
        for grant in grants {
            for &action in &grant.actions {
                bits |= permission_bit(grant.resource, action);
            }
        }
        bits
    }
}

impl OwnershipCatalog {
    /// 业务作用：比较插件委派的完整权限声明，避免经普通管理写入新增成员、转移所有者或扩大已有授权。
    ///
    /// 参数说明:
    /// - `candidate`：已验证对象图与成员关系的完整候选。
    ///
    /// 返回：有委派或灰度约束的项目，其身份、成员、角色、节点池、动作和业务门槛完全一致时为真。
    pub(crate) fn same_plugin_authority(&self, candidate: &Self) -> bool {
        self.workspaces
            .iter()
            .chain(&candidate.workspaces)
            .filter(|(_, cfg)| !cfg.plugin_permissions.is_empty() || cfg.plugin_rollout.is_some())
            .all(
                |(id, _)| match (self.workspaces.get(id), candidate.workspaces.get(id)) {
                    (Some(old), Some(new)) => {
                        old.tenant == new.tenant
                            && old.environment == new.environment
                            && old.members == new.members
                            && old.plugin_permissions == new.plugin_permissions
                            && old.plugin_rollout == new.plugin_rollout
                            && old.cluster_nodes == new.cluster_nodes
                    }
                    _ => false,
                },
            )
    }

    /// 业务作用：确认至少一个项目有不重叠的提交与复核主体，无需为单项目用户授予平台写权。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：同域提交权和独立复核权同时存在时为真，不跨工作区拼凑两种职责。
    pub(crate) fn plugin_review_pair(&self) -> bool {
        let submit = permission_bit(Resource::Plugins, Operation::Write)
            | permission_bit(Resource::Plugins, Operation::DryRun);
        let approve = permission_bit(Resource::PluginReviews, Operation::Write);
        self.workspaces.iter().any(|(id, scope)| {
            let mut has_maker = false;
            let mut has_reviewer = false;
            let mut participants = 0;
            for member in scope.plugin_permissions.keys() {
                let permissions = self.plugin_permissions(id, member);
                let can_submit = permissions & submit == submit;
                let can_approve = permissions & approve != 0;
                if can_submit || can_approve {
                    participants += 1;
                    has_maker |= can_submit;
                    has_reviewer |= can_approve;
                }
            }
            participants >= 2 && has_maker && has_reviewer
        })
    }
}

/// 业务作用：对象列表和依赖边共用插件可见范围，不能借路由查看未授予的插件或授权清单。
///
/// 参数说明:
/// - `key`：归属图中的完整稳定对象键。
/// - `permissions`：仅当前工作区显式委派的权限。
///
/// 返回：普通对象沿用工作区可见性，插件对象还须具有对应职责的读权。
pub(super) fn visible(key: &str, permissions: u128) -> bool {
    let resource = match key.split_once(':').map(|(kind, _)| kind) {
        Some(GRANT | REQUIREMENT) => Resource::PluginGrants,
        Some(INSTALLATION | BINDING) => Resource::Plugins,
        _ => return true,
    };
    permissions & permission_bit(resource, Operation::Read) != 0
}
