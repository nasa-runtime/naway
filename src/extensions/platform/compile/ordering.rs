//! 路由业务头部的显式顺序和属性依赖共用候选编译图。

use super::{Binding, Bound, Condition, FailureMode, MAX_REFERENCES};
use anyhow::{anyhow, ensure, Context, Result};
use naway_plugin::{identifier, unique};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::sync::Arc;

type Graph<'a> = BTreeMap<&'a str, BTreeSet<&'a str>>;

/// 循环只携带已验证的阶段和绑定标识，可供受限的管理拒绝记录使用。
#[derive(Debug)]
pub(in crate::extensions::platform) struct Cycle {
    phase: String,
    path: String,
}

impl fmt::Display for Cycle {
    /// 业务作用：为部署方呈现最短闭环及依赖方向，不输出请求和配置值。
    /// 参数说明:
    /// - `formatter`：拒绝信息的输出。
    ///
    /// 返回：写入稳定原因和闭环，输出失败时返回格式化错误。
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "binding_order_cycle in {} (binding depends on next): {}",
            self.phase, self.path
        )
    }
}

impl std::error::Error for Cycle {}

/// 业务作用：阻止受管步骤使用业务排序，并按通用规则校验绑定的显式顺序。
/// 参数说明:
/// - `binding`：工作区声明的一个入口绑定。
///
/// 返回：只接受受同一串行执行链约束的头部阶段，非法标识、自引用和重复声明会拒绝候选。
pub(super) fn validate(binding: &Binding) -> Result<()> {
    // 宿主管理的保护阶段由各自的固定时序调度，业务声明不能改变该时序。
    ensure!(
        binding.builtin.is_none() || (binding.before.is_empty() && binding.after.is_empty()),
        "before/after require a business header binding"
    );
    validate_declaration(&binding.id, &binding.phase, &binding.before, &binding.after)
}

/// 业务作用：为普通绑定和模板步骤使用同一声明规则，统一限制可排序阶段、身份和成本。
/// 参数说明:
/// - `id`：当前声明的绑定或模板步骤标识。
/// - `phase`：当前声明所属的执行阶段。
/// - `before`：约束放在当前步骤之后的同阶段标识。
/// - `after`：约束放在当前步骤之前的同阶段标识。
///
/// 返回：合法的有限序关系有效，越阶段能力、重复及自引用使候选失效。
pub(in crate::extensions::platform) fn validate_declaration(
    id: &str,
    phase: &str,
    before: &[String],
    after: &[String],
) -> Result<()> {
    if before.is_empty() && after.is_empty() {
        return Ok(());
    }
    ensure!(
        matches!(phase, "request_headers" | "response_headers"),
        "before/after require a business header binding"
    );
    unique(before, MAX_REFERENCES)?;
    unique(after, MAX_REFERENCES)?;
    ensure!(
        before.len() + after.len() <= MAX_REFERENCES,
        "too many explicit binding dependencies"
    );
    for target in before.iter().chain(after) {
        identifier(target)?;
        ensure!(target != id, "binding cannot depend on itself");
    }
    Ok(())
}

/// 业务作用：合并本路由的显式顺序和已解析的属性依赖，供执行计划统一排序。
/// 参数说明:
/// - `active`：已通过归属和授权检查的启用绑定。
/// - `inputs`：本路由消费绑定及其属性生产者标识。
///
/// 返回：每个绑定的全部前置，缺少启用目标或无法证明覆盖时拒绝候选。
pub(super) fn prerequisites<'a>(
    active: &'a BTreeMap<String, Arc<Bound>>,
    inputs: impl Iterator<Item = (&'a str, impl Iterator<Item = &'a str>)>,
) -> Result<Graph<'a>> {
    let mut graph: Graph<'_> = inputs
        .map(|(binding, sources)| (binding, sources.collect()))
        .collect();
    for (id, entry) in active {
        for target in &entry.binding.before {
            let later = referenced(active, id, target)?;
            add_edge(&mut graph, entry, later)?;
        }
        for target in &entry.binding.after {
            let earlier = referenced(active, id, target)?;
            add_edge(&mut graph, earlier, entry)?;
        }
    }
    Ok(graph)
}

/// 业务作用：只解析当前路由分支已启用的顺序目标，约束无法扩大引用范围。
/// 参数说明:
/// - `active`：本分支内合法且启用的绑定索引。
/// - `binding`：声明顺序的绑定标识。
/// - `target`：声明指向的绑定标识。
///
/// 返回：同一路由的已启用目标，关闭、缺失和其它分支目标都拒绝。
fn referenced<'a>(
    active: &'a BTreeMap<String, Arc<Bound>>,
    binding: &str,
    target: &str,
) -> Result<&'a Bound> {
    active
        .get(target)
        .map(Arc::as_ref)
        .with_context(|| format!("binding {binding} requires enabled ordering target {target}"))
}

/// 业务作用：证明后继被调用时前置必定先执行成功，再登记此依赖。
/// 参数说明:
/// - `graph`：当前分支的顺序图。
/// - `earlier`：必须先完成的入口。
/// - `later`：受前置约束的入口。
///
/// 返回：同阶段且条件、方法和失败语义都可覆盖时登记依赖，否则拒绝候选。
fn add_edge<'a>(graph: &mut Graph<'a>, earlier: &'a Bound, later: &'a Bound) -> Result<()> {
    let source = earlier.binding.id.as_str();
    let target = later.binding.id.as_str();
    // 前置若可能跳过或失败后放行，后继看到的事实不再有承诺的执行顺序。
    ensure!(
        earlier.binding.phase == later.binding.phase
            && earlier.binding.failure_mode == FailureMode::Closed
            && later.methods.is_subset(&earlier.methods)
            && Condition::covers(earlier.when.as_ref(), later.when.as_ref()),
        "binding {source} cannot precede {target}: requires the same phase, method and condition coverage, and failure_mode closed"
    );
    graph
        .get_mut(target)
        .context("missing ordering graph entry")?
        .insert(source);
    Ok(())
}

/// 业务作用：当阶段无法继续排序时报告最短闭环，或报告其它未满足的阶段依赖。
/// 参数说明:
/// - `phase`：停止排序的阶段。
/// - `active`：当前路由中已启用的绑定。
/// - `graph`：完整依赖索引。
/// - `scheduled`：已经排入执行计划的绑定。
///
/// 返回：仅含绑定标识与阶段的候选拒绝原因。
pub(super) fn unscheduled(
    phase: &str,
    active: &BTreeMap<String, Arc<Bound>>,
    graph: &Graph<'_>,
    scheduled: &BTreeMap<String, usize>,
) -> anyhow::Error {
    let blocked = active
        .values()
        .filter(|entry| entry.binding.phase == phase && !scheduled.contains_key(&entry.binding.id))
        .map(|entry| entry.binding.id.as_str())
        .collect::<BTreeSet<_>>();
    if let Some(cycle) = blocked
        .iter()
        .filter_map(|id| shortest_cycle(id, &blocked, graph))
        .min_by(|left, right| (left.len(), left).cmp(&(right.len(), right)))
    {
        return anyhow::Error::new(Cycle {
            phase: phase.to_owned(),
            path: cycle.join(" -> "),
        })
        .context("binding_order_cycle");
    }
    let names = blocked.into_iter().collect::<Vec<_>>().join(", ");
    anyhow!("unsatisfied plugin dependencies in {phase}: {names}")
}

/// 业务作用：在有界的未就绪子图内查找指定绑定所属的最短闭环。
/// 参数说明:
/// - `start`：起止绑定。
/// - `blocked`：该阶段尚未就绪的全部绑定。
/// - `graph`：候选依赖图。
///
/// 返回：从起点到其自身的最短依赖路径，无环时返回空。
fn shortest_cycle<'a>(
    start: &'a str,
    blocked: &BTreeSet<&str>,
    graph: &Graph<'a>,
) -> Option<Vec<&'a str>> {
    let mut paths = VecDeque::from([vec![start]]);
    let mut seen = BTreeSet::from([start]);
    while let Some(path) = paths.pop_front() {
        let last = path.last()?;
        for dependency in graph[last]
            .iter()
            .copied()
            .filter(|id| blocked.contains(id))
        {
            if dependency == start {
                let mut next = path;
                next.push(start);
                return Some(next);
            }
            if seen.insert(dependency) {
                let mut next = path.clone();
                next.push(dependency);
                paths.push_back(next);
            }
        }
    }
    None
}
