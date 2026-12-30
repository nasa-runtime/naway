//! 归档只冻结回滚影响范围。执行器、配置原文和运行计数都不属于历史引用。

use super::Catalog;
use serde::Serialize;
use serde_json::Value;
use std::sync::Arc;

#[derive(Serialize)]
struct Projection<'a> {
    artifacts: Vec<&'a Value>,
    grants: Vec<Grant<'a>>,
    installations: Vec<Installation<'a>>,
    bindings: Vec<Binding<'a>>,
    routes: Vec<Route<'a>>,
}

#[derive(Serialize)]
struct Grant<'a> {
    workspace: &'a Value,
    id: &'a Value,
    artifact: &'a Value,
}

#[derive(Serialize)]
struct Installation<'a> {
    workspace: &'a Value,
    id: &'a Value,
    artifact: &'a Value,
    grants: &'a Value,
}

#[derive(Serialize)]
struct Binding<'a> {
    workspace: &'a Value,
    id: &'a Value,
    installation: &'a Value,
    grant: &'a Value,
}

#[derive(Serialize)]
struct Route<'a> {
    workspace: &'a str,
    proxy: &'a str,
    route: &'a str,
    references: &'a [Value],
}

impl Catalog {
    /// 业务作用：从实际编译结果提取可回滚的制品、许可和路由关系，包括停用引用和未挂载绑定。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：同代可独立保存的低敏索引，超出单代预算时保留未知状态，不影响配置的正常归档。
    pub(crate) fn archive_references(&self) -> Option<Arc<[u8]>> {
        if self.artifacts.is_empty() {
            return Some(Arc::from(&b"{}"[..]));
        }
        let projection = Projection {
            artifacts: self
                .artifacts
                .iter()
                .map(|item| &item["artifact"])
                .collect(),
            grants: self
                .grants
                .iter()
                .map(|item| Grant {
                    workspace: &item["workspace"],
                    id: &item["id"],
                    artifact: &item["artifact"],
                })
                .collect(),
            installations: self
                .installations
                .iter()
                .map(|item| Installation {
                    workspace: &item["workspace"],
                    id: &item["id"],
                    artifact: &item["artifact"],
                    grants: &item["grants"],
                })
                .collect(),
            bindings: self
                .bindings
                .iter()
                .map(|item| Binding {
                    workspace: &item["workspace"],
                    id: &item["id"],
                    installation: &item["installation"],
                    grant: &item["grant"],
                })
                .collect(),
            routes: self
                .routes
                .iter()
                .map(|item| Route {
                    workspace: &item.workspace,
                    proxy: &item.proxy,
                    route: &item.route,
                    references: &item.plan.references,
                })
                .collect(),
        };
        // 即使引用数达到上限也不能无界分配。写满后不保留可能漏项的部分索引。
        let mut buffer = vec![0u8; 1024 * 1024];
        let mut output = &mut buffer[..];
        serde_json::to_writer(&mut output, &projection).ok()?;
        let unused = output.len();
        Some(Arc::from(&buffer[..buffer.len() - unused]))
    }
}
