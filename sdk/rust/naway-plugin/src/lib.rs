//! Naway 发布方与网关共用的插件内容合同。加载包只校验数据，不能执行包内代码。

pub mod body_work_admit;
pub mod cache_miss_admit;
pub mod circuit;
pub mod delivery_grant;
pub mod dependency_admit;
pub mod fallback;
pub mod fanout_admit;
pub mod headers;
#[cfg(feature = "lua")]
pub mod lua;
mod manifest;
#[cfg(feature = "native")]
pub mod native;
pub mod operation_claim;
mod package;
pub mod pressure_policy;
pub mod protocol_operation_admit;
pub mod rate;
pub mod response_seal;
pub mod route_pre_auth;
pub mod schema;
pub mod session_revalidate;
pub mod stages;
pub mod subrequest;
pub mod tunnel_stream_admit;
pub mod usage_settle;
pub mod worker_wire;

pub use manifest::*;
pub use package::*;

use anyhow::{ensure, Result};
use serde_json::Value;

/// 业务作用：约束跨包、工作区和绑定使用的稳定名称，避免将路径分隔符解释成标识的一部分。
///
/// 参数说明:
/// - `name`：待登记的单段标识。
///
/// 返回：名称可作为独立索引键时成功，空串、路径和越界字节均被拒绝。
pub fn identifier(name: &str) -> Result<()> {
    ensure!(
        (1..=128).contains(&name.len())
            && name.as_bytes()[0].is_ascii_alphanumeric()
            && name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.')),
        "invalid plugin identifier"
    );
    Ok(())
}

/// 业务作用：解码无导入、无变量展开的声明，限制别名展开并拒绝重复字段。
///
/// 参数说明:
/// - `data`：插件清单或参数声明的原文。
///
/// 返回：一份有界的值树，遇到重复键、多文档或超限时失败。
pub fn document(data: &[u8]) -> Result<Value> {
    let limits = naml::yaml::Limits {
        input_bytes: 256 * 1024,
        output_bytes: 512 * 1024,
        depth: 20,
        nodes: 8192,
        string_bytes: 32 * 1024,
    };
    Ok(naml::yaml::from_slice_with_limits(data, &limits)?)
}
