//! 跨节点仅传递可比较的阻断摘要。账号、撤权理由和其它项目的对象清单保留在管理端。

#[cfg(feature = "admin-operations-pgsql")]
use super::Command;
use super::Target;
use crate::control::ownership::Owner;
use anyhow::Result;
use naway_plugin::digest;
use serde::{Deserialize, Serialize};

pub(crate) const INITIAL: &str =
    "sha256:0000000000000000000000000000000000000000000000000000000000000000";
pub(crate) const LIMIT: i64 = 4096;

/// 业务作用：把平台与租户的撤权顺序分开，工作区同名但归属改变时必须重新取证。
///
/// 参数说明:
/// - `owner`：签发时完整的项目所有者，缺省表示平台域。
///
/// 返回：不含可读项目名称的稳定域摘要，编码失败时不能签发。
pub(crate) fn domain(owner: Option<&Owner>) -> Result<String> {
    Ok(digest(&serde_json::to_vec(&(
        "naway.plugin.authority",
        owner,
    ))?))
}

/// 业务作用：把完整授权域和目标类别纳入同一匹配条件，避免同名工作区或服务相互影响。
///
/// 参数说明:
/// - `scope`：平台或项目域摘要。
/// - `target`：明确类型的不可复用目标。
///
/// 返回：只有目标和完整归属一致时才相同的摘要。
pub(crate) fn marker(scope: &str, target: &Target) -> Result<String> {
    Ok(digest(&serde_json::to_vec(&(scope, target))?))
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Entry {
    pub position: i64,
    pub domain: String,
    pub sequence: i64,
    pub target: String,
    pub committed_ms: i64,
    pub digest: String,
}

impl Entry {
    /// 业务作用：将已鉴权的管理动作转换成可被所有节点复核的连续撤权事实。
    ///
    /// 参数说明:
    /// - `command`：已绑定原身份、目标和审计目的地的操作。
    /// - `position`：集群下一条记录的位置。
    /// - `sequence`：该授权域的下一水位。
    /// - `source`：不可替换的记录源身份。
    /// - `previous`：紧邻前一条事实的摘要。
    ///
    /// 返回：覆盖原水位与本次目标的记录。不能编码原始事实时拒绝追加。
    #[cfg(feature = "admin-operations-pgsql")]
    pub(crate) fn issue(
        command: &Command,
        position: i64,
        sequence: i64,
        source: &str,
        previous: &str,
    ) -> Result<Self> {
        let domain = domain(command.binding.as_ref().map(|binding| &binding.owner))?;
        let target = marker(&domain, &command.target)?;
        let mut entry = Self {
            position,
            domain,
            sequence,
            target,
            committed_ms: command.at_ms.try_into()?,
            digest: String::new(),
        };
        entry.digest = entry.expected(source, previous)?;
        Ok(entry)
    }

    /// 业务作用：把撤权内容绑定到原记录源及其完整前缀，跨源或缺页不能据此续租。
    ///
    /// 参数说明:
    /// - `source`：服务端持久记录源。
    /// - `previous`：已逐条核实的前缀摘要。
    ///
    /// 返回：当前完整前缀的预期摘要。编码出错时停止同步。
    pub(crate) fn expected(&self, source: &str, previous: &str) -> Result<String> {
        Ok(digest(&serde_json::to_vec(&(
            "naway.plugin.revocation",
            source,
            previous,
            self.position,
            &self.domain,
            self.sequence,
            &self.target,
            self.committed_ms,
        ))?))
    }
}
