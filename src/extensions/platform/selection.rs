//! 发布时编译普通头的条件。只消费已校验的匹配事实，不向工作进程附加请求目标。

use super::{Bound, Plan};
use crate::config::model::ServerLimitsCfg;
use crate::extensions::condition::ResponseCondition;
use crate::routing::predicate::path_element_prefix_matches;
use anyhow::{bail, ensure, Context, Result};
use http::StatusCode;
use serde_json::Value;

#[derive(Clone, Debug, serde::Serialize)]
pub(super) enum Condition {
    Path {
        literal: String,
        prefix: bool,
    },
    Status(ResponseCondition),
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Selection {
    Matched,
    MethodMismatch,
    PathMismatch,
    StatusMismatch,
    NeedsPath,
    NeedsStatus,
}

impl Selection {
    pub(super) fn reason(self) -> &'static str {
        match self {
            Self::Matched => "needs_execution",
            Self::MethodMismatch => "skip_method",
            Self::PathMismatch => "skip_path",
            Self::StatusMismatch => "skip_status",
            Self::NeedsPath => "needs_request_path",
            Self::NeedsStatus => "needs_response_status",
        }
    }
}

impl Condition {
    /// 业务作用：按实际使用的路径或状态判据证明前置步骤覆盖后继。
    /// 参数说明:
    /// - `predecessor`：前置步骤的已编译条件，缺省表示适用全部请求。
    /// - `successor`：后继步骤的已编译条件。
    ///
    /// 返回：每次命中后继时必定命中前置则为真，无法证明时拒绝建立强依赖。
    pub(super) fn covers(predecessor: Option<&Self>, successor: Option<&Self>) -> bool {
        match (predecessor, successor) {
            (None, _) => true,
            (
                Some(Self::Path {
                    literal: ancestor,
                    prefix: includes_children,
                }),
                Some(Self::Path {
                    literal: target,
                    prefix: matches_children,
                }),
            ) => {
                (ancestor == target && !matches_children)
                    || (*includes_children && path_element_prefix_matches(ancestor, target))
            }
            (Some(Self::Status(available)), Some(Self::Status(required))) => {
                available.covers(required)
            }
            _ => false,
        }
    }

    pub(super) fn compile(phase: &str, raw: &Value) -> Result<Self> {
        if phase == "response_headers" {
            let condition = ResponseCondition::compile(raw)?;
            ensure!(
                !condition.is_empty(),
                "response condition matches no status"
            );
            return Ok(Self::Status(condition));
        }
        ensure!(phase == "request_headers", "when requires a header phase");
        let object = raw
            .as_object()
            .filter(|map| map.len() == 1)
            .context("expected one request path operator")?;
        let (operator, args) = object.iter().next().context("empty request condition")?;
        let prefix = match operator.as_str() {
            "eq" => false,
            "segment_prefix" => true,
            _ => bail!("unsupported request path operator"),
        };
        let args = args.as_array().context("expected request path arguments")?;
        ensure!(
            args.len() == 2 && args[0] == "request.path",
            "when requires request.path and one literal"
        );
        let literal = args[1].as_str().context("expected absolute path literal")?;
        ensure!(
            literal.starts_with('/')
                && !literal.contains("//")
                && (!prefix || literal == "/" || !literal.ends_with('/'))
                && literal
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"/-._~".contains(&b))
                && !literal.split('/').any(|part| matches!(part, "." | "..")),
            "noncanonical request path literal"
        );
        Ok(Self::Path {
            literal: literal.into(),
            prefix,
        })
    }
}

impl Bound {
    /// 只有状态未知时，响应入口可能仍需持有许可。缺失路径不得当作条件失败。
    pub(super) fn select(
        &self,
        method: &str,
        path: Option<&str>,
        status: Option<StatusCode>,
    ) -> Selection {
        use Selection::*;
        if !self.methods.contains(method) {
            return MethodMismatch;
        }
        match &self.when {
            None => Matched,
            Some(Condition::Path {
                literal,
                prefix,
            }) => match path {
                None => NeedsPath,
                Some(path)
                    if path == literal || *prefix && path_element_prefix_matches(literal, path) =>
                {
                    Matched
                }
                Some(_) => PathMismatch,
            },
            Some(Condition::Status(condition)) => match status {
                None => NeedsStatus,
                Some(code) if condition.matches(code) => Matched,
                Some(_) => StatusMismatch,
            },
        }
    }
}

#[derive(Clone, Copy, Default, serde::Serialize)]
pub(super) struct PathLimits {
    pub bytes: usize,
    pub segments: usize,
}

impl From<&ServerLimitsCfg> for PathLimits {
    fn from(limits: &ServerLimitsCfg) -> Self {
        Self {
            bytes: limits.max_path_bytes,
            segments: limits.max_path_segments,
        }
    }
}

impl PathLimits {
    pub(super) fn check(&self, path: &str) -> Result<()> {
        ensure!(
            (self.bytes == 0 || path.len() <= self.bytes)
                && (self.segments == 0
                    || path.split('/').filter(|part| !part.is_empty()).count() <= self.segments),
            "request path exceeds proxy limits"
        );
        Ok(())
    }
}

impl Plan {
    pub(super) fn send_blockers(&self, method: &str, path: Option<&str>) -> Vec<&str> {
        self.steps
            .iter()
            .filter_map(|step| {
                let entry = &step.binding;
                (entry.blocked()
                    && matches!(
                        entry.binding.phase.as_str(),
                        "request_headers" | "response_headers"
                    )
                    && matches!(
                        entry.select(method, path, None),
                        Selection::Matched | Selection::NeedsStatus
                    ))
                .then_some(entry.binding.id.as_str())
            })
            .collect()
    }

    /// 试跑复用真实路由的字节、段数和编码检查。查询部分不参与匹配，也不进入结果。
    pub(super) fn sample_path(&self, raw: Option<&str>) -> Result<Option<String>> {
        let Some(raw) = raw else {
            return Ok(None);
        };
        ensure!(
            raw.starts_with('/') && !raw.contains('#'),
            "invalid sample path"
        );
        let (mut parts, _) = http::Request::builder().uri(raw).body(())?.into_parts();
        let limits = ServerLimitsCfg {
            max_path_bytes: self.path_limits.bytes,
            max_path_segments: self.path_limits.segments,
            ..Default::default()
        };
        ensure!(
            crate::proxy::normalize_request_path(&mut parts, &limits),
            "invalid sample path"
        );
        Ok(Some(parts.uri.path().to_owned()))
    }
}
