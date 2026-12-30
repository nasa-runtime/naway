//! 处理器只能提出当前阶段的裁决。身份、受众、有效期和业务写入由宿主决定。

mod invoke;
mod policy;
mod quota;
mod remote;

use super::model::{Binding, Extensions, FailureMode, Grant, Installation, RouteRequirement};
use super::{Bound, Catalog, Plan, Step};
pub(super) use invoke::authorize;
pub(crate) use invoke::SendGuard;
pub(super) use policy::{check_grant, check_resources, diagnostic_contract, Decision, Protection};
pub(super) use quota::{validate_quotas, Book};
pub(super) use remote::{start, Deployment, Deployments, Remote};

const DIAGNOSTICS: &str = "diagnostics.batch.v1";
