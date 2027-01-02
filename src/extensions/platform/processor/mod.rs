//! 处理器只能提出当前阶段的裁决。身份、受众、有效期和业务写入由宿主决定。

pub(in crate::extensions::platform) mod headers;
pub(super) use headers::Headers;
pub(in crate::extensions::platform) mod body_work;
pub(super) mod cache_misses;
pub(in crate::extensions::platform) mod circuit;
pub(in crate::extensions::platform) mod claims;
pub(in crate::extensions::platform) mod delivery;
pub(in crate::extensions::platform) mod dependencies;
pub(in crate::extensions::platform) mod fallback;
#[cfg(feature = "grpc-edge")]
pub(in crate::extensions::platform) mod fanouts;
mod host_builtin;
mod http_accounts;
mod http_decisions;
mod http_headers;
mod http_transport;
mod identity_lookup;
mod invoke;
#[cfg(feature = "redis-runtime")]
mod lookup;
#[cfg(feature = "native-plugins")]
pub(in crate::extensions::platform) mod native;
mod policy;
pub(in crate::extensions::platform) mod pre_auth;
pub(super) mod pressure;
#[cfg(feature = "mqtt-governance")]
pub(super) mod protocol_operations;
mod quota;
pub(in crate::extensions::platform) mod rate;
mod remote;
pub(in crate::extensions::platform) mod seals;
pub(in crate::extensions::platform) mod session;
pub(in crate::extensions::platform) mod settlements;
mod signing;
pub(in crate::extensions::platform) mod subrequests;
#[cfg(feature = "http3")]
pub(in crate::extensions::platform) mod tunnels;

use super::model::{Binding, Extensions, FailureMode, Grant, Installation, RouteRequirement};
use super::{Bound, Catalog, Plan, Step};
pub(super) use http_accounts::validate_targets as validate_account_targets;
pub(super) use identity_lookup::Runtime;
pub(super) use invoke::authorize;
pub(crate) use invoke::{Attempt, SendGuard};
pub(super) use policy::{check_grant, check_resources, diagnostic_contract, Decision, Protection};
pub(super) use quota::{validate_quotas, Book};
pub(crate) use remote::signing_dependencies;
pub(super) use remote::{prepare, Deployment, Deployments, Remote};
pub(super) use signing::validate_targets;

const DIAGNOSTICS: &str = "diagnostics.batch.v1";
pub(super) const HTTPS_LOOKUP: &str = "http.lookup.v1";
pub(super) const HTTPS_LOOKUP_RESUME: &str = "http.lookup.resume.v1";
pub(super) const HTTPS_LOOKUP_CHOOSE: &str = "http.lookup.choose.v1";
pub(super) const HTTPS_LOOKUP_SOURCES: &str = "http.lookup.sources.v1";
pub(super) const LOOKUP_CONSUME: &str = "lookup.consume.v1";

pub(super) enum Provider {
    Remote(std::sync::Arc<Deployment>),
    #[cfg(feature = "native-plugins")]
    Native(native::Program),
}

pub(super) enum Client {
    Remote(Box<Remote>),
    #[cfg(feature = "native-plugins")]
    Native(native::Pool),
}
