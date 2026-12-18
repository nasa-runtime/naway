//! 集群运行态协调复用持久操作资源，受理、推进和本机目标分别显式启用。

use serde::Deserialize;

#[derive(Clone, Default, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub enabled: bool,
    pub accept_requests: bool,
    pub local_target: bool,
}
