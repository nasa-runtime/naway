//! 运行态管理采用独立类型化命令，不开放任意路径转发或借配置能力取得写权。

mod admission;
mod cache;
mod client;
#[cfg(feature = "admin-operations-workflow-pgsql")]
mod delivery;
mod facts;
mod inspection;
#[cfg(feature = "admin-operations-workflow-pgsql")]
mod inspection_delivery;
#[cfg(feature = "admin-operations-workflow-pgsql")]
mod local;
mod node;
#[cfg(feature = "admin-operations-workflow-pgsql")]
mod slot;
pub(in crate::admin::management) mod wire;

pub(in crate::admin::management) use admission::{Session, Work};
pub(in crate::admin::management) use client::Channel;
#[cfg(feature = "admin-operations-workflow-pgsql")]
pub(in crate::admin::management) use delivery::Offer;
#[cfg(feature = "admin-operations-workflow-pgsql")]
pub(in crate::admin) use local::Local;
#[cfg(feature = "admin-operations-workflow-pgsql")]
pub(in crate::admin::management) use slot::Slot;
