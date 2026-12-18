//! 不可逆运行态操作保留完整目标分母，未知效果只查询原收据，不借配置补偿流程重放。

mod advance;
mod api;
pub(super) mod authority;
mod control;
mod model;
mod preview;
mod progress;
pub(super) mod publisher;
mod queue;
mod records;
pub(super) mod retention;
mod schedule;
mod store;
pub(super) mod tasks;
mod view;

pub(in crate::admin) use api::handle;

pub(super) const AGGREGATE: &str = "naway.runtime-actions";
