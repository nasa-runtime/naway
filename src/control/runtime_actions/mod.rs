//! 运行态治理的类型与持久命令合同，不将传输成功视为业务效果。

#[cfg(feature = "node-actions")]
pub(crate) mod authorization;
#[cfg(feature = "node-actions")]
pub(crate) mod command;
#[cfg(feature = "node-actions")]
pub(crate) mod identity;
pub(crate) mod input;
#[cfg(feature = "node-actions")]
pub(crate) mod inspection;
#[cfg(feature = "node-actions")]
pub(crate) mod report;
#[cfg(feature = "node-actions")]
pub(crate) mod shared;
