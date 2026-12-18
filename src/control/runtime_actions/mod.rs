//! 运行态治理的类型与持久命令合同，不将传输成功视为业务效果。

#[cfg(any(feature = "admin-operations-pgsql", feature = "node-actions"))]
pub(crate) mod authorization;
#[cfg(any(feature = "admin-operations-pgsql", feature = "node-actions"))]
pub(crate) mod command;
#[cfg(any(feature = "admin-operations-pgsql", feature = "node-actions"))]
pub(crate) mod identity;
pub(crate) mod input;
#[cfg(any(feature = "admin-operations-pgsql", feature = "node-actions"))]
pub(crate) mod inspection;
#[cfg(any(feature = "admin-operations-pgsql", feature = "node-actions"))]
pub(crate) mod report;
#[cfg(any(feature = "admin-operations-pgsql", feature = "node-actions"))]
pub(crate) mod shared;
