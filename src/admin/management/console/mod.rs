//! 来源与限时诊断采用明确节点、独立用途签名和有限分片，不开放任意HTTP路径转发。

#[cfg(any(feature = "config-providers", feature = "telemetry-otlp"))]
pub(in crate::admin::management) mod client;
pub(in crate::admin) mod clock;
#[cfg(any(feature = "config-providers", feature = "telemetry-otlp"))]
pub(in crate::admin::management) mod delivery;
pub(in crate::admin) mod frame;
mod local;
pub(in crate::admin) mod model;
#[cfg(any(feature = "config-providers", feature = "telemetry-otlp"))]
pub(in crate::admin) mod native;
#[cfg(any(feature = "config-providers", feature = "telemetry-otlp"))]
pub(in crate::admin) mod receipts;
#[cfg(any(feature = "config-providers", feature = "telemetry-otlp"))]
pub(in crate::admin::management) mod runtime;
pub(in crate::admin::management) mod wire;
