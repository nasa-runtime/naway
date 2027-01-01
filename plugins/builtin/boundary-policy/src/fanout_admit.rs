//! 本地散发在首次入队前核对三种互不替代的资源上限。

use naway_plugin::fanout_admit::{Batch, Descriptor};

pub const FANOUT: Descriptor = Descriptor {
    id: "naway.fanout",
    api: 1,
    entry: "admit",
    implementation: include_bytes!("fanout_admit.rs"),
    admit,
};

/// 业务作用: 防止唯一帧较小的请求通过大量接收方放大实际投递成本。
///
/// 参数说明:
/// - `batch`：有界枚举得到的准确受众数、帧长度与独立资源上限。
///
/// 返回: 所有资源均能覆盖该批次时批准，乘积上溢或任一资源不足时拒绝整批。
fn admit(batch: Batch) -> bool {
    batch.members <= batch.limit.members
        && batch.payload_bytes <= batch.limit.payload_bytes
        && batch
            .members
            .checked_mul(batch.payload_bytes)
            .is_some_and(|bytes| bytes <= batch.limit.delivery_bytes)
}
