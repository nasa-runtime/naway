//! 本机批准只覆盖一条路由的前台新鲜缓存回填。

use naway_plugin::cache_miss_admit::{Descriptor, Miss};

pub const CACHE_MISS: Descriptor = Descriptor {
    id: "naway.cache",
    api: 1,
    entry: "admit_miss",
    implementation: include_bytes!("cache_miss_admit.rs"),
    admit,
};

/// 业务作用: 在宿主确认实际未命中后核对该路由获准发起回填。
///
/// 参数说明:
/// - `miss`：部署方对当前候选回填的独立授权。
///
/// 返回: 所属路由已获批准时允许继续，拒绝时不申请回源资源。
fn admit(miss: Miss) -> bool {
    miss.approved
}
