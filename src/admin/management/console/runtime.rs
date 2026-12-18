//! 来源与诊断共用进程级有界槽；节点只保留原请求短期决定，不创建另一套动作调度器。

use super::{delivery::Offer, receipts::Receipts};
use std::{collections::BTreeMap, sync::Arc};

pub(in crate::admin::management) struct Runtime {
    pub deliveries: parking_lot::Mutex<BTreeMap<String, Arc<Offer>>>,
    pub requests: Arc<tokio::sync::Semaphore>,
    pub receipts: parking_lot::Mutex<Receipts>,
    pub node_jobs: Arc<tokio::sync::Semaphore>,
}

impl Default for Runtime {
    /// 业务作用：固定全管理端四份请求与本节点一份实际工作，短期收据跨受信Admin连接共用。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：空槽和固定许可，不创建线程、周期任务、连接或数据库资源。
    fn default() -> Self {
        Self {
            deliveries: parking_lot::Mutex::new(BTreeMap::new()),
            requests: Arc::new(tokio::sync::Semaphore::new(4)),
            receipts: parking_lot::Mutex::new(Receipts::default()),
            node_jobs: Arc::new(tokio::sync::Semaphore::new(1)),
        }
    }
}

#[derive(Clone, Copy)]
pub(in crate::admin::management) struct Capabilities {
    pub at: std::time::Instant,
    pub sources_supported: bool,
    pub sources_enabled: bool,
    pub sources_configured: bool,
    pub diagnostics_supported: bool,
    pub diagnostics_enabled: bool,
    pub diagnostics_configured: bool,
    pub center_observations: Option<crate::upstream::centers::Overview>,
}

impl Capabilities {
    /// 业务作用：只允许当前节点独立声明的明确领域；来源读取同意不能授权诊断或反向授权。
    ///
    /// 参数说明：
    /// - `family`：本请求唯一业务领域。
    ///
    /// 返回：同代新鲜能力、显式同意和实际业务配置同时成立时为真；未协商、关闭或未配置均拒绝。
    pub fn allows(&self, family: super::model::Family) -> bool {
        self.at.elapsed() <= crate::admin::management::FRESHNESS
            && match family {
                super::model::Family::Sources => {
                    self.sources_supported && self.sources_enabled && self.sources_configured
                }
                super::model::Family::Diagnostics => {
                    self.diagnostics_supported
                        && self.diagnostics_enabled
                        && self.diagnostics_configured
                }
            }
    }
}
