//! 执行器的固定故障分类与进程重建节流。诊断只使用可证明的事件，不输出插件原始错误。

use std::sync::atomic::{AtomicU64, Ordering};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Fault {
    Capacity,
    Timeout,
    #[cfg(any(feature = "lua-scripts", all(unix, feature = "wasm-plugins")))]
    Callback,
    #[cfg(any(
        feature = "lua-scripts",
        all(unix, feature = "wasm-plugins"),
        feature = "native-plugins"
    ))]
    WorkerExit,
    #[cfg(any(
        feature = "lua-scripts",
        all(unix, feature = "wasm-plugins"),
        feature = "native-plugins"
    ))]
    Channel,
    #[cfg(any(feature = "lua-scripts", all(unix, feature = "wasm-plugins")))]
    Restart,
    #[cfg(any(
        feature = "lua-scripts",
        all(unix, feature = "wasm-plugins"),
        feature = "native-plugins"
    ))]
    Backoff,
    #[cfg(feature = "plugin-processor")]
    Transport,
    InvalidReply,
    Unavailable,
}

impl Fault {
    /// 业务作用：选择稳定且不含业务内容的执行结果分类。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：统一用于运行日志和管理面统计的固定名称。
    pub(super) fn name(self) -> &'static str {
        match self {
            Self::Capacity => "capacity",
            Self::Timeout => "timeout",
            #[cfg(any(feature = "lua-scripts", all(unix, feature = "wasm-plugins")))]
            Self::Callback => "callback_failed",
            #[cfg(any(
                feature = "lua-scripts",
                all(unix, feature = "wasm-plugins"),
                feature = "native-plugins"
            ))]
            Self::WorkerExit => "worker_exit",
            #[cfg(any(
                feature = "lua-scripts",
                all(unix, feature = "wasm-plugins"),
                feature = "native-plugins"
            ))]
            Self::Channel => "worker_channel",
            #[cfg(any(feature = "lua-scripts", all(unix, feature = "wasm-plugins")))]
            Self::Restart => "worker_start",
            #[cfg(any(
                feature = "lua-scripts",
                all(unix, feature = "wasm-plugins"),
                feature = "native-plugins"
            ))]
            Self::Backoff => "restart_backoff",
            #[cfg(feature = "plugin-processor")]
            Self::Transport => "remote_transport",
            Self::InvalidReply => "invalid_reply",
            Self::Unavailable => "unavailable",
        }
    }

    /// 业务作用：进程失控、握手失败和通道异常不能按普通可选依赖忽略。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：仅可报告的常规调用故障允许由可选步骤决定是否继续。
    pub(super) fn recoverable(self) -> bool {
        match self {
            Self::Timeout | Self::Capacity => true,
            #[cfg(any(feature = "lua-scripts", all(unix, feature = "wasm-plugins")))]
            Self::Callback => true,
            _ => false,
        }
    }
}

#[derive(Default)]
pub(super) struct Counters {
    timeout: AtomicU64,
    capacity: AtomicU64,
    callback: AtomicU64,
    exits: AtomicU64,
    channel: AtomicU64,
    start: AtomicU64,
    backoff: AtomicU64,
    transport: AtomicU64,
    invalid_reply: AtomicU64,
    unavailable: AtomicU64,
}

impl Counters {
    /// 业务作用：只为已选定的单次终态累加一个分类，取消不推断为崩溃。
    ///
    /// 参数说明:
    /// - `fault`：活动调用观察到的唯一故障。
    ///
    /// 返回：更新一项计数，无阻塞等待或日志副作用。
    pub(super) fn record(&self, fault: Fault) {
        let field = match fault {
            Fault::Timeout => &self.timeout,
            Fault::Capacity => &self.capacity,
            #[cfg(any(feature = "lua-scripts", all(unix, feature = "wasm-plugins")))]
            Fault::Callback => &self.callback,
            #[cfg(any(
                feature = "lua-scripts",
                all(unix, feature = "wasm-plugins"),
                feature = "native-plugins"
            ))]
            Fault::WorkerExit => &self.exits,
            #[cfg(any(
                feature = "lua-scripts",
                all(unix, feature = "wasm-plugins"),
                feature = "native-plugins"
            ))]
            Fault::Channel => &self.channel,
            #[cfg(any(feature = "lua-scripts", all(unix, feature = "wasm-plugins")))]
            Fault::Restart => &self.start,
            #[cfg(any(
                feature = "lua-scripts",
                all(unix, feature = "wasm-plugins"),
                feature = "native-plugins"
            ))]
            Fault::Backoff => &self.backoff,
            #[cfg(feature = "plugin-processor")]
            Fault::Transport => &self.transport,
            Fault::InvalidReply => &self.invalid_reply,
            Fault::Unavailable => &self.unavailable,
        };
        field.fetch_add(1, Ordering::Relaxed);
    }

    /// 业务作用：按入口展示累计故障来源，避免把程序失败和宿主期限合并成进程异常。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：当前计划中的各类计数，不推断未观测的远端原因。
    pub(super) fn describe(&self) -> serde_json::Value {
        serde_json::json!({
            "capacity":self.capacity.load(Ordering::Relaxed),
            "timeout":self.timeout.load(Ordering::Relaxed),
            "callback_failed":self.callback.load(Ordering::Relaxed),
            "worker_exit":self.exits.load(Ordering::Relaxed),
            "worker_channel":self.channel.load(Ordering::Relaxed),
            "worker_start":self.start.load(Ordering::Relaxed),
            "restart_backoff":self.backoff.load(Ordering::Relaxed),
            "remote_transport":self.transport.load(Ordering::Relaxed),
            "invalid_reply":self.invalid_reply.load(Ordering::Relaxed),
            "unavailable":self.unavailable.load(Ordering::Relaxed),
        })
    }
}
