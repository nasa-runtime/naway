//! Naway 可执行入口。

extern crate naway as gateway;
mod app;

// Linux 转发路径使用进程分配器，减少短命协议对象对共享分配器的竞争。
#[cfg(all(target_os = "linux", target_env = "gnu"))]
#[global_allocator]
static GLOBAL_ALLOCATOR: mimalloc::MiMalloc = mimalloc::MiMalloc;

/// 业务作用：建立异步运行时并执行网关进程生命周期。
///
/// 参数说明: 无。
///
/// 返回：正常停机返回成功；启动或运行失败返回非零退出状态。
fn main() -> anyhow::Result<()> {
    // 本机插件子进程只处理匿名管道消息，不初始化网关监听、配置来源、凭据或日志出口。
    #[cfg(feature = "lua-scripts")]
    if std::env::args_os().skip(1).eq(["--naway-lua-worker"]) {
        return naway_plugin::lua::serve();
    }
    #[cfg(all(unix, feature = "wasm-plugins"))]
    if std::env::args_os().skip(1).eq(["--naway-wasm-worker"]) {
        return gateway::extensions::platform::serve_wasm_worker();
    }
    let mut runtime = tokio::runtime::Builder::new_multi_thread();
    // 多路复用的长连接会持续唤醒就绪任务。缩短两次 I/O 检查之间的调度间隔，
    // 让回源套接字和下游写窗口及时获得进展，同时保留一批任务分摊系统调用成本。
    runtime.enable_all().event_interval(11);
    #[cfg(debug_assertions)]
    {
        // 调试构建保留未内联的模型转发与协议栈帧。为工作线程预留栈，避免协议叠加时终止整个网关。
        const MIN_WORKER_STACK_BYTES: usize = 4 * 1024 * 1024;
        let requested_stack = std::env::var("RUST_MIN_STACK")
            .ok()
            .and_then(|value| value.parse::<usize>().ok())
            .unwrap_or(MIN_WORKER_STACK_BYTES);
        runtime.thread_stack_size(requested_stack.max(MIN_WORKER_STACK_BYTES));
    }
    runtime.build()?.block_on(app::run())
}
