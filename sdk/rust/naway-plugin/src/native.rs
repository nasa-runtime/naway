//! 仅处理签名包选中的本机调用。宿主只读 ELF 和消息，动态加载仅发生在受限进程中。

#[cfg(unix)]
mod executable;
mod image;
#[cfg(all(
    feature = "native-runner",
    target_os = "linux",
    target_env = "gnu",
    target_arch = "aarch64"
))]
mod isolation;
#[cfg(unix)]
mod process;
#[cfg(all(
    feature = "native-runner",
    target_os = "linux",
    target_env = "gnu",
    target_arch = "aarch64"
))]
mod runner;
#[cfg(unix)]
mod wire;

#[cfg(unix)]
pub use executable::Runner;
pub use image::Image;
#[cfg(unix)]
pub use process::{Plan, Process};

pub const PROFILE: &str = "native-local-v1";
pub const TARGET: &str = "aarch64-unknown-linux-gnu";
pub const RUNNER: &str = "naway-native-linux-gnu/1";
pub const DESCRIBE_LIMIT: usize = 64 * 1024;
pub const MESSAGE_LIMIT: usize = 128 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Limits {
    pub input: usize,
    pub output: usize,
    pub diagnostics: bool,
}

impl Limits {
    /// 业务作用：在分配缓冲区前固定单次操作、信封上限和允许的 IPC 版本。
    ///
    /// 参数说明:
    /// - `version`：从签名入口取得的 ABI 代号。
    ///
    /// 返回：协商操作的编号，旧协议无法接收诊断信封，越界预算直接拒绝。
    fn operation(self, version: u16) -> anyhow::Result<u8> {
        anyhow::ensure!(
            matches!(version, 1 | 2)
                && (1..=MESSAGE_LIMIT).contains(&self.input)
                && (1..=MESSAGE_LIMIT).contains(&self.output)
                && (!self.diagnostics || version == 2),
            "invalid native operation limits"
        );
        Ok(if self.diagnostics {
            3
        } else {
            2
        })
    }
}

/// 业务作用：区分有受信启动器实现的平台与只能离线查验包的平台。
///
/// 参数说明: 无。
///
/// 返回：仅编译目标匹配时为真，实际可用性还须逐进程验证内核隔离能力。
pub const fn supported() -> bool {
    cfg!(all(
        target_os = "linux",
        target_env = "gnu",
        target_arch = "aarch64"
    ))
}

/// 业务作用：在初始化业务运行时之前进入原生子进程，只从父进程的专用通道接收程序。
///
/// 参数说明: 无。
///
/// 返回：服务结束时退出进程，隔离、加载或通信失败均不启用任何备用执行入口。
#[cfg(feature = "native-runner")]
pub fn serve() -> ! {
    #[cfg(all(target_os = "linux", target_env = "gnu", target_arch = "aarch64"))]
    {
        // 库的全局析构与退出处理器不能影响监督器收口，退出时由内核销毁整个地址空间。
        let code = if runner::serve().is_ok() {
            0
        } else {
            1
        };
        unsafe { libc::_exit(code) }
    }
    #[cfg(not(all(target_os = "linux", target_env = "gnu", target_arch = "aarch64")))]
    std::process::exit(1)
}
