//! 节点选择与网关并列安装的固定运行器，业务包没有指定可执行文件的权限。

use anyhow::{ensure, Context, Result};
use sha2::{Digest, Sha256};
use std::{
    fs::{File, OpenOptions},
    io::Read,
    os::{
        fd::AsRawFd,
        unix::{
            fs::{MetadataExt, OpenOptionsExt},
            process::CommandExt,
        },
    },
    process::Command,
    sync::Arc,
};

pub struct Runner {
    executable: File,
    digest: String,
}

impl Runner {
    /// 业务作用：固定节点程序的唯一安装位置，部署变更观察和实际打开必须选择同一路径。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：宿主可执行文件所在目录下的受管程序名，无法定位宿主时不猜测搜索目录。
    pub fn path() -> std::io::Result<std::path::PathBuf> {
        Ok(std::env::current_exe()?.with_file_name("naway-plugin-runner"))
    }

    /// 业务作用：独立于业务包核对安装位置、文件身份与节点批准的可执行摘要。
    ///
    /// 参数说明:
    /// - `expected`：网关部署锁指定的运行器摘要。离线工具显式调用时可按工具所在的受信安装目录选择。
    ///
    /// 返回：本代持有的可执行文件及摘要，链接、非普通文件、可被其他身份改写或摘要不符时失败。
    pub fn installed(expected: Option<&str>) -> Result<Arc<Self>> {
        ensure!(super::supported(), "isolation_unavailable");
        let path = Self::path()?;
        let executable = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open(path)
            .context("runner_missing")?;
        let metadata = executable.metadata()?;
        // 线上进程不能修改运行器本身。只允许由系统账户控制的普通程序，禁止 setuid 与 setgid。
        let local_owner = expected.is_none() && metadata.uid() == unsafe { libc::geteuid() };
        ensure!(
            metadata.is_file()
                && (metadata.uid() == 0 || local_owner)
                && metadata.mode() & 0o6022 == 0
                && metadata.mode() & 0o111 != 0
                && (1..=128 * 1024 * 1024).contains(&metadata.len()),
            "runner_identity_rejected"
        );
        let mut hash = Sha256::new();
        let size = std::io::copy(&mut (&executable).take(metadata.len() + 1), &mut hash)?;
        let digest = format!("sha256:{:x}", hash.finalize());
        ensure!(
            size == metadata.len() && expected.is_none_or(|value| value == digest),
            "runner_digest_mismatch"
        );
        Ok(Arc::new(Self {
            executable,
            digest,
        }))
    }

    /// 业务作用：向节点提供受信进程实际打开的可执行内容标识。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：本代固定运行器的 SHA-256 标识，不包含路径。
    pub fn digest(&self) -> &str {
        &self.digest
    }

    /// 业务作用：使用已核对的同一打开文件启动受控进程，避免重建时按路径选中未批准的新文件。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：固定程序名的子进程命令，调用方还需清空环境并提供专用连接。
    pub(super) fn command(&self) -> Command {
        let mut command = Command::new(format!("/proc/self/fd/{}", self.executable.as_raw_fd()));
        command.arg0("naway-plugin-runner");
        command
    }
}
