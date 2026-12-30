//! 制品库只读写配置根内的固定子目录。业务请求只能提供预登记的仓库名与摘要。

use crate::extensions::platform::distribution::{hex, STORE};
use anyhow::{ensure, Context, Result};
use cap_std::fs::{Dir, OpenOptions};
use std::{
    io::{ErrorKind, Write},
    path::Path,
};

pub(super) struct Files {
    directory: Dir,
    writer: Option<std::fs::File>,
}

/// 业务作用：统一禁止链接跟随，读取设备等特殊文件时也不能卡住验证线程。
///
/// 参数说明:
/// - `directory`：要求目标是受管目录组件。
///
/// 返回：只读的受限打开方式，不具备可靠文件语义的平台拒绝导入。
fn options(directory: bool) -> Result<OpenOptions> {
    #[cfg(unix)]
    {
        use cap_std::fs::OpenOptionsExt;
        let mut options = OpenOptions::new();
        options.read(true).custom_flags(
            libc::O_NOFOLLOW
                | libc::O_NONBLOCK
                | if directory {
                    libc::O_DIRECTORY
                } else {
                    0
                },
        );
        Ok(options)
    }
    #[cfg(not(unix))]
    {
        let _ = directory;
        anyhow::bail!("artifact storage requires durable directory operations")
    }
}

/// 业务作用：逐段取得受信目录能力，拒绝仓库别名或制品库通过链接跳到另一位置。
///
/// 参数说明:
/// - `parent`：已打开的上级目录。
/// - `name`：平台固定名称或预登记的单段别名。
///
/// 返回：与本次核验目录相同的打开句柄，缺失或类型不符时失败。
fn child(parent: &Dir, name: &str) -> std::io::Result<Dir> {
    let opts = options(true).map_err(std::io::Error::other)?;
    let file = parent.open_with(name, &opts)?.into_std();
    Ok(Dir::from_std_file(file))
}

/// 业务作用：从已固定的目录读取有界的普通文件，不能使用检查之前的路径重新定位。
///
/// 参数说明:
/// - `dir`：拥有材料的固定目录。
/// - `name`：程序生成的单段文件名。
/// - `limit`：本类材料允许读取的最大长度。
///
/// 返回：存在时返回完整字节，只有文件本身缺失才返回空值。
fn read(dir: &Dir, name: &str, limit: usize) -> Result<Option<Vec<u8>>> {
    let file = match dir.open_with(name, &options(false)?) {
        Ok(file) => file.into_std(),
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(err.into()),
    };
    let bytes =
        crate::io::bounded_io::read_open_file(file, Path::new(name), limit, "plugin material")?;
    Ok(Some(bytes))
}

/// 业务作用：只从命名仓库的固定内容位置取件，禁止传入路径、远端地址或可变版本标签。
///
/// 参数说明:
/// - `root`：节点配置根。
/// - `repository`：发布者策略允许的单段仓库别名。
/// - `digest`：调用方要求的制品索引摘要。
///
/// 返回：受限的单个包封套，调用方仍须核验发布者和实际索引摘要。
pub(super) fn fetch(root: &Path, repository: &str, digest: &str) -> Result<Vec<u8>> {
    naway_plugin::identifier(repository)?;
    let base = Dir::open_ambient_dir(root, cap_std::ambient_authority())?;
    let source = child(&child(&base, "naway-repositories")?, repository)?;
    read(
        &source,
        &format!("{}.nwp", hex(digest)?),
        naway_plugin::MAX_PACKAGE,
    )?
    .context("repository artifact missing")
}

impl Files {
    /// 业务作用：将目录与写入权绑定到同一打开对象，避免多个导入者覆盖版本锁和任务记录。
    ///
    /// 参数说明:
    /// - `root`：当前活动配置所在目录。
    /// - `write`：只有已授权导入才可创建目录和申请排他锁。
    ///
    /// 返回：可读或独占写入的制品库，首次读取尚未创建的库时返回空值。
    pub(super) fn open(root: &Path, write: bool) -> Result<Option<Self>> {
        let base = Dir::open_ambient_dir(root, cap_std::ambient_authority())?;
        let directory = match child(&base, STORE) {
            Ok(dir) => dir,
            Err(err) if err.kind() == ErrorKind::NotFound => {
                if !write {
                    return Ok(None);
                }
                // 目录包含待验证材料，只允许本机服务身份进入，创建后先持久化其父目录项。
                #[cfg(unix)]
                {
                    use cap_std::fs::{DirBuilder, DirBuilderExt};
                    let mut builder = DirBuilder::new();
                    builder.mode(0o700);
                    if let Err(error) = base.create_dir_with(STORE, &builder) {
                        if error.kind() != ErrorKind::AlreadyExists {
                            return Err(error.into());
                        }
                    }
                }
                base.try_clone()?.into_std_file().sync_all()?;
                child(&base, STORE)?
            }
            Err(err) => return Err(err.into()),
        };
        let handle = directory.try_clone()?.into_std_file();
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let metadata = handle.metadata()?;
            ensure!(
                metadata.mode() & 0o077 == 0 && metadata.uid() == unsafe { libc::geteuid() },
                "private artifact directory required"
            );
        }
        let writer = if write {
            // 锁覆盖任务提交、验签、内容持久化与索引切换，进程异常退出时由操作系统回收。
            handle.try_lock()?;
            Some(handle)
        } else {
            None
        };
        Ok(Some(Self {
            directory,
            writer,
        }))
    }

    /// 业务作用：在持久记录尚无终态时确认是否还有写入方，防止验证失败后一直显示处理中。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：仅当制品库存在活跃的排他事务时为真。无法检查文件锁时不推断任务结论。
    pub(super) fn busy(&self) -> Result<bool> {
        let probe = self.directory.try_clone()?.into_std_file();
        match probe.try_lock_shared() {
            Ok(()) => Ok(false),
            Err(std::fs::TryLockError::WouldBlock) => Ok(true),
            Err(std::fs::TryLockError::Error(error)) => Err(error.into()),
        }
    }

    /// 业务作用：在当前制品库中读取已提交的索引或已命名的材料。
    ///
    /// 参数说明:
    /// - `name`：固定账本名或从内容摘要生成的名称。
    /// - `limit`：该类型文件的读取上限。
    ///
    /// 返回：完整字节或缺失，异常类型、链接和过大文件一律报错。
    pub(super) fn read(&self, name: &str, limit: usize) -> Result<Option<Vec<u8>>> {
        read(&self.directory, name, limit)
    }

    /// 业务作用：在独占锁内清理本次事务的暂存项，不允许从请求正文指定删除目标。
    ///
    /// 参数说明:
    /// - `name`：账本或包写入流程生成的临时名称。
    ///
    /// 返回：只删除指定的暂存项，缺失视为已经清理。
    pub(super) fn discard(&self, name: &str) -> Result<()> {
        ensure!(
            self.writer.is_some() && (name == "index.next" || name.ends_with(".pending")),
            "invalid import staging slot"
        );
        match self.directory.remove_file(name) {
            Ok(()) => self.sync(),
            Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
            Err(err) => Err(err.into()),
        }
    }

    /// 业务作用：在包或索引首次对外可见前同步完整正文，避免短写成为有效材料。
    ///
    /// 参数说明:
    /// - `name`：独占锁保护的临时槽。
    /// - `data`：已完成大小校验的完整封套或索引。
    ///
    /// 返回：正文及目录项已同步，失败时后续重试可按原槽清理。
    pub(super) fn stage(&self, name: &str, data: &[u8]) -> Result<()> {
        self.discard(name)?;
        let mut options = options(false)?;
        options.read(false).write(true).create_new(true);
        #[cfg(unix)]
        {
            use cap_std::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = self.directory.open_with(name, &options)?;
        file.write_all(data)?;
        file.sync_all()?;
        self.sync()
    }

    /// 业务作用：以同目录原子切换提交账本，或将已验签的暂存包发布为只按摘要读取的对象。
    ///
    /// 参数说明:
    /// - `name`：已完整写入的暂存项。
    /// - `target`：账本名或制品摘要构造的不可变名称。
    ///
    /// 返回：文件目录已同步。制品遇到同名项直接拒绝，不能覆盖正在装载的字节。
    pub(super) fn publish(&self, name: &str, target: &str) -> Result<()> {
        ensure!(self.writer.is_some(), "artifact writer required");
        if target == "index.json" {
            self.directory.rename(name, &self.directory, target)?;
        } else {
            // 只允许创建新名称，崩溃后可复验同一内容再清理暂存链接。
            self.directory.hard_link(name, &self.directory, target)?;
        }
        self.sync()
    }

    /// 业务作用：保证目标名称已经持久化后才发布指向它的回执。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：目录同步完成，任何失败都不能报告已持久提交。
    fn sync(&self) -> Result<()> {
        self.directory.try_clone()?.into_std_file().sync_all()?;
        Ok(())
    }
}
