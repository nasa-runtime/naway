//! 节点持久目录仅允许固定的存储区域和程序生成的单段名称。制品与撤权记录分别取得独占权。

use crate::extensions::platform::distribution::{hex, STORE};
use anyhow::{ensure, Context, Result};
use cap_std::fs::{Dir, OpenOptions};
use std::{
    io::{ErrorKind, Write},
    path::Path,
};

pub(super) const CHECKPOINT: &str = "naway-plugin-watermark.json";
pub(super) const CLUSTER: &str = "naway-plugin-cluster.json";

/// 业务作用：识别既有集群身份，即使根水位单独丢失也不能作为未接入的普通节点运行。
///
/// 参数说明:
/// - `root`：本机独占的配置目录。
///
/// 返回：根水位或权威子目录任一保留接入证据即为真，无法确认时拒绝降级。
pub(super) fn clustered(root: &Path) -> Result<bool> {
    Ok(root.join(CLUSTER).try_exists()?
        || root
            .join("naway-plugin-authority/cluster.pin")
            .try_exists()?)
}

pub(crate) struct Files {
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

/// 业务作用：将父目录中的创建或替换操作持久化，不能把路径定位能力当作可同步的目录句柄。
///
/// 参数说明:
/// - `directory`：已固定身份的父目录。
///
/// 返回：目录元数据已经同步，无法确认落盘时向调用者报告失败。
fn sync_parent(directory: &Dir) -> Result<()> {
    // Linux 的环境目录可能仅持有 O_PATH。相对自身重新取得可读目录，避免按原始路径重新解析。
    child(directory, ".")?.into_std_file().sync_all()?;
    Ok(())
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
pub(crate) fn fetch(root: &Path, repository: &str, digest: &str) -> Result<Vec<u8>> {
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
    /// 业务作用：启动时读取独立的集群撤权前缀，不能以配置历史替代该持久事实。
    ///
    /// 参数说明:
    /// - `root`：节点独占的配置目录。
    ///
    /// 返回：不存在时为空，超长或非普通文件时中止接流。
    #[cfg(feature = "admin-grpc")]
    pub(super) fn cluster(root: &Path) -> Result<Option<Vec<u8>>> {
        let directory = Dir::open_ambient_dir(root, cap_std::ambient_authority())?;
        read(&directory, CLUSTER, 2 * 1024 * 1024)
    }

    /// 业务作用：在独占权威目录另存同步来源，根水位单独被移除时也不能绕开集群阻断。
    ///
    /// 参数说明:
    /// - `source`：已验证连续前缀的持久发行来源。
    ///
    /// 返回：已有标记必须与水位一致，首次写入或中断恢复时按同一来源补齐。
    #[cfg(feature = "admin-grpc")]
    pub(super) fn pin_cluster(&self, source: &str) -> Result<()> {
        if let Some(value) = self.read("cluster.pin", 32)? {
            ensure!(
                value == source.as_bytes(),
                "plugin revocation source differs"
            );
        } else {
            // 首份根水位已同步，只有子目录也确认同一来源后才能对外回执。
            self.stage("source.pending", source.as_bytes())?;
            self.directory
                .rename("source.pending", &self.directory, "cluster.pin")?;
            self.sync()?;
        }
        Ok(())
    }

    /// 业务作用：使用本节点独占的写入权原子保存已验签的连续前缀，不落盘短期接流许可。
    ///
    /// 参数说明:
    /// - `root`：节点独占的配置目录。
    /// - `data`：包含源身份、全部阻断事实和本机确认摘要的记录。
    ///
    /// 返回：正文及父目录均已同步后才可向权威声明确认。短写或同步失败保留保护态。
    #[cfg(feature = "admin-grpc")]
    pub(super) fn commit_cluster(&self, root: &Path, data: &[u8]) -> Result<()> {
        ensure!(
            self.writer.is_some() && data.len() <= 2 * 1024 * 1024,
            "invalid plugin revocation checkpoint"
        );
        let base = Dir::open_ambient_dir(root, cap_std::ambient_authority())?;
        self.stage("cluster.pending", data)?;
        self.directory.rename("cluster.pending", &base, CLUSTER)?;
        self.sync()?;
        sync_parent(&base)
    }

    /// 业务作用：将目录与写入权绑定到同一打开对象，避免多个导入者覆盖版本锁和任务记录。
    ///
    /// 参数说明:
    /// - `root`：当前活动配置所在目录。
    /// - `write`：只有已授权导入才可创建目录和申请排他锁。
    ///
    /// 返回：可读或独占写入的制品库，首次读取尚未创建的库时返回空值。
    pub(crate) fn open(root: &Path, write: bool) -> Result<Option<Self>> {
        Self::area(root, STORE, write)
    }

    /// 业务作用：把紧急撤权持久事务与制品导入的排他锁和临时文件完全隔离。
    ///
    /// 参数说明:
    /// - `root`：节点配置目录。
    /// - `create`：只有首次写入可以新建撤权区域。
    ///
    /// 返回：已经取得独占权的撤权区域。恢复时没有已建目录则返回空。
    pub(super) fn authority(root: &Path, create: bool) -> Result<Option<Self>> {
        let Some(mut files) = Self::area(root, "naway-plugin-authority", create)? else {
            return Ok(None);
        };
        if !create {
            // 恢复时直接锁住已核验的旧目录，不能在核验后按路径重新打开或创建空目录。
            let handle = files.directory.try_clone()?.into_std_file();
            handle.try_lock()?;
            files.writer = Some(handle);
        } else {
            // 启动后若另一实例已经写入撤权事实，必须从持久顺序重建，禁止用空内存覆盖已有水位。
            ensure!(
                Self::checkpoint(root)?.is_none()
                    && files.read("op-1.json", 8192)?.is_none()
                    && !clustered(root)?,
                "plugin authority changed since startup"
            );
        }
        Ok(Some(files))
    }

    /// 业务作用: 打开响应签封的独立私有密钥目录。
    ///
    /// 参数说明:
    /// - `root`：受信节点配置根。
    ///
    /// 返回: 返回受限只读目录。未配置或无法证明目录归属时拒绝签封候选。
    #[cfg(feature = "plugin-processor")]
    pub(super) fn response_seal_keys(root: &Path) -> Result<Self> {
        Self::area(root, "naway-response-seal-keys", false)?
            .context("response seal key directory missing")
    }

    /// 业务作用: 打开部署方预先初始化的业务防重权威。
    ///
    /// 参数说明:
    /// - `root`：实际配置代使用的固定节点目录。
    /// - `write`：本次需要原子登记或取消时取得独占权。
    ///
    /// 返回: 已核验的目录句柄。缺失时不创建空账本，避免丢失状态后重新放行业务。
    #[cfg(feature = "plugin-processor")]
    pub(super) fn operation_claims(root: &Path, write: bool) -> Result<Self> {
        let mut files = Self::area(root, "naway-operation-claims", false)?
            .context("operation claim authority missing")?;
        if write {
            let handle = files.directory.try_clone()?.into_std_file();
            handle.try_lock()?;
            files.writer = Some(handle);
        }
        Ok(files)
    }

    /// 业务作用: 核对防重持久目录在候选与请求之间仍指向原始对象。
    ///
    /// 参数说明: 无。
    ///
    /// 返回: 本机目录设备与节点号，无法证明时拒绝受理。
    #[cfg(feature = "plugin-processor")]
    pub(super) fn claim_directory_identity(&self) -> Result<(u64, u64)> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let metadata = self.directory.try_clone()?.into_std_file().metadata()?;
            Ok((metadata.dev(), metadata.ino()))
        }
        #[cfg(not(unix))]
        anyhow::bail!("operation claim authority requires durable directory identity")
    }

    /// 业务作用: 检查指定防重域是否还能新增不可覆盖的业务键。
    ///
    /// 参数说明:
    /// - `prefix`：宿主从受信作用域构造的固定文件名前缀。
    /// - `limit`：该域可保留的最大记录数。
    ///
    /// 返回: 容量尚足时通过，达到上限或无法读取时阻止新的业务移交。
    #[cfg(feature = "plugin-processor")]
    pub(super) fn check_operation_capacity(&self, prefix: &str, limit: usize) -> Result<()> {
        let mut count = 0;
        for entry in self.directory.entries()? {
            let entry = entry?;
            if entry
                .file_name()
                .to_str()
                .is_some_and(|name| name.starts_with(prefix))
            {
                count += 1;
                ensure!(count < limit, "operation claim capacity reached");
            }
        }
        Ok(())
    }

    /// 业务作用: 删除已证明没有移交的原防重凭据。
    ///
    /// 参数说明:
    /// - `name`：写锁内已经核对原租约的确切记录名。
    ///
    /// 返回: 同步删除后才允许同一业务键重新取得执行资格。
    #[cfg(feature = "plugin-processor")]
    pub(super) fn cancel_operation_claim(&self, name: &str) -> Result<()> {
        ensure!(
            self.writer.is_some()
                && name.starts_with("claim-")
                && name.ends_with(".json")
                && name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.')),
            "invalid operation claim deletion"
        );
        self.directory.remove_file(name)?;
        self.sync()
    }

    /// 业务作用：把存储区域与打开的目录对象绑定，防止另一个服务身份替换持久记录。
    ///
    /// 参数说明:
    /// - `root`：固定节点目录。
    /// - `area`：由平台代码选择的子目录。
    /// - `write`：是否允许首次创建和申请写锁。
    ///
    /// 返回：受管的读句柄或独占写句柄；无法确认目录权限和持有者时拒绝。
    fn area(root: &Path, area: &str, write: bool) -> Result<Option<Self>> {
        let base = Dir::open_ambient_dir(root, cap_std::ambient_authority())?;
        let directory = match child(&base, area) {
            Ok(dir) => dir,
            Err(err) if err.kind() == ErrorKind::NotFound => {
                if !write {
                    return Ok(None);
                }
                // 目录包含受控材料，只允许本机服务身份进入，创建后先持久化其父目录项。
                #[cfg(unix)]
                {
                    use cap_std::fs::{DirBuilder, DirBuilderExt};
                    let mut builder = DirBuilder::new();
                    builder.mode(0o700);
                    if let Err(error) = base.create_dir_with(area, &builder) {
                        if error.kind() != ErrorKind::AlreadyExists {
                            return Err(error.into());
                        }
                    }
                }
                sync_parent(&base)?;
                child(&base, area)?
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
                "private plugin storage directory required"
            );
        }
        let writer = if write {
            // 锁覆盖该存储区域的持久事务，进程异常退出时由操作系统回收。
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
    pub(crate) fn busy(&self) -> Result<bool> {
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
    pub(crate) fn read(&self, name: &str, limit: usize) -> Result<Option<Vec<u8>>> {
        read(&self.directory, name, limit)
    }

    /// 业务作用：在独占锁内清理本次事务的暂存项，不允许从请求正文指定删除目标。
    ///
    /// 参数说明:
    /// - `name`：账本或包写入流程生成的临时名称。
    ///
    /// 返回：只删除指定的暂存项，缺失视为已经清理。
    pub(crate) fn discard(&self, name: &str) -> Result<()> {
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
    pub(crate) fn stage(&self, name: &str, data: &[u8]) -> Result<()> {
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
    pub(crate) fn publish(&self, name: &str, target: &str) -> Result<()> {
        ensure!(self.writer.is_some(), "artifact writer required");
        if target == "index.json" {
            self.directory.rename(name, &self.directory, target)?;
        } else {
            // 只允许创建新名称，崩溃后可复验同一内容再清理暂存链接。
            self.directory.hard_link(name, &self.directory, target)?;
        }
        self.sync()
    }

    /// 业务作用：从独立于撤权子目录的固定位置读取最后确认的操作，识别整目录缺失和旧副本覆盖。
    ///
    /// 参数说明:
    /// - `root`：节点固定的配置目录。
    ///
    /// 返回：首次启用前返回空；已有水位必须是有界普通文件，签名由权威恢复逻辑复验。
    pub(super) fn checkpoint(root: &Path) -> Result<Option<Vec<u8>>> {
        let directory = Dir::open_ambient_dir(root, cap_std::ambient_authority())?;
        read(&directory, CHECKPOINT, 8192)
    }

    /// 业务作用：先持久化追加顺序，再在配置根登记独立水位，不能把目录丢失误判为从未撤权。
    ///
    /// 参数说明:
    /// - `root`：持有撤权子目录的固定节点目录。
    /// - `bytes`：本次已追加并签名的完整记录。
    ///
    /// 返回：两个目录项均已同步才算本机确认，写入中断后可按同一操作重试。
    pub(super) fn confirm_record(&self, root: &Path, bytes: &[u8]) -> Result<()> {
        ensure!(self.writer.is_some(), "plugin writer required");
        self.sync()?;
        let base = Dir::open_ambient_dir(root, cap_std::ambient_authority())?;
        // 向上层发布独立副本，不能靠修改一份文件同时改写本地顺序和已确认水位。
        self.stage("checkpoint.pending", bytes)?;
        self.directory
            .rename("checkpoint.pending", &base, CHECKPOINT)?;
        sync_parent(&base)?;
        self.discard("index.next")
    }

    /// 业务作用：在许可切换临界区内只追加一个已刷盘的撤权记录，不覆盖已有的范围水位。
    ///
    /// 参数说明:
    /// - `target`：以顺序号构造的不可变记录名。
    ///
    /// 返回：成功后该记录已可见，调用方必须同步目录后才能确认持久化。
    pub(super) fn append_record(&self, target: &str) -> Result<()> {
        ensure!(self.writer.is_some(), "plugin writer required");
        self.directory
            .hard_link("index.next", &self.directory, target)?;
        Ok(())
    }

    /// 业务作用：保证目标名称已经持久化后才发布指向它的回执。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：目录同步完成，任何失败都不能报告已持久提交。
    pub(super) fn sync(&self) -> Result<()> {
        self.directory.try_clone()?.into_std_file().sync_all()?;
        Ok(())
    }
}
