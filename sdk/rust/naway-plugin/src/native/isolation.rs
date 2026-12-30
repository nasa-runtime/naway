//! Linux 原生启动器。只在受限非特权进程中打开已封存的本代库。

use anyhow::{ensure, Context, Result};
use libloading::os::unix::{Library, RTLD_LOCAL, RTLD_NOW};
use std::{
    collections::BTreeSet,
    fs::File,
    io::Write,
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::fs::MetadataExt,
    },
    path::Path,
};

/// 业务作用：在读取启动数据之前剥离继承句柄，确认父端、非特权身份和死亡联动。
///
/// 参数说明: 无。
///
/// 返回：只保留匿名连接和空标准输出的受限进程，身份、能力或内核策略不符时失败。
pub(super) fn initialize() -> Result<()> {
    let mut peer = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut len = std::mem::size_of_val(&peer) as libc::socklen_t;
    // runner 使用标准输入位置上的专用全双工连接，不继承监听、管理、配置或日志句柄。
    unsafe {
        ensure!(
            libc::syscall(libc::SYS_close_range, 3u32, u32::MAX, 0u32) == 0,
            "cannot close inherited descriptors"
        );
        ensure!(
            libc::getsockopt(
                0,
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&mut peer as *mut libc::ucred).cast(),
                &mut len
            ) == 0
                && peer.uid == libc::geteuid()
                && peer.uid == libc::getuid()
                && peer.uid != 0
                && peer.gid != 0
                && peer.gid == libc::getegid()
                && peer.gid == libc::getgid(),
            "native identity unavailable"
        );
        ensure!(
            libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) == 0
                && libc::getppid() == peer.pid
                && peer.pid > 0,
            "native supervisor missing"
        );
        ensure!(
            libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) == 0
                && libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0
                && libc::prctl(
                    libc::PR_CAP_AMBIENT,
                    libc::PR_CAP_AMBIENT_CLEAR_ALL,
                    0,
                    0,
                    0
                ) == 0,
            "native privilege reduction failed"
        );
    }
    ensure!(
        std::env::vars_os().next().is_none(),
        "unexpected native environment"
    );
    let status = std::fs::read_to_string("/proc/self/status")?;
    // 既有映射不会因 setrlimit 自动缩小。给校验、封存和立即重定位留出空间后才准许传入主库。
    let reserved = status
        .lines()
        .find_map(|line| line.strip_prefix("VmSize:"))
        .and_then(|value| value.split_whitespace().next())
        .context("native memory accounting unavailable")?
        .parse::<u64>()?;
    ensure!(reserved <= 384 * 1024, "native address space exhausted");
    for key in ["CapInh:", "CapPrm:", "CapEff:", "CapAmb:"] {
        let value = status
            .lines()
            .find_map(|line| line.strip_prefix(key))
            .context("missing process capability")?;
        ensure!(
            u64::from_str_radix(value.trim(), 16)? == 0,
            "native capabilities not empty"
        );
    }
    // 硬上限覆盖静态解析与库构造函数，不能等到业务入口首次调用再收紧。
    limit(libc::RLIMIT_CORE, 0)?;
    limit(libc::RLIMIT_NOFILE, 16)?;
    limit(libc::RLIMIT_NPROC, 1)?;
    limit(libc::RLIMIT_AS, 512 * 1024 * 1024)?;
    limit(libc::RLIMIT_CPU, 120)?;
    Ok(())
}

/// 业务作用：把资源的软硬上限同时收紧，保留部署环境已经施加的更小限制。
///
/// 参数说明:
/// - `resource`：Linux 资源种类。
/// - `maximum`：隔离档允许的单进程上限。
///
/// 返回：内核接受新限制才成功，不允许以提升继承额度的方式启动。
fn limit(resource: libc::__rlimit_resource_t, maximum: u64) -> Result<()> {
    let mut limits = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    unsafe {
        ensure!(
            libc::getrlimit(resource, &mut limits) == 0,
            "native resource unavailable"
        );
        limits.rlim_cur = limits.rlim_cur.min(maximum);
        limits.rlim_max = limits.rlim_cur;
        ensure!(
            libc::setrlimit(resource, &limits) == 0,
            "native resource limit rejected"
        );
    }
    Ok(())
}

/// 业务作用：创建无目录项、不可写且不可改变长度的独立库映像，隔离检查与装载之间的文件替换。
///
/// 参数说明:
/// - `bytes`：按父进程摘要复验的主库。
///
/// 返回：保持到动态加载完成的封存文件，内核不能确认全部封印时拒绝继续。
pub(super) fn seal(bytes: &[u8]) -> Result<File> {
    let fd = unsafe {
        libc::memfd_create(
            c"naway-library".as_ptr(),
            libc::MFD_ALLOW_SEALING | libc::MFD_CLOEXEC,
        )
    };
    ensure!(fd >= 0, "native memory file unavailable");
    let mut file = unsafe { File::from_raw_fd(fd) };
    file.write_all(bytes)?;
    let seals = libc::F_SEAL_SEAL | libc::F_SEAL_SHRINK | libc::F_SEAL_GROW | libc::F_SEAL_WRITE;
    ensure!(
        unsafe {
            libc::fcntl(file.as_raw_fd(), libc::F_ADD_SEALS, seals) == 0
                && libc::fcntl(file.as_raw_fd(), libc::F_GET_SEALS) == seals
        },
        "native library not sealed"
    );
    limit(libc::RLIMIT_FSIZE, 0)?;
    Ok(file)
}

/// 业务作用：仅从平台固定的受信运行库目录预装系统依赖，拒绝通过业务包选择搜索路径。
///
/// 参数说明:
/// - `names`：已从动态段核对的系统库名称。
///
/// 返回：保持到业务进程退出的系统库句柄，非系统所有、可被其他身份改写或缺失的库均失败。
pub(super) fn system_libraries(names: &BTreeSet<String>) -> Result<Vec<Library>> {
    let root = Path::new("/usr/lib/aarch64-linux-gnu");
    let mut libraries = Vec::new();
    for name in names {
        let path = root.join(name).canonicalize()?;
        ensure!(path.starts_with(root), "invalid system library");
        for ancestor in path.ancestors() {
            let metadata = ancestor.symlink_metadata()?;
            ensure!(
                metadata.uid() == 0 && metadata.mode() & 0o022 == 0 && !metadata.is_symlink(),
                "untrusted system library"
            );
        }
        // 此处仅装载节点固定的系统库，业务库必须等文件视图与系统调用策略全部生效。
        let handle = unsafe { Library::open(Some(&path), RTLD_NOW | RTLD_LOCAL)? };
        libraries.push(handle);
    }
    Ok(libraries)
}

/// 业务作用：在任何业务构造函数可能运行之前关闭文件、网络、派生进程和调试访问能力。
///
/// 参数说明: 无。
///
/// 返回：Landlock 与系统调用限制全部生效才允许进入动态加载器。
pub(super) fn restrict() -> Result<()> {
    // Landlock 的空规则集拒绝真实目录树。匿名封存文件不在目录树内，可以通过已持有的描述符装载。
    let version = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            std::ptr::null::<u8>(),
            0usize,
            1u32,
        )
    };
    ensure!(version >= 3, "native file isolation unavailable");
    let rights: u64 = (1 << 15) - 1;
    let fd = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            &rights,
            std::mem::size_of_val(&rights),
            0u32,
        )
    };
    ensure!(fd >= 0, "native file rules unavailable");
    let rules = unsafe { OwnedFd::from_raw_fd(fd as i32) };
    ensure!(
        unsafe { libc::syscall(libc::SYS_landlock_restrict_self, rules.as_raw_fd(), 0u32) } == 0,
        "native file restriction failed"
    );
    drop(rules);
    syscall_filter()
}

/// 业务作用：限制原生代码只使用当前进程内存、时钟、现有连接和只读装载所需的内核接口。
///
/// 参数说明: 无。
///
/// 返回：内核安装并验证调用过滤器时成功，未知架构终止进程，名单外操作统一返回 EPERM。
fn syscall_filter() -> Result<()> {
    use libc::*;
    // 仅有 AArch64 小端版本的 seccomp_data 偏移和系统调用表经过选择，不能套到其他 ABI。
    const AUDIT_AARCH64: u32 = 0xc00000b7;
    const LOAD: u32 = BPF_LD | BPF_W | BPF_ABS;
    const EQ: u32 = BPF_JMP | BPF_JEQ | BPF_K;
    const RET: u32 = BPF_RET | BPF_K;
    const DENY: u32 = SECCOMP_RET_ERRNO | EPERM as u32;
    let op = |code: u32, jt, jf, k| sock_filter {
        code: code as u16,
        jt,
        jf,
        k,
    };
    let mut filter = vec![
        op(LOAD, 0, 0, 4),
        op(EQ, 1, 0, AUDIT_AARCH64),
        op(RET, 0, 0, SECCOMP_RET_KILL_PROCESS),
        op(LOAD, 0, 0, 0),
        // 动态加载器只能只读重新打开已封存的映像。Landlock 同时拒绝真实目录中的文件。
        op(EQ, 0, 4, SYS_openat as u32),
        op(LOAD, 0, 0, 32),
        op(EQ, 1, 0, (O_RDONLY | O_CLOEXEC) as u32),
        op(RET, 0, 0, DENY),
        op(RET, 0, 0, SECCOMP_RET_ALLOW),
    ];
    for number in [
        SYS_close,
        SYS_read,
        SYS_readv,
        SYS_pread64,
        SYS_lseek,
        SYS_fstat,
        SYS_newfstatat,
        SYS_write,
        SYS_writev,
        SYS_recvfrom,
        SYS_sendto,
        SYS_mmap,
        SYS_munmap,
        SYS_mremap,
        SYS_mprotect,
        SYS_madvise,
        SYS_brk,
        SYS_futex,
        SYS_clock_gettime,
        SYS_gettimeofday,
        SYS_clock_nanosleep,
        SYS_nanosleep,
        SYS_sched_yield,
        SYS_getpid,
        SYS_gettid,
        SYS_getuid,
        SYS_geteuid,
        SYS_getgid,
        SYS_getegid,
        SYS_getrandom,
        SYS_rt_sigprocmask,
        SYS_rt_sigreturn,
        SYS_sigaltstack,
        SYS_restart_syscall,
        SYS_exit,
        SYS_exit_group,
    ] {
        filter.push(op(EQ, 0, 1, number as u32));
        filter.push(op(RET, 0, 0, SECCOMP_RET_ALLOW));
    }
    filter.push(op(RET, 0, 0, DENY));
    let program = sock_fprog {
        len: filter.len().try_into()?,
        filter: filter.as_mut_ptr(),
    };
    ensure!(
        unsafe { prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &program, 0, 0) } == 0,
        "native syscall isolation unavailable"
    );
    Ok(())
}
