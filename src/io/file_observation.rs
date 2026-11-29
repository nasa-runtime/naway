//! 通过配置声明的精确路径补齐原生文件通知可能遗漏的变更。

use std::collections::HashMap;
use std::fs;
use std::io::ErrorKind;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::time::Duration;

use notify::{RecommendedWatcher, RecursiveMode, Watcher};
use tokio::sync::Semaphore;

pub(crate) const RECHECK_INTERVAL: Duration = Duration::from_millis(250);

// 原生通知注册或回收遇到系统等待时仍占名额，防止频繁换代堆积观察线程。
static NATIVE_WATCH_SLOTS: Semaphore = Semaphore::const_new(64);

pub(crate) struct NativeFileWatch {
    _stop: mpsc::Sender<()>,
}

/// 业务作用：在独立线程持有原生通知，使精确路径或目录对账无需等待系统注册和回收。
///
/// 参数说明：
/// - `scope`：用于本地日志的固定观察类型。
/// - `directories`：已由调用方选定的文件观察目录。
/// - `mode`：确定是否观察子目录。
/// - `on_event`：只交付变化提示，实际事实仍由调用方复查。
///
/// 返回：持有句柄时保持原生观察；线程创建或注册失败时，调用方的精确复查继续工作。
pub(crate) fn watch_native(
    scope: &'static str,
    directories: impl IntoIterator<Item = PathBuf> + Send + 'static,
    mode: RecursiveMode,
    mut on_event: impl FnMut(notify::Event) + Send + 'static,
) -> Option<NativeFileWatch> {
    let slot = NATIVE_WATCH_SLOTS.try_acquire().ok()?;
    let (stop, stopped) = mpsc::channel();
    let thread = std::thread::Builder::new()
        .name(format!("gateway-{scope}-native-watch"))
        .spawn(move || {
            let _slot = slot;
            let result = RecommendedWatcher::new(
                move |event| match event {
                    Ok(event) => on_event(event),
                    Err(error) => {
                        tracing::warn!(scope, %error, "native file notification failed; periodic recheck active");
                    }
                },
                notify::Config::default(),
            );
            let mut watcher = match result {
                Ok(watcher) => watcher,
                Err(error) => {
                    tracing::warn!(scope, %error, "native file watcher unavailable; periodic recheck active");
                    return;
                }
            };
            let mut registered = false;
            for dir in directories {
                // 已撤销的观察可能刚从系统等待恢复，不能继续登记剩余目录。
                if matches!(stopped.try_recv(), Err(mpsc::TryRecvError::Disconnected)) {
                    return;
                }
                match watcher.watch(&dir, mode) {
                    Ok(()) => registered = true,
                    Err(error) => {
                        tracing::warn!(scope, %error, "native file registration failed; periodic recheck active");
                    }
                }
            }
            if registered {
                // 撤销观察只关闭入口，原生对象的析构留在当前线程，业务线程无需等待。
                let _ = stopped.recv();
            }
        });
    if let Err(error) = thread {
        tracing::warn!(scope, %error, "native file watcher thread unavailable; periodic recheck active");
        return None;
    }
    Some(NativeFileWatch {
        _stop: stop,
    })
}

#[derive(PartialEq, Eq)]
struct Stamp {
    device: u64,
    inode: u64,
    len: u64,
    modified: (i64, i64),
    changed: (i64, i64),
}

#[derive(Default)]
pub(crate) struct FileObservations {
    stamps: HashMap<PathBuf, Result<Stamp, ErrorKind>>,
}

impl FileObservations {
    /// 业务作用：跟随活动候选的精确目标集合，在换版对账中保留仍受观察目标的基线。
    ///
    /// 参数说明：
    /// - `paths`：当前观察计划声明的路径，可包含尚不存在的目标。
    ///
    /// 返回：新增路径以当前状态为基线，移除路径停止观察。
    pub(crate) fn reconcile<'a>(&mut self, paths: impl IntoIterator<Item = &'a Path>) {
        let mut previous = std::mem::take(&mut self.stamps);
        self.stamps = paths
            .into_iter()
            .map(|path| {
                let stamp = previous.remove(path).unwrap_or_else(|| read(path));
                (path.to_owned(), stamp)
            })
            .collect();
    }

    /// 业务作用：发现文件创建、删除、原位更新和原子换入，补齐同目录原生通知的遗漏。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：任一目标的元数据或访问状态变化时为真，并推进观察基线。
    pub(crate) fn changed(&mut self) -> bool {
        let mut changed = false;
        for (path, previous) in &mut self.stamps {
            let current = read(path);
            changed |= *previous != current;
            *previous = current;
        }
        changed
    }
}

/// 业务作用：观察部署路径当前指向的文件，区分同名替换和访问错误，无需读取正文或扫描目录。
///
/// 参数说明：
/// - `path`：配置声明的精确文件路径。
///
/// 返回：当前文件身份和更新时间，目标不可访问时返回错误类型供下一轮对比。
fn read(path: &Path) -> Result<Stamp, ErrorKind> {
    let metadata = fs::metadata(path).map_err(|error| error.kind())?;
    Ok(Stamp {
        device: metadata.dev(),
        inode: metadata.ino(),
        len: metadata.len(),
        modified: (metadata.mtime(), metadata.mtime_nsec()),
        changed: (metadata.ctime(), metadata.ctime_nsec()),
    })
}
