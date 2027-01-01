//! 带审阅摘要的业务原文只按数据读取，不执行配置求值。

use crate::extensions::platform::model::ParameterDocument;
use anyhow::{ensure, Context, Result};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{fs::OpenOptions, io::Read, path::Path};

const MAX_PARAMETER_DOCUMENT_BYTES: usize = 65_536;

/// 业务作用: 仅从配置根内的审阅文档取得固定内容，禁止原文中的导入或环境求值。
///
/// 参数说明:
/// - `directory`：安装配置所属的目录，限定业务文档可读取的位置。
/// - `reference`：部署方冻结的文档位置与原文摘要。
///
/// 返回: 路径、字节预算和完整原文均通过核对时返回 YAML 数据，失联或内容变化时拒绝候选。
pub(super) fn load(directory: &Path, reference: &ParameterDocument) -> Result<Value> {
    ensure!(
        reference.sha256.len() == 64
            && reference
                .sha256
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)),
        "invalid plugin parameter document digest"
    );
    let directory = if directory.as_os_str().is_empty() {
        Path::new(".")
    } else {
        directory
    };
    let root = directory
        .canonicalize()
        .context("resolve plugin parameter document directory")?;
    let candidate = root
        .join(&reference.file)
        .canonicalize()
        .context("resolve plugin parameter document")?;
    // 内容摘要验证前只允许打开配置根内的普通文件，阻止符号链接或绝对路径扩大读取范围。
    ensure!(
        candidate.starts_with(&root),
        "plugin parameter document is outside the configuration directory"
    );
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let input = options
        .open(candidate)
        .context("open plugin parameter document")?;
    let metadata = input.metadata()?;
    ensure!(
        metadata.is_file() && metadata.len() <= MAX_PARAMETER_DOCUMENT_BYTES as u64,
        "plugin parameter document must be a bounded regular file"
    );
    let mut bytes = Vec::new();
    input
        .take((MAX_PARAMETER_DOCUMENT_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .context("read plugin parameter document")?;
    ensure!(
        bytes.len() <= MAX_PARAMETER_DOCUMENT_BYTES,
        "plugin parameter document exceeds its byte allowance"
    );
    // 只有完全匹配的原文字节才交给不执行配置求值的解析器，无法查证的变动不能刷新活动参数。
    ensure!(
        format!("{:x}", Sha256::digest(&bytes)) == reference.sha256,
        "plugin parameter document digest differs from its approval"
    );
    crate::config::document::parse(&bytes, MAX_PARAMETER_DOCUMENT_BYTES)
}
