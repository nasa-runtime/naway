//! 只读核查 ABI、加载段和系统依赖，静态查验阶段不会运行库的初始化函数。

use super::TARGET;
use crate::{Package, Runtime, MAX_CONTENT};
use anyhow::{bail, ensure, Context, Result};
use object::{
    elf::*,
    read::elf::{Dyn, ElfFile64, FileHeader, ProgramHeader},
    LittleEndian, Object, ObjectSymbol, SymbolKind,
};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

#[derive(Clone)]
pub struct Image {
    pub(super) bytes: Arc<[u8]>,
    pub(super) version: u16,
    digest: String,
    pub(super) hash: [u8; 32],
    dependencies: BTreeSet<String>,
    pub(super) plugin: String,
    pub(super) release: String,
    pub(super) entries: BTreeMap<String, (bool, Vec<String>)>,
    pub(super) templates: BTreeSet<String>,
}

impl Image {
    /// 业务作用：按受支持目标从已核验包选取唯一切片，不使用文件系统搜索或本机候补路径。
    ///
    /// 参数说明:
    /// - `package`：已通过签名、清单和文件索引验证的制品。
    ///
    /// 返回：确定到单份字节的加载材料，目标、符号或依赖不符合执行档时拒绝。
    pub fn inspect(package: &Package) -> Result<Self> {
        let Runtime::Native {
            abi,
            targets,
            release,
            ..
        } = &package.manifest.runtime
        else {
            bail!("native manifest required")
        };
        let version = match abi.as_str() {
            "naway.native/v1" => 1,
            "naway.native/v2" => 2,
            _ => bail!("abi_mismatch"),
        };
        let target = targets
            .iter()
            .find(|entry| entry.target == TARGET)
            .context("target_missing")?;
        let bytes = package.file(&target.file)?;
        let dependencies = check(bytes, version)?;
        let hash = Sha256::digest(bytes);
        Ok(Self {
            bytes: Arc::from(bytes),
            version,
            digest: format!("sha256:{hash:x}"),
            hash: hash.into(),
            dependencies,
            plugin: package.manifest.plugin(),
            release: release.clone(),
            entries: package
                .manifest
                .hooks
                .iter()
                .map(|hook| {
                    (
                        hook.entry.clone(),
                        (
                            hook.requires.iter().any(|cap| cap == "log.emit"),
                            hook.reason_codes.clone(),
                        ),
                    )
                })
                .collect(),
            templates: package.manifest.diagnostics.keys().cloned().collect(),
        })
    }

    /// 业务作用：提供可与受信安装观察对照的单库标识。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：实际选片字节的 SHA-256 标识，不包含节点文件路径。
    pub fn digest(&self) -> &str {
        &self.digest
    }

    /// 业务作用：将协商固定到签名清单声明的 C 入口和帧格式。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：ABI 与通道共用的主版本号。
    pub fn version(&self) -> u16 {
        self.version
    }

    /// 业务作用：向安装方公开将使用的系统运行库，便于对照节点环境。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：二进制加载表声明的受允许依赖名称集合。
    pub fn dependencies(&self) -> &BTreeSet<String> {
        &self.dependencies
    }
}

/// 业务作用：限制静态解析的表规模，检查机器、库类型、段权限和唯一对外函数。
///
/// 参数说明:
/// - `bytes`：签名索引指定的全部库内容。
/// - `version`：许可的 C 入口版本。
///
/// 返回：系统库名称集合，平台、映射布局或导出符号有歧义时拒绝加载。
pub(super) fn check(bytes: &[u8], version: u16) -> Result<BTreeSet<String>> {
    let endian = LittleEndian;
    ensure!(bytes.len() <= MAX_CONTENT, "native image too large");
    let header = FileHeader64::<LittleEndian>::parse(bytes).context("invalid native image")?;
    ensure!(
        header.is_little_endian()
            && header.e_machine(endian) == EM_AARCH64
            && header.e_type(endian) == ET_DYN
            && header.e_entry(endian) == 0
            && (1..=64).contains(&header.e_phnum(endian))
            && (1..=1024).contains(&header.e_shnum(endian)),
        "target_mismatch"
    );
    let object = ElfFile64::<LittleEndian>::parse(bytes).context("invalid native object")?;
    let segments = object.elf_program_headers();
    let mut table = None;
    let mut stack = false;
    let mut end = 0;
    for segment in segments {
        let flags = segment.p_flags(endian);
        match segment.p_type(endian) {
            PT_INTERP => bail!("native interpreter forbidden"),
            PT_GNU_STACK => {
                ensure!(!stack && flags & PF_X == 0, "invalid native stack");
                stack = true;
            }
            PT_LOAD => {
                // 共享对象不需要可写可执行段，限制地址跨度也约束稀疏映射的总开销。
                let start = segment.p_vaddr(endian);
                let size = segment.p_memsz(endian);
                ensure!(
                    flags & (PF_X | PF_W) != (PF_X | PF_W)
                        && segment.p_filesz(endian) <= size
                        && start >= end
                        && start.saturating_add(size) <= 64 * 1024 * 1024,
                    "invalid native mapping"
                );
                end = start + size;
                segment
                    .data(endian, bytes)
                    .map_err(|_| anyhow::anyhow!("truncated native mapping"))?;
            }
            PT_DYNAMIC => {
                ensure!(
                    table.is_none() && segment.p_filesz(endian) <= 4096,
                    "invalid native loader table"
                );
                table = segment.dynamic(endian, bytes)?;
            }
            _ => {}
        }
    }
    ensure!(stack && end != 0, "missing native segments");
    let dependencies = dependencies(
        segments,
        bytes,
        table.context("missing native loader table")?,
    )?;
    let expected = format!("naway_plugin_v{version}");
    let mut found = false;
    for (index, symbol) in object.dynamic_symbols().enumerate() {
        ensure!(index < 16384, "native symbol limit");
        if !symbol.is_global() || symbol.is_undefined() {
            continue;
        }
        ensure!(
            !found
                && !symbol.is_weak()
                && symbol.kind() == SymbolKind::Text
                && symbol.name()? == expected
                && symbol.address() != 0,
            "abi_mismatch"
        );
        found = true;
    }
    ensure!(found, "abi_mismatch");
    Ok(dependencies)
}

/// 业务作用：从动态加载器实际使用的段解析依赖，不依赖可独立替换的节名称或文件名。
///
/// 参数说明:
/// - `segments`：已验证的程序段表。
/// - `bytes`：原始文件字节。
/// - `table`：进程装载时读取的动态表。
///
/// 返回：受支持的系统运行库集合，重定向搜索、文本重定位、外部审计和未知依赖均拒绝。
fn dependencies(
    segments: &[ProgramHeader64<LittleEndian>],
    bytes: &[u8],
    table: &[Dyn64<LittleEndian>],
) -> Result<BTreeSet<String>> {
    let mut offsets = Vec::new();
    let mut start = None;
    let mut length = None;
    let mut terminated = false;
    for entry in table {
        let value = entry.d_val(LittleEndian);
        match entry.d_tag(LittleEndian) {
            DT_NULL => {
                terminated = true;
                break;
            }
            DT_STRTAB => ensure!(start.replace(value).is_none(), "duplicate string table"),
            DT_STRSZ => ensure!(length.replace(value).is_none(), "duplicate string size"),
            DT_NEEDED => offsets.push(value),
            DT_RPATH | DT_RUNPATH | DT_AUDIT | DT_DEPAUDIT | DT_AUXILIARY | DT_FILTER
            | DT_TEXTREL => {
                bail!("unsupported native loader option")
            }
            DT_FLAGS => ensure!(value & u64::from(DF_TEXTREL) == 0, "native text relocation"),
            DT_FLAGS_1 => ensure!(
                value & u64::from(DF_1_PIE) == 0,
                "native executable forbidden"
            ),
            _ => {}
        }
    }
    let start = start.context("missing string table")?;
    let length = length.context("missing string size")?;
    ensure!(
        terminated && length <= 1024 * 1024 && start.checked_add(length).is_some(),
        "invalid string table"
    );
    let names = segments
        .iter()
        .filter(|segment| segment.p_type(LittleEndian) == PT_LOAD)
        .find_map(|segment| {
            segment
                .data_range(LittleEndian, bytes, start, length)
                .ok()
                .flatten()
        })
        .context("native string table outside file")?;
    let mut libraries = BTreeSet::new();
    for offset in offsets {
        let tail = names
            .get(usize::try_from(offset)?..)
            .context("invalid native library name")?;
        let size = tail
            .iter()
            .take(64)
            .position(|&byte| byte == 0)
            .context("invalid native library name")?;
        let name = std::str::from_utf8(&tail[..size])?;
        // 限定在启动器预装的系统库，业务包不能提供相邻依赖或任意搜索路径。
        ensure!(
            matches!(
                name,
                "libc.so.6"
                    | "libgcc_s.so.1"
                    | "libm.so.6"
                    | "libstdc++.so.6"
                    | "ld-linux-aarch64.so.1"
            ) && libraries.insert(name.to_owned()),
            "dependency_missing"
        );
    }
    Ok(libraries)
}
