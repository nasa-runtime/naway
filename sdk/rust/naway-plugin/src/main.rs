//! 面向业务仓库的离线工具，只有显式发布才会写入指定的本地制品目录。

use anyhow::{ensure, Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use clap::{Parser, Subcommand};
use ed25519_dalek::SigningKey;
use naway_plugin::{document, identifier, public_key, Manifest, Package, MAX_CONTENT, MAX_PACKAGE};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

#[cfg(all(unix, feature = "native"))]
mod native_cli;
mod replay;

#[derive(Parser)]
#[command(about = "Naway 插件打包与独立联调", version)]
struct Arguments {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// 核对原生制品或使用一次性隔离进程执行已签名入口。
    #[cfg(all(unix, feature = "native"))]
    Native {
        #[command(subcommand)]
        operation: native_cli::Operation,
    },
    /// 创建一个只修改获准响应头的 Lua 项目。
    Init {
        directory: PathBuf,
        #[arg(long)]
        name: String,
    },
    /// 检查清单、JSON Schema 与分发文件，不执行包内代码。
    Check {
        directory: PathBuf,
    },
    /// 以独立进程运行项目样本并核对声明的动作。
    Test {
        directory: PathBuf,
    },
    /// 用指定样本观察一次入口结果与诊断。
    Run {
        directory: PathBuf,
        #[arg(long)]
        sample: String,
    },
    /// 展示一个入口的可见字段、有效参数来源与输出合同。
    Explain {
        directory: PathBuf,
        #[arg(long)]
        entry: Option<String>,
    },
    /// 使用原工程样本对照两个工程版本的实际入口输出。
    Diff {
        directory: PathBuf,
        candidate: PathBuf,
    },
    /// 创建不可覆盖的本地签名密钥，标准输出仅返回公钥。
    Keygen {
        #[arg(long)]
        out: PathBuf,
    },
    /// 对内容索引签名并重新验签，拒绝覆盖已有文件。
    Pack {
        directory: PathBuf,
        #[arg(long)]
        namespace: String,
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        out: PathBuf,
    },
    /// 以外部信任根检查签名和全部文件摘要。
    Inspect {
        package: PathBuf,
        #[arg(long)]
        namespace: String,
        #[arg(long)]
        public_key: String,
    },
    /// 把已核验包登记到受管本地目录，同一版本只接受完全相同的内容。
    Publish {
        package: PathBuf,
        #[arg(long)]
        namespace: String,
        #[arg(long)]
        public_key: String,
        #[arg(long)]
        registry: PathBuf,
    },
}

/// 业务作用：运行一次插件工程操作，避免在机器输出中混入密钥或业务参数。
///
/// 参数说明: 无。
///
/// 返回：成功输出结构化收据；校验失败时输出诊断并以非零状态结束。
fn main() -> std::process::ExitCode {
    // 独立子进程只使用二进制帧，不能把命令行输出混入调用通道。
    if std::env::args_os().skip(1).eq(["--lua-worker"]) {
        return if naway_plugin::lua::serve().is_ok() {
            std::process::ExitCode::SUCCESS
        } else {
            std::process::ExitCode::FAILURE
        };
    }
    match run(Arguments::parse().command) {
        Ok(receipt) => {
            println!("{receipt}");
            std::process::ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("{}", json!({"error":format!("{error:#}")}));
            std::process::ExitCode::FAILURE
        }
    }
}

/// 业务作用：将本地准备、离线核对和不可覆盖的入库操作分开，检查或打包不改变在线实例。
///
/// 参数说明:
/// - `command`：业务方显式选择的本地操作。
///
/// 返回：含确切版本、摘要或公钥的收据；任意一步失败均不生成成功收据。
fn run(command: Command) -> Result<Value> {
    match command {
        #[cfg(all(unix, feature = "native"))]
        Command::Native {
            operation,
        } => native_cli::run(operation),
        Command::Init {
            directory,
            name,
        } => {
            scaffold(&directory, &name)?;
            Ok(summary(&load(&directory, "local")?))
        }
        Command::Check {
            directory,
        } => Ok(summary(&load(&directory, "local")?)),
        Command::Test {
            directory,
        } => replay::samples(&directory, None, None),
        Command::Run {
            directory,
            sample,
        } => replay::samples(&directory, Some(&sample), None),
        Command::Explain {
            directory,
            entry,
        } => replay::explain(&directory, entry.as_deref()),
        Command::Diff {
            directory,
            candidate,
        } => replay::samples(&directory, None, Some(&candidate)),
        Command::Keygen {
            out,
        } => {
            let mut bytes = Zeroizing::new([0_u8; 32]);
            getrandom::fill(&mut *bytes)
                .map_err(|_| anyhow::anyhow!("signing key generation unavailable"))?;
            let key = SigningKey::from_bytes(&bytes);
            write_new(&out, bytes.as_ref())?;
            Ok(json!({"public_key":STANDARD.encode(key.verifying_key().as_bytes())}))
        }
        Command::Pack {
            directory,
            namespace,
            key,
            out,
        } => {
            let package = load(&directory, &namespace)?;
            let bytes = Zeroizing::new(read(&key, 32)?);
            let key = SigningKey::from_bytes(
                bytes
                    .as_slice()
                    .try_into()
                    .context("expected a raw 32-byte signing key")?,
            );
            let encoded = package.sign(&key)?;
            // 发布前按接收方相同路径核对签名与索引，拒绝文件集不一致的包。
            let verified = Package::verify(&encoded, &namespace, &key.verifying_key())?;
            write_new(&out, &encoded)?;
            Ok(summary(&verified))
        }
        Command::Inspect {
            package,
            namespace,
            public_key: key,
        } => {
            let raw = read(&package, MAX_PACKAGE)?;
            let verified = Package::verify(&raw, &namespace, &public_key(&key)?)?;
            Ok(summary(&verified))
        }
        Command::Publish {
            package,
            namespace,
            public_key: key,
            registry,
        } => {
            let raw = read(&package, MAX_PACKAGE)?;
            let verified = Package::verify(&raw, &namespace, &public_key(&key)?)?;
            let directory = registry
                .join(&namespace)
                .join(&verified.manifest.metadata.name);
            for folder in [&registry, &registry.join(&namespace), &directory] {
                // 逐级确认受管目录，不能沿未经确认的链接在其他目录中建立版本记录。
                match fs::create_dir(folder) {
                    Ok(()) => {}
                    Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                    Err(error) => return Err(error.into()),
                }
                ensure!(
                    folder.symlink_metadata()?.is_dir(),
                    "registry requires real directories"
                );
            }
            let path = directory.join(format!("{}.nwp", verified.manifest.metadata.version));
            // 基于同目录硬链接发布，多个写者竞争时也不能覆盖先到的不可变版本。
            let created = match write_new(&path, &raw) {
                Ok(()) => true,
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                    ensure!(
                        read(&path, MAX_PACKAGE)? == raw,
                        "version already bound to a different package"
                    );
                    false
                }
                Err(error) => return Err(error.into()),
            };
            ensure!(
                read(&path, MAX_PACKAGE)? == raw,
                "registry readback differs"
            );
            let mut result = summary(&verified);
            result["created"] = json!(created);
            result["path"] = json!(path);
            Ok(result)
        }
    }
}

/// 业务作用：输出同一份机器可读的静态证据，部署条件留给目标节点验证。
///
/// 参数说明:
/// - `package`：已完成本地校验的插件内容。
///
/// 返回：逻辑身份、运行方式、入口、字段与仍待部署验证的事实，不携带代码和部署秘密。
fn summary(package: &Package) -> Value {
    json!({
        "namespace":package.namespace,
        "plugin":package.manifest.plugin(),
        "artifact":package.artifact,
        "runtime":package.manifest.runtime,
        "hooks":package.manifest.hooks,
        "config_schema":package.schema,
        "pending":["workspace_grants","target_runtime","deployment_identity"]
    })
}

/// 业务作用：通过清单列明的普通文件构造包，不递归收集工程中的密钥、样本或构建目录。
///
/// 参数说明:
/// - `directory`：发布工程的独立根目录。
/// - `namespace`：在内容索引中绑定的发布命名空间。
///
/// 返回：完整的静态校验结果；路径指向链接、缺失或总大小超限时失败。
fn load(directory: &Path, namespace: &str) -> Result<Package> {
    ensure!(
        directory.symlink_metadata()?.is_dir(),
        "project directory required"
    );
    let raw = read(&directory.join("plugin.yaml"), 256 * 1024)?;
    let manifest: Manifest = serde_json::from_value(document(&raw)?)?;
    let mut remaining = MAX_CONTENT - raw.len();
    let mut files = BTreeMap::from([("plugin.yaml".to_owned(), raw)]);
    let roles = manifest.files()?;
    let multi = matches!(
        manifest.runtime,
        naway_plugin::Runtime::Lua {
            entries: Some(_),
            ..
        }
    );
    if multi {
        check_sources(directory, &roles)?;
    }
    for (path, role) in roles {
        if role == "manifest" {
            continue;
        }
        let mut candidate = directory.to_path_buf();
        for part in path.split('/') {
            candidate.push(part);
            ensure!(
                !candidate.symlink_metadata()?.is_symlink(),
                "symbolic links are not package files"
            );
        }
        #[cfg(unix)]
        if multi {
            use std::os::unix::fs::MetadataExt;
            ensure!(
                candidate.symlink_metadata()?.nlink() == 1,
                "linked Lua package file"
            );
        }
        let data = read(&candidate, remaining)?;
        if multi && role == "lua" {
            // 仅发布工具执行静态语法检查。禁止执行入口顶层代码。
            let lua = mlua::Lua::new();
            lua.set_memory_limit(8 * 1024 * 1024)?;
            lua.load(&data)
                .set_mode(mlua::chunk::ChunkMode::Text)
                .into_function()
                .context("invalid Lua source")?;
        }
        remaining -= data.len();
        files.insert(path, data);
    }
    Package::from_files(namespace, files)
}

/// 只扫描给打包工具的独立 v2 工程。构建输出、依赖目录和链接不能引进未列入清单的脚本。
fn check_sources(root: &Path, roles: &BTreeMap<String, String>) -> Result<()> {
    let mut pending = vec![root.to_owned()];
    let mut remaining = 4096usize;
    while let Some(parent) = pending.pop() {
        for file in fs::read_dir(parent)? {
            let file = file?;
            let path = file.path();
            let relative = path.strip_prefix(root)?;
            if relative == Path::new(".git") {
                continue;
            }
            remaining = remaining
                .checked_sub(1)
                .context("Lua source tree exceeds inspection budget")?;
            let kind = file.file_type()?;
            ensure!(
                kind.is_dir() || kind.is_file(),
                "unsupported Lua project file"
            );
            if kind.is_dir() {
                ensure!(
                    relative.components().count() < 8,
                    "Lua source tree too deep"
                );
                pending.push(path);
                continue;
            }
            if let Some(ext) = path.extension().and_then(|s| s.to_str()) {
                if matches!(
                    ext.to_ascii_lowercase().as_str(),
                    "lua" | "luac" | "so" | "dll" | "dylib" | "wasm"
                ) {
                    let key = relative
                        .to_str()
                        .context("invalid Lua source path")?
                        .replace('\\', "/");
                    ensure!(
                        roles.get(&key).is_some_and(|role| role == "lua"),
                        "undeclared executable file"
                    );
                }
            }
        }
    }
    Ok(())
}

/// 业务作用：同时约束打开前的文件类型与实际读取的字节数，避免增长中的文件突破内存预算。
///
/// 参数说明:
/// - `path`：单个输入文件。
/// - `limit`：本次剩余的最大字节数。
///
/// 返回：完整文件；非普通文件、超限和读取失败时无部分结果。
fn read(path: &Path, limit: usize) -> Result<Vec<u8>> {
    let metadata = path
        .symlink_metadata()
        .with_context(|| format!("read {}", path.display()))?;
    ensure!(
        metadata.is_file() && metadata.len() <= limit as u64,
        "invalid file or size"
    );
    let mut bytes = Vec::new();
    File::open(path)?
        .take(limit as u64 + 1)
        .read_to_end(&mut bytes)?;
    ensure!(bytes.len() <= limit, "file exceeds size limit");
    Ok(bytes)
}

/// 业务作用：在同目录中完成落盘后才使目标文件可见，私钥和制品均禁止原地覆盖。
///
/// 参数说明:
/// - `path`：使用者选择的目标文件。
/// - `bytes`：完整内容，只写入本次独占创建的临时文件。
///
/// 返回：内容已同步并在指定路径就绪；失败时不改写已有目标。
fn write_new(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut nonce = [0_u8; 16];
    getrandom::fill(&mut nonce)
        .map_err(|_| std::io::Error::other("cannot allocate temporary name"))?;
    let temp = parent.join(format!(".naway-{:032x}", u128::from_le_bytes(nonce)));
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&temp)?;
    let result = (|| {
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        fs::hard_link(&temp, path)
    })();
    // 临时路径由本次独占创建，目标若已存在也只能删除这条临时链接。
    fs::remove_file(&temp)?;
    result?;
    #[cfg(unix)]
    File::open(parent)?.sync_all()?;
    Ok(())
}

/// 业务作用：在空的新目录生成可移交的 Lua 响应头项目，示例只使用明确声明的状态与参数。
///
/// 参数说明:
/// - `directory`：尚未创建的独立工程目录。
/// - `name`：使用者为插件指定的稳定包名。
///
/// 返回：生成完整的清单、约束、源码与本地输入；已存在的目录保持原样。
fn scaffold(directory: &Path, name: &str) -> Result<()> {
    identifier(name)?;
    fs::create_dir(directory)?;
    fs::create_dir(directory.join("dist"))?;
    let manifest = format!(
        r#"apiVersion: naway.extensions/v1
kind: Plugin
metadata:
  name: "{name}"
  version: "1.0.0"
runtime:
  kind: lua
  protocol: naway.lua/v1
  file: dist/label.lua
hooks:
  - phase: response_headers
    entry: label
    protocols: [http]
    requires: [response.status.read, config.read, response.header.write]
    reads:
      config:
        mode: paths
        paths: [/label]
    writes:
      headers: [x-content-label]
    effects: [response_mutation]
config_schema: config.schema.json
config_defaults:
  label: original
overridable_paths: [/label]
"#
    );
    let schema = json!({
        "type":"object",
        "properties":{"label":{"type":"string","title":"响应标签","minLength":1,"maxLength":64}},
        "required":["label"],
        "additionalProperties":false
    });
    let examples = json!([
        {"id":"success","input":{"status":200},"expected":{"set_headers":{"x-content-label":"original"}}},
        {"id":"unavailable","input":{"status":503},"expected":{}}
    ]);
    let source = r#"return function(ctx)
    if ctx.status >= 200 and ctx.status < 300 then
        return {
            set_headers = {
                ["x-content-label"] = ctx.config.label
            }
        }
    end
    return nil
end
"#;
    write_new(&directory.join("plugin.yaml"), manifest.as_bytes())?;
    write_new(
        &directory.join("config.schema.json"),
        &serde_json::to_vec_pretty(&schema)?,
    )?;
    write_new(&directory.join("dist/label.lua"), source.as_bytes())?;
    write_new(
        &directory.join("samples.json"),
        &serde_json::to_vec_pretty(&examples)?,
    )?;
    write_new(&directory.join("README.md"),"在本目录执行 `naway-plugin check .`。发布时使用 `naway-plugin pack . --namespace team --key ../signing.key --out ../label.nwp`。签名材料应由发布方单独管理。\n".as_bytes())?;
    Ok(())
}
