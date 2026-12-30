//! 以发布方指定的外部公钥为信任起点，原生联调始终使用一次性进程。

use super::{public_key, read, summary, Package, MAX_PACKAGE};
use anyhow::{ensure, Context, Result};
use clap::{Args, Subcommand};
use naway_plugin::native::{self, Image, Limits, Plan, Process};
use naway_processor::{
    decode,
    v1::{invoke_reply::Result as Verdict, InvokeRequest},
};
use serde_json::{json, Value};
use std::{path::PathBuf, sync::Arc};

#[derive(Subcommand)]
pub(super) enum Operation {
    /// 只读核对选片、导出和依赖，不启动进程。
    Inspect(Trusted),
    /// 在目标平台装载并握手，不发送业务消息。
    Describe(Invocation),
    /// 在新进程内执行一份脱敏的 InvokeRequest 原始 protobuf 样本。
    Run {
        #[command(flatten)]
        invocation: Invocation,
        #[arg(long)]
        sample: PathBuf,
    },
}

#[derive(Args)]
pub(super) struct Trusted {
    package: PathBuf,
    #[arg(long)]
    namespace: String,
    #[arg(long)]
    public_key: String,
}

#[derive(Args)]
pub(super) struct Invocation {
    #[command(flatten)]
    source: Trusted,
    #[arg(long)]
    entry: String,
    #[arg(long, default_value_t = 8192)]
    max_input_bytes: usize,
    #[arg(long, default_value_t = 4096)]
    max_output_bytes: usize,
    #[arg(long = "log-template")]
    templates: Vec<String>,
}

/// 业务作用：把静态查验、授权握手和显式业务样本执行分开，检查阶段绝不启动代码。
///
/// 参数说明:
/// - `operation`：业务方指定的命令和独立信任材料。
///
/// 返回：实际选片、进程协商及可选业务裁决摘要，不回显样本、原始日志或配置。
pub(super) fn run(operation: Operation) -> Result<Value> {
    let (source, invocation, sample) = match &operation {
        Operation::Inspect(source) => (source, None, None),
        Operation::Describe(args) => (&args.source, Some(args), None),
        Operation::Run {
            invocation,
            sample,
        } => (&invocation.source, Some(invocation), Some(sample)),
    };
    let raw = read(&source.package, MAX_PACKAGE)?;
    let package = Package::verify(&raw, &source.namespace, &public_key(&source.public_key)?)?;
    let image = Arc::new(Image::inspect(&package)?);
    let mut receipt = summary(&package);
    receipt["selection"] = json!({
        "target":native::TARGET,"digest":image.digest(),"abi":image.version(),
        "dependencies":image.dependencies(),"runner_compiled":native::supported(),
    });
    let Some(args) = invocation else {
        return Ok(receipt);
    };
    let limits = Limits {
        input: args.max_input_bytes,
        output: args.max_output_bytes,
        diagnostics: !args.templates.is_empty(),
    };
    let runner = native::Runner::installed(None)?;
    receipt["selection"]["runner_digest"] = json!(runner.digest());
    let plan = Plan::new(runner, image, &args.entry, limits, args.templates.clone())?;
    let request = sample
        .map(|path| -> Result<InvokeRequest> {
            let input = decode::<InvokeRequest>(&read(path, plan.input_limit())?)?;
            ensure!(
                (1..=5000).contains(&input.remaining_ms),
                "invalid sample deadline"
            );
            Ok(input)
        })
        .transpose()?;
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            let mut worker = Process::start(plan, ()).await?;
            let (limits, _) = worker.negotiated();
            receipt["handshake"] = json!({
                "profile":native::PROFILE,"runner":native::RUNNER,
                "entry":args.entry,"diagnostics":limits.diagnostics,
                "max_input_bytes":limits.input,"max_output_bytes":limits.output,
            });
            if let Some(request) = request {
                let result = worker.invoke(request).await;
                // 单机联调不向生产池移交已执行过样本的进程。
                worker.shutdown().await?;
                let (reply, batch) = result?;
                receipt["result"] = match reply.result.context("missing native result")? {
                    Verdict::Allow(_) => json!({"action":"allow"}),
                    Verdict::Deny(denial) => {
                        json!({"action":"deny","reason_code":denial.reason_code})
                    }
                    Verdict::Failure(failure) => json!({"action":"failure","code":failure.code}),
                    _ => anyhow::bail!("unexpected native decision"),
                };
                receipt["diagnostic_bytes"] = json!(batch.as_ref().map(Vec::len));
            } else {
                worker.shutdown().await?;
            }
            Ok(receipt)
        })
}
