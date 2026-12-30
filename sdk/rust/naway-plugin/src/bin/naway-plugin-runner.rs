//! 独立原生运行器。除本机身份查询外，仅接受监督器建立的匿名连接。

/// 业务作用：输出部署方需要锁定的运行器身份，或在初始化任何业务代码前进入隔离流程。
///
/// 参数说明: 无。
///
/// 返回：身份查询仅返回静态标识。运行模式直到退出都不接受其他文件、路径或命令参数。
fn main() -> anyhow::Result<()> {
    use naway_plugin::native;

    #[cfg(unix)]
    if std::env::args_os().skip(1).eq(["--identity"]) {
        let runner = native::Runner::installed(None)?;
        let receipt = serde_json::json!({
            "target":native::TARGET,
            "runner":native::RUNNER,
            "runner_digest":runner.digest(),
            "isolation_profile":native::PROFILE,
        });
        println!("{receipt}");
        return Ok(());
    }
    // 不允许从命令行指定待加载库、启动脚本或搜索目录。
    anyhow::ensure!(
        std::env::args_os().skip(1).eq(["--naway-native-worker"]),
        "supervised native worker required"
    );
    native::serve()
}
