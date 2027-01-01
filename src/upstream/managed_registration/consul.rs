//! Consul 注册的物理争用范围与健康门禁。

use anyhow::{ensure, Context, Result};
use nasa::discovery::runtime::assembly::{ConnectionConfig, RegistrationConfig};
use serde::Deserialize;
use std::net::IpAddr;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RegistrationCheck {
    check: TtlCheck,
}

#[derive(Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case", deny_unknown_fields)]
enum TtlCheck {
    Ttl {
        ttl_ms: u64,
        report_interval_ms: u64,
    },
}

/// 业务作用: 锁定 Consul 数据中心内的实际服务通告范围，要求健康续约受本地接流资格约束。
///
/// 参数说明:
/// - `connection`：获准读取数据中心并写入固定 agent 的连接。
/// - `target`：绑定本地业务监听的单目标注册声明。
/// - `scope`：部署方为该物理数据中心批准的注册身份。
/// - `ip`：注册中心内对消费者发布的确定地址。
/// - `port`：注册中心内对消费者发布的确定端口。
///
/// 返回: 返回 agent 地址及服务通告的共享写权键；无 agent 或无法持续验证本机资格时拒绝。
pub(super) fn registration_scope(
    connection: &ConnectionConfig,
    target: &RegistrationConfig,
    scope: &str,
    ip: IpAddr,
    port: u16,
) -> Result<(String, String)> {
    let provider = connection
        .consul
        .as_ref()
        .context("registration requires a Consul provider configuration")?;
    let agent = provider
        .get("agent_addr")
        .and_then(serde_json::Value::as_str)
        .context("Consul registration requires an explicit agent_addr")?;
    let datacenter = provider
        .get("datacenter")
        .and_then(serde_json::Value::as_str)
        .filter(|name| !name.is_empty())
        .context("Consul registration requires an explicit datacenter")?;
    let service = provider
        .get("services")
        .and_then(|services| services.get(&target.service_name))
        .and_then(serde_json::Value::as_str)
        .filter(|name| !name.is_empty())
        .context("registration requires a configured Consul service name")?;
    let check: RegistrationCheck = serde_json::from_value(
        target
            .consul
            .clone()
            .context("Consul registration requires an explicit TTL check")?,
    )
    .context("Consul registration requires a TTL check with a bounded report interval")?;
    let TtlCheck::Ttl {
        ttl_ms,
        report_interval_ms,
    } = check.check;
    let request_timeout_ms = provider
        .get("request_timeout_ms")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(3000);
    ensure!(
        report_interval_ms > 0
            && ttl_ms <= 86_400_000
            && report_interval_ms
                .saturating_add(request_timeout_ms)
                .saturating_add(1000)
                < ttl_ms,
        "Consul TTL must cover the reporting interval and its deadline"
    );
    // Consul 的 Service ID 区分进程。写权仍按消费者看到的端点占有，避免多个进程重复通告。
    let key = serde_json::to_string(&("consul", scope, datacenter, service, ip, port))?;
    Ok((agent.to_owned(), key))
}
