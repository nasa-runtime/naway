//! 受管 HTTPS 通道固定 DNS 身份、套接字、信任根和响应预算。

use super::super::supervision::Fault;
use anyhow::{ensure, Context, Result};
use std::{net::SocketAddr, time::Duration};

/// 业务作用：把部署批准的 DNS 身份、固定地址和字面量路径编为 HTTPS 请求目标。
/// 参数说明:
/// - `name`：TLS 验证及请求 authority 使用的 DNS 名称。
/// - `address`：允许连接的实际套接字。
/// - `path`：部署明确指定的绝对路径。
///
/// 返回：URL 与声明身份及目标逐项一致时通过，拒绝 URL 会重新解释的名称与路径。
pub(super) fn endpoint(name: &str, address: SocketAddr, path: &str) -> Result<reqwest::Url> {
    ensure!(
        !name.is_empty()
            && name.len() <= 253
            && name.split('.').all(|part| {
                !part.is_empty()
                    && part.len() <= 63
                    && !part.starts_with('-')
                    && !part.ends_with('-')
                    && part
                        .bytes()
                        .all(|ch| ch.is_ascii_alphanumeric() || ch == b'-')
            }),
        "invalid managed HTTPS name"
    );
    let endpoint = reqwest::Url::parse(&format!("https://{name}:{}{path}", address.port()))?;
    ensure!(
        address.port() != 0
            && endpoint
                .domain()
                .is_some_and(|domain| domain.eq_ignore_ascii_case(name))
            && endpoint.path() == path
            && endpoint.query().is_none()
            && endpoint.fragment().is_none(),
        "managed HTTPS endpoint differs from the deployment identity"
    );
    Ok(endpoint)
}

/// 业务作用：为受管 HTTPS 请求建立与部署身份相符的独立客户端。
/// 参数说明:
/// - `endpoint`：已规范化且通过名称边界的本地部署目标。
/// - `address`：唯一获准的套接字地址。
/// - `ca_pem`：针对该部署独立批准的 TLS 根证书。
/// - `idle_limit`：单主机空闲连接上限。
///
/// 返回：客户端只能连接批准的 TLS 目标。禁用代理、重定向、自动重试与内容解码。
pub(super) fn client(
    endpoint: &reqwest::Url,
    address: SocketAddr,
    ca_pem: &str,
    idle_limit: usize,
) -> Result<reqwest::Client> {
    let domain = endpoint
        .domain()
        .context("managed HTTPS DNS identity required")?;
    let roots = reqwest::Certificate::from_pem_bundle(ca_pem.as_bytes())
        .context("invalid managed HTTPS trust root")?;
    ensure!(!roots.is_empty(), "missing managed HTTPS trust root");
    reqwest::Client::builder()
        .https_only(true)
        .http1_only()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never())
        .tls_certs_only(roots)
        .resolve(domain, address)
        .no_gzip()
        .no_deflate()
        .no_brotli()
        .no_zstd()
        .pool_max_idle_per_host(idle_limit)
        .pool_idle_timeout(Duration::from_secs(45))
        .connect_timeout(Duration::from_secs(2))
        .build()
        .context("managed HTTPS client construction failed")
}

/// 业务作用：对传输失败提供稳定分类，避免将后端错误文本泄露给客户端或入口。
/// 参数说明:
/// - `error`：客户端返回的网络错误。
///
/// 返回：客户端确认的超时计为超时，其余归类为传输失败。
pub(super) fn transport_fault(error: reqwest::Error) -> Fault {
    if error.is_timeout() {
        Fault::Timeout
    } else {
        Fault::Transport
    }
}

/// 业务作用：向部署固定的 HTTPS 协议端点发送一次请求，统一限制返回状态和实体。
///
/// 参数说明:
/// - `client`：已锁定套接字、信任链及 TLS 名称的客户端。
/// - `base`：宿主为当前协议固定的根路径。
/// - `path`：协议内的静态操作名。
/// - `body`：已核对预算的最小 JSON 输入。
/// - `timeout`：当前调用剩余的绝对预算。
/// - `limit`：允许读取的最大响应实体字节数。
///
/// 返回：收到完整的 200 JSON 表示时交付原始字节；不重定向、不重投。
pub(super) async fn post_json(
    client: &reqwest::Client,
    base: &reqwest::Url,
    path: &'static str,
    body: Vec<u8>,
    timeout: Duration,
    limit: usize,
) -> Result<Vec<u8>, Fault> {
    let url = base.join(path).map_err(|_| Fault::Unavailable)?;
    let response = client
        .post(url)
        .timeout(timeout)
        .header("content-type", "application/json")
        .header("accept", "application/json")
        .body(body)
        .send()
        .await
        .map_err(transport_fault)?;
    if response.status() != reqwest::StatusCode::OK {
        return Err(Fault::InvalidReply);
    }
    read_json(response, limit).await
}

/// 业务作用：只接收有界的原始 UTF-8 JSON 表示。
/// 参数说明:
/// - `response`：调用方已经核对状态的实际 HTTPS 响应。
/// - `limit`：本次原始响应的允许字节数。
///
/// 返回：完整的合法媒体类型正文；压缩、超限或传输中断都拒绝，契约由调用者继续校验。
pub(super) async fn read_json(
    mut response: reqwest::Response,
    limit: usize,
) -> Result<Vec<u8>, Fault> {
    json_headers(response.headers(), response.content_length(), limit)?;
    // 未知长度的正文也逐块检查，响应不会在预算之外继续读入。
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(transport_fault)? {
        if chunk.len() > limit - bytes.len() {
            return Err(Fault::InvalidReply);
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

/// 业务作用：在读入受管 HTTPS 响应体前统一核对媒体类型、长度和编码。
/// 参数说明:
/// - `headers`：当前 HTTPS 响应唯一的头部集合。
/// - `length`：传输层确认的实体长度，无法预知时由读取循环限额。
/// - `limit`：当前实际授权的最大正文长度。
///
/// 返回：头部满足 JSON 合同时允许读取，编码不受支持、媒体类型不唯一或超额时拒绝。
pub(super) fn json_headers(
    headers: &http::HeaderMap,
    length: Option<u64>,
    limit: usize,
) -> Result<(), Fault> {
    let mut content = headers.get_all("content-type").into_iter();
    let valid = content
        .next()
        .and_then(|item| item.to_str().ok())
        .is_some_and(|item| {
            let mut parts = item.split(';');
            parts
                .next()
                .is_some_and(|part| part.trim().eq_ignore_ascii_case("application/json"))
                && parts
                    .next()
                    .is_none_or(|part| part.trim().eq_ignore_ascii_case("charset=utf-8"))
                && parts.next().is_none()
        });
    if !valid
        || content.next().is_some()
        || headers.contains_key("content-encoding")
        || length.is_some_and(|length| length > limit as u64)
    {
        return Err(Fault::InvalidReply);
    }
    Ok(())
}
