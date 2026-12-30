//! 受保护请求使用本次预留独占的协议发送端。透明连接重派无法重新验证授权，因此只允许业务层发起下一次尝试。

use super::*;
use crate::extensions::platform::Attempt;

#[derive(Debug)]
pub(super) struct Closed;

impl fmt::Display for Closed {
    /// 业务作用：把本地发送资格失效表达为固定原因，不暴露签名或主体。
    ///
    /// 参数说明:
    /// - `out`：错误信息接收端。
    ///
    /// 返回：固定诊断已写入，写入失败时传播格式化错误。
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str("protected upstream submission unavailable")
    }
}

impl std::error::Error for Closed {}

enum Sender {
    H1(hyper::client::conn::http1::SendRequest<BoxBody>),
    H2(hyper::client::conn::http2::SendRequest<BoxBody>),
}

/// 业务作用：在实例物理预算内完成专属连接和协议握手，不把受保护副本提前交给任何队列。
///
/// 参数说明:
/// - `uri`：已经核对目标的最终 URI，拨号始终以实例预留为准。
/// - `reservation`：业务实例、协议及 TLS 身份。
/// - `budget`：该实例所有连接代际共享的物理上限。
///
/// 返回：就绪的单次发送端。身份、ALPN、物理预算或握手不成立时不发送业务字节。
async fn ready(
    uri: http::Uri,
    reservation: &UpstreamReservation,
    budget: Arc<PhysicalConnectionBudget>,
) -> Result<Sender, BoxError> {
    let tls = uri.scheme_str() == Some("https");
    let transport = if tls {
        PooledConnector::Https(upstream_https_connector(
            reservation.tls_profile.as_ref(),
            reservation.connect_timeout_ms,
        ))
    } else {
        // 明文只接受同为明文的固定目标，不能在 TLS 校验失败时回落。
        if uri.scheme_str() != Some("http")
            || reservation.tls_profile.is_some()
            || !reservation.base.starts_with("http://")
        {
            return Err(Box::new(Closed));
        }
        PooledConnector::Http(configured_http_connector(reservation.connect_timeout_ms))
    };
    let mut connector = BudgetedConnector::new(
        FixedDestinationConnector::new(transport, &reservation.base),
        budget,
    );
    std::future::poll_fn(|cx| connector.poll_ready(cx)).await?;
    let io = connector.call(uri).await?;
    let negotiated = io.connected().is_negotiated_h2();
    let h2 = match reservation.protocol {
        UpstreamProtocol::Auto => negotiated,
        UpstreamProtocol::H1 if !negotiated => false,
        UpstreamProtocol::H2 if tls && negotiated => true,
        UpstreamProtocol::H2c if !tls => true,
        _ => return Err("unexpected protected upstream protocol".into()),
    };
    if h2 {
        let mut builder = hyper::client::conn::http2::Builder::new(TokioExecutor::new());
        builder
            .initial_stream_window_size(Some(
                reservation.pool_policy.h2_initial_stream_window_bytes,
            ))
            .initial_connection_window_size(Some(
                reservation.pool_policy.h2_initial_connection_window_bytes,
            ));
        let (mut sender, connection) = builder.handshake::<_, BoxBody>(io).await?;
        // 驱动连接以完成就绪等待。唯一发送端在取消或返回后释放，不另行重派业务消息。
        tokio::spawn(async move {
            let _ = connection.await;
        });
        sender.ready().await?;
        Ok(Sender::H2(sender))
    } else {
        let (mut sender, connection) =
            hyper::client::conn::http1::handshake::<_, BoxBody>(io).await?;
        tokio::spawn(async move {
            let _ = connection.await;
        });
        sender.ready().await?;
        Ok(Sender::H1(sender))
    }
}

/// 业务作用：把最后一次同步授权门放在专属协议发送端就绪之后，排队失效不计为业务交付。
///
/// 参数说明:
/// - `request`：该尝试的唯一完整业务副本，已完成身份和签名写入。
/// - `reservation`：从准备到交付始终不变的实例及传输身份。
/// - `budget`：实例连接预算，与普通连接池共享。
/// - `attempt`：单次尝试的提交资格与终态归属。
/// - `metrics`：网关的业务交付计数器。
///
/// 返回：收到响应后移交流式正文。交付后未收到响应的取消或错误一律保留结果未知的事实。
pub(super) async fn dispatch(
    mut request: Request<BoxBody>,
    reservation: &UpstreamReservation,
    budget: Arc<PhysicalConnectionBudget>,
    mut attempt: Attempt,
    metrics: &crate::observability::metrics::Metrics,
) -> Result<Response<UpstreamResponseBody>, BoxError> {
    // 只在最终提交前撤下等待。协议已经接收副本后，连接结果由现有响应时限与取消语义决定。
    let sender = tokio::select! {
        biased;
        _ = attempt.closed() => return Err(Box::new(Closed)),
        result = ready(request.uri().clone(), reservation, budget) => result?,
    };
    let valid = || {
        reservation
            .tls_profile
            .as_ref()
            .is_none_or(|profile| profile.allows_new_requests())
    };
    let response = match sender {
        Sender::H1(mut sender) => {
            // 直连 HTTP/1.1 使用原始 path 与 query，authority 已在 Host 中固定。禁止 URI 再次解码。
            let path = request.uri().path_and_query().cloned().ok_or(Closed)?;
            *request.uri_mut() = http::Uri::builder().path_and_query(path).build()?;
            *request.version_mut() = http::Version::HTTP_11;
            let waiting = attempt
                .commit(valid, || {
                    metrics.inc_upstream_attempt();
                    sender.send_request(request)
                })
                .map_err(|_| Closed)?;
            waiting.await?
        }
        Sender::H2(mut sender) => {
            *request.version_mut() = http::Version::HTTP_2;
            let waiting = attempt
                .commit(valid, || {
                    metrics.inc_upstream_attempt();
                    sender.send_request(request)
                })
                .map_err(|_| Closed)?;
            waiting.await?
        }
    };
    attempt.responded();
    Ok(response.map(UpstreamResponseBody::Pooled))
}
