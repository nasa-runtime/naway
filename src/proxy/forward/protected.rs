//! 受保护请求只复用传输。每次尝试在取得就绪发送端后单独提交，协议层不能透明重派。

use super::http_pool::{origin_form, recycle, Sender};
use super::*;
#[cfg(feature = "plugin-processor")]
use crate::extensions::platform::Attempt;
use crate::extensions::platform::HeaderPermit;
use crate::proxy::GatewayProxy;

/// 两类发送共用同一协议边界。带主体的路径已将头部许可合入自己的掩码，禁止重复取读锁。
pub(super) enum Submission<'a> {
    #[cfg(feature = "plugin-processor")]
    Decision(&'a mut Attempt),
    Headers(&'a HeaderPermit),
}

impl Submission<'_> {
    async fn closed(&self) {
        match self {
            #[cfg(feature = "plugin-processor")]
            Self::Decision(attempt) => attempt.closed().await,
            Self::Headers(permit) => permit.closed().await,
        }
    }

    /// 业务作用: 在同一次同步交付门内复验选址、授权和传输身份，再向就绪协议入口提交。
    ///
    /// 参数说明:
    /// - `reservation`：持有本次固定端点的预留及可能存在的具名来源证据。
    /// - `checker`：已发布的主动健康判断权威。
    /// - `valid`：在提交前检查协议与 TLS 身份的本地条件。
    /// - `send`：同步提交唯一业务副本并返回应答等待句柄。
    ///
    /// 返回: 取得本次应答等待句柄，失权、证据过期或传输身份无效时不调用协议入口。
    fn commit<T>(
        &mut self,
        reservation: &UpstreamReservation,
        checker: &crate::upstream::health::ActiveHealthChecker,
        valid: impl FnOnce() -> bool,
        send: impl FnOnce() -> T,
    ) -> anyhow::Result<T> {
        // 先复验来源，再取得健康提交门。两把锁仅覆盖同步入队，不在连接或响应等待期间持有。
        #[cfg(feature = "plugin-processor")]
        let _source = reservation
            .discovery
            .as_ref()
            .map(|permit| permit.endpoint.submission().ok_or(Closed))
            .transpose()?;
        #[cfg(feature = "plugin-processor")]
        let _health = reservation
            .discovery
            .as_ref()
            .and_then(|permit| permit.health.as_ref())
            .map(|(service, policy)| {
                checker
                    .submission(service, *policy, &reservation.health_key, &reservation.base)
                    .ok_or(Closed)
            })
            .transpose()?;
        #[cfg(not(feature = "plugin-processor"))]
        let _ = (reservation, checker);
        match self {
            #[cfg(feature = "plugin-processor")]
            Self::Decision(attempt) => attempt.commit(valid, send),
            Self::Headers(permit) => permit.commit(valid, send),
        }
    }
}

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

/// 业务作用：借用当前代的传输资源，显式 h2 和 h2c 与普通请求共用直连分片，跳过重派路径。
///
/// 参数说明：
/// - `client`：已取得请求额度的实例分片。
/// - `request`：本次尝试独有的请求。
/// - `reservation`：已完成选址的固定目标。
///
/// 返回：可在同步授权门内使用的协议发送端。
async fn ready(
    client: &UpstreamHttpClient,
    request: &mut Request<DirectRequestBody>,
    reservation: &UpstreamReservation,
) -> Result<Sender, BoxError> {
    match &client.inner {
        UpstreamHttpTransport::Direct(client) => {
            let (mut sender, active) = client.state.reserve(request).await?;
            sender.ready().await?;
            Ok(Sender::H2(sender, active))
        }
        UpstreamHttpTransport::Pooled(client) => {
            if !matches!(
                reservation.protocol,
                UpstreamProtocol::H1 | UpstreamProtocol::Auto
            ) {
                return Err(Box::new(Closed));
            }
            client.activate(reservation.protocol).await;
            client.ready(request).await
        }
    }
}

/// 业务作用：只在就绪发送端上执行最后一次授权检查和协议提交。取消与超时由本次尝试独立结算。
///
/// 参数说明：
/// - `proxy`：复用现有实例连接池、物理预算和交付计数。
/// - `request`：已写入当前身份与可选签名的唯一业务副本。
/// - `reservation`：本次预留的固定目标、协议和 TLS 身份。
/// - `shard_hint`：同一实例内的分片提示，不再参与选址。
/// - `attempt`：本次提交资格与终态归属。
///
/// 返回：收到响应头后移交流式正文，交付后未收到响应的错误或取消保留结果未知的事实。
pub(super) async fn dispatch(
    proxy: &GatewayProxy,
    request: Request<BoxBody>,
    reservation: &UpstreamReservation,
    shard_hint: ShardHint,
    attempt: &mut Submission<'_>,
) -> Result<Response<UpstreamResponseBody>, BoxError> {
    // 热连接也必须复核传输约束。绝不把 TLS 目标交给明文发送端。
    let tls = match request.uri().scheme_str() {
        Some("https") if has_origin_prefix(&reservation.base, "https://") => true,
        Some("http")
            if has_origin_prefix(&reservation.base, "http://")
                && reservation.tls_profile.is_none() =>
        {
            false
        }
        _ => return Err(Box::new(Closed)),
    };
    let mut client = match reservation.protocol {
        UpstreamProtocol::H2c if !tls => {
            UpstreamHttpClient::direct(proxy.h2c_client_for(reservation, Some(shard_hint)))
        }
        UpstreamProtocol::H2 if tls => proxy.http_client_for(reservation, true, Some(shard_hint)),
        UpstreamProtocol::Auto | UpstreamProtocol::H1 => {
            proxy.http_client_for(reservation, false, None)
        }
        _ => return Err(Box::new(Closed)),
    };
    let mut request = request.map(DirectRequestBody::new);
    #[cfg(feature = "rate-ledger-pgsql")]
    let rate = request
        .extensions_mut()
        .remove::<crate::extensions::platform::RateSendPermit>();
    #[cfg(feature = "plugin-processor")]
    let receipt = request
        .extensions_mut()
        .remove::<crate::extensions::platform::CircuitReceipt>();
    #[cfg(feature = "plugin-processor")]
    let operation = request
        .extensions_mut()
        .remove::<crate::extensions::platform::OperationReceipt>();
    #[cfg(feature = "plugin-processor")]
    if receipt.is_some() && operation.is_some() {
        return Err(Box::new(Closed));
    }
    #[cfg(feature = "plugin-processor")]
    let child = request
        .extensions_mut()
        .remove::<crate::extensions::platform::SubrequestReceipt>()
        .map(|receipt| (receipt, request.uri().clone()));
    let sender = tokio::select! {
        biased;
        _ = attempt.closed() => return Err(Box::new(Closed)),
        result = ready(&client, &mut request, reservation) => result?,
    };
    // 通道就绪后才复查数据库写权，避免用持锁时间等待连接或让撤权越过发送边界。
    #[cfg(feature = "rate-ledger-pgsql")]
    let rate_fence = match rate {
        None => None,
        Some(permit) => Some(tokio::select! {
            biased;
            _ = attempt.closed() => return Err(Box::new(Closed)),
            result = permit.fence() => result.map_err(|_| Closed)?,
        }),
    };
    let valid = || {
        #[cfg(feature = "rate-ledger-pgsql")]
        if rate_fence.as_ref().is_some_and(|fence| !fence.valid()) {
            return false;
        }
        reservation
            .tls_profile
            .as_ref()
            .is_none_or(|profile| profile.allows_new_requests())
    };
    let mark = || {
        // 发送门的身份期限和传输条件全部通过后才冻结提交事实，防止把授权过期算成已发送。
        #[cfg(feature = "plugin-processor")]
        if receipt.as_ref().is_some_and(|r| !r.submit())
            || operation.as_ref().is_some_and(|permit| !permit.submit())
            || child
                .as_ref()
                .is_some_and(|(permit, uri)| !permit.submit(uri))
        {
            return Err(Closed);
        }
        Ok::<(), Closed>(())
    };
    let response = match sender {
        Sender::H1(mut sender) => {
            origin_form(&mut request)?;
            let waiting = attempt
                .commit(reservation, &proxy.active_health, valid, || {
                    mark()?;
                    proxy.metrics.inc_upstream_attempt();
                    Ok::<_, Closed>(sender.tx.send_request(request))
                })
                .map_err(|_| Closed)??;
            // 请求已同步入队，等待业务响应不再占用计量域的撤权锁。
            #[cfg(feature = "rate-ledger-pgsql")]
            drop(rate_fence);
            let response = waiting.await?;
            recycle(sender);
            response.map(UpstreamResponseBody::Pooled)
        }
        Sender::H2(mut sender, active) => {
            *request.version_mut() = http::Version::HTTP_2;
            let waiting = attempt
                .commit(reservation, &proxy.active_health, valid, || {
                    mark()?;
                    proxy.metrics.inc_upstream_attempt();
                    Ok::<_, Closed>(sender.send_request(request))
                })
                .map_err(|_| Closed)??;
            // HTTP/2 的业务响应同样在共享域锁之外等待。
            #[cfg(feature = "rate-ledger-pgsql")]
            drop(rate_fence);
            // 直连 h2c 与普通流共用响应头积压采样，等待期间不持有授权锁。
            let _head_probe = match &client.inner {
                UpstreamHttpTransport::Direct(client) => client.state.sample_head_wait(),
                UpstreamHttpTransport::Pooled(_) => None,
            };
            active.wrap(
                waiting.await?,
                reservation.pool_policy.keepalive_requests != 0,
            )
        }
    };
    #[cfg(feature = "plugin-processor")]
    if let Some(receipt) = receipt {
        receipt.responded(response.status());
    }
    #[cfg(feature = "plugin-processor")]
    match attempt {
        Submission::Decision(attempt) => attempt.responded(response.status()),
        Submission::Headers(_) => {}
    }
    let Some(retirement) = client.retirement.take() else {
        return Ok(response);
    };
    drop(client);
    Ok(retirement.wrap(response))
}
