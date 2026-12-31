//! 只管理当前实例的一代传输资源。首次受保护发送后，同代普通请求也使用可显式借出的发送端。

use super::*;
use futures::FutureExt;
use hyper_util::client::legacy::pool;

/// 直接借用 Hyper 的空闲池，不经过能交还请求再重发的高层客户端。
pub(super) struct Http1 {
    pub(super) tx: hyper::client::conn::http1::SendRequest<DirectRequestBody>,
}

impl pool::Poolable for Http1 {
    /// 业务作用：只有协议驱动已接受下一条请求且连接未关闭时才允许复用。
    ///
    /// 返回：能否放回空闲池或再次借出。
    fn is_open(&self) -> bool {
        self.tx.is_ready()
    }

    /// 业务作用：HTTP/1.1 一次只允许一个请求占用连接。
    ///
    /// 返回：本次尝试独占的发送端。
    fn reserve(self) -> pool::Reservation<Self> {
        pool::Reservation::Unique(self)
    }

    /// 业务作用：禁止为同一 HTTP/1.1 连接复制并发借用。
    ///
    /// 返回：固定为假。
    fn can_share(&self) -> bool {
        false
    }
}

/// 与普通 Hyper 客户端共用原始固定拨号器，包括 TLS 身份、连接时限以及跨代的物理名额。
pub(super) struct PooledHttpClient {
    pub(super) ordinary: ArcSwapOption<RawUpstreamHttpClient>,
    connector: HttpDialer,
    policy: HttpPoolPolicy,
    explicit: OnceLock<Explicit>,
}

struct Explicit {
    idle: pool::Pool<Http1, http::uri::Authority>,
    alpn: Option<tokio::sync::Mutex<Negotiated>>,
}

enum Negotiated {
    Unknown,
    Http1,
    Http2(Arc<DirectH2Connection>),
}

type Exclusive = pool::Pooled<Http1, http::uri::Authority>;

pub(super) enum Sender {
    H1(Exclusive),
    H2(DirectH2Sender, H2ActiveStreamGuard),
}

/// 业务作用：按 HTTP/1.1 请求目标格式写入原始路径，保留查询顺序和已固定的 Host。
///
/// 参数说明：
/// - `request`：尚未交付的完整请求。
///
/// 返回：完成协议格式转换；缺少必要 URI 组件时停止提交。
pub(super) fn origin_form(request: &mut Request<DirectRequestBody>) -> Result<(), BoxError> {
    if !request.headers().contains_key(HOST) {
        // 与普通客户端一致，只补全主机和非默认端口，不改写已有的虚拟主机。
        let uri = request.uri();
        let name = uri.host().ok_or("invalid upstream URI")?;
        let host = match (uri.scheme_str(), uri.port_u16()) {
            (_, None) | (Some("http"), Some(80)) | (Some("https"), Some(443)) => {
                HeaderValue::from_str(name)?
            }
            (_, Some(port)) => HeaderValue::from_str(&format!("{name}:{port}"))?,
        };
        request.headers_mut().insert(HOST, host);
    }
    *request.uri_mut() = if request.method() == http::Method::CONNECT {
        let authority = request
            .uri()
            .authority()
            .cloned()
            .ok_or("invalid upstream URI")?;
        http::Uri::builder().authority(authority).build()?
    } else {
        let path = request
            .uri()
            .path_and_query()
            .cloned()
            .ok_or("invalid upstream URI")?;
        http::Uri::builder().path_and_query(path).build()?
    };
    *request.version_mut() = http::Version::HTTP_11;
    Ok(())
}

/// 业务作用：独占到协议驱动完成当前交换。异常关闭时直接释放，连接池已撤下时不能重新发布。
///
/// 参数说明：
/// - `sender`：本次响应对应的 HTTP/1.1 独占句柄。
///
/// 返回：就绪时直接归还，仍在传输时由驱动唤醒后归还。
pub(super) fn recycle(mut sender: Exclusive) {
    if sender.is_pool_enabled() && !sender.tx.is_ready() && !sender.tx.is_closed() {
        tokio::spawn(async move {
            let _ = sender.tx.ready().await;
        });
    }
}

impl PooledHttpClient {
    /// 业务作用：保留原客户端，只有该代第一次受保护发送才需要可借出的连接池。
    ///
    /// 参数说明：
    /// - `client`：普通路由使用的 Hyper 客户端。
    /// - `connector`：同一实例使用的固定拨号器。
    /// - `policy`：本代连接池的窗口和保留配置。
    ///
    /// 返回：尚未拨号的实例分片。
    pub(super) fn new(
        client: RawUpstreamHttpClient,
        connector: HttpDialer,
        policy: HttpPoolPolicy,
    ) -> Self {
        Self {
            ordinary: ArcSwapOption::from(Some(Arc::new(client))),
            connector,
            policy,
            explicit: OnceLock::new(),
        }
    }

    /// 业务作用：先发布显式发送端池，再撤下原客户端，避免两套空闲池争用同一物理名额。
    ///
    /// 参数说明：
    /// - `protocol`：本代固定的 H1 或 Auto 协议策略。
    ///
    /// 返回：切换后原客户端只排空在途请求。新请求共用显式池，受保护请求仍须独立提交。
    pub(super) async fn activate(&self, protocol: UpstreamProtocol) {
        if self.ordinary.load().is_none() {
            return;
        }
        self.explicit.get_or_init(|| {
            let tls = self.connector.inner.destination_scheme == http::uri::Scheme::HTTPS;
            Explicit {
                idle: pool::Pool::new(
                    pool::Config {
                        idle_timeout: (self.policy.idle_timeout_ms > 0)
                            .then(|| Duration::from_millis(self.policy.idle_timeout_ms)),
                        max_idle_per_host: self.policy.max_idle_per_upstream,
                    },
                    TokioExecutor::new(),
                    Some(TokioTimer::new()),
                ),
                alpn: (tls && protocol == UpstreamProtocol::Auto)
                    .then(|| tokio::sync::Mutex::new(Negotiated::Unknown)),
            }
        });
        // 只有实际撤下旧池的请求负责交接。旧池正忙时继续遵守满载快速拒绝规则。
        let budget = &self.connector.budget;
        let retirement = (budget.active.load(Ordering::Acquire) != 0)
            .then(|| Retirement::observe(budget))
            .flatten();
        if let Some(previous) = self.ordinary.swap(None) {
            let unused = Arc::strong_count(&previous) == 1;
            drop(previous);
            if let Some(retirement) = retirement.filter(|_| unused) {
                retirement.settle().await;
            }
        }
    }

    /// 业务作用：准备可直接提交的发送端。只有首次自动协商和 h2 重连需要协调拨号。
    ///
    /// 参数说明：
    /// - `request`：仅借用 URI 和上传占位，尚未将请求交付协议层。
    ///
    /// 返回：独占 HTTP/1.1 连接或独立 HTTP/2 流，失败时没有提交业务请求。
    pub(super) async fn ready(
        &self,
        request: &mut Request<DirectRequestBody>,
    ) -> Result<Sender, BoxError> {
        let pool = self
            .explicit
            .get()
            .ok_or("missing explicit upstream pool")?;
        let mut negotiating = None;
        if let Some(alpn) = &pool.alpn {
            let mut state = alpn.lock().await;
            if let Negotiated::Http2(current) = &*state {
                let uploading = !request.body().is_end_stream();
                if let Some((mut sender, active)) =
                    current.clone().try_reserve(request.body_mut(), uploading)
                {
                    drop(state);
                    sender.ready().await?;
                    return Ok(Sender::H2(sender, active));
                }
                *state = Negotiated::Unknown;
            }
            if matches!(*state, Negotiated::Unknown) {
                negotiating = Some(state);
            }
        }
        let authority = request
            .uri()
            .authority()
            .ok_or("missing upstream authority")?;
        // 空闲命中时独占就绪发送端。未命中立即撤销等待，满载时不在连接池另行排队。
        if let Some(Ok(sender)) = pool.idle.checkout(authority.clone()).now_or_never() {
            return Ok(Sender::H1(sender));
        }
        let mut connector = self.connector.clone();
        std::future::poll_fn(|cx| connector.poll_ready(cx)).await?;
        let io = connector.call(request.uri().clone()).await?;
        if io.connected().is_negotiated_h2() {
            let alpn = pool.alpn.as_ref().ok_or("unexpected upstream protocol")?;
            let current =
                DirectH2Connection::start(io, self.policy, self.policy.h2_idle_slots(1)).await?;
            let uploading = !request.body().is_end_stream();
            let (mut sender, active) = current
                .clone()
                .try_reserve(request.body_mut(), uploading)
                .ok_or("negotiated upstream closed")?;
            sender.ready().await?;
            // 已知 h1 的实例可能在后续连接中改为 h2。保留本流，不覆盖另一个已发布的 h2 连接。
            let mut state = match negotiating {
                Some(state) => state,
                None => alpn.lock().await,
            };
            if !matches!(*state, Negotiated::Http2(_)) {
                *state = Negotiated::Http2(current);
            }
            return Ok(Sender::H2(sender, active));
        }
        if let Some(mut state) = negotiating {
            *state = Negotiated::Http1;
        }
        let (mut tx, connection) =
            hyper::client::conn::http1::handshake::<_, DirectRequestBody>(io).await?;
        tokio::spawn(async move {
            let _ = connection.with_upgrades().await;
        });
        tx.ready().await?;
        let connecting = pool
            .idle
            .connecting(authority, pool::Ver::Auto)
            .ok_or("upstream pool closed")?;
        Ok(Sender::H1(pool.idle.pooled(
            connecting,
            Http1 {
                tx,
            },
        )))
    }

    /// 业务作用：普通请求与受保护请求交替时共享同一组物理连接，维持原有未发出请求的交接语义。
    ///
    /// 参数说明：
    /// - `request`：不带插件提交资格的普通请求。
    ///
    /// 返回：已收到的协议响应，或无法取得连接及发送时的传输错误。
    pub(super) async fn ordinary_request(
        &self,
        request: Request<BoxBody>,
    ) -> Result<Response<UpstreamResponseBody>, BoxError> {
        let mut request = request.map(DirectRequestBody::new);
        let mut transferred = false;
        loop {
            let uri = request.uri().clone();
            let (mut error, reused) = match self.ready(&mut request).await? {
                Sender::H1(mut sender) => {
                    origin_form(&mut request)?;
                    match sender.tx.try_send_request(request).await {
                        Ok(response) => {
                            recycle(sender);
                            return Ok(response.map(UpstreamResponseBody::Pooled));
                        }
                        Err(error) => (error, sender.is_reused()),
                    }
                }
                Sender::H2(mut sender, active) => {
                    *request.version_mut() = http::Version::HTTP_2;
                    match sender.try_send_request(request).await {
                        Ok(response) => {
                            return Ok(active.wrap(response, self.policy.keepalive_requests != 0))
                        }
                        Err(error) => (error, sender.is_closed()),
                    }
                }
            };
            // 仅限普通请求，且 Hyper 必须交还未序列化的完整副本。
            if reused && !transferred && error.error().is_canceled() {
                if let Some(mut unsent) = error.take_message() {
                    unsent.body_mut().release_upload();
                    *unsent.uri_mut() = uri;
                    request = unsent;
                    transferred = true;
                    continue;
                }
            }
            return Err(Box::new(error.into_error()));
        }
    }
}
