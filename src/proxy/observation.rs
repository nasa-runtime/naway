//! 统一HTTP入口的正文观察边界，认证、解码、重试与镜像共享同一次下游消费事实。

use super::*;
use crate::observability::http_stream::{InboundBody, Tracker};

/// 普通 HTTP 连接的接入事实。只有连接期不变的字段可以在并发流之间共享。
pub struct HttpConnection {
    proxy: Arc<GatewayProxy>,
    conn: ConnInfo,
    downstream_proto: &'static str,
    proxy_id: Arc<str>,
    client_ip_header: ConnectionClientIpHeader,
    listener_snapshot: Arc<GatewaySnapshot>,
}

impl HttpConnection {
    /// 业务作用：绑定已校验的物理连接与接入监听器，保证预编码地址只来自这条连接。
    ///
    /// 参数说明：
    /// - `proxy`：处理本连接所有请求的数据面。
    /// - `conn`：接入层确认的对端地址、证书及 SNI。
    /// - `downstream_proto`：监听器认定的下游协议。
    /// - `proxy_id`：接入时的逻辑监听器标识。
    /// - `listener_snapshot`：接入时的快照，监听器移除后仅用于判定和执行允许的排空。
    ///
    /// 返回：可以跨流借用的接入上下文，不缓存请求头、用户身份或路由结果。
    pub fn new(
        proxy: Arc<GatewayProxy>,
        conn: ConnInfo,
        downstream_proto: &'static str,
        proxy_id: Arc<str>,
        listener_snapshot: Arc<GatewaySnapshot>,
    ) -> Self {
        let client_ip_header = ConnectionClientIpHeader::new(&conn);
        Self {
            proxy,
            conn,
            downstream_proto,
            proxy_id,
            client_ip_header,
            listener_snapshot,
        }
    }

    /// 业务作用：只复用接入事实，每条流重新选择有效快照并校验 XFF，隔离同连接上的租户。
    ///
    /// 参数说明：
    /// - `req`：本次收到的 HTTP 请求及原始正文。
    ///
    /// 返回：下游响应及流式正文，业务拒绝和转发错误仍由统一入口转换为 HTTP 响应。
    pub async fn handle(&self, req: Request<Incoming>) -> Result<Response<BoxBody>, Infallible> {
        self.proxy
            .handle_observed(
                req,
                &self.conn,
                self.downstream_proto,
                &self.proxy_id,
                Some(&self.client_ip_header),
                Some(&self.listener_snapshot),
            )
            .await
    }
}

/// 在一次请求内借用连接身份与选定的快照，响应观察权只交付给这次请求。
pub(super) struct Ingress<'a> {
    pub(super) conn: &'a ConnInfo,
    #[cfg(any(feature = "lua-scripts", all(unix, feature = "wasm-plugins")))]
    pub(super) allow_trailers: bool,
    pub(super) downstream_proto: &'static str,
    pub(super) proxy_id: &'a Arc<str>,
    pub(super) connection_client_ip_header: Option<&'a ConnectionClientIpHeader>,
    pub(super) snapshot: &'a Arc<GatewaySnapshot>,
    pub(super) observation: &'a mut Tracker,
}

impl GatewayProxy {
    /// 业务作用：在堆上构造单次分派任务，让日志作用域只接管指针，避免每条流复制完整的异步状态。
    ///
    /// 参数说明：
    /// - `req`：已安装原始正文观察器的下游请求。
    /// - `ingress`：本次请求选定的快照、接入事实与独占的响应观察器。
    ///
    /// 返回：尚未轮询的分派任务。取消时随调用方释放，不脱离请求单独执行。
    #[inline(never)]
    fn dispatch_request<'a>(
        self: &'a Arc<Self>,
        req: Request<BoxBody>,
        ingress: Ingress<'a>,
    ) -> impl std::future::Future<Output = Result<Response<BoxBody>, Infallible>> + 'a {
        // 先取得最终存储，再交付请求所有权。分配期间由调用栈保管正文，无须提前构造整个分派任务。
        let storage = Box::new_uninit();
        Box::into_pin(Box::write(storage, self.handle_inner(req, ingress)))
    }

    /// 业务作用：把请求原始正文和最终响应包在同一生命周期内，所有短路与取消分支都保留真实终态。
    ///
    /// 参数说明：
    /// - `req`：下游原始HTTP请求，正文尚未被认证或内容处理消费。
    /// - `conn`：已验证的连接元数据。
    /// - `downstream_proto`：受信任监听器给出的协议。
    /// - `proxy_id`：逻辑入口身份。
    /// - `connection_client_ip_header`：同一连接的预编码客户端地址。
    /// - `listener_snapshot`：接受连接时的监听配置，可用于既有排空合同。
    ///
    /// 返回：按下游协商限定响应尾部声明，正文仍逐帧交付。等待取消、正文错误或丢弃均释放观察占用。
    pub(super) async fn handle_observed<B>(
        self: &Arc<Self>,
        req: Request<B>,
        conn: &ConnInfo,
        downstream_proto: &'static str,
        proxy_id: &Arc<str>,
        connection_client_ip_header: Option<&ConnectionClientIpHeader>,
        listener_snapshot: Option<&Arc<GatewaySnapshot>>,
    ) -> Result<Response<BoxBody>, Infallible>
    where
        B: InboundBody,
    {
        let mut tracker = Tracker::response(self.metrics.clone());
        let method = req.method().clone();
        // 上游可以有独立的逐跳协商。路由改写不能替客户端同意接收响应尾部。
        let allow_trailers = forward::downstream_allows_trailers(req.version(), req.headers());
        // 先观察原始编码实体，再进入认证和解码；重试或镜像重放不能再次计为下游输入。
        let req = req.map(|body| body.observe_request(&self.metrics));
        // 同版连接直接借用已有所有权。换版时由当前请求持有新快照，不能跨 await 长期占用 ArcSwap 读槽。
        let request_snapshot;
        let snapshot = {
            let current = self.snap.load();
            match listener_snapshot {
                // 同一快照已由接入连接交付，沿用这份引用即可确定本次路由身份。
                Some(accepted) if Arc::ptr_eq(&current, accepted) => accepted,
                // 换版后优先采用当前配置。只有已移除且允许排空的旧监听器可以承接原连接。
                Some(accepted)
                    if current.proxy(proxy_id).is_none()
                        && accepted
                            .proxy(proxy_id)
                            .is_some_and(|proxy| proxy.allows_removed_listener_drain()) =>
                {
                    accepted
                }
                _ => {
                    request_snapshot = arc_swap::Guard::into_inner(current);
                    &request_snapshot
                }
            }
        };
        // 输出与请求采用同一快照。HTTP/2 的独立流任务不继承接入执行器的线程上下文。
        let output = snapshot.scoped_log.output(
            crate::observability::logging::scoped::Module::Http,
            Some(proxy_id),
        );
        let mut response = crate::observability::logging::scoped::route(
            output.clone(),
            self.dispatch_request(
                req,
                Ingress {
                    conn,
                    downstream_proto,
                    #[cfg(any(feature = "lua-scripts", all(unix, feature = "wasm-plugins")))]
                    allow_trailers,
                    proxy_id,
                    connection_client_ip_header,
                    snapshot,
                    observation: &mut tracker,
                },
            ),
        )
        .await?;
        // HTTP/1 分块编码器仅发送 Trailer 声明过的字段。即使编码器把带引号参数中的
        // 逗号误认作选项分隔符，也不能让未协商的尾部到达客户端。正文仍由原有观察器消费。
        if !allow_trailers {
            response.headers_mut().remove(http::header::TRAILER);
        }
        let response = tracker.attach(response, &method);
        Ok(response.map(|body| crate::observability::logging::scoped::bind_body(output, body)))
    }
}
