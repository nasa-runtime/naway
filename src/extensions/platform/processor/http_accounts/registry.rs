//! 具名账户来源只提供候选实例。TLS 与凭据提交仍使用独立认证资源。

use super::{http_transport, Call, Fault, Resource};
use crate::{config::model::UpstreamsCfg, upstream::LbPolicy};
use anyhow::{ensure, Context, Result};
use bytes::Bytes;
use http::{header, HeaderValue, Request, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Body;
use hyper_util::rt::TokioIo;
use serde::{Deserialize, Serialize};
use std::{
    net::{IpAddr, SocketAddr},
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
    time::Instant,
};
use tokio::net::TcpStream;
use tokio_rustls::{
    rustls::{crypto::aws_lc_rs, pki_types::ServerName, ClientConfig},
    TlsConnector,
};
use tokio_util::task::AbortOnDropHandle;

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Target {
    pub(super) service: String,
    pub(super) source: String,
    qualifier: String,
    registry_service: String,
}

impl Target {
    /// 业务作用：验证账户服务、绑定别名及连接内服务均可用作确切的目录身份。
    /// 参数说明: 无。
    ///
    /// 返回：每个身份均为合法标识符时通过，不接受自由格式网络地址。
    pub(super) fn validate(&self) -> Result<()> {
        for name in [
            &self.service,
            &self.source,
            &self.qualifier,
            &self.registry_service,
        ] {
            naway_plugin::identifier(name)?;
        }
        Ok(())
    }

    /// 业务作用：在发布前证明逻辑服务的来源确实指向部署方批准的连接与账户服务。
    /// 参数说明:
    /// - `upstreams`：与插件同代的上游配置。
    ///
    /// 返回：传输、负载均衡和来源绑定均匹配时通过，重绑或降为明文时拒绝候选。
    pub(super) fn validate_scope(&self, upstreams: &UpstreamsCfg) -> Result<()> {
        let service = upstreams
            .services
            .get(&self.service)
            .context("HTTPS account service missing")?;
        let lb = service
            .lb_policy
            .as_deref()
            .or(service.lb.as_deref())
            .unwrap_or("round_robin");
        // 别名相同但连接或连接内服务变化时，旧资源批准不能覆盖新订阅。
        ensure!(
            service.source.as_deref() == Some("registry")
                && service.scheme.as_deref() == Some("https")
                && matches!(
                    service.protocol.as_deref(),
                    None | Some("auto" | "h1" | "http1" | "http/1.1")
                )
                && matches!(LbPolicy::parse(lb)?, LbPolicy::First | LbPolicy::RoundRobin)
                && service.sources.iter().any(|source| {
                    source.resolved_alias() == self.source
                        && source.qualifier == self.qualifier
                        && source.service == self.registry_service
                }),
            "HTTPS account registry binding differs from the approved target"
        );
        Ok(())
    }
}

pub(super) struct Client {
    primary: Source,
    other: Vec<Source>,
    name: ServerName<'static>,
    path: http::Uri,
    connector: TlsConnector,
}

struct Source {
    target: Target,
    next: AtomicU64,
}

impl Source {
    /// 业务作用：为部署绑定的账户来源保持独立宿主轮询状态。
    /// 参数说明:
    /// - `target`：获准使用的确切具名绑定。
    ///
    /// 返回：只适用于该来源的固定目标和私有游标。
    fn new(target: &Target) -> Self {
        Self {
            target: target.clone(),
            next: AtomicU64::new(0),
        }
    }
}

pub(super) struct Payload<'a> {
    pub(super) authorization: HeaderValue,
    pub(super) body: Vec<u8>,
    pub(super) limit: usize,
    pub(super) sent: &'a AtomicU64,
}

impl Client {
    /// 业务作用：按真实账户资源的本机批准解析本次已选的源，不跨源补位。
    /// 参数说明:
    /// - `alias`：已核对的显式来源，缺席表示部署默认选择。
    ///
    /// 返回：该资源承认的源或明确拒绝；错别名不会改变认证资源。
    fn source(&self, alias: Option<&str>) -> Result<&Source, Fault> {
        match alias {
            Some(alias) => std::iter::once(&self.primary)
                .chain(&self.other)
                .find(|source| source.target.source == alias)
                .ok_or(Fault::Unavailable),
            None => Ok(&self.primary),
        }
    }

    /// 业务作用：查询本地已有的发现与健康证据，确认本次请求能展示该来源。
    /// 参数说明:
    /// - `runtime`：宿主固定的目录及健康权威。
    /// - `alias`：当前入口可观察的一个确切来源别名。
    ///
    /// 返回：存在有效账户端点时为真。只观察本地快照，不访问注册中心或账户端点。
    pub(super) fn source_ready(
        &self,
        runtime: super::super::identity_lookup::Runtime<'_>,
        alias: &str,
    ) -> Result<bool, Fault> {
        Ok(!self.candidates(runtime, Some(alias), 32)?.is_empty())
    }

    /// 业务作用：使用同代目录为单一批准来源提供本次合法投影的完整候选层。
    /// 参数说明:
    /// - `runtime`：宿主固定的目录及健康权威。
    /// - `alias`：本次批准使用的源，省略时使用部署默认来源。
    /// - `limit`：认证入口取得的最大候选数量。
    ///
    /// 返回：合格候选，集合无法完整证明时为空。
    pub(super) fn candidates(
        &self,
        runtime: super::super::identity_lookup::Runtime<'_>,
        alias: Option<&str>,
        limit: usize,
    ) -> Result<Vec<crate::proxy::AccountEndpoint>, Fault> {
        let target = &self.source(alias)?.target;
        Ok(runtime
            .proxy
            .account_candidates(runtime.snapshot, &target.service, &target.source, limit)
            .unwrap_or_default()
            .into_iter()
            .filter(|node| socket_address(node.origin()).is_some())
            .collect())
    }
    /// 业务作用：为具名账户来源构造独立的 TLS 验证配置，连接只在实际获批后建立。
    /// 参数说明:
    /// - `resource`：用于校验证书及固定路径的本机部署合同。
    /// - `target`：同一资源批准的具名服务来源。
    ///
    /// 返回：固定 TLS 身份和独立 trust store 的窄用途客户端；信任材料非法时拒绝候选。
    pub(super) fn prepare(resource: &Resource, target: &Target) -> Result<Self> {
        let roots =
            crate::tls::root_store_from_ca_bytes(resource.ca_pem.as_bytes(), "HTTPS account CA")?;
        let mut tls = ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
            .with_safe_default_protocol_versions()?
            .with_root_certificates(roots)
            .with_no_client_auth();
        tls.alpn_protocols.push(b"http/1.1".to_vec());
        tls.enable_early_data = false;
        Ok(Self {
            primary: Source::new(target),
            other: resource.registry_sources.iter().map(Source::new).collect(),
            name: ServerName::try_from(resource.server_name.clone())?,
            path: resource.path.parse()?,
            connector: TlsConnector::from(Arc::new(tls)),
        })
    }

    /// 业务作用：在同一具名来源内发送一次认证读取，在 TLS 握手后复验真实端点和原授权。
    /// 参数说明:
    /// - `call`：请求入口租约、原快照及独立依赖许可。
    /// - `deadline`：原认证和受管读取交集的截止时刻。
    /// - `payload`：最小认证请求、结果字节预算及真实提交计数。
    ///
    /// 返回：有限的成功消息或确认未命中。节点退出、失权或传输失败均停止该次认证。
    pub(super) async fn read(
        &self,
        call: &Call<'_>,
        deadline: Instant,
        payload: Payload<'_>,
    ) -> Result<Option<Vec<u8>>, Fault> {
        let origin = call.origin.ok_or(Fault::Unavailable)?;
        let runtime = origin.runtime;
        let source = self.source(call.source)?;
        let default;
        let node = if let Some(node) = call.chosen {
            node
        } else {
            let ordinal = source.next.fetch_add(1, Ordering::Relaxed);
            default = runtime
                .proxy
                .account_endpoint(
                    runtime.snapshot,
                    &source.target.service,
                    &source.target.source,
                    ordinal,
                )
                .ok_or(Fault::Unavailable)?;
            &default
        };
        let address = socket_address(node.origin()).ok_or(Fault::Unavailable)?;
        let authority = format!("{}:{}", self.name.to_str(), address.port());
        let request = Request::post(self.path.clone())
            .header(header::HOST, authority)
            .header(header::AUTHORIZATION, payload.authorization)
            .header(header::ACCEPT, "application/json")
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::CONNECTION, "close")
            .body(Full::new(Bytes::from(payload.body)))
            .map_err(|_| Fault::Unavailable)?;
        // 仅 TCP 和 TLS 可以在最终提交权限前进行，握手期间不会移交凭据。
        node.with_current(runtime.proxy, || call.validate(deadline))
            .ok_or(Fault::Unavailable)??;
        let socket = TcpStream::connect(address)
            .await
            .map_err(|_| Fault::Transport)?;
        let io = self
            .connector
            .connect(self.name.clone(), socket)
            .await
            .map_err(|_| Fault::Transport)?;
        let (mut sender, connection) =
            hyper::client::conn::http1::handshake::<_, Full<Bytes>>(TokioIo::new(io))
                .await
                .map_err(|_| Fault::Transport)?;
        let _driver = AbortOnDropHandle::new(tokio::spawn(async move {
            let _ = connection.await;
        }));
        sender.ready().await.map_err(|_| Fault::Transport)?;
        let mut used = origin.used.to_vec();
        if let Some(permit) = call.dependency {
            used[permit.position] = true;
        }
        // 来源和健康权威与认证租约均需在同步移交点成立；后续失败不会改派凭据。
        let response = node
            .with_current(runtime.proxy, || {
                let _gate = origin
                    .lease
                    .validate_active(&used)
                    .map_err(|_| Fault::Unavailable)?;
                if Instant::now() >= deadline {
                    return Err(Fault::Timeout);
                }
                payload.sent.fetch_add(1, Ordering::Relaxed);
                Ok::<_, Fault>(sender.send_request(request))
            })
            .ok_or(Fault::Unavailable)??
            .await
            .map_err(|_| Fault::Transport)?;
        let body = match response.status() {
            StatusCode::UNAUTHORIZED => None,
            StatusCode::OK => {
                http_transport::json_headers(
                    response.headers(),
                    response.body().size_hint().exact(),
                    payload.limit,
                )?;
                let mut body = response.into_body();
                let mut bytes = Vec::new();
                while let Some(frame) = body.frame().await {
                    let data = frame
                        .map_err(|_| Fault::Transport)?
                        .into_data()
                        .map_err(|_| Fault::InvalidReply)?;
                    if data.len() > payload.limit - bytes.len() {
                        return Err(Fault::InvalidReply);
                    }
                    bytes.extend_from_slice(&data);
                }
                Some(bytes)
            }
            _ => return Err(Fault::InvalidReply),
        };
        // 账户服务可能在等待回复时失去资格，迟到答复不能完成刚刚撤下的认证路径。
        node.with_current(runtime.proxy, || {
            let _gate = origin
                .lease
                .validate_active(&used)
                .map_err(|_| Fault::Unavailable)?;
            if Instant::now() >= deadline {
                return Err(Fault::Timeout);
            }
            Ok(body)
        })
        .ok_or(Fault::Unavailable)?
    }
}

/// 业务作用：从已经选定的目录端点取得可用的 HTTPS 套接字，不允许再次解析外部地址。
/// 参数说明:
/// - `origin`：当前具名来源给出的宿主私有端点。
///
/// 返回：明确的 IP 和端口，非 HTTPS、主机名、额外路径和无效地址均返回空。
fn socket_address(origin: &str) -> Option<SocketAddr> {
    if origin.contains('#') {
        return None;
    }
    let origin: http::Uri = origin.parse().ok()?;
    let authority = origin.authority()?;
    // 实例只能确定物理地址，账户请求的路径和 TLS 验证名由独立部署记录提供。
    if origin.scheme_str() != Some("https")
        || !matches!(origin.path(), "" | "/")
        || origin.query().is_some()
        || authority.as_str().contains('@')
    {
        return None;
    }
    let ip = authority
        .host()
        .trim_matches(['[', ']'])
        .parse::<IpAddr>()
        .ok()?;
    let port = authority.port_u16().unwrap_or(443);
    if ip.is_unspecified() || ip.is_multicast() || port == 0 {
        return None;
    }
    Some(SocketAddr::new(ip, port))
}
