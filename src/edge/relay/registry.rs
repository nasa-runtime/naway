//! Edge 具名成员只在全部独立观察有效时供中继使用。

use super::{
    valid_node_id, EdgeRelay, EDGE_META_CLUSTER_ID, EDGE_META_NODE_ID, EDGE_META_PROTOCOL,
    EDGE_META_RELAY_ADDR,
};
use crate::upstream::discovery::NacosDiscoveryManager;
use anyhow::{ensure, Context, Result};
use nasa::discovery::runtime::{Eligibility, Observation, Snapshot};
use nasa::discovery::Instance;
use parking_lot::Mutex;
use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::time::Instant;

pub(super) const BOOT: &str = "gateway.edge.boot_id";
pub(super) const CERTIFICATE: &str = "gateway.edge.certificate_sha256";
pub(super) const WRITER: &str = "gateway.registration.writer";
pub(super) const WRITER_BINDING: &str = "gateway.edge.writer_binding";
pub(super) const WRITER_HEADER: &str = "x-naway-edge-registry-writer";

const OBSERVE_BUDGET: Duration = Duration::from_secs(2);
const REFRESH: Duration = Duration::from_millis(40);

#[derive(Default)]
pub(super) struct State {
    pub(super) publication: Mutex<Publication>,
}

/// 本机已安装的写者与其观察证据共同发布，读者不能拼接不同代。
#[derive(Default)]
pub(super) struct Publication {
    pub(super) writer: Option<Arc<LocalWriter>>,
    pub(super) view: Option<Arc<View>>,
}

pub(super) struct LocalWriter {
    pub(super) id: String,
    pub(super) eligibility: Eligibility,
    pub(super) requires_binding: bool,
}

pub(super) struct TransportIdentity {
    pub(super) local: Option<Arc<LocalWriter>>,
    pub(super) writer: Option<Box<str>>,
    pub(super) certificate: Option<Arc<str>>,
}

pub(super) struct PeerBinding {
    local: Arc<LocalWriter>,
    remote: Member,
}

#[derive(Clone, PartialEq, Eq)]
pub(super) struct Member {
    pub(super) address: SocketAddr,
    boot: u64,
    certificate: String,
    writer: String,
    requires_binding: bool,
}

pub(super) struct View {
    pub(super) peers: BTreeMap<String, Member>,
    pub(super) writer: Arc<LocalWriter>,
    cluster: Box<str>,
    limit: usize,
    observations: Arc<[Observation]>,
    sources: Vec<Source>,
}

struct Source {
    epoch: u64,
    sequence: AtomicU64,
    members: BTreeMap<String, Member>,
}

impl View {
    /// 业务作用：在成员握手和消息移交前复核本机写入资格及远端来源，阻止复用失效证据。
    /// 参数说明: 无。
    ///
    /// 返回：本机仍可接流且全部来源仍提供同代、内容等价的有效观察时为真。
    pub(super) fn current(&self) -> bool {
        self.writer.eligibility.is_ready()
            && self
                .observations
                .iter()
                .zip(&self.sources)
                .all(|(observation, expected)| {
                    let Ok(snapshot) = observation.snapshot(true) else {
                        return false;
                    };
                    if snapshot.epoch != expected.epoch {
                        return false;
                    }
                    if snapshot.sequence == expected.sequence.load(Ordering::Relaxed) {
                        return true;
                    }
                    // 刷新后只沿用完全相同的 Edge 身份集合，中心的重复查询不会暂停正常中继。
                    let equivalent = source_members(&snapshot, &self.cluster, self.limit)
                        .is_ok_and(|latest| latest == expected.members);
                    if equivalent {
                        expected
                            .sequence
                            .store(snapshot.sequence, Ordering::Relaxed);
                    }
                    equivalent
                })
    }

    /// 业务作用：只在当前集合中批准实际经过双向握手验证的证书，可选地要求它来自指定拨号地址。
    /// 参数说明:
    /// - `certificate`：握手对端的叶证书摘要。
    /// - `address`：出站时使用的确切注册端点。
    ///
    /// 返回：证书以及已知地址同时匹配批准成员且全部来源有当前证据时为真。
    pub(super) fn admits_certificate(
        &self,
        certificate: &str,
        address: Option<SocketAddr>,
    ) -> bool {
        self.current()
            && self.peers.values().any(|member| {
                member.certificate == certificate
                    && address.is_none_or(|address| member.address == address)
            })
    }

    /// 业务作用：为新链路固定已认证对端的当前写者，以及接受该链路的本机注册身份。
    /// 参数说明:
    /// - `node`：中继握手或现有链路绑定的节点标识。
    /// - `boot`：中继握手所声明的启动代。
    /// - `transport`：建立双向流时两端交换并绑定到实际 TLS 连接的身份。
    ///
    /// 返回：已确认双方写者时交付链路凭据，来源失效或身份不一致拒绝握手。
    pub(super) fn bind_peer(
        &self,
        node: &str,
        boot: u64,
        transport: &TransportIdentity,
    ) -> Option<PeerBinding> {
        let member = self.peers.get(node)?;
        let local = transport.local.as_ref()?;
        // 同证书、同启动代的实例在换代时可能同时出现在两个观察窗口。必须以本次双向流的声明消除歧义。
        let writer_matches = match transport.writer.as_deref() {
            Some(writer) => member.writer == writer,
            None => !member.requires_binding && !local.requires_binding,
        };
        if !Arc::ptr_eq(local, &self.writer)
            || member.boot != boot
            || Some(member.certificate.as_str()) != transport.certificate.as_deref()
            || !writer_matches
            || !self.current()
        {
            return None;
        }
        Some(PeerBinding {
            local: self.writer.clone(),
            remote: member.clone(),
        })
    }

    /// 业务作用：在链路发布及业务移交时复验握手固定的双方写者。
    /// 参数说明:
    /// - `node`：链路的远端节点。
    /// - `binding`：原握手选择的本机及远端注册证据。
    ///
    /// 返回：双方写者、TLS 身份、启动代与当前成员证据一致时为真。
    pub(super) fn admits_link(&self, node: &str, binding: &PeerBinding) -> bool {
        Arc::ptr_eq(&self.writer, &binding.local)
            && self.peers.get(node) == Some(&binding.remote)
            && self.current()
    }
}

/// 业务作用：为运行中的中继维护独立具名来源，并持续对账完整成员证据。
/// 参数说明:
/// - `relay`：持有真实监听与本机注册身份的运行代。
/// - `discovery`：进程的共享具名连接所有者。
///
/// 返回：任务由中继负责在摘流时终止，无法读取完整证据时撤销所有远端成员资格。
pub(super) async fn run(relay: Arc<EdgeRelay>, discovery: Arc<NacosDiscoveryManager>) {
    let mut refresh = tokio::time::interval(REFRESH);
    refresh.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        if !relay.active.load(Ordering::Acquire) {
            return;
        }
        let deadline = Instant::now() + OBSERVE_BUDGET;
        let observations = futures::future::try_join_all(
            relay
                .plan
                .registry_sources
                .iter()
                .map(|source| discovery.observe_registry_membership(source, deadline)),
        )
        .await;
        let Ok(observations) = observations else {
            relay.apply_registry_view(None);
            refresh.reset();
            refresh.tick().await;
            continue;
        };
        let observations = Arc::<[Observation]>::from(observations);
        while relay.active.load(Ordering::Acquire) {
            if !relay.registry_ready() {
                let writer = relay.registry.publication.lock().writer.clone();
                let next = writer.and_then(|writer| {
                    read_view(&relay, observations.clone(), writer)
                        .map(Arc::new)
                        .ok()
                });
                relay.apply_registry_view(next);
            }
            refresh.tick().await;
        }
        return;
    }
}

/// 业务作用：把同一批严格成员观察合成为唯一的中继身份，绑定实际本机写者及监听代。
/// 参数说明:
/// - `relay`：本机实际中继及固定的成员范围。
/// - `observations`：该范围内全部独立观察。
/// - `writer`：本机最近取得持久写权并完成发布的注册身份。
///
/// 返回：存在同一身份的本机记录且成员唯一时返回视图，任何来源失联或身份冲突拒绝整组证据。
fn read_view(
    relay: &EdgeRelay,
    observations: Arc<[Observation]>,
    writer: Arc<LocalWriter>,
) -> Result<View> {
    // 候选准备与已摘流的写者都不能借目录读回开放中继。
    ensure!(
        writer.eligibility.is_ready(),
        "local Edge writer is not eligible"
    );
    let snapshots = observations
        .iter()
        .map(|item| item.snapshot(true))
        .collect::<Result<Vec<Snapshot>, _>>()?;
    let mut members: BTreeMap<String, Member> = BTreeMap::new();
    let mut addresses = BTreeSet::new();
    let mut certificates = BTreeSet::new();
    let cluster = relay.plan.cluster_id.clone();
    let limit = relay.plan.full_mesh_max_nodes;
    let mut sources = Vec::with_capacity(snapshots.len());
    for snapshot in snapshots {
        let selected = source_members(&snapshot, &cluster, limit)?;
        for (node, member) in &selected {
            if let Some(existing) = members.get(node) {
                // 跨注册中心重复公布只在写者、启动代和 TLS 身份完全一致时才可合并。
                ensure!(existing == member, "conflicting Edge registry node");
                continue;
            }
            ensure!(
                members.len() < limit
                    && addresses.insert(member.address)
                    && certificates.insert(member.certificate.clone()),
                "Edge registry member addresses or certificates are ambiguous or exceed mesh capacity"
            );
            members.insert(node.clone(), member.clone());
        }
        sources.push(Source {
            epoch: snapshot.epoch,
            sequence: AtomicU64::new(snapshot.sequence),
            members: selected,
        });
    }
    let local = members
        .remove(relay.plan.node_id.as_ref())
        .context("local Edge registry registration unavailable")?;
    let tls = relay
        .plan
        .tls
        .as_ref()
        .context("Edge registry relay TLS unavailable")?;
    // 读取中心中同名旧记录不能授权新进程接流。
    ensure!(
        local.boot == relay.boot_id
            && local.writer == writer.id
            && local.address == relay.plan.relay_listen
            && local.certificate == tls.certificate_sha256
            && local.requires_binding == writer.requires_binding,
        "local Edge registry registration does not name this relay"
    );
    Ok(View {
        peers: members,
        writer,
        cluster,
        limit,
        observations,
        sources,
    })
}

/// 业务作用：提取一个来源对同一中继集群的健康成员声明，供完整合并和刷新后的等价复验。
/// 参数说明:
/// - `snapshot`：通过严格读取的单服务证据。
/// - `cluster`：本机批准读取的 Edge 集群标识。
/// - `limit`：本中继允许的最大成员数。
///
/// 返回：只含健康且启用的结构化身份。歧义、记录非法或成员超限时拒绝本来源。
fn source_members(
    snapshot: &Snapshot,
    cluster: &str,
    limit: usize,
) -> Result<BTreeMap<String, Member>> {
    let mut members = BTreeMap::new();
    for instance in snapshot.instances() {
        if !instance.enabled
            || !instance.healthy
            || instance.weight <= 0.0
            || instance
                .metadata
                .get(EDGE_META_CLUSTER_ID)
                .map(String::as_str)
                != Some(cluster)
        {
            continue;
        }
        let (node, member) = read_member(instance)?;
        if let Some(existing) = members.get(node) {
            ensure!(*existing == member, "conflicting Edge registry node");
        } else {
            ensure!(
                members.len() < limit,
                "Edge registry source exceeds mesh capacity"
            );
            members.insert(node.to_owned(), member);
        }
    }
    Ok(members)
}

/// 业务作用：解析同集群中受管实例的注册写者、启动代、地址和证书身份。
/// 参数说明:
/// - `instance`：来自已批准服务的健康实例。
///
/// 返回：完整且有界的中继标识，缺少必要事实或使用不可拨号地址时拒绝。
fn read_member(instance: &Instance) -> Result<(&str, Member)> {
    let metadata = &instance.metadata;
    let field = |key| {
        metadata
            .get(key)
            .map(String::as_str)
            .context("missing Edge registry membership metadata")
    };
    let node = field(EDGE_META_NODE_ID)?;
    let address: SocketAddr = field(EDGE_META_RELAY_ADDR)?.parse()?;
    let boot: u64 = field(BOOT)?.parse()?;
    let certificate = field(CERTIFICATE)?;
    let writer = field(WRITER)?;
    let requires_binding = match metadata.get(WRITER_BINDING).map(String::as_str) {
        Some("required") => true,
        None => false,
        Some(_) => anyhow::bail!("invalid Edge registry writer binding"),
    };
    let digest = certificate
        .strip_prefix("sha256:")
        .context("invalid Edge certificate digest")?;
    ensure!(
        field(EDGE_META_PROTOCOL)? == "1"
            && valid_node_id(node)
            && boot > 0
            && !address.ip().is_unspecified()
            && !address.ip().is_multicast()
            && address.port() > 0
            && digest.len() == 64
            && writer.len() == 32
            && digest
                .bytes()
                .chain(writer.bytes())
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)),
        "invalid Edge registry identity"
    );
    Ok((
        node,
        Member {
            address,
            boot,
            certificate: certificate.to_owned(),
            writer: writer.to_owned(),
            requires_binding,
        },
    ))
}

/// 业务作用：为真实中继双向流解析唯一的写者声明，限制字段大小且不改变握手业务帧。
/// 参数说明:
/// - `headers`：实际 HTTP/2 中继请求或响应的首部。
///
/// 返回：旧端未声明时为空，重复或与受管标识格式不符时拒绝该流。
pub(super) fn writer_header(headers: &http::HeaderMap) -> Result<Option<Box<str>>> {
    let values = headers.get_all(WRITER_HEADER);
    let mut values = values.iter();
    let Some(value) = values.next() else {
        return Ok(None);
    };
    let writer = value.to_str()?;
    ensure!(
        values.next().is_none()
            && writer.len() == 32
            && writer
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)),
        "invalid Edge registry writer header"
    );
    Ok(Some(writer.into()))
}
