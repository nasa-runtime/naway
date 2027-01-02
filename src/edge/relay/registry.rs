//! Edge 具名成员只在全部独立观察有效时供中继使用。

use super::{
    valid_node_id, EdgeRelay, EDGE_META_CLUSTER_ID, EDGE_META_NODE_ID, EDGE_META_PROTOCOL,
    EDGE_META_RELAY_ADDR,
};
use crate::upstream::discovery::NacosDiscoveryManager;
use anyhow::{ensure, Context, Result};
use nasa::discovery::runtime::{Observation, Snapshot};
use nasa::discovery::Instance;
use parking_lot::Mutex;
use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use tokio::time::Instant;

pub(super) const BOOT: &str = "gateway.edge.boot_id";
pub(super) const CERTIFICATE: &str = "gateway.edge.certificate_sha256";
pub(super) const WRITER: &str = "gateway.registration.writer";

const OBSERVE_BUDGET: Duration = Duration::from_secs(2);
const REFRESH: Duration = Duration::from_millis(40);

#[derive(Default)]
pub(super) struct State {
    pub(super) writer: OnceLock<String>,
    pub(super) published: Mutex<Option<Arc<View>>>,
}

#[derive(Clone, PartialEq, Eq)]
pub(super) struct Member {
    pub(super) address: SocketAddr,
    boot: u64,
    certificate: String,
    writer: String,
}

pub(super) struct View {
    pub(super) peers: BTreeMap<String, Member>,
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
    /// 业务作用：在成员握手和消息移交前复核当前来源资格，阻止复用过期或被替换的快照。
    /// 参数说明: 无。
    ///
    /// 返回：全部来源仍提供同代、内容等价的有效观察时为真。
    pub(super) fn current(&self) -> bool {
        self.observations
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

    /// 业务作用：将对端声明的节点与启动代限制在该 TLS 连接实际认证的成员范围内。
    /// 参数说明:
    /// - `node`：中继握手或现有链路绑定的节点标识。
    /// - `boot`：中继握手所声明的启动代。
    /// - `certificate`：与当前 TLS 连接固定的叶证书摘要。
    ///
    /// 返回：身份三项完全一致且来源仍可用时为真，证书不能冒用其它成员的节点名。
    pub(super) fn admits_peer(&self, node: &str, boot: u64, certificate: &str) -> bool {
        self.current() && self.matches_peer(node, boot, certificate)
    }

    /// 业务作用：在已合成的名单中比较现有链路身份，保留未改变的 peer 连接。
    /// 参数说明:
    /// - `node`：链路的远端节点。
    /// - `boot`：链路握手时的远端启动代。
    /// - `certificate`：链路握手验证的证书摘要。
    ///
    /// 返回：名单中存在完全对应的身份时为真，发送和接收仍须另外复核证据有效性。
    pub(super) fn matches_peer(&self, node: &str, boot: u64, certificate: &str) -> bool {
        self.peers
            .get(node)
            .is_some_and(|member| member.boot == boot && member.certificate == certificate)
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
                let next = read_view(&relay, observations.clone()).map(Arc::new).ok();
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
///
/// 返回：存在同一身份的本机记录且成员唯一时返回视图，任何来源失联或身份冲突拒绝整组证据。
fn read_view(relay: &EdgeRelay, observations: Arc<[Observation]>) -> Result<View> {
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
    let expected_writer = relay
        .registry
        .writer
        .get()
        .context("local Edge writer unavailable")?;
    let tls = relay
        .plan
        .tls
        .as_ref()
        .context("Edge registry relay TLS unavailable")?;
    // 读取中心中同名旧记录不能授权新进程接流。
    ensure!(
        local.boot == relay.boot_id
            && local.writer == *expected_writer
            && local.address == relay.plan.relay_listen
            && local.certificate == tls.certificate_sha256,
        "local Edge registry registration does not name this relay"
    );
    Ok(View {
        peers: members,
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
        },
    ))
}
