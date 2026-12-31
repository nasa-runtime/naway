//! 每个节点同一时刻只接受一次新取证。限时视图固定原观察序号，后续心跳不能续期。

mod receive;

use super::{
    super::{plugins::fingerprint, protocol, Manager, Plan, FRESHNESS},
    Entry,
};
use crate::{
    admin::plugins::traces::remote::{Page as TracePage, Request as TraceRequest},
    config::GatewaySnapshot,
    control::baseline::NodeBaseline,
    extensions::platform::Directory,
};
use std::{
    sync::{Arc, Weak},
    time::{Duration, Instant},
};
use tokio::sync::{oneshot, SemaphorePermit};

const WAIT: Duration = Duration::from_millis(3800);
type Reply = Result<Arc<View>, &'static str>;

#[derive(Clone, PartialEq)]
pub(in crate::admin) struct Reader {
    pub node: String,
    pub principal: String,
    pub workspace: String,
    pub authority: Option<[u8; 32]>,
    pub filter: String,
    pub local_generation: u64,
    pub rollout_window_seconds: u32,
    pub trace: Option<TraceRequest>,
}

#[derive(Clone, PartialEq, Eq)]
struct Pin {
    boot: String,
    session: [u8; 32],
    version: u64,
    trace_query: bool,
    ready: bool,
    evidence: [u8; 32],
    baseline: Option<Arc<NodeBaseline>>,
    config_fingerprint: Option<String>,
}

struct Ticket {
    reader: Reader,
    pin: Pin,
    request_id: [u8; 16],
}

struct Pending {
    ticket: Ticket,
    deadline: Instant,
    issued: Option<(Instant, u64, u128)>,
    result: oneshot::Sender<Reply>,
}

enum Content {
    Inventory(Directory),
    Traces(TracePage),
}

pub(in crate::admin) struct View {
    ticket: Ticket,
    acquired: Instant,
    pub sequence: u64,
    pub observed_at_ms: u128,
    digest: String,
    content: Content,
    _memory: SemaphorePermit<'static>,
}

#[derive(Default)]
pub(super) struct Reads {
    pending: Option<Pending>,
    complete: Vec<Arc<View>>,
    traces: Vec<Weak<View>>,
    rollout: Option<(Pin, Instant, [u8; 16])>,
}

impl Entry {
    /// 业务作用：将插件观察绑定原节点的会话、存储、快照和实际可用性。
    ///
    /// 参数说明:
    /// - `now`：控制端单调时刻。
    ///
    /// 返回：新鲜、无冲突且支持读取时返回匹配条件，其余情况给出不可推断的原因。
    fn plugin_pin(&self, now: Instant) -> Result<Pin, &'static str> {
        if self
            .conflict
            .is_some_and(|at| now.saturating_duration_since(at) <= FRESHNESS)
        {
            return Err("identity_conflict");
        }
        let facts = self.facts.as_ref().ok_or("sampling")?;
        if now.saturating_duration_since(self.at) >= FRESHNESS {
            return Err("stale");
        }
        if facts.mode == "admin" {
            return Err("admin_only");
        }
        if !self.plugins.supported {
            return Err("unsupported");
        }
        if !self.plugins.enabled {
            return Err("reporter_disabled");
        }
        let proof = self
            .plugins
            .evidence
            .as_ref()
            .ok_or("evidence_unavailable")?;
        if !proof.inventory_query {
            return Err("query_unsupported");
        }
        Ok(Pin {
            boot: self.boot.clone(),
            session: self.session,
            version: facts.config_version,
            trace_query: proof.trace_query,
            ready: facts.ready,
            baseline: self.baseline.clone(),
            config_fingerprint: facts.config_fingerprint.clone(),
            evidence: fingerprint(proof),
        })
    }

    /// 业务作用：主动释放失效的清单及其预算，避免后续相同摘要跨过证据缺口复活旧页。
    ///
    /// 参数说明:
    /// - `now`：接收端本次检查的单调时间。
    ///
    /// 返回：保留仍属于原观察的查询。超期、断档或调用方离开时取消等待并归还视图许可。
    pub(super) fn prune_plugins(&mut self, now: Instant) {
        if self.reads.complete.is_empty()
            && self.reads.traces.is_empty()
            && self.reads.pending.is_none()
            && self.reads.rollout.is_none()
        {
            return;
        }
        let Ok(active) = self.plugin_pin(now) else {
            // 一次证据中断即撤下旧页，不能直到下一次用户请求才判断这一段历史。
            self.reads = Reads::default();
            return;
        };
        self.reads.complete.retain(|view| {
            view.ticket.pin == active && now.saturating_duration_since(view.acquired) < FRESHNESS
        });
        // 轨迹没有分页和重用语义，只为仍在汇总的请求保留失效凭据，不在接收端留存副本。
        self.reads.traces.retain(|item| {
            item.upgrade().is_some_and(|view| {
                view.ticket.pin == active
                    && now.saturating_duration_since(view.acquired) < FRESHNESS
            })
        });
        // 灰度读取不保留整份目录。任一采样失去原身份或过期，先前签发的观察也永久失效。
        if self.reads.rollout.as_ref().is_some_and(|(pin, at, _)| {
            *pin != active || now.saturating_duration_since(*at) >= FRESHNESS
        }) {
            self.reads.rollout = None;
        }
        if self.reads.pending.as_ref().is_some_and(|pending| {
            pending.ticket.pin != active || now >= pending.deadline || pending.result.is_closed()
        }) {
            self.reads.pending = None;
        }
    }

    /// 业务作用：只在新的同条件心跳中下发一次固定用途查询，原子固定视图观察时间和序号。
    ///
    /// 参数说明:
    /// - `plan`：已经通过成员证书与当前监听校验的管理计划。
    ///
    /// 返回：返回原会话单次签名请求。证据变化、无待处理读取或签发失败时不下发。
    pub(super) fn inventory_offer(
        &mut self,
        plan: &Plan,
    ) -> Option<protocol::PluginInventoryOffer> {
        self.prune_plugins(Instant::now());
        let pending = self.reads.pending.as_mut()?;
        if pending.issued.is_some() {
            return None;
        }
        let signer = plan
            .receiver
            .as_ref()
            .filter(|receiver| receiver.plugins)?
            .issuer
            .as_ref()?;
        let ticket = &pending.ticket;
        let now = crate::admin::approval_now_ms();
        let query = protocol::PluginInventoryQuery {
            request_id: ticket.request_id.to_vec(),
            cluster_id: signer.cluster().into(),
            issuer: plan.node_id.clone(),
            node_id: ticket.reader.node.clone(),
            boot_id: ticket.pin.boot.clone(),
            session: ticket.pin.session.to_vec(),
            sequence: self.sequence,
            generation: ticket.pin.version,
            evidence_sha256: ticket.pin.evidence.to_vec(),
            principal: ticket.reader.principal.clone(),
            workspace: ticket.reader.workspace.clone(),
            scope_authority: ticket
                .reader
                .authority
                .map_or_else(Vec::new, |authority| authority.to_vec()),
            issued_at_ms: now.try_into().ok()?,
            rollout_window_seconds: ticket.reader.rollout_window_seconds,
            trace: ticket
                .reader
                .trace
                .as_ref()
                .map(|trace| trace.selection.clone()),
        };
        let signature = signer.sign_inventory(&plan.node_id, &query).ok()?;
        // 新报告仅能证明这一次观察，后续相同摘要不得延长第一次交付的六秒窗口。
        pending.issued = Some((
            self.at,
            self.sequence,
            now.saturating_sub(self.at.elapsed().as_millis()),
        ));
        Some(protocol::PluginInventoryOffer {
            query: Some(query),
            signature,
        })
    }
}

impl View {
    /// 业务作用：只允许安装清单进入分页和灰度计量，轨迹不能代替目录证据。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：当前证据为完整目录时可读，否则为空。
    pub(in crate::admin) fn directory(&self) -> Option<&Directory> {
        match &self.content {
            Content::Inventory(directory) => Some(directory),
            Content::Traces(_) => None,
        }
    }

    /// 业务作用：只向原查询交付目标核实的短时轨迹，不把安装清单解释成空结果。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：本次确有轨迹证据时提供受限投影，否则为空。
    pub(in crate::admin) fn traces(&self) -> Option<&TracePage> {
        match &self.content {
            Content::Traces(page) => Some(page),
            Content::Inventory(_) => None,
        }
    }

    /// 业务作用：为灰度提交提取本次已签名观察的唯一身份，不保留跨节点的大型清单。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：包含当前节点运行证据且绑定观测窗时给出原查询编号，普通分页或未就绪返回空。
    #[cfg(all(feature = "node-actions", feature = "admin-operations-workflow-pgsql"))]
    pub(in crate::admin) fn rollout_id(&self) -> Option<[u8; 16]> {
        (self.ticket.reader.rollout_window_seconds != 0 && self.ticket.pin.ready)
            .then_some(self.ticket.request_id)
    }

    /// 业务作用：将分页位置绑定一份仅在原管理会话和原读取条件下可见的内存视图。
    ///
    /// 参数说明:
    /// - `offset`：按固定排序和筛选后下一页的首个位置。
    ///
    /// 返回：不含会话令牌或节点凭据的游标，修改位置无法复用原签名。
    pub(in crate::admin) fn cursor(&self, offset: usize) -> String {
        let signature = nasa::crypto::hmac_sha256(
            &format!("naway.plugin.inventory.page.{offset}"),
            &naway_plugin::digest(&self.ticket.request_id),
        );
        format!("{offset}.{signature}")
    }

    /// 业务作用：在匹配原主体和工作区后确认该位置确由当前视图签发。
    ///
    /// 参数说明:
    /// - `cursor`：浏览器回传的限长游标。
    ///
    /// 返回：有效的非零续页位置。旧视图、非法编码或修改偏移均不产生结果。
    fn offset(&self, cursor: &str) -> Option<usize> {
        let value = cursor.split_once('.')?.0.parse().ok()?;
        (value > 0
            && crate::security::auth::constant_time_eq(
                self.cursor(value).as_bytes(),
                cursor.as_bytes(),
            ))
        .then_some(value)
    }

    /// 业务作用：导出首次取证时的节点身份和时效，避免暴露内部签发声明。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：不含会话令牌的只读元数据，后续心跳不会更新其年龄。
    pub(in crate::admin) fn metadata(&self) -> serde_json::Value {
        let pin = &self.ticket.pin;
        serde_json::json!({
            "scope":"management","node":self.ticket.reader.node,
            "workspace":self.ticket.reader.workspace,"status":"observed",
            "boot_id":pin.boot,"generation":pin.version.to_string(),
            "sequence":self.sequence.to_string(),"ready":pin.ready,
            "observed_at_ms":self.observed_at_ms,
            "as_of_ms":crate::admin::approval_now_ms(),
            "view_digest":self.digest,
            "expires_at_ms":self.observed_at_ms + FRESHNESS.as_millis(),
        })
    }
}

impl Manager {
    /// 业务作用：在灰度事务提交前复查本次业务观察仍属于同一启动、配置、会话和执行代。
    ///
    /// 参数说明:
    /// - `snapshot`：签发读取时的管理权限快照。
    /// - `node`：原提案固定的目标。
    /// - `request`：已完整接收和评估的单次查询编号。
    ///
    /// 返回：签发条件仍有效且未被同节点的新观察替换时为真，期间失联或撤权一律为假。
    #[cfg(all(feature = "node-actions", feature = "admin-operations-workflow-pgsql"))]
    pub(in crate::admin) fn rollout_current(
        &self,
        snapshot: &Arc<GatewaySnapshot>,
        node: &str,
        request: &[u8; 16],
    ) -> bool {
        self.plugin_entry(snapshot, node, |entry| {
            Ok(entry
                .reads
                .rollout
                .as_ref()
                .is_some_and(|(_, _, id)| id == request))
        })
        .unwrap_or(false)
    }

    /// 业务作用：在完整监听、接收授权和快照有效时短暂借用单节点读取槽。
    ///
    /// 参数说明:
    /// - `snapshot`：认证管理调用方时的配置快照。
    /// - `node`：路径中指定的管理节点。
    /// - `use_entry`：仅在当前会话同步执行的读写动作，不持锁等待网络。
    ///
    /// 返回：回调的读取结果，或当前无法证明目标的原因。
    fn plugin_entry<T>(
        &self,
        snapshot: &Arc<GatewaySnapshot>,
        node: &str,
        use_entry: impl FnOnce(&mut Entry) -> Result<T, &'static str>,
    ) -> Result<T, &'static str> {
        let _gate = self.publication.read();
        if !Arc::ptr_eq(&self.snapshots.load_full(), snapshot) {
            return Err("generation_changed");
        }
        let plan = snapshot
            .admin_management
            .as_ref()
            .ok_or("receiver_unavailable")?;
        let receiver = plan.receiver.as_ref().ok_or("receiver_unavailable")?;
        if !receiver.plugins {
            return Err("receiver_disabled");
        }
        if !receiver.nodes.contains_key(node) {
            return Err("unknown_node");
        }
        // 接收端停机或失去证书时，旧条目依然可能留在内存，但不再具有观察资格。
        if !self.receiving(plan) {
            return Err("receiver_unavailable");
        }
        let mut store = self.store.lock();
        store.reconcile(plan);
        let entry = store.entries.get_mut(node).ok_or("sampling")?;
        entry.prune_plugins(Instant::now());
        use_entry(entry)
    }

    /// 业务作用：建立一次有界查询或继续原视图分页，绝不把失效游标解释为重新查询。
    ///
    /// 参数说明:
    /// - `snapshot`：用户认证及范围检查所依据的快照。
    /// - `reader`：精确主体、归属、筛选与目标。
    /// - `cursor`：首次查询为空，续页固定在原清单和排序。
    ///
    /// 返回：已验完整清单和当前偏移，或明确的失联、过期、权限变化与容量不足原因。
    pub(in crate::admin) async fn plugin_inventory(
        &self,
        snapshot: &Arc<GatewaySnapshot>,
        reader: Reader,
        cursor: Option<&str>,
    ) -> Result<(Arc<View>, usize), &'static str> {
        let node = reader.node.clone();
        if let Some(cursor) = cursor {
            return self.plugin_entry(snapshot, &node, |entry| {
                entry
                    .reads
                    .complete
                    .iter()
                    .filter(|view| view.ticket.reader == reader)
                    .find_map(|view| view.offset(cursor).map(|offset| (view.clone(), offset)))
                    .ok_or("view_expired")
            });
        }
        let (result, response) = oneshot::channel();
        let mut request_id = [0u8; 16];
        getrandom::getrandom(&mut request_id).map_err(|_| "entropy_unavailable")?;
        self.plugin_entry(snapshot, &node, |entry| {
            if entry.reads.pending.is_some() {
                return Err("query_busy");
            }
            let now = Instant::now();
            let pin = entry.plugin_pin(now)?;
            if let Some(trace) = &reader.trace {
                // 旧节点不能用清单能力代替轨迹能力。启动变化后禁止为同名新节点签发历史请求。
                if !pin.trace_query {
                    return Err("trace_unsupported");
                }
                if trace.boot.as_ref().is_some_and(|boot| *boot != pin.boot) {
                    return Err("boot_changed");
                }
            }
            entry.reads.pending = Some(Pending {
                ticket: Ticket {
                    reader,
                    pin,
                    request_id,
                },
                deadline: now + WAIT,
                issued: None,
                result,
            });
            Ok(())
        })?;
        // 等待期间不占用成员表锁。换会话或证据缺口会丢弃发送端，不能把查询转投新节点。
        let view = tokio::time::timeout(WAIT, response)
            .await
            .map_err(|_| "query_timeout")?
            .map_err(|_| "observation_changed")??;
        Ok((view, 0))
    }

    /// 业务作用：在 HTTP 结果交付前复验接收权限、原管理会话及完整视图资格。
    ///
    /// 参数说明:
    /// - `snapshot`：原管理主体和作用域的授权基线。
    /// - `view`：完成分页后准备交付的原采样视图。
    ///
    /// 返回：仍属原代且未过期时为真，结果生成期间的撤权或换代立即撤下该页。
    pub(in crate::admin) fn current_plugin_view(
        &self,
        snapshot: &Arc<GatewaySnapshot>,
        view: &Arc<View>,
    ) -> bool {
        self.plugin_entry(snapshot, &view.ticket.reader.node, |entry| {
            if view.ticket.reader.trace.is_some() {
                return Ok(entry
                    .reads
                    .traces
                    .iter()
                    .any(|weak| weak.as_ptr() == Arc::as_ptr(view)));
            }
            Ok(entry
                .reads
                .complete
                .iter()
                .any(|saved| Arc::ptr_eq(view, saved)))
        })
        .unwrap_or(false)
    }
}
