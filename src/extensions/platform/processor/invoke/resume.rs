//! 一条双向流只服务一次认证。仅持有当前流的处理器能获得本次随机引用。
//! 网关保留原始凭据和所有资源权限，等待依赖期间以独立的挂起预算代替执行席位。

use super::super::{
    dependencies::{lookup_revoked, validate_lookup_permit, LookupKind, Permit},
    identity_lookup::current,
    remote::Member,
};
use super::*;
use futures::{channel::mpsc, stream, StreamExt};
use v1::{
    lookup_answer::Action, lookup_final::Result as DecisionResult, lookup_turn::Input as Turn,
};

pub(super) struct Exchange<'a> {
    pub step: &'a Step,
    pub slot: &'a Granted,
    pub entry: &'a Decision,
    pub remote: &'a Remote,
    pub invocation: Invocation<'a>,
    pub deadline: Instant,
    pub kind: LookupKind,
}

/// 业务作用：生成当前认证流独立的操作、输入与回复关联引用。
/// 参数说明: 无。
///
/// 返回：不可预测的引用，随机源不可用时关闭本次认证。
fn reference() -> Result<String, Fault> {
    let mut nonce = [0; 16];
    getrandom::getrandom(&mut nonce).map_err(|_| Fault::Unavailable)?;
    Ok(format!("{:032x}", u128::from_be_bytes(nonce)))
}

struct Session {
    operation_id: String,
    generation: u64,
    call_id: String,
    remaining: usize,
    input: usize,
    deadline: Instant,
}

impl Session {
    /// 业务作用：在消息进入后续阶段之前扣减整条流共享的字节额度。
    /// 参数说明:
    /// - `size`：当前消息完整的编码长度。
    ///
    /// 返回：扣除本轮费用后的额度以会话状态保存，超额时中止本次认证。
    fn debit(&mut self, size: usize) -> Result<(), Fault> {
        self.remaining = self.remaining.checked_sub(size).ok_or(Fault::Capacity)?;
        Ok(())
    }

    /// 业务作用：为当前轮构造独立调用身份，并限制实际送往同一处理器的消息。
    /// 参数说明:
    /// - `input`：本轮安全投影的启动事实或一次受管查询结果。
    ///
    /// 返回：在期限与单轮、累计额度内的消息；过期或超额时拒绝交付。
    fn turn(&mut self, input: Turn) -> Result<v1::LookupTurn, Fault> {
        let remaining_ms = self
            .deadline
            .saturating_duration_since(Instant::now())
            .as_millis() as u32;
        if remaining_ms == 0 {
            return Err(Fault::Timeout);
        }
        self.call_id = reference()?;
        let turn = v1::LookupTurn {
            operation_id: self.operation_id.clone(),
            generation: self.generation,
            call_id: self.call_id.clone(),
            remaining_ms,
            input: Some(input),
        };
        let size = turn.encoded_len();
        if size > self.input {
            return Err(Fault::Capacity);
        }
        self.debit(size)?;
        Ok(turn)
    }

    /// 业务作用：确认回复属于本次请求、本轮调用及原配置代际。
    /// 参数说明:
    /// - `stream`：当前请求独占的处理器回复流。
    ///
    /// 返回：与本轮匹配的唯一请求或裁决；错序、超额、截断和异常均拒绝。
    async fn answer(
        &mut self,
        stream: &mut tonic::Streaming<v1::LookupAnswer>,
    ) -> Result<Action, Fault> {
        let reply = stream
            .message()
            .await
            .map_err(transport_fault)?
            .ok_or(Fault::InvalidReply)?;
        self.debit(reply.encoded_len())?;
        // 其它调用或代际的回复没有操作本次依赖的权限，乱序也可能在重复请求凭据。
        if reply.call_id != self.call_id
            || reply.operation_id != self.operation_id
            || reply.generation != self.generation
        {
            return Err(Fault::InvalidReply);
        }
        reply.action.ok_or(Fault::InvalidReply)
    }
}

impl Request<'_> {
    /// 业务作用：把同一条按需查询的全部往返约束在原认证期限和撤权通知内。
    /// 参数说明:
    /// - `exchange`：原认证流、入口与独立查询边界。
    /// - `token`：保留在宿主用于一次经批准的查询的凭据。
    ///
    /// 返回：完整有效的认证裁决，超时或撤回原权限会停止此流。
    pub(super) async fn resume(
        &self,
        exchange: Exchange<'_>,
        token: Vec<u8>,
    ) -> Result<(Verdict, Reply), Fault> {
        let slot = exchange.slot;
        let deadline = exchange.deadline;
        tokio::select! {
            biased;
            _ = slot.revoked() => Err(Fault::Unavailable),
            result = tokio::time::timeout_at(deadline.into(), self.exchange(exchange,token)) => {
                current(slot,deadline)?;
                result.map_err(|_|Fault::Timeout)?
            }
        }
    }

    /// 业务作用：管理单次按需认证查询与恢复，始终使用原处理器流和同一份授权。
    /// 参数说明:
    /// - `exchange`：认证入口、真实处理器连接、原请求租约和截止时刻。
    /// - `token`：只用于本次数值有界的受管查询的凭据。
    ///
    /// 返回：校验完整裁决和回复顺序后交付结果，依赖或授权失败时关闭此流程。
    async fn exchange(
        &self,
        exchange: Exchange<'_>,
        token: Vec<u8>,
    ) -> Result<(Verdict, Reply), Fault> {
        let Exchange {
            step,
            slot,
            entry,
            remote,
            invocation,
            deadline,
            kind,
        } = exchange;
        let binding = &step.binding;
        let grant = binding
            .grant
            .principal
            .as_ref()
            .and_then(|p| p.lookup.as_ref())
            .ok_or(Fault::Unavailable)?;
        let limits = grant.resume.as_ref().ok_or(Fault::Unavailable)?;
        let permit = slot.permit()?;
        let Member::Grpc(peer) = remote.member() else {
            return Err(Fault::Unavailable);
        };
        let mut session = Session {
            operation_id: reference()?,
            call_id: String::new(),
            generation: self.generation,
            remaining: limits.max_exchange_bytes,
            input: remote.input,
            deadline,
        };
        let operation_ref = reference()?;
        let input_ref = reference()?;
        let mut candidates = Vec::new();
        let mut sources = Vec::new();
        if let Some(scope) = grant.choose.as_ref() {
            let origin = invocation
                .lookup_admission
                .as_ref()
                .ok_or(Fault::Unavailable)?
                .origin;
            let lookup = remote.http_lookup.as_ref().ok_or(Fault::Unavailable)?;
            if scope.sources.is_empty() {
                candidates = account_candidates(lookup, origin, None, scope)?;
            } else {
                let observed = lookup.sources(origin, &scope.sources)?;
                // 首轮只交付当前有依据的来源。不同源的端点不得进入同一候选面。
                let _gate = origin
                    .lease
                    .validate_active(origin.used)
                    .map_err(|_| Fault::Unavailable)?;
                for alias in observed {
                    sources.push(v1::LookupSource {
                        alias: alias.to_owned(),
                        source_ref: reference()?,
                    });
                }
            }
        }
        let first = session.turn(Turn::Start(v1::LookupStart {
            request_id: self.request_id.to_owned(),
            binding: binding.binding.id.clone(),
            plugin: binding.plugin.clone(),
            entry: binding.binding.entry.clone(),
            target: Some(self.target(step, entry)),
            config_json: serde_json::to_vec(&binding.config).map_err(|_| Fault::Unavailable)?,
            alias: grant.alias.clone(),
            operation_ref: operation_ref.clone(),
            input_ref: input_ref.clone(),
            enabled_templates: step.enabled_templates(),
            max_events: if remote.diagnostics {
                8
            } else {
                0
            },
            max_batch_bytes: if remote.diagnostics {
                DIAGNOSTIC_BUDGET as u32
            } else {
                0
            },
            candidates: candidates
                .iter()
                .map(|candidate| candidate.visible.clone())
                .collect(),
            sources: sources.clone(),
        }))?;
        // 传输层可能稍后才拉取输入，实际交付前再核对一次租约和期限。
        let (mut tx, rx) = mpsc::channel::<(v1::LookupTurn, Instant, Option<Arc<Permit>>)>(1);
        let guard = slot.clone();
        let discovery_authority = grant.choose.as_ref().and_then(|_| {
            invocation
                .lookup_admission
                .as_ref()
                .map(|admission| (admission.lease.clone(), admission.origin.used.to_vec()))
        });
        let turns = stream::iter([Some((first, deadline, None))])
            .chain(rx.map(Some))
            .filter_map(move |item| {
                futures::future::ready(item.and_then(|(turn, end, dependency)| {
                    current(&guard, end).ok()?;
                    validate_lookup_permit(dependency.as_deref()).ok()?;
                    // 首轮拓扑可能稍后才移交给处理器，前置授权已停用时不能披露候选。
                    if let (Some(Turn::Start(_) | Turn::Candidates(_)), Some((lease, used))) =
                        (&turn.input, &discovery_authority)
                    {
                        let _gate = lease.validate_active(used).ok()?;
                        return Some(turn);
                    }
                    Some(turn)
                }))
            });
        current(slot, deadline)?;
        invocation.event.dispatched();
        step.metrics.calls.fetch_add(1, Ordering::Relaxed);
        let mut stream = peer
            .lookup(
                turns,
                deadline.saturating_duration_since(Instant::now()),
                remote.input,
                remote.output.min(session.remaining),
            )
            .await
            .map_err(transport_fault)?;
        let mut action = session.answer(&mut stream).await?;
        current(slot, deadline)?;
        let source = if let Action::Need(need) = &action {
            validate_need(need, &operation_ref, &input_ref)?;
            need.source_ref
                .as_ref()
                .map(|source_ref| {
                    // 首轮选源和节点选择分离，避免在尚未投影端点时提交伪造的端点引用。
                    if need.node_ref.is_some() {
                        return Err(Fault::InvalidReply);
                    }
                    sources
                        .iter()
                        .find(|item| &item.source_ref == source_ref)
                        .ok_or(Fault::InvalidReply)
                })
                .transpose()?
        } else {
            None
        };
        if let Some((source, scope)) = source
            .zip(grant.choose.as_ref())
            .filter(|(_, scope)| scope.max_nodes > 0)
        {
            let origin = invocation
                .lookup_admission
                .as_ref()
                .ok_or(Fault::Unavailable)?
                .origin;
            let lookup = remote.http_lookup.as_ref().ok_or(Fault::Unavailable)?;
            candidates = account_candidates(lookup, origin, Some(&source.alias), scope)?;
            let turn = session.turn(Turn::Candidates(v1::LookupCandidates {
                source_ref: source.source_ref.clone(),
                candidates: candidates.iter().map(|item| item.visible.clone()).collect(),
            }))?;
            current(slot, deadline)?;
            tx.try_send((turn, deadline, None))
                .map_err(|_| Fault::Transport)?;
            step.metrics.calls.fetch_add(1, Ordering::Relaxed);
            action = session.answer(&mut stream).await?;
            current(slot, deadline)?;
        }
        let (result, view, _permit, dependency) = match action {
            Action::FinalResult(result) => {
                drop(tx);
                if !result.result_ref.is_empty() {
                    return Err(Fault::InvalidReply);
                }
                (result, None, permit, None)
            }
            Action::Need(need) => {
                // 只有本次首轮发出的两个引用可以触发读取，不能借用其他流或输入的权威。
                validate_need(&need, &operation_ref, &input_ref)?;
                if need.source_ref.as_deref() != source.map(|item| item.source_ref.as_str()) {
                    return Err(Fault::InvalidReply);
                }
                // 显式句柄属于本次首轮候选集合。陌生、过期或未授权的提议不落回宿主默认节点。
                let chosen = need
                    .node_ref
                    .as_ref()
                    .map(|reference| {
                        candidates
                            .iter()
                            .find(|candidate| &candidate.visible.node_ref == reference)
                            .map(|candidate| &candidate.node)
                            .ok_or(Fault::InvalidReply)
                    })
                    .transpose()?;
                // 至少保留两轮的调用号、操作号和结果引用，预算不足时不访问依赖。
                if session.remaining < 192 {
                    return Err(Fault::Capacity);
                }
                // 先取得挂起额度再释放执行额度，饱和时请求必须停在提交依赖之前。
                let waiting = slot.suspend()?;
                drop(permit);
                // 首轮可以直接拒绝。只有处理器请求受管查询并通过相关性检查后才申请依赖权限。
                let dependency = invocation.admit_lookup(kind, grant, deadline)?;
                let call = Call {
                    slot,
                    step,
                    entry,
                    started: Instant::now(),
                    deadline,
                    dependency: dependency.as_deref(),
                    origin: invocation
                        .lookup_admission
                        .as_ref()
                        .map(|entry| entry.origin),
                    chosen,
                    source: source.map(|item| item.alias.as_str()),
                };
                let view = tokio::select! {
                    biased;
                    _=stream.message()=>return Err(Fault::InvalidReply),
                    answer=remote.read_lookup(kind, call, token)=>answer?,
                };
                match &view.result {
                    Some(v1::lookup_input::Result::Hit(hit)) => {
                        session.deadline =
                            deadline.min(invocation.started + Duration::from_millis(hit.ttl_ms));
                    }
                    Some(v1::lookup_input::Result::Miss(_)) => {}
                    None => return Err(Fault::InvalidReply),
                }
                // 只有重新取得该流的执行额度才能交付记录，挂起期间的撤权不会跨轮延续。
                let permit = slot.permit()?;
                drop(waiting);
                let result_ref = reference()?;
                let next = session.turn(Turn::Resume(v1::LookupResume {
                    result_ref: result_ref.clone(),
                    view: Some(view.clone()),
                }))?;
                // 传输尚未接收恢复消息，重新核验原权限以及本轮依赖许可。
                current(slot, session.deadline)?;
                validate_lookup_permit(dependency.as_deref())?;
                tx.try_send((next, session.deadline, dependency.clone()))
                    .map_err(|_| Fault::Transport)?;
                drop(tx);
                step.metrics.calls.fetch_add(1, Ordering::Relaxed);
                let answer = tokio::select! {
                    biased;
                    _ = lookup_revoked(dependency.as_deref()) => return Err(Fault::Unavailable),
                    answer = tokio::time::timeout_at(session.deadline.into(), session.answer(&mut stream)) => {
                        answer.map_err(|_| Fault::Timeout)??
                    }
                };
                let Action::FinalResult(result) = answer else {
                    return Err(Fault::InvalidReply);
                };
                if result.result_ref != result_ref {
                    return Err(Fault::InvalidReply);
                }
                (result, Some(view), permit, dependency)
            }
        };
        // 消费流尾，拒绝重复终态、失败 trailers 和截断。诊断仅在最终裁决中处理一次。
        if tokio::time::timeout_at(session.deadline.into(), stream.message())
            .await
            .map_err(|_| Fault::Timeout)?
            .map_err(transport_fault)?
            .is_some()
            || (!remote.diagnostics && !result.diagnostic_batch.is_empty())
        {
            return Err(Fault::InvalidReply);
        }
        current(slot, session.deadline)?;
        validate_lookup_permit(dependency.as_deref())?;
        let verdict = match result.result.ok_or(Fault::InvalidReply)? {
            DecisionResult::Principal(mut proposal) => {
                super::super::identity_lookup::constrain(
                    view.as_ref().ok_or(Fault::InvalidReply)?,
                    &mut proposal,
                )
                .map_err(|_| Fault::InvalidReply)?;
                Verdict::Principal(proposal)
            }
            DecisionResult::Invalid(reason) => Verdict::Invalid(reason),
            DecisionResult::Failure(reason) => Verdict::Failure(reason),
        };
        Ok((verdict, diagnostics(&result.diagnostic_batch)))
    }
}

/// 业务作用：只允许当前流首轮发放的操作和输入引用触发同一项受管读取。
/// 参数说明:
/// - `need`：处理器本轮提交的查阅提议。
/// - `operation_ref`：本次独占操作标识。
/// - `input_ref`：宿主保有的当前凭据引用。
///
/// 返回：引用完全对应时通过，未知或借用其他流引用时拒绝。
fn validate_need(need: &v1::LookupNeed, operation_ref: &str, input_ref: &str) -> Result<(), Fault> {
    if need.operation_ref != operation_ref || need.input_ref != input_ref {
        return Err(Fault::InvalidReply);
    }
    Ok(())
}

/// 业务作用：仅在原入口授权仍有效时投影当前确定来源的合法候选端点。
/// 参数说明:
/// - `lookup`：当前认证入口独立预备的受管 HTTPS 资源。
/// - `origin`：原请求的租约和同代目录。
/// - `source`：本次明确确定的来源。省略时用该资源的部署来源。
/// - `scope`：安装方批准给当前入口的投影范围。
///
/// 返回：当前源专用且数量受限的候选，流失权或资源不支持时阻断。
fn account_candidates(
    lookup: &super::super::http_accounts::Prepared,
    origin: Origin<'_>,
    source: Option<&str>,
    scope: &super::super::super::model::LookupChoiceGrant,
) -> Result<Vec<Candidate>, Fault> {
    let nodes = lookup.candidates(origin, source, scope.max_nodes)?;
    // 候选收集期间授权可能撤销，投影与本轮句柄生成须处于原授权的同步门内。
    let _gate = origin
        .lease
        .validate_active(origin.used)
        .map_err(|_| Fault::Unavailable)?;
    nodes
        .into_iter()
        .map(|node| Candidate::prepare(node, &scope.attributes))
        .collect()
}

struct Candidate {
    node: crate::proxy::AccountEndpoint,
    visible: v1::LookupCandidate,
}

impl Candidate {
    /// 业务作用：把私有账户端点映射到一次会话句柄及经过独立批准的拓扑投影。
    /// 参数说明:
    /// - `node`：本轮账户来源确认的私有端点。
    /// - `attributes`：签发给当前认证入口的拓扑字段许可。
    ///
    /// 返回：带原端点证据的可投影视图，随机源失败时停止认证。
    fn prepare(node: crate::proxy::AccountEndpoint, attributes: &[String]) -> Result<Self, Fault> {
        let value = |key: &str| {
            attributes
                .iter()
                .any(|attribute| attribute == key)
                .then(|| node.attribute(key).map(str::to_owned))
                .flatten()
        };
        let visible = v1::LookupCandidate {
            node_ref: reference()?,
            region: value("region"),
            zone: value("zone"),
            subzone: value("subzone"),
        };
        Ok(Self {
            node,
            visible,
        })
    }
}
