//! 一条双向流只服务一次认证。仅持有当前流的处理器能获得本次随机引用。
//! 网关保留原始凭据和所有资源权限，等待依赖期间以独立的挂起预算代替执行席位。

use super::super::{
    dependencies::{lookup_revoked, validate_lookup_permit, LookupKind, Permit},
    lookup::current,
    remote::Member,
};
use super::*;
use futures::{channel::oneshot, stream, StreamExt};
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
}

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
    fn debit(&mut self, size: usize) -> Result<(), Fault> {
        self.remaining = self.remaining.checked_sub(size).ok_or(Fault::Capacity)?;
        Ok(())
    }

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
        } = exchange;
        let binding = &step.binding;
        let grant = binding
            .grant
            .principal
            .as_ref()
            .and_then(|p| p.lookup.as_ref())
            .ok_or(Fault::Unavailable)?;
        let limits = grant.resume.as_ref().ok_or(Fault::Unavailable)?;
        let resource = remote.lookup.as_ref().ok_or(Fault::Unavailable)?;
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
        }))?;
        // 传输层可能稍后才拉取输入，实际交付前再核对一次租约和期限。
        let (tx, rx) = oneshot::channel::<(v1::LookupTurn, Instant, Option<Arc<Permit>>)>();
        let guard = slot.clone();
        let turns = stream::iter([Some((first, deadline, None))])
            .chain(stream::once(async move { rx.await.ok() }))
            .filter_map(move |item| {
                futures::future::ready(item.and_then(|(turn, end, dependency)| {
                    current(&guard, end).ok()?;
                    validate_lookup_permit(dependency.as_deref()).ok()?;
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
        let action = session.answer(&mut stream).await?;
        current(slot, deadline)?;
        let (result, view, _permit, dependency) = match action {
            Action::FinalResult(result) => {
                drop(tx);
                if !result.result_ref.is_empty() {
                    return Err(Fault::InvalidReply);
                }
                (result, None, permit, None)
            }
            Action::Need(need) => {
                if need.operation_ref != operation_ref || need.input_ref != input_ref {
                    return Err(Fault::InvalidReply);
                }
                // 至少保留两轮的调用号、操作号和结果引用，预算不足时不访问依赖。
                if session.remaining < 192 {
                    return Err(Fault::Capacity);
                }
                let waiting = slot.suspend()?;
                drop(permit);
                // 首轮可以直接拒绝。只有处理器请求受管查询并通过相关性检查后才申请依赖权限。
                let dependency = invocation.admit_lookup(LookupKind::Redis, grant, deadline)?;
                let view = tokio::select! {
                    biased;
                    _=stream.message()=>return Err(Fault::InvalidReply),
                    answer=resource.read(slot,step,entry,token,Instant::now(),dependency.as_deref())=>answer?,
                };
                match &view.result {
                    Some(v1::lookup_input::Result::Hit(hit)) => {
                        session.deadline =
                            deadline.min(invocation.started + Duration::from_millis(hit.ttl_ms));
                    }
                    Some(v1::lookup_input::Result::Miss(_)) => {}
                    None => return Err(Fault::InvalidReply),
                }
                let permit = slot.permit()?;
                drop(waiting);
                let result_ref = reference()?;
                let next = session.turn(Turn::Resume(v1::LookupResume {
                    result_ref: result_ref.clone(),
                    view: Some(view.clone()),
                }))?;
                current(slot, session.deadline)?;
                validate_lookup_permit(dependency.as_deref())?;
                tx.send((next, session.deadline, dependency.clone()))
                    .map_err(|_| Fault::Transport)?;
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
