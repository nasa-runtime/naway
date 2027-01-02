//! 合成请求按生产计划的顺序和阶段边界执行，应答来自样本，不分配真实上游。

use super::super::{
    execute::{stage_groups, stage_trailers, HeaderWrites, InputFacts},
    explanation::displayable,
    model::FailureMode,
    Step,
};
use super::sample::{headers, CacheFixture, Expected, Fields, Sample};
use super::{Control, Ledger, Suite, Trial};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use http::{HeaderMap, StatusCode};
use naway_plugin::headers::{
    decode_body, AttemptOutcome, AttemptResultView, ErrorView, TerminalOutcome, TerminalView,
    WebSocketView,
};
use serde_json::{json, Value};
use std::collections::BTreeMap;

#[cfg(feature = "plugin-processor")]
mod processor;

type StepResult = Result<
    (naway_plugin::headers::Reply, BTreeMap<String, Vec<String>>),
    super::super::supervision::Fault,
>;

struct Run<'a> {
    sample: &'a Sample,
    path: Option<&'a str>,
    selected: Option<&'a str>,
    request: HeaderMap,
    response: HeaderMap,
    request_trailers: HeaderMap,
    response_trailers: HeaderMap,
    outputs: Vec<Fields>,
    events: Vec<Value>,
    attempts: Vec<Value>,
    terminal: Option<&'static str>,
    status: Option<StatusCode>,
    calls: usize,
    simulated_calls: usize,
    partially_hidden: bool,
    attempt: Option<u32>,
    observed_terminal: Option<TerminalView>,
    observed_result: Option<AttemptResultView>,
    stop_retry: bool,
    error: Option<ErrorView>,
    error_code: Option<String>,
    body: Option<Vec<u8>>,
    cache_skipped: bool,
    local_body: Option<Vec<u8>>,
    udp: Option<naway_plugin::headers::UdpView>,
    edge: Option<naway_plugin::headers::EdgeView>,
    sse: Option<naway_plugin::headers::SseView>,
    filtered: bool,
    ws: Option<WebSocketView>,
    rpc: Option<naway_plugin::headers::RpcView>,
    frame: Option<naway_plugin::headers::FrameView>,
}

/// 业务作用：只显示可公开的投影字段，省略不可交付的返回值。
///
/// 参数说明:
/// - `fields`：本次独立执行实际得到的输出或头部。
///
/// 返回：名称和内容都适合回显的字段映射。
fn visible(fields: &Fields) -> Fields {
    fields
        .iter()
        .filter(|(key, value)| displayable(key, &json!(value)))
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect()
}

/// 业务作用：提取阶段实际提交的合成头部，失败时不会把暂存变化误当成最终结果。
///
/// 参数说明:
/// - `headers`：当前阶段提交后的单值头。
///
/// 返回：经过展示范围限制的有序字段。
fn observed(headers: &HeaderMap) -> Fields {
    visible(
        &headers
            .iter()
            .filter_map(|(k, v)| Some((k.as_str().to_owned(), v.to_str().ok()?.to_owned())))
            .collect(),
    )
}

impl Expected {
    /// 业务作用：只核对样本明确给出的字段，按路径指出未满足的预期。
    ///
    /// 参数说明:
    /// - `outcome`：已提交的终态、返回值、头部和调用次数。
    ///
    /// 返回：逐字段不符清单，缺失的输出同样视为不符。
    fn misses(&self, outcome: &Value) -> Vec<String> {
        let mut errors = Vec::new();
        for (name, value) in [
            ("terminal", json!(self.terminal)),
            ("status", json!(self.status)),
            ("calls", json!(self.calls)),
            ("simulated_calls", json!(self.simulated_calls)),
        ] {
            if !value.is_null() && outcome[name] != value {
                errors.push(name.to_owned());
            }
        }
        for (name, fields) in [
            ("request_headers", &self.request_headers),
            ("response_headers", &self.response_headers),
            ("request_trailers", &self.request_trailers),
            ("response_trailers", &self.response_trailers),
        ] {
            for (key, value) in fields {
                if outcome[name][key] != *value {
                    errors.push(format!("{name}/{key}"));
                }
            }
        }
        for (binding, fields) in &self.outputs {
            for (key, value) in fields {
                if outcome["outputs"][binding][key] != *value {
                    errors.push(format!("outputs/{binding}/{key}"));
                }
            }
        }
        errors
    }
}

impl Run<'_> {
    /// 业务作用: 对同一来源的合成报文重放准入和按方向计数，只有明确的发送事实才可计入交付。
    ///
    /// 参数说明:
    /// - `trial`：已核对协议的隔离计划。
    /// - `fixture`：一组按顺序到达的报文元数据和终止原因。
    /// - `control`：任务期限、取消与授权状态。
    ///
    /// 返回: 完成准入、报文裁决和结束观察。准入拒绝时无结束观察，撤销运行资格时中止。
    async fn datagrams(
        &mut self,
        trial: &Trial,
        fixture: &super::sample::UdpFixture,
        control: &Control,
    ) -> Result<(), &'static str> {
        use naway_plugin::headers::{UdpReason, UdpView};
        self.udp = Some(UdpView::Open {
            ipv6: fixture.ipv6,
        });
        self.phase(trial, "udp_session_open", control).await?;
        self.status = None;
        if self.terminal.is_some() {
            self.udp = None;
            return Ok(());
        }
        let mut indices = [0, 0];
        let (mut allowed, mut sent, mut dropped) = (0, 0, 0);
        let mut reason = fixture.reason;
        for item in &fixture.datagrams {
            let index = &mut indices[usize::from(item.from_client)];
            *index += 1;
            self.udp = Some(UdpView::Datagram {
                from_client: item.from_client,
                index: *index,
                bytes: item.bytes,
            });
            self.filtered = false;
            self.phase(trial, "udp_datagram", control).await?;
            self.status = None;
            if self.terminal.is_some() {
                reason = UdpReason::PolicyError;
                break;
            }
            if self.filtered {
                dropped += 1;
            } else {
                allowed += 1;
                sent += u64::from(item.sent);
            }
        }
        self.udp = Some(UdpView::Close {
            reason,
            allowed,
            sent,
            dropped,
        });
        self.phase(trial, "udp_session_close", control).await?;
        self.udp = None;
        Ok(())
    }

    /// 业务作用: 按完整合成事件执行过滤，使用实际动作计算交付数量和末次位置。
    ///
    /// 参数说明:
    /// - `trial`：与样本绑定的隔离执行计划。
    /// - `fixture`：事件和给定的源端停止原因。
    /// - `control`：本次模拟的期限和授权状态。
    ///
    /// 返回: 事件观察完成后匹配的 HTTP 正文终态，失权时停止试跑。
    async fn events(
        &mut self,
        trial: &Trial,
        fixture: &super::sample::SseFixture,
        control: &Control,
    ) -> Result<TerminalOutcome, &'static str> {
        use naway_plugin::headers::{SseView, StreamReason};
        let (mut sent, mut filtered, mut last_index) = (0, 0, 0);
        let mut reason = fixture.reason;
        self.status = Some(StatusCode::OK);
        for (offset, item) in fixture.events.iter().enumerate() {
            let index = u32::try_from(offset + 1).map_err(|_| "invalid_sample")?;
            self.frame = Some(naway_plugin::headers::FrameView {
                index,
                end_of_stream: false,
            });
            self.sse = Some(SseView::Event {
                event: item.event.clone(),
            });
            self.body = Some(item.data.as_bytes().to_vec());
            self.filtered = false;
            self.phase(trial, "sse_event", control).await?;
            self.partially_hidden = true;
            self.body = None;
            self.frame = None;
            if self.terminal.is_some() {
                // 实际响应头已经发出，执行异常不能在模拟中改写 HTTP 状态或继续投递后续记录。
                self.status = Some(StatusCode::OK);
                reason = StreamReason::PolicyError;
                break;
            }
            if self.filtered {
                filtered += 1;
            } else {
                sent += 1;
                last_index = index;
            }
        }
        self.sse = Some(SseView::End {
            reason,
            sent,
            filtered,
            last_index,
        });
        self.phase(trial, "stream_end", control).await?;
        self.sse = None;
        Ok(match reason {
            StreamReason::Cancelled => TerminalOutcome::Cancelled,
            StreamReason::Eof
            | StreamReason::Idle
            | StreamReason::Lifetime
            | StreamReason::Drain => TerminalOutcome::Completed,
            _ => TerminalOutcome::BodyError,
        })
    }

    /// 业务作用: 升级成功后按样本顺序交错处理两个方向的消息，保持已经交付的握手状态。
    ///
    /// 参数说明:
    /// - `trial`：与握手相同的隔离计划。
    /// - `fixture`：按时间顺序排列的消息和可选的对端关闭码。
    /// - `control`：执行期限、取消与授权状态。
    ///
    /// 返回: 处理到首个异常或样本结束后投递一次关闭观察，失去运行资格时立即中止。
    async fn websocket(
        &mut self,
        trial: &Trial,
        fixture: &super::sample::WebSocketFixture,
        control: &Control,
    ) -> Result<(), &'static str> {
        let mut indices = [0, 0];
        let mut code = fixture.close_code;
        self.status = Some(StatusCode::SWITCHING_PROTOCOLS);
        for message in &fixture.messages {
            let phase = if message.from_client {
                "ws_message_in"
            } else {
                "ws_message_out"
            };
            let index = &mut indices[usize::from(message.from_client)];
            *index += 1;
            self.frame = Some(naway_plugin::headers::FrameView {
                index: *index,
                end_of_stream: false,
            });
            self.ws = Some(WebSocketView::Message {
                text: message.text,
            });
            self.body = Some(decode_body(&message.body_base64).map_err(|_| "invalid_sample")?);
            self.phase(trial, phase, control).await?;
            self.partially_hidden = true;
            self.frame = None;
            let output = self.body.take().ok_or("invalid_sample")?;
            // 变换不能改变文本类型。握手已提交，失败只影响本次会话的关闭原因。
            if self.terminal.is_none() && message.text && std::str::from_utf8(&output).is_err() {
                self.terminal = Some("failed");
                code = Some(1007);
                break;
            }
            if let Some(terminal) = self.terminal {
                self.status = Some(StatusCode::SWITCHING_PROTOCOLS);
                code = Some(if terminal == "denied" {
                    1008
                } else {
                    1011
                });
                break;
            }
        }
        self.ws = Some(WebSocketView::Close {
            code,
        });
        self.phase(trial, "ws_close", control).await?;
        self.ws = None;
        Ok(())
    }

    /// 业务作用: 用逐条合成的完整消息驱动独立执行器，不读取真实连接或回显变换后的内容。
    ///
    /// 参数说明:
    /// - `trial`：获准的隔离计划。
    /// - `phase`：当前消息方向。
    /// - `messages`：样本中按协议顺序排列的消息正文。
    /// - `control`：任务期限、取消与授权状态。
    ///
    /// 返回: 每条消息只处理一次。拒绝后不继续构造成功的后续消息。
    async fn messages(
        &mut self,
        trial: &Trial,
        phase: &str,
        messages: &[String],
        control: &Control,
    ) -> Result<(), &'static str> {
        if !trial.plan.steps.iter().any(|step| {
            step.binding.binding.phase == phase
                && self.selected.is_none_or(|id| step.binding.binding.id == id)
        }) {
            return Ok(());
        }
        for (position, encoded) in messages.iter().enumerate() {
            if self.terminal.is_some() {
                break;
            }
            self.frame = Some(naway_plugin::headers::FrameView {
                index: u32::try_from(position + 1).map_err(|_| "invalid_sample")?,
                end_of_stream: false,
            });
            self.body = Some(decode_body(encoded).map_err(|_| "invalid_sample")?);
            self.phase(trial, phase, control).await?;
            self.partially_hidden = true;
            self.body = None;
            self.frame = None;
        }
        Ok(())
    }

    /// 业务作用: 使用显式的合成实体复验完整正文策略，复用线上合同和隔离执行器。
    ///
    /// 参数说明:
    /// - `trial`：样本固定的计划与授权快照。
    /// - `phase`：本次合成的完整实体阶段。
    /// - `fixture`：调用方明确提供的有界合成字节。
    /// - `control`：任务终止和撤权信号。
    ///
    /// 返回: 仅在阶段成功时回写合成正文结果。无实体或阶段拒绝时不发布暂存内容。
    async fn entity(
        &mut self,
        trial: &Trial,
        phase: &str,
        fixture: Option<&str>,
        control: &Control,
    ) -> Result<Option<String>, &'static str> {
        if self.terminal.is_some() || self.error.is_some() {
            return Ok(None);
        }
        let Some(fixture) = fixture else {
            return Ok(None);
        };
        self.body = Some(decode_body(fixture).map_err(|_| "invalid_sample")?);
        self.phase(trial, phase, control).await?;
        let result = self.body.take();
        Ok(result
            .filter(|_| self.terminal.is_none())
            .map(|body| STANDARD.encode(body)))
    }

    /// 业务作用: 用合成响应建立一次结果入口，使用和线上一致的只读合同与停止权限。
    ///
    /// 参数说明:
    /// - `trial`：本次样本冻结的部署和授权。
    /// - `ordinal`：按样本顺序分配的业务尝试号。
    /// - `status`：样本声明的已收到响应头状态。
    /// - `control`：样本终止和撤权信号。
    ///
    /// 返回: 记录独立的结果观察事件。样本被取消或失权时停止执行。
    async fn observe_attempt(
        &mut self,
        trial: &Trial,
        ordinal: u32,
        status: u16,
        control: &Control,
    ) -> Result<(), &'static str> {
        self.observed_result = Some(AttemptResultView {
            retry: None,
            attempt: ordinal,
            outcome: AttemptOutcome::Responded,
            status: Some(status),
            cancelled: false,
        });
        self.phase(trial, "attempt_result", control).await?;
        self.observed_result = None;
        Ok(())
    }

    // 试跑中的下一次上游样本代表另有可用节点。剩余时间必须显式给出，不读取线上健康或并发状态。
    async fn retry(
        &mut self,
        trial: &Trial,
        index: usize,
        status: u16,
        control: &Control,
    ) -> Result<(), &'static str> {
        let policy = trial.plan.retry.as_ref().ok_or("invalid_sample")?;
        if index + 1 >= policy.max_attempts() || !policy.retries_status(status) {
            self.stop_retry = true;
            return Ok(());
        }
        let Some(&remaining_ms) = self.sample.retry_remaining_ms.get(index) else {
            self.events
                .push(json!({"phase":"retry_decide","reason":"fixture_missing","source":"host"}));
            self.terminal = Some("uncovered");
            return Ok(());
        };
        if remaining_ms <= policy.backoff_ms {
            self.stop_retry = true;
            return Ok(());
        }
        self.observed_result = Some(AttemptResultView {
            attempt: u32::try_from(index + 1).map_err(|_| "invalid_sample")?,
            outcome: AttemptOutcome::Responded,
            status: Some(status),
            cancelled: false,
            retry: Some(naway_plugin::headers::RetryView {
                remaining_ms,
                has_alternative: true,
            }),
        });
        self.phase(trial, "retry_decide", control).await?;
        self.observed_result = None;
        Ok(())
    }

    /// 业务作用：记录单个入口的执行来源、条件和终止原因，不触碰业务统计。
    ///
    /// 参数说明:
    /// - `index`：计划中的稳定位置。
    /// - `step`：与该位置对应的冻结入口。
    /// - `reason`：是否投递或跳过的稳定原因。
    /// - `source`：实际进程、宿主判断或模拟依赖。
    ///
    /// 返回：向当前样本追加一行，并允许补充已脱敏的输入和结果。
    fn record(&mut self, index: usize, step: &Step, reason: &str, source: &str) -> &mut Value {
        let spec = &step.binding.binding;
        self.events.push(json!({"position":index,"binding":spec.id,"phase":spec.phase,"entry":spec.entry,"reason":reason,"source":source}));
        self.events.last_mut().expect("event appended")
    }

    /// 业务作用: 区分合成头部与尾部的提交目标，避免同名字段在两个位置互相覆盖。
    ///
    /// 参数说明:
    /// - `phase`：当前正在模拟的 HTTP 阶段。
    ///
    /// 返回: 当前方向的可提交字段集，其它阶段仍由入口合同限制可见性。
    fn fields(&mut self, phase: &str) -> &mut HeaderMap {
        match phase {
            "request_trailers" => &mut self.request_trailers,
            "response_trailers" => &mut self.response_trailers,
            "response_headers" => &mut self.response,
            _ => &mut self.request,
        }
    }

    /// 业务作用：执行一个 HTTP 阶段，按实际依赖读取先前输出，成功后一次提交字段。
    ///
    /// 参数说明:
    /// - `trial`：已锁定的计划和制品。
    /// - `phase`：与实际网关一致的匹配、实体或字段阶段。
    /// - `control`：执行中持续复核的许可和取消信号。
    ///
    /// 返回：可继续时成功。失权或取消立即停止，执行异常则记录样本终态并丢弃暂存写入。
    async fn phase(
        &mut self,
        trial: &Trial,
        phase: &str,
        control: &Control,
    ) -> Result<(), &'static str> {
        let cache = matches!(phase, "cache_lookup" | "cache_store");
        let tail = matches!(phase, "request_trailers" | "response_trailers");
        let original_status = self.status;
        let late_response = phase == "response_trailers"
            && !trial.plan.steps.iter().any(|step| {
                step.binding.binding.phase == "response_body"
                    && step.binding.methods.contains(&self.sample.method)
            });
        let initial = self.fields(phase).clone();
        let observer = matches!(
            phase,
            "complete"
                | "attempt_result"
                | "on_error"
                | "grpc_end"
                | "ws_close"
                | "stream_end"
                | "udp_session_close"
        );
        let mut staged = None;
        let mut writes = HeaderWrites::default();
        for (index, step) in trial.plan.steps.iter().enumerate() {
            let entry = &step.binding;
            let spec = &entry.binding;
            if spec.phase != phase || self.selected.is_some_and(|id| id != spec.id) {
                continue;
            }
            control.check()?;
            if self.terminal.is_some()
                && !matches!(
                    phase,
                    "complete" | "ws_close" | "stream_end" | "udp_session_close"
                )
            {
                self.record(index, step, "earlier_terminal", "host");
                continue;
            }
            let condition = entry.select(&self.sample.method, self.path, self.status);
            use super::super::Selection;
            if matches!(condition, Selection::NeedsPath | Selection::NeedsStatus) {
                self.record(index, step, condition.reason(), "host");
                self.terminal = Some("uncovered");
                continue;
            }
            if condition != Selection::Matched {
                self.record(index, step, "condition_false", "host");
                if observer {
                    continue;
                }
                if trial.plan.required.contains(&spec.id) {
                    self.terminal = Some("denied");
                    self.status = Some(StatusCode::SERVICE_UNAVAILABLE);
                } else if self.selected.is_some() {
                    self.terminal = Some("skipped");
                }
                continue;
            }
            // 不能通过保留任务继续使用失效的入口，未确认投递时不增加调用次数。
            if !trial.available() {
                return Err("grant_unavailable");
            }
            if self.selected.is_some() {
                for (name, (producer, key)) in &step.inputs {
                    if let Some(value) = self.sample.inputs.get(name) {
                        self.outputs[*producer].insert(key.clone(), value.clone());
                    } else {
                        self.record(index, step, "fixture_missing", "host")["input"] = json!(name);
                        self.terminal = Some("uncovered");
                        break;
                    }
                }
                if self.terminal.is_some() {
                    continue;
                }
            }
            let mut candidates = Vec::new();
            if entry.contract.selects_source() {
                // 逐次节点样本无法证明来源资格，隔离运行不能用宿主默认来源填补缺失的选源证据。
                self.record(index, step, "fixture_missing", "host")["input"] =
                    json!("registry_sources");
                self.terminal = Some("uncovered");
                continue;
            }
            if entry.contract.select_upstream {
                // 隔离运行只消费逐次合成集合。缺席和已确认空集必须分别报告，不接触线上目录。
                let ordinal = self.attempt.ok_or("invalid_sample")?;
                let Some(nodes) = self.sample.candidate_zones.get(ordinal as usize - 1) else {
                    self.record(index, step, "fixture_missing", "host");
                    self.terminal = Some("uncovered");
                    continue;
                };
                if nodes.is_empty() {
                    self.record(index, step, "no_candidates", "host");
                    self.terminal = Some("failed");
                    self.status = Some(StatusCode::SERVICE_UNAVAILABLE);
                    continue;
                }
                for (position, zone) in nodes.iter().enumerate() {
                    candidates.push(naway_plugin::headers::Candidate {
                        handle: format!("{ordinal:016x}{position:016x}"),
                        zone: if entry.contract.read_zone {
                            zone.clone()
                        } else {
                            None
                        },
                    });
                }
            }
            #[cfg(feature = "plugin-processor")]
            if entry.contract.principal.is_some() {
                let sample = self.sample;
                let valid = sample.principal.as_ref().is_some_and(|data| {
                    trial.plan.steps.iter().any(|issuer| {
                        let bound = &issuer.binding;
                        bound.binding.phase == "authenticate"
                            && bound
                                .decision
                                .as_ref()
                                .is_some_and(|d| d.accepts_sample(data))
                            && (self.selected.is_some()
                                || processor::same_claims(
                                    sample.fixtures.get(&bound.binding.id),
                                    data,
                                ))
                    })
                });
                if !valid {
                    self.record(
                        index,
                        step,
                        "principal_fixture_missing_or_inconsistent",
                        "host",
                    );
                    self.terminal = Some("uncovered");
                    continue;
                }
            }
            let base = &initial;
            let Ok(view) = step.project(
                self.status,
                staged.as_ref().unwrap_or(base),
                &self.outputs,
                InputFacts {
                    principal: self.sample.principal.as_ref(),
                    target: trial
                        .plan
                        .matched_target
                        .as_ref()
                        .map(|target| (target, self.sample.method.as_str())),
                    attempt: self.attempt,
                    candidates: &candidates,
                    terminal: self.observed_terminal,
                    udp: self.udp,
                    edge: self.edge.clone(),
                    sse: self.sse.clone(),
                    ws: self.ws.clone(),
                    rpc: self.rpc.clone(),
                    frame: self.frame,
                    result: self.observed_result,
                    error: self.error,
                    body: self.body.as_deref(),
                    ..InputFacts::default()
                },
            ) else {
                self.record(index, step, "projection_failed", "host");
                if cache {
                    self.cache_skipped = true;
                    continue;
                }
                if observer {
                    continue;
                }
                self.terminal = Some("failed");
                self.status = Some(StatusCode::SERVICE_UNAVAILABLE);
                continue;
            };
            #[cfg(feature = "plugin-processor")]
            let fixture = entry.remote_headers.as_ref().map(|remote| {
                processor::headers(
                    trial,
                    index,
                    remote,
                    &view,
                    self.sample.fixtures.get(&spec.id),
                )
            });
            #[cfg(not(feature = "plugin-processor"))]
            let fixture: Option<Option<StepResult>> = None;
            let (sent, simulated, result) = match fixture {
                Some(None) => {
                    self.record(index, step, "fixture_missing", "host");
                    self.terminal = Some("uncovered");
                    continue;
                }
                Some(Some(outcome)) => (false, true, outcome),
                None => {
                    let Ok(_input) = step.encode_local(view.clone()) else {
                        self.record(index, step, "projection_failed", "host");
                        if cache {
                            self.cache_skipped = true;
                            continue;
                        }
                        if observer {
                            continue;
                        }
                        self.terminal = Some("failed");
                        self.status = Some(StatusCode::SERVICE_UNAVAILABLE);
                        continue;
                    };
                    #[cfg(any(feature = "lua-scripts", all(unix, feature = "wasm-plugins")))]
                    let (sent, result) = trial.local(index, &_input, control).await?;
                    #[cfg(not(any(feature = "lua-scripts", all(unix, feature = "wasm-plugins"))))]
                    let (sent, result) =
                        (false, Err(super::super::supervision::Fault::Unavailable));
                    (sent, false, result.map(|reply| (reply, BTreeMap::new())))
                }
            };
            control.check()?;
            if !trial.available() {
                return Err("grant_unavailable");
            }
            self.calls += usize::from(sent);
            self.simulated_calls += usize::from(simulated);
            let event = self.record(
                index,
                step,
                if simulated {
                    "simulated"
                } else if sent {
                    "executed"
                } else {
                    "unavailable"
                },
                if simulated {
                    "fixture"
                } else if sent {
                    "isolated"
                } else {
                    "host"
                },
            );
            let headers: BTreeMap<_, _> = view
                .headers
                .into_iter()
                .filter(|(key, values)| displayable(key, &json!(values)))
                .collect();
            event["projection"] = json!({"headers":headers,"inputs":visible(&view.inputs),"status":view.status,"config_position":index});
            if tail {
                event["projection"]["trailer_names"] =
                    json!(view.trailers_base64.keys().collect::<Vec<_>>());
            }
            if !view.target.is_empty() {
                event["projection"]["target"] = json!(visible(&view.target));
            }
            if let Some(attempt) = view.attempt {
                event["projection"]["attempt"] = json!(attempt);
            }
            if let Some(terminal) = view.terminal {
                event["projection"]["terminal"] = json!(terminal);
            }
            if let Some(
                end @ naway_plugin::headers::SseView::End {
                    ..
                },
            ) = &view.sse
            {
                event["projection"]["sse"] = json!(end);
            }
            if let Some(udp) = view.udp {
                event["projection"]["udp"] = json!(udp);
            }
            if let Some(ws) = &view.ws {
                event["projection"]["ws"] = json!(ws);
            }
            if let Some(rpc) = &view.rpc {
                event["projection"]["rpc"] = json!(rpc);
            }
            if let Some(frame) = view.frame {
                event["projection"]["frame"] = json!(frame);
            }
            if let Some(result) = view.result {
                event["projection"]["result"] = json!(result);
            }
            if let Some(error) = view.error {
                event["projection"]["error"] = json!(error);
            }
            let (reply, extra) = match result.and_then(|(reply, extra)| {
                step.check_delay(&reply.action)?;
                Ok((reply, extra))
            }) {
                Ok(reply) => reply,
                Err(fault) => {
                    event["result"] = json!(fault.name());
                    if phase == "retry_decide" && sent {
                        self.stop_retry = true;
                        continue;
                    }
                    if observer {
                        continue;
                    }
                    if !sent && !simulated {
                        self.terminal = Some("uncovered");
                    } else if cache {
                        self.cache_skipped = true;
                    } else if spec.failure_mode != FailureMode::Open || !fault.recoverable() {
                        self.terminal = Some("failed");
                        self.status = Some(StatusCode::SERVICE_UNAVAILABLE);
                    }
                    continue;
                }
            };
            if reply.action.reject && matches!(phase, "sse_event" | "udp_datagram") {
                // 过滤只结束当前事件或数据报的处理链，不能让后续输入一起被拒绝。
                event["result"] = json!("filtered");
                self.filtered = true;
                break;
            }
            if reply.action.reject {
                event["result"] = json!("denied");
                self.terminal = Some("denied");
                self.status = Some(StatusCode::FORBIDDEN);
                continue;
            }
            let mut stop_retry = reply.action.stop_retry;
            if let Some(vote) = reply.action.retry {
                use naway_plugin::headers::RetryVote;
                let delay = match vote {
                    RetryVote::Stop => {
                        stop_retry = true;
                        0
                    }
                    RetryVote::Continue => 0,
                    RetryVote::Delay(ms) => u64::from(ms),
                };
                let delay = delay.max(
                    trial
                        .plan
                        .retry
                        .as_ref()
                        .ok_or("invalid_sample")?
                        .backoff_ms,
                );
                let remaining = view
                    .result
                    .and_then(|r| r.retry)
                    .ok_or("invalid_sample")?
                    .remaining_ms;
                stop_retry |= delay >= remaining;
                event["vote"] = json!(vote);
                if !stop_retry {
                    event["delay_ms"] = json!(delay);
                }
            }
            event["result"] = json!(if stop_retry {
                "stop_retry"
            } else {
                "continued"
            });
            let outputs = visible(&reply.action.outputs);
            let (key, changes) = if tail {
                ("set_trailers", reply.action.set_trailers)
            } else {
                ("set_headers", reply.action.set_headers)
            };
            let written = visible(&changes);
            let hidden = outputs.len() != reply.action.outputs.len()
                || written.len() != changes.len()
                || !extra.is_empty();
            event["outputs"] = json!(outputs);
            if !extra.is_empty() {
                let mut groups = BTreeMap::new();
                for (name, more) in &extra {
                    if let Some(first) = written.get(name) {
                        let values = std::iter::once(first).chain(more).collect::<Vec<_>>();
                        if displayable(name, &json!(values)) {
                            groups.insert(name, values);
                        }
                    }
                }
                event["replace_groups"] = json!(groups);
            }
            event[key] = json!(written);
            event["events"] = json!(reply.events.len());
            event["dropped_events"] = json!(reply.dropped_events);
            if cache {
                event["cache"] = json!({
                    "skip":reply.action.skip_cache,
                    "partition":reply.action.cache_partition,
                    "ttl_ms":reply.action.cache_ttl_ms,
                });
            }
            if let Some(handle) = &reply.action.selected_upstream {
                let Some(position) = candidates.iter().position(|node| &node.handle == handle)
                else {
                    event["result"] = json!("invalid_selection");
                    self.terminal = Some("failed");
                    self.status = Some(StatusCode::SERVICE_UNAVAILABLE);
                    continue;
                };
                // 只报告合成样本中的相对位置，永远不传出候选句柄。
                event["selection"] = json!({"count":candidates.len(),"position":position + 1});
            }
            if let Some(local) = &reply.action.local_response {
                event["local_response"] = json!({
                    "status":local.status, "content_type":local.content_type, "bytes":local.body.len()
                });
            }
            if let Some(code) = reply.action.error_code {
                event["error_code"] = json!(code);
                self.error_code = Some(code);
            }
            if let Some(local) = reply.action.local_response {
                // 本地表示随真实动作进入后续阶段，管理面只保留元数据，避免回显业务正文。
                self.status =
                    Some(StatusCode::from_u16(local.status).map_err(|_| "invalid_local_response")?);
                self.response = HeaderMap::new();
                self.response.insert(
                    http::header::CONTENT_TYPE,
                    local
                        .content_type
                        .parse()
                        .map_err(|_| "invalid_local_response")?,
                );
                self.response
                    .insert(http::header::CONTENT_LENGTH, local.body.len().into());
                self.response_trailers.clear();
                self.local_body = Some(local.body.into_bytes());
                self.partially_hidden = true;
            }
            self.cache_skipped |= reply.action.skip_cache;
            if let Some(body) = reply.action.body_base64 {
                self.body = Some(decode_body(&body).map_err(|_| "invalid_body_result")?);
            }
            self.stop_retry |= stop_retry;
            // 未展示的返回值无法证明相同，跨计划比较必须报告证据不完整。
            self.partially_hidden |= hidden;
            let base = &initial;
            let result = if tail {
                stage_trailers(base, &mut staged, changes)
            } else {
                writes
                    .claim(step, &changes)
                    .and_then(|()| stage_groups(base, &mut staged, changes, extra))
            };
            if result.is_err() {
                self.events.last_mut().expect("executed step")["result"] = json!("header_capacity");
                self.terminal = Some("failed");
                self.status = Some(StatusCode::SERVICE_UNAVAILABLE);
                continue;
            }
            self.outputs[index] = reply.action.outputs;
        }
        // 只有完整成功的阶段才使修改对后续尝试或最终响应可见。
        if let (None, Some(committed)) = (self.terminal, staged) {
            *self.fields(phase) = committed;
        } else if self.terminal.is_some() && matches!(phase, "request_headers" | "response_headers")
        {
            // 已调用仍留在轨迹中，未提交的属性不能当作可交付结果。
            for (index, step) in trial.plan.steps.iter().enumerate() {
                if step.binding.binding.phase == phase {
                    self.outputs[index].clear();
                }
            }
        }
        if late_response {
            // 流式回复在尾部动作之前就已提交，模拟失败也必须保留原状态。
            self.status = original_status;
        }
        Ok(())
    }
}

impl Trial {
    /// 业务作用：对单个合成样本执行指定入口或整条链，使用明确给出的尝试顺序，不调用上游。
    ///
    /// 参数说明:
    /// - `suite`：固定时钟、依赖修订和样本的集合。
    /// - `index`：本轮选择的样本位置。
    /// - `control`：允许执行的配置代、授权和期限。
    /// - `ledger`：只属于当前计划和样本组的内存计量记录。
    ///
    /// 返回：包含实际调用、模拟尝试、终态和预期不符的独立结果。失权或取消时不发布半条样本。
    pub(crate) async fn run(
        &self,
        suite: &Suite,
        index: usize,
        control: &Control,
        ledger: &mut Ledger,
    ) -> Result<Value, &'static str> {
        control.check()?;
        let sample = &suite.samples[index];
        let selected = suite.binding.as_deref();
        let path = self.paths[index].as_deref();
        let blockers = self.plan.send_blockers(&sample.method, path);
        if !blockers.is_empty() {
            return Ok(json!({
                "terminal":"denied","status":503,"calls":0,"simulated_calls":0,
                "request_headers":{},"response_headers":{},"request_trailers":{},"response_trailers":{},
                "outputs":{},"events":[{"source":"host","reason":"deny_revoked","bindings":blockers}],
                "send_blockers":blockers,"attempts":[],"partially_hidden":true,"verdict":"failed",
                "expectation_misses":["send_blocked"],"now_ms":suite.now_ms+sample.elapsed_ms
            }));
        }
        let mut run = Run {
            sample,
            path,
            selected,
            request: headers(&sample.request_headers).map_err(|_| "invalid_sample")?,
            response: headers(&sample.response_headers).map_err(|_| "invalid_sample")?,
            request_trailers: headers(&sample.request_trailers).map_err(|_| "invalid_sample")?,
            response_trailers: headers(&sample.response_trailers).map_err(|_| "invalid_sample")?,
            outputs: vec![Fields::new(); self.plan.steps.len()],
            events: Vec::new(),
            attempts: Vec::new(),
            terminal: None,
            status: None,
            calls: 0,
            simulated_calls: 0,
            partially_hidden: false,
            attempt: None,
            observed_terminal: None,
            observed_result: None,
            stop_retry: false,
            error: sample.gateway_error,
            error_code: None,
            body: None,
            cache_skipped: false,
            local_body: None,
            udp: None,
            edge: None,
            sse: None,
            filtered: false,
            ws: None,
            rpc: None,
            frame: None,
        };
        for reference in &self.plan.references {
            if selected.is_none() && reference["enabled"] == false {
                run.events.push(json!({"binding":reference["binding"],"phase":reference["phase"],"reason":"disabled","source":"host"}));
            }
        }
        if self.plan.steps.is_empty() {
            run.events
                .push(json!({"reason":"not_bound","source":"host"}));
        }
        if !self.available() {
            return Err("grant_unavailable");
        }
        #[cfg(not(feature = "plugin-processor"))]
        let _ = ledger;
        if selected.is_some_and(|id| {
            self.plan.steps.iter().any(|step| {
                step.binding.binding.id == id && step.binding.binding.phase == "prepare"
            })
        }) {
            // 只在明确选中准备入口时做一次隔离检查，样本不能签发候选的运行资格。
            run.phase(self, "prepare", control).await?;
        } else if self.plan.udp() {
            if let Some(fixture) = &sample.udp {
                run.datagrams(self, fixture, control).await?;
            } else {
                run.terminal = Some("uncovered");
            }
        } else if let Some(error) = run.error {
            // 样本直接在宿主错误出口开始。已确认的错误不能继续认证、签名或模拟业务发送。
            run.status = Some(StatusCode::from_u16(error.status).map_err(|_| "invalid_sample")?);
            run.phase(self, "on_error", control).await?;
        } else {
            run.phase(self, "route_matched", control).await?;
            #[cfg(feature = "plugin-processor")]
            if run.terminal.is_none() {
                run.decisions(self, ledger, suite.now_ms + sample.elapsed_ms);
            }
            run.phase(self, "request_headers", control).await?;
        }
        let mut edge_checked = 0;
        let edge = self.plan.steps.iter().any(|step| {
            step.binding.contract.edge && selected.is_none_or(|id| id == step.binding.binding.id)
        });
        if edge && run.terminal.is_none() && run.error.is_none() {
            // 仅按样本重放独立动作，不连接 Hub。已允许数不能标记为成功入队或客户端已读。
            if let Some(fixture) = &sample.edge {
                run.partially_hidden = true;
                for index in 0..fixture.sizes.len().max(1) {
                    run.edge = Some(naway_plugin::headers::EdgeView {
                        tenant: Some(fixture.tenant.clone()),
                        scope: fixture.scope.clone(),
                        bytes: fixture.sizes.get(index).copied().map(u64::from),
                    });
                    run.phase(self, &fixture.phase, control).await?;
                    run.edge = None;
                    if run.terminal.is_some() {
                        break;
                    }
                    edge_checked += 1;
                }
                // 原生动作的业务拒绝以 gRPC 状态表达，桥接仍在 HTTP 升级前拒绝。
                if sample.method == "POST" {
                    run.status = Some(StatusCode::OK);
                } else if run.terminal.is_none() {
                    run.status = Some(StatusCode::SWITCHING_PROTOCOLS);
                }
            } else {
                run.terminal = Some("uncovered");
            }
        }
        let websocket = self.plan.websocket()
            && run.error.is_none()
            && run.terminal.is_none()
            && selected.is_none_or(|id| {
                self.plan.steps.iter().any(|step| {
                    step.binding.binding.id == id && step.binding.binding.phase.starts_with("ws_")
                })
            });
        if websocket {
            // 只把签名许可内的提议交给入口。缺少握手证据的样本不构造会话。
            if let Some(fixture) = &sample.websocket {
                if self.plan.steps.iter().any(|step| {
                    step.binding
                        .contract
                        .ws_protocols
                        .contains(&fixture.protocol)
                }) {
                    run.ws = Some(WebSocketView::Upgrade {
                        protocol: fixture.protocol.clone(),
                    });
                    run.phase(self, "ws_upgrade", control).await?;
                    run.ws = None;
                } else {
                    run.status = Some(StatusCode::FORBIDDEN);
                    run.terminal = Some("denied");
                }
            } else {
                run.terminal = Some("uncovered");
            }
        }
        let rpc = self.plan.grpc_method.as_deref().filter(|_| {
            run.error.is_none()
                && run.terminal.is_none()
                && selected.is_none_or(|id| {
                    self.plan.steps.iter().any(|step| {
                        step.binding.binding.id == id
                            && step.binding.binding.phase.starts_with("grpc_")
                    })
                })
        });
        if let Some(method) = rpc {
            run.rpc = Some(naway_plugin::headers::RpcView::Start {
                method: method.to_owned(),
            });
            run.phase(self, "grpc_start", control).await?;
            run.rpc = None;
            if run.terminal.is_none() {
                if let Some(fixture) = &sample.grpc {
                    run.messages(self, "grpc_message_in", &fixture.input_base64, control)
                        .await?;
                } else if !selected.is_some_and(|id| {
                    self.plan.steps.iter().any(|step| {
                        step.binding.binding.id == id && step.binding.contract.grpc_start
                    })
                }) {
                    run.terminal = Some("uncovered");
                }
            }
        }
        let request_body = run
            .entity(
                self,
                "request_body",
                sample.request_body_base64.as_deref(),
                control,
            )
            .await?;
        if !run.request_trailers.is_empty() && run.terminal.is_none() {
            run.phase(self, "request_trailers", control).await?;
        }
        if selected.is_some_and(|id| {
            self.plan.steps.iter().any(|step| {
                step.binding.binding.id == id && step.binding.binding.phase == "before_attempt"
            })
        }) {
            // 单入口样本显式走一次独立尝试。没有调用真实选址或签名的资格。
            run.attempt = Some(1);
            run.phase(self, "before_attempt", control).await?;
            run.attempt = None;
        }
        if selected.is_some_and(|id| {
            self.plan.steps.iter().any(|step| {
                step.binding.binding.id == id && step.binding.binding.phase == "attempt_result"
            })
        }) {
            if let Some(status) = sample.upstream.first().copied() {
                run.observe_attempt(self, 1, status, control).await?;
            }
        }
        if selected.is_some_and(|id| {
            self.plan
                .steps
                .iter()
                .any(|step| step.binding.binding.id == id && step.binding.contract.select_upstream)
        }) {
            run.attempt = Some(1);
            run.phase(self, "select_upstream", control).await?;
            run.attempt = None;
        }
        if selected.is_some_and(|id| {
            self.plan
                .steps
                .iter()
                .any(|step| step.binding.binding.id == id && step.binding.contract.retry_decide)
        }) {
            if let Some(&status) = sample.upstream.first() {
                run.retry(self, 0, status, control).await?;
                run.status = StatusCode::from_u16(status).ok();
            } else {
                run.terminal = Some("uncovered");
            }
        }
        let wants_response = !self.plan.udp() && selected.is_none()
            || self.plan.steps.iter().any(|step| {
                let spec = &step.binding.binding;
                selected == Some(&spec.id)
                    && matches!(
                        spec.phase.as_str(),
                        "response_headers" | "response_trailers" | "cache_store"
                    )
            });
        let mut hit = false;
        let mut store = false;
        let cache_steps = self
            .plan
            .steps
            .iter()
            .filter(|step| {
                let binding = &step.binding.binding;
                selected.is_none_or(|id| id == binding.id)
                    && matches!(binding.phase.as_str(), "cache_lookup" | "cache_store")
            })
            .collect::<Vec<_>>();
        if run.error.is_none() && run.terminal.is_none() && !cache_steps.is_empty() {
            // 查询资格与是否命中由样本显式提供，试跑不能探测真实共享状态或虚构命中。
            if self.plan.local_handler() && sample.method != "GET"
                || cache_steps
                    .iter()
                    .any(|step| !step.binding.methods.contains(&sample.method))
            {
                run.cache_skipped = true;
            } else {
                match sample.cache {
                    None => run.terminal = Some("uncovered"),
                    Some(CacheFixture::Bypass) => run.cache_skipped = true,
                    Some(fixture) => {
                        run.phase(self, "cache_lookup", control).await?;
                        if !run.cache_skipped {
                            match fixture {
                                CacheFixture::Hit {
                                    status,
                                } => {
                                    run.status = StatusCode::from_u16(status).ok();
                                    hit = true;
                                }
                                CacheFixture::Miss {
                                    eligible,
                                } => store = eligible && sample.method == "GET",
                                CacheFixture::Bypass => {}
                            }
                        }
                    }
                }
            }
        }
        let local = self.plan.steps.iter().any(|step| {
            step.binding.contract.handle && selected.is_none_or(|id| id == step.binding.binding.id)
        });
        if run.error.is_none() && run.terminal.is_none() && local && !hit {
            // 本地终端独占响应来源，拒绝、失权或动作错误都不能继续消费上游样本。
            run.phase(self, "handle", control).await?;
        }
        if run.error.is_none() && run.terminal.is_none() && wants_response && !hit && !local {
            if selected.is_none() {
                for (attempt, &status) in sample.upstream.iter().enumerate() {
                    if self.plan.selects_upstream() {
                        run.attempt =
                            Some(u32::try_from(attempt + 1).map_err(|_| "invalid_sample")?);
                        run.phase(self, "select_upstream", control).await?;
                        run.attempt = None;
                        // 没有获准的目标就不能产生逐次头、签名或已发送的证据。
                        if run.terminal.is_some() {
                            break;
                        }
                    }
                    let original = self
                        .plan
                        .before_attempt
                        .then(|| (run.request.clone(), run.outputs.clone()));
                    if original.is_some() {
                        run.attempt =
                            Some(u32::try_from(attempt + 1).map_err(|_| "invalid_sample")?);
                        run.phase(self, "before_attempt", control).await?;
                    }
                    #[cfg(feature = "plugin-processor")]
                    if run.terminal.is_none() {
                        run.sign(self, attempt);
                    }
                    if run.terminal.is_none() {
                        run.attempts.push(json!({
                            "attempt": attempt + 1, "status": status, "source": "fixture",
                            "request_headers": observed(&run.request),
                        }));
                    }
                    if let Some((request, outputs)) = original {
                        run.request = request;
                        run.outputs = outputs;
                        run.attempt = None;
                    }
                    if run.terminal.is_some() {
                        break;
                    }
                    if self.plan.attempt_result {
                        let ordinal = u32::try_from(attempt + 1).map_err(|_| "invalid_sample")?;
                        run.observe_attempt(self, ordinal, status, control).await?;
                        if run.stop_retry {
                            // 停止建议只能保留本次样本结果，后续样本不能覆盖它。
                            run.status =
                                Some(StatusCode::from_u16(status).map_err(|_| "invalid_sample")?);
                            break;
                        }
                    }
                    if self.plan.retry.is_some() && attempt + 1 < sample.upstream.len() {
                        run.retry(self, attempt, status, control).await?;
                        if run.stop_retry || run.terminal.is_some() {
                            run.status = StatusCode::from_u16(status).ok();
                            break;
                        }
                    }
                }
            }
            if run.terminal.is_none() && run.status.is_none() {
                run.status = sample
                    .upstream
                    .last()
                    .and_then(|code| StatusCode::from_u16(*code).ok());
            }
            if run.terminal.is_none() && run.status.is_none() {
                run.events
                    .push(json!({"phase":"upstream","reason":"fixture_missing","source":"host"}));
                run.terminal = Some("uncovered");
            }
        }
        if store && run.terminal.is_none() && run.status.is_some() {
            run.phase(self, "cache_store", control).await?;
        }
        run.phase(self, "response_headers", control).await?;
        let response_body = if local && !hit {
            if sample.method != "HEAD"
                && run.local_body.as_ref().is_some_and(|body| !body.is_empty())
            {
                run.body = run.local_body.take();
                run.phase(self, "response_body", control).await?;
                run.body = None;
            }
            None
        } else {
            run.entity(
                self,
                "response_body",
                sample.response_body_base64.as_deref(),
                control,
            )
            .await?
        };
        if !run.response_trailers.is_empty()
            && run.terminal.is_none()
            && sample.method != "HEAD"
            && run.status.is_some_and(|status| {
                !status.is_informational() && !matches!(status.as_u16(), 204 | 205 | 304)
            })
        {
            run.phase(self, "response_trailers", control).await?;
        }
        if rpc.is_some() && run.terminal.is_none() {
            if let Some(fixture) = &sample.grpc {
                run.messages(self, "grpc_message_out", &fixture.output_base64, control)
                    .await?;
                if run.terminal.is_none() {
                    run.rpc = Some(naway_plugin::headers::RpcView::End {
                        outcome: TerminalOutcome::Completed,
                        status: fixture.status,
                    });
                    run.phase(self, "grpc_end", control).await?;
                    run.rpc = None;
                }
            }
        }
        let mut stream_outcome = TerminalOutcome::Completed;
        if self.plan.sse()
            && run.terminal.is_none()
            && sample.upstream == [200]
            && selected.is_none_or(|id| {
                self.plan.steps.iter().any(|step| {
                    step.binding.binding.id == id
                        && (step.binding.contract.sse_event || step.binding.contract.stream_end)
                })
            })
        {
            let observer_only = selected.is_some_and(|id| {
                self.plan
                    .steps
                    .iter()
                    .any(|step| step.binding.binding.id == id && step.binding.contract.stream_end)
            });
            if let Some(fixture) = sample
                .sse
                .as_ref()
                .filter(|fixture| !observer_only || fixture.events.is_empty())
            {
                stream_outcome = run.events(self, fixture, control).await?;
            } else {
                // 独立选中观察者时没有过滤结果证据，不能假定所有事件均已交付。
                run.terminal = Some("uncovered");
            }
        }
        if self.plan.complete && run.terminal != Some("uncovered") {
            let status = run
                .status
                .map(|status| status.as_u16())
                .or_else(|| selected.and_then(|_| sample.upstream.last().copied()));
            if let Some(status) = status {
                // 试跑使用样本的有限响应，不假装产生真实连接或流式取消。
                run.observed_terminal = Some(TerminalView {
                    status: Some(status),
                    outcome: if status == 101 {
                        TerminalOutcome::Handoff
                    } else {
                        stream_outcome
                    },
                });
                run.phase(self, "complete", control).await?;
            }
        }
        if websocket && run.terminal.is_none() && sample.upstream == [101] {
            if let Some(fixture) = &sample.websocket {
                run.websocket(self, fixture, control).await?;
            }
        }
        control.check()?;
        if !self.available() {
            return Err("grant_unavailable");
        }
        let outputs: BTreeMap<_, _> = self
            .plan
            .steps
            .iter()
            .zip(&run.outputs)
            .filter(|(step, fields)| {
                !fields.is_empty() && selected.is_none_or(|id| id == step.binding.binding.id)
            })
            .map(|(step, fields)| (&step.binding.binding.id, visible(fields)))
            .collect();
        let terminal = run.terminal.unwrap_or("completed");
        let mut result = json!({
            "terminal":terminal,"status":run.status.map(|code|code.as_u16()),"calls":run.calls,
            "request_headers":observed(&run.request),"response_headers":observed(&run.response),
            "request_trailers":observed(&run.request_trailers),"response_trailers":observed(&run.response_trailers),
            "outputs":outputs,"events":run.events,"attempts":run.attempts,
            "partially_hidden":run.partially_hidden,
            "simulated_calls":run.simulated_calls,
            "now_ms":suite.now_ms+sample.elapsed_ms,
        });
        if edge {
            result["edge_allowed"] = json!(edge_checked);
        }
        if !cache_steps.is_empty() {
            result["cache_hit"] = json!(hit);
            result["cache_skipped"] = json!(run.cache_skipped);
        }
        if let Some(code) = run.error_code {
            result["error_code"] = json!(code);
        }
        if let Some(body) = request_body {
            result["request_body_base64"] = json!(body);
        }
        if let Some(body) = response_body {
            result["response_body_base64"] = json!(body);
        }
        let misses = sample.expect.misses(&result);
        let verdict = if terminal == "uncovered" {
            "uncovered"
        } else if !misses.is_empty()
            || (sample.expect.terminal.is_none() && terminal != "completed")
        {
            "failed"
        } else {
            "passed"
        };
        result["verdict"] = json!(verdict);
        result["expectation_misses"] = json!(misses);
        Ok(result)
    }
}
