//! 普通头部远端执行器。部署只提供传输能力，数据可见性与写入边界始终取自已签名入口和授权。
use super::super::{
    diagnostics::Context as CallContext, lifecycle::Granted, supervision::Fault, trace::Span,
};
use super::remote::Member;
use super::{Bound, Client, Deployment, Grant};
use anyhow::{ensure, Context, Result};
use naway_plugin::{
    headers::{Action, Reply, View},
    identifier, unique, Hook, Manifest,
};
use naway_processor::v1::{self, header_entry::Phase};
use prost::Message;
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
    time::{Duration, Instant},
};

const FEATURE: &str = "headers.text.v1";
pub(in crate::extensions::platform) struct Headers {
    pub(super) deployment: Arc<Deployment>,
    entries: BTreeMap<String, v1::HeaderEntry>,
    minimum_input: usize,
    phase: Phase,
    pub(super) http: bool,
}

fn descriptor(hook: &Hook) -> v1::HeaderEntry {
    let slots = |items: &BTreeMap<String, String>| {
        items
            .iter()
            .map(|(name, contract)| v1::PropertySlot {
                name: name.clone(),
                contract: contract.clone(),
            })
            .collect()
    };
    let mut entry = v1::HeaderEntry {
        name: hook.entry.clone(),
        phase: if hook.phase == "request_headers" {
            Phase::RequestHeaders
        } else {
            Phase::ResponseHeaders
        } as i32,
        inputs: slots(&hook.inputs),
        outputs: slots(&hook.outputs),
        read_headers: hook.reads.headers.clone(),
        replace_headers: hook.writes.headers.clone(),
        read_status: hook
            .requires
            .iter()
            .any(|cap| cap == "response.status.read"),
        target_fields: hook.reads.target.clone(),
        ..Default::default()
    };
    normalize(&mut entry);
    entry
}

fn normalize(entry: &mut v1::HeaderEntry) {
    entry.read_headers.sort();
    entry.replace_headers.sort();
    entry.target_fields.sort();
    entry.inputs.sort_by(|a, b| a.name.cmp(&b.name));
    entry.outputs.sort_by(|a, b| a.name.cmp(&b.name));
}

impl Headers {
    pub(in crate::extensions::platform) fn sample_fits(
        &self,
        request: &v1::HeaderInvocation,
        budget: usize,
    ) -> bool {
        if self.http {
            super::http_headers::encode(request).is_ok_and(|bytes| bytes.len() <= budget)
        } else {
            request.encoded_len() <= budget
        }
    }
    pub(in crate::extensions::platform) fn reply_fits(
        &self,
        reply: &v1::HeaderReply,
        budget: usize,
    ) -> bool {
        if self.http {
            super::http_headers::simulated_reply_len(reply).is_ok_and(|n| n <= budget)
        } else {
            reply.encoded_len() <= budget
        }
    }
    pub(in crate::extensions::platform) fn new(
        deployment: Arc<Deployment>,
        manifest: &Manifest,
        hook: &Hook,
        grant: &Grant,
        config: &serde_json::Value,
    ) -> Result<Self> {
        let entries: BTreeMap<_, _> = manifest
            .hooks
            .iter()
            .map(|h| (h.entry.clone(), descriptor(h)))
            .collect();
        let phase = entries[&hook.entry].phase();
        let minimum_input =
            serde_json::to_vec(config)?.len() + manifest.plugin().len() + hook.entry.len() + 64;
        ensure!(
            minimum_input <= grant.limits.max_input_bytes,
            "insufficient header invocation budget"
        );
        Ok(Self {
            deployment,
            entries,
            minimum_input,
            phase,
            http: matches!(&manifest.runtime, naway_plugin::Runtime::Http { .. }),
        })
    }

    // 比较完整入口集合，逐项保留重复值，避免先转集合而吞掉重复声明。
    pub(super) async fn negotiate(
        &self,
        bound: &Bound,
        client: &Member,
        release: &str,
    ) -> Result<(usize, usize)> {
        let request = v1::DescribeRequest {
            plugin: bound.plugin.clone(),
            required_features: vec![FEATURE.into()],
        };
        let reply = match client {
            Member::Grpc(client) => client
                .describe_headers(request, Duration::from_secs(2))
                .await
                .map_err(|_| anyhow::anyhow!("header negotiation failed"))?,
            Member::HttpHeaders(client) => client.describe(request).await?,
            Member::HttpDecision(_) => anyhow::bail!("header contract requires a header transport"),
        };
        unique(&reply.features, 32)?;
        for feature in &reply.features {
            identifier(feature)?;
        }
        ensure!(
            reply.plugin == bound.plugin
                && reply.release == release
                && reply.features.iter().any(|s| s == FEATURE)
                && reply.entries.len() == self.entries.len(),
            "header deployment mismatch"
        );
        let mut selected = None;
        let mut seen = BTreeSet::new();
        for mut entry in reply.entries {
            let input = std::mem::take(&mut entry.max_input_bytes) as usize;
            let output = std::mem::take(&mut entry.max_output_bytes) as usize;
            normalize(&mut entry);
            ensure!(
                input > 0
                    && output > 0
                    && seen.insert(entry.name.clone())
                    && self.entries.get(&entry.name) == Some(&entry),
                "header entry mismatch"
            );
            if entry.name == bound.binding.entry {
                selected = Some((input, output));
            }
        }
        let (input, output) = selected.context("missing header entry")?;
        ensure!(
            input >= self.minimum_input && output >= 64,
            "insufficient negotiated header budget"
        );
        Ok((input, output))
    }

    /// 消费宿主与 Lua 共用的投影，未获授权的事实没有来源。请求 ID 来自网关，绑定序号只在本代本请求内使用。
    pub(in crate::extensions::platform) fn project(
        &self,
        bound: &Bound,
        mut view: View,
        context: CallContext<'_>,
    ) -> Result<v1::HeaderInvocation> {
        ensure!(
            !context.request.is_empty() && context.generation != 0,
            "missing request identity"
        );
        let target = (!view.target.is_empty()).then(|| v1::Target {
            workspace: view.target.remove("workspace").unwrap_or_default(),
            proxy: view.target.remove("proxy").unwrap_or_default(),
            route: view.target.remove("route").unwrap_or_default(),
            method: view.target.remove("method").unwrap_or_default(),
            ..Default::default()
        });
        ensure!(view.target.is_empty(), "unhandled target field");
        let fields = view
            .headers
            .into_iter()
            .map(|(name, values)| v1::HeaderValues {
                name,
                values: values.into_iter().map(String::into_bytes).collect(),
            })
            .collect();
        let inputs = view
            .inputs
            .into_iter()
            .map(|(name, text)| {
                let contract = bound
                    .input_contracts
                    .get(&name)
                    .context("unknown property input")?
                    .clone();
                Ok(v1::TextProperty {
                    slot: Some(v1::PropertySlot {
                        name,
                        contract,
                    }),
                    text: Some(text),
                })
            })
            .collect::<Result<_>>()?;
        let side = match self.phase {
            Phase::RequestHeaders => v1::header_invocation::View::Request(v1::RequestHead {
                fields,
            }),
            Phase::ResponseHeaders => v1::header_invocation::View::Response(v1::ResponseHead {
                fields,
                status: view.status.map(u32::from),
            }),
            _ => anyhow::bail!("unknown header phase"),
        };
        let request = v1::HeaderInvocation {
            call_id: format!(
                "{}-{}-{}",
                context.generation, context.request, context.position
            ),
            request_id: context.request.to_owned(),
            generation: context.generation,
            binding: bound.binding.id.clone(),
            plugin: bound.plugin.clone(),
            entry: bound.binding.entry.clone(),
            remaining_ms: bound.binding.timeout_ms as u32,
            target,
            config_json: serde_json::to_vec(&view.config)?,
            view: Some(side),
            inputs,
        };
        ensure!(
            self.http || request.encoded_len() <= bound.grant.limits.max_input_bytes,
            "header invocation exceeds grant"
        );
        Ok(request)
    }

    pub(in crate::extensions::platform) async fn invoke(
        &self,
        bound: &Bound,
        slot: &Granted,
        mut request: v1::HeaderInvocation,
        event: &Span,
        deadline: Instant,
    ) -> Result<Outcome, Fault> {
        let _permit = slot.permit()?;
        let client = slot
            .channels
            .processor
            .load_full()
            .ok_or(Fault::Unavailable)?;
        #[cfg(not(feature = "native-plugins"))]
        let Client::Remote(remote) = client.as_ref();
        #[cfg(feature = "native-plugins")]
        let remote = match client.as_ref() {
            Client::Remote(remote) => remote,
            #[cfg(feature = "native-plugins")]
            Client::Native(_) => return Err(Fault::Unavailable),
        };
        let call_id = request.call_id.clone();
        let generation = request.generation;
        request.remaining_ms = deadline
            .saturating_duration_since(Instant::now())
            .as_millis() as u32;
        if request.remaining_ms == 0 {
            return Err(Fault::Timeout);
        }
        if !self.http && request.encoded_len() > remote.input {
            return Err(Fault::Capacity);
        }
        let reply = match remote.member() {
            Member::HttpHeaders(client) => {
                client
                    .invoke(&request, remote.input, remote.output, event)
                    .await?
            }
            Member::Grpc(member) => {
                event.dispatched();
                member
                    .invoke_headers(request, remote.input, remote.output)
                    .await
                    .map_err(|status| match status.code() {
                        tonic::Code::DataLoss | tonic::Code::OutOfRange => Fault::InvalidReply,
                        tonic::Code::DeadlineExceeded => Fault::Timeout,
                        tonic::Code::ResourceExhausted => Fault::Capacity,
                        _ => Fault::Transport,
                    })?
            }
            Member::HttpDecision(_) => return Err(Fault::Unavailable),
        };
        if Instant::now() >= deadline {
            return Err(Fault::Timeout);
        }
        if reply.call_id != call_id
            || reply.generation != generation
            || reply.phase != self.phase as i32
        {
            return Err(Fault::InvalidReply);
        }
        validate(bound, reply)
    }
}

pub(in crate::extensions::platform) type Outcome = (Reply, BTreeMap<String, Vec<String>>);

/// 对全部字段和属性完成验证后才交还阶段提交器。第一项与 Lua 单值动作使用同一路径，其余值保序追加。
pub(in crate::extensions::platform) fn validate(
    bound: &Bound,
    reply: v1::HeaderReply,
) -> Result<Outcome, Fault> {
    use v1::header_reply::Result as Verdict;
    let invalid = Fault::InvalidReply;
    let mut action = Action::default();
    let mut extra = BTreeMap::new();
    match reply.result.ok_or(invalid)? {
        Verdict::Failure(failure) => {
            if !reply.outputs.is_empty() {
                return Err(invalid);
            }
            return Err(match failure.code() {
                v1::failure::Code::Unavailable => Fault::Unavailable,
                v1::failure::Code::Capacity => Fault::Capacity,
                _ => invalid,
            });
        }
        Verdict::Proceed(_) => {}
        Verdict::Patch(patch) => {
            if patch.replace.is_empty() || patch.replace.len() > bound.contract.write_headers.len()
            {
                return Err(invalid);
            }
            for field in patch.replace {
                if !bound.contract.write_headers.contains(&field.name)
                    || !(1..=32).contains(&field.values.len())
                {
                    return Err(invalid);
                }
                let mut values = field.values.into_iter().map(|bytes| {
                    let value = String::from_utf8(bytes).map_err(|_| invalid)?;
                    if value.len() > 8192 || value.chars().any(char::is_control) {
                        return Err(invalid);
                    }
                    Ok(value)
                });
                if action
                    .set_headers
                    .insert(field.name.clone(), values.next().ok_or(invalid)??)
                    .is_some()
                {
                    return Err(invalid);
                }
                if values.len() > 0 {
                    extra.insert(field.name, values.collect::<Result<Vec<_>, _>>()?);
                }
            }
        }
    }
    for output in reply.outputs {
        let slot = output.slot.ok_or(invalid)?;
        if bound.output_contracts.get(&slot.name) != Some(&slot.contract)
            || action
                .outputs
                .insert(slot.name, output.text.ok_or(invalid)?)
                .is_some()
        {
            return Err(invalid);
        }
    }
    bound
        .contract
        .validate_action(&action)
        .map_err(|_| invalid)?;
    Ok((
        Reply {
            action,
            events: Vec::new(),
            dropped_events: 0,
        },
        extra,
    ))
}
