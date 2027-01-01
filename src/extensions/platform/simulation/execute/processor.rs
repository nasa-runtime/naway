//! 受保护路由只消费显式的合成裁决。试算不构造客户端，不读签名材料，也不调用真实额度服务。

use super::super::sample::Fixture;
use super::{Ledger, Run, Trial};
use http::StatusCode;
use serde_json::json;

pub(super) fn same_claims(fixture: Option<&Fixture>, data: &serde_json::Value) -> bool {
    match fixture {
        Some(
            Fixture::LookupHit {
                claims,
                ..
            }
            | Fixture::Authenticated {
                claims,
                ..
            },
        ) => claims
            .iter()
            .all(|(path, items)| data.pointer(path) == Some(&json!(items))),
        _ => false,
    }
}

impl Run<'_> {
    /// 业务作用：记录明确拒绝或不可用造成的终止，禁止进入后继发送阶段。
    ///
    /// 参数说明:
    /// - `status`：按宿主裁决规则得到的合成响应码。
    ///
    /// 返回：写入终态与响应状态。未提供裁决的情况由调用方独立标为未覆盖。
    fn stop(&mut self, status: StatusCode) {
        self.status = Some(status);
        self.terminal = Some(if status.is_client_error() {
            "denied"
        } else {
            "failed"
        });
    }

    /// 业务作用：解释认证、授权与定价应答，按冻结策略在任务内完成一次独立准入。
    ///
    /// 参数说明:
    /// - `trial`：选中的路由和既有保护要求。
    /// - `ledger`：只属于本次计划的合成用量。
    /// - `now`：样本固定时钟与顺序偏移之和。
    ///
    /// 返回：仅更新合成事件、模拟次数和本任务用量。没有明确应答时停止并报告未覆盖。
    pub(super) fn decisions(&mut self, trial: &Trial, ledger: &mut Ledger, now: u64) {
        let Some(policy) = &trial.plan.protection else {
            return;
        };
        let rule = &policy.requirement;
        let sample = self.sample;
        let mut subject = None;
        let mut price = None;
        for (index, step) in trial.plan.steps.iter().enumerate() {
            let entry = &step.binding;
            let spec = &entry.binding;
            if entry.decision.is_none() || self.selected.is_some_and(|id| id != spec.id) {
                continue;
            }
            // 签名选择属于每次实际发送尝试。单入口仅检查给出的第一份模拟选择。
            if spec.phase == "sign_attempt" {
                if self.selected.is_some() {
                    self.sign(trial, 0);
                }
                continue;
            }
            if self.terminal.is_some() {
                self.record(index, step, "earlier_terminal", "host");
                continue;
            }
            if !entry.methods.contains(&sample.method) {
                self.record(index, step, "condition_false", "host");
                self.stop(StatusCode::SERVICE_UNAVAILABLE);
                continue;
            }
            let Some(fixture) = sample.fixtures.get(&spec.id) else {
                self.record(index, step, "fixture_missing", "host");
                self.terminal = Some("uncovered");
                continue;
            };
            let lookup = entry
                .grant
                .principal
                .as_ref()
                .and_then(|g| g.lookup.as_ref());
            let resume = lookup.is_some_and(|g| g.resume.is_some());
            let skip = resume && matches!(fixture, Fixture::Invalid);
            if (lookup.is_some() && !skip)
                != matches!(
                    fixture,
                    Fixture::LookupHit { .. } | Fixture::LookupMiss | Fixture::LookupUnavailable
                )
            {
                self.record(index, step, "fixture_mismatch", "host");
                self.terminal = Some("uncovered");
                continue;
            }
            if resume
                && !matches!(
                    fixture,
                    Fixture::LookupHit { .. }
                        | Fixture::LookupMiss
                        | Fixture::LookupUnavailable
                        | Fixture::Invalid
                )
            {
                self.record(index, step, "fixture_mismatch", "host");
                self.terminal = Some("uncovered");
                continue;
            }
            if lookup.is_some() && !skip {
                if resume {
                    self.simulated_calls += 1;
                    self.record(index, step, "need", "fixture");
                }
                let result = match fixture {
                    Fixture::LookupHit {
                        expires_at_ms,
                        ..
                    } if *expires_at_ms <= now => "expired",
                    Fixture::LookupHit {
                        ..
                    } => "hit",
                    Fixture::LookupMiss => "miss",
                    _ => "unavailable",
                };
                self.record(index, step, "simulated_lookup", "fixture")["result"] = json!(result);
                if matches!(result, "expired" | "unavailable") {
                    self.stop(StatusCode::SERVICE_UNAVAILABLE);
                    continue;
                }
                if resume {
                    self.record(index, step, "resume", "fixture");
                }
            }
            self.simulated_calls += 1;
            let (outcome, stop) = match (spec.phase.as_str(), fixture) {
                (
                    "authenticate",
                    Fixture::Authenticated {
                        subject: alias,
                        claims,
                        ..
                    }
                    | Fixture::LookupHit {
                        subject: alias,
                        claims,
                        ..
                    },
                ) => {
                    let allowed = rule.authorization.as_ref().is_none_or(|check| {
                        claims.get(&check.path).is_some_and(|values| {
                            check.contains_all.iter().all(|item| values.contains(item))
                        })
                    });
                    if matches!(fixture,Fixture::Authenticated{expires_at_ms:Some(end),..} if *end<=now)
                    {
                        ("expired", Some(StatusCode::UNAUTHORIZED))
                    } else if !allowed {
                        ("required_claim_denied", Some(StatusCode::FORBIDDEN))
                    } else {
                        subject = Some(alias);
                        ("authenticated", None)
                    }
                }
                ("authenticate", Fixture::Invalid | Fixture::LookupMiss) => {
                    ("invalid", Some(StatusCode::UNAUTHORIZED))
                }
                ("authorize", Fixture::Allowed) => ("allowed", None),
                ("authorize" | "admit", Fixture::Denied) => ("denied", Some(StatusCode::FORBIDDEN)),
                (
                    "admit",
                    Fixture::Price {
                        policy,
                        cost,
                        tighter_limit,
                    },
                ) => {
                    // 模拟报价也不能扩大宿主批准的单价区间和额度上限。
                    let valid = entry.grant.admission.as_ref().is_some_and(|grant| {
                        grant.policy == *policy && (grant.min_cost..=grant.max_cost).contains(cost)
                    }) && rule.quota.as_ref().is_some_and(|quota| {
                        quota.policy == *policy
                            && tighter_limit.is_none_or(|limit| limit > 0 && limit <= quota.limit)
                    });
                    if valid {
                        price = Some((u64::from(*cost), *tighter_limit));
                        ("priced", None)
                    } else {
                        ("invalid_reply", Some(StatusCode::SERVICE_UNAVAILABLE))
                    }
                }
                (_, Fixture::Unavailable) => ("unavailable", Some(StatusCode::SERVICE_UNAVAILABLE)),
                _ => ("invalid_reply", Some(StatusCode::SERVICE_UNAVAILABLE)),
            };
            self.record(index, step, "simulated", "fixture")["result"] = json!(outcome);
            if let Some(status) = stop {
                self.stop(status);
            }
        }
        // 只有完整链才运行宿主准入，独立入口不得消耗后续样本的额度。
        if self.selected.is_some() || self.terminal.is_some() {
            return;
        }
        let (Some(quota), Some(alias)) = (&rule.quota, subject) else {
            return;
        };
        let (cost, limit) = price.unwrap_or((1, None));
        let limit = limit.unwrap_or(quota.limit);
        let window = now / quota.window_ms;
        let used = ledger
            .entries
            .entry((quota.policy.clone(), alias.clone(), window))
            .or_default();
        let accepted = used.saturating_add(cost) <= limit;
        if accepted {
            *used += cost;
        } else {
            self.stop(StatusCode::TOO_MANY_REQUESTS);
        }
        self.events.push(json!({
            "phase":"quota","reason":"simulated","source":"isolated_ledger","policy":quota.policy,
            "cost":cost,"limit":limit,"used":used,"window":window,
            "result":if accepted {"admitted"}else{"exhausted"},
        }));
    }

    /// 业务作用：在每份模拟上游应答前逐次核对签名模板选择，绝不生成可用于真实业务的证明。
    ///
    /// 参数说明:
    /// - `trial`：提供逐次签名绑定和模板白名单的计划。
    /// - `attempt`：从零开始的发送尝试位置。
    ///
    /// 返回：无签名要求或选择被批准时允许记录本次尝试，缺少应答、拒绝或未知模板时停止。
    pub(super) fn sign(&mut self, trial: &Trial, attempt: usize) -> bool {
        let Some(policy) = trial
            .plan
            .protection
            .as_ref()
            .and_then(|guard| guard.requirement.signing.as_ref())
        else {
            return true;
        };
        let Some((index, step)) = trial
            .plan
            .steps
            .iter()
            .enumerate()
            .find(|(_, step)| step.binding.binding.id == policy.binding)
        else {
            self.terminal = Some("uncovered");
            return false;
        };
        let fixture = self.sample.fixtures.get(&policy.binding);
        let template = match fixture {
            Some(Fixture::Sign {
                templates,
            }) => templates.get(attempt),
            _ => None,
        };
        if fixture.is_none() || matches!(fixture, Some(Fixture::Sign { .. })) && template.is_none()
        {
            self.record(index, step, "fixture_missing", "host")["attempt"] = json!(attempt + 1);
            self.terminal = Some("uncovered");
            return false;
        }
        self.simulated_calls += 1;
        let accepted = template.is_some_and(|name| {
            policy.templates.contains(name) && step.binding.grant.signing_templates.contains(name)
        });
        let event = self.record(index, step, "simulated", "fixture");
        event["attempt"] = json!(attempt + 1);
        event["result"] = json!(if accepted {
            "template_selected"
        } else if matches!(fixture, Some(Fixture::Denied)) {
            "denied"
        } else {
            "unavailable"
        });
        if !accepted {
            self.stop(StatusCode::SERVICE_UNAVAILABLE);
        }
        accepted
    }
}

/// 只按合成样本构造合同应答。试跑不取得真实通道，也不允许服务返回值替代活动计划。
pub(super) fn headers(
    trial: &Trial,
    index: usize,
    remote: &super::super::super::processor::Headers,
    view: &naway_plugin::headers::View,
    fixture: Option<&Fixture>,
) -> Option<super::StepResult> {
    use super::super::super::{
        diagnostics::Context, processor::headers::validate, supervision::Fault,
    };
    use naway_processor::v1::{self, header_reply::Result as Verdict};
    let entry = &trial.plan.steps[index].binding;
    let fixture = fixture?;
    let context = Context {
        request: "00000000000000000000",
        generation: 1,
        position: index,
        attempt: None,
    };
    let Ok(request) = remote.project(entry, view.clone(), context) else {
        return Some(Err(Fault::InvalidReply));
    };
    let (input, output) = trial.plan.generation.header_budgets(entry).unwrap_or((
        entry.grant.limits.max_input_bytes,
        entry.grant.limits.max_output_bytes,
    ));
    if !remote.sample_fits(&request, input) {
        return Some(Err(Fault::Capacity));
    }
    let (replace, outputs) = match fixture {
        Fixture::Headers {
            replace,
            outputs,
        } => (replace, outputs),
        Fixture::Unavailable => return Some(Err(Fault::Unavailable)),
        _ => return Some(Err(Fault::InvalidReply)),
    };
    let result = if replace.is_empty() {
        Verdict::Proceed(v1::Empty {})
    } else {
        Verdict::Patch(v1::HeaderPatch {
            replace: replace
                .iter()
                .map(|field| v1::HeaderValues {
                    name: field.name.clone(),
                    values: field.values.iter().map(|v| v.as_bytes().to_vec()).collect(),
                })
                .collect(),
        })
    };
    let reply = v1::HeaderReply {
        call_id: request.call_id,
        generation: request.generation,
        phase: if entry.binding.phase == "request_headers" {
            1
        } else {
            2
        },
        result: Some(result),
        outputs: outputs
            .iter()
            .map(|slot| v1::TextProperty {
                slot: Some(v1::PropertySlot {
                    name: slot.name.clone(),
                    contract: slot.contract.clone(),
                }),
                text: Some(slot.text.clone()),
            })
            .collect(),
    };
    if !remote.reply_fits(&reply, output) {
        return Some(Err(Fault::InvalidReply));
    }
    Some(validate(entry, reply))
}
