//! 认证入口对各种受管读取结果使用同一身份投影和时效约束。

use super::{
    super::{
        lifecycle::{Granted, Lease},
        supervision::Fault,
    },
    dependencies::{validate_lookup_permit, LookupKind, Permit},
    Decision, Remote, Step,
};
use anyhow::{ensure, Context, Result};
use naway_plugin::schema;
use naway_processor::v1;
use serde::Deserialize;
use serde_json::Value;
use std::time::Instant;

pub(super) struct Call<'a> {
    pub(super) slot: &'a Granted,
    pub(super) step: &'a Step,
    pub(super) entry: &'a Decision,
    pub(super) started: Instant,
    pub(super) deadline: Instant,
    pub(super) dependency: Option<&'a Permit>,
    pub(super) origin: Option<Origin<'a>>,
    pub(super) chosen: Option<&'a crate::proxy::AccountEndpoint>,
    pub(super) source: Option<&'a str>,
}

#[derive(Clone, Copy)]
pub(in crate::extensions::platform) struct Runtime<'a> {
    pub proxy: &'a crate::proxy::GatewayProxy,
    pub snapshot: &'a crate::config::GatewaySnapshot,
    pub limiter: &'a dyn crate::runtime::state::RateLimiter,
}

#[derive(Clone, Copy)]
pub(super) struct Origin<'a> {
    pub(super) runtime: Runtime<'a>,
    pub(super) lease: &'a Lease,
    pub(super) used: &'a [bool],
}

impl Call<'_> {
    /// 业务作用：在受管服务移交前后复验原认证与独立依赖权限。
    /// 参数说明:
    /// - `deadline`：本次依赖操作的最早截止时刻。
    ///
    /// 返回：请求未超时且仍持有完整授权时通过。
    pub(super) fn validate(&self, deadline: Instant) -> Result<(), Fault> {
        current(self.slot, deadline)?;
        validate_lookup_permit(self.dependency)
    }
}

impl Remote {
    /// 业务作用：预读和按需模式使用同一获准资源、同一字段投影以及同一失败分类。
    /// 参数说明:
    /// - `kind`：已校验 Grant 对应的服务传输。
    /// - `call`：原绑定的请求代际、预算和独立依赖许可。
    /// - `token`：宿主持有的凭据，只用于当次查询。
    ///
    /// 返回：获准的主体记录或确切未命中。缺少协商资源、失权或失败时关闭认证。
    pub(super) async fn read_lookup(
        &self,
        kind: LookupKind,
        call: Call<'_>,
        token: Vec<u8>,
    ) -> Result<v1::LookupInput, Fault> {
        // 读取前复验流程权限，并且只按这一份权威选择资源，缺失时不能尝试另一种传输。
        call.validate(call.deadline)?;
        match kind {
            LookupKind::Https => {
                let resource = self.http_lookup.as_ref().ok_or(Fault::Unavailable)?;
                resource.read(call, token).await
            }
            #[cfg(feature = "redis-runtime")]
            LookupKind::Redis => {
                let resource = self.lookup.as_ref().ok_or(Fault::Unavailable)?;
                resource
                    .read(
                        call.slot,
                        call.step,
                        call.entry,
                        token,
                        call.started,
                        call.dependency,
                    )
                    .await
            }
            #[cfg(not(feature = "redis-runtime"))]
            LookupKind::Redis => Err(Fault::Unavailable),
        }
    }
}

/// 业务作用：确保认证仍持有原代授权，并在原期限内处理查阅结果。
/// 参数说明:
/// - `slot`：原入口持续有效的执行授权。
/// - `deadline`：当前操作允许的最早截止时刻。
///
/// 返回：同时满足授权与时间条件时通过，任何失权或过期均中止操作。
pub(super) fn current(slot: &Granted, deadline: Instant) -> Result<(), Fault> {
    // 失权后的结果不能进入身份投影，即使传输已经完成。
    if !slot.valid() {
        return Err(Fault::Unavailable);
    }
    if Instant::now() >= deadline {
        return Err(Fault::Timeout);
    }
    Ok(())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Record {
    version: u8,
    issuer: String,
    audience: String,
    kind: String,
    subject: String,
    data: Value,
}

impl Record {
    /// 业务作用：验证受管会话记录的身份范围，向认证处理器仅交付声明允许的有限字段。
    /// 参数说明:
    /// - `entry`：认证入口的主体合同。
    /// - `issuer`：宿主批准的认证发布者。
    /// - `audience`：当前认证入口获准的受众。
    /// - `kind`：该资源允许提供的主体类型。
    /// - `ttl_ms`：当前记录有效的剩余时间。
    ///
    /// 返回：通过主体与属性核验的查询视图，范围不符、无效主体或非法字段使认证依赖失败。
    pub(super) fn project(
        self,
        entry: &Decision,
        issuer: &str,
        audience: &str,
        kind: &str,
        ttl_ms: u64,
    ) -> Result<v1::LookupHit> {
        ensure!(
            self.version == 1
                && self.issuer == issuer
                && self.audience == audience
                && self.kind == kind
                && super::invoke::valid_subject(&self.subject)
                && self.data.is_object(),
            "invalid lookup envelope"
        );
        let proposal = entry.hook.proposes.as_ref().context("missing projection")?;
        let data = proposal.data.project(&self.data)?;
        schema::validate(&proposal.schema, &data, false)?;
        Ok(v1::LookupHit {
            subject: self.subject,
            ttl_ms,
            data_json: serde_json::to_vec(&data)?,
        })
    }
}

/// 业务作用：将身份提案限定为本次查询已确认的主体、属性和剩余有效期。
/// 参数说明:
/// - `input`：宿主在本次调用交付的查询结果。
/// - `proposal`：认证处理器对该结果提交的身份提案。
///
/// 返回：主体和属性精确一致时收紧提案有效期，替换身份或用未命中发行身份时拒绝。
pub(super) fn constrain(
    input: &v1::LookupInput,
    proposal: &mut v1::PrincipalProposal,
) -> Result<()> {
    let Some(v1::lookup_input::Result::Hit(hit)) = &input.result else {
        anyhow::bail!("principal without record");
    };
    ensure!(
        proposal.subject == hit.subject
            && crate::extensions::json::decode(&proposal.principal_json)?
                == serde_json::from_slice::<Value>(&hit.data_json)?,
        "lookup result mismatch"
    );
    ensure!(
        (1..=86400000).contains(&proposal.valid_for_ms),
        "invalid identity lifetime"
    );
    proposal.valid_for_ms = proposal.valid_for_ms.min(hit.ttl_ms);
    Ok(())
}
