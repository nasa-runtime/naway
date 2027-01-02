//! 认证入口对各种受管读取结果使用同一身份投影和时效约束。

use super::Decision;
use anyhow::{ensure, Context, Result};
use naway_plugin::schema;
use naway_processor::v1;
use serde::Deserialize;
use serde_json::Value;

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
