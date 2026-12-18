//! HTTP 只接受固定领域、原节点和原请求键，正文保持操作者提交的 UTF-8 原文。

use crate::admin::management::console::model::{self, Family, Purpose, Target};
use anyhow::{ensure, Result};
use serde::{Deserialize, Deserializer};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

pub(super) const PREFIX: &str = "/api/cluster/node-console/";
pub(super) const MAX_ENVELOPE: usize = 8 * 1024 * 1024 + 16 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Submission {
    pub scope: String,
    pub target: Target,
    pub purpose: Purpose,
    #[serde(default)]
    pub body: Option<RawText>,
}

pub(super) struct RawText(pub Zeroizing<String>);

impl<'de> Deserialize<'de> for RawText {
    /// 业务作用：只保留有界原文，退出解析或请求后清除解码出的候选及诊断输入。
    ///
    /// 参数说明：
    /// - `deserializer`：固定 JSON 请求的正文字符串解码器。
    ///
    /// 返回：不超过原生正文上限的 UTF-8 文本；超量输入拒绝，不解析其中业务 JSON。
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = Zeroizing::new(String::deserialize(deserializer)?);
        if value.len() > model::MAX_BODY {
            return Err(serde::de::Error::custom("console body exceeds limit"));
        }
        Ok(Self(value))
    }
}

pub(super) struct Key {
    pub issued: u64,
    pub expires: u64,
    pub request: String,
    pub target_sha256: String,
}

impl Key {
    /// 业务作用：从原请求键冻结唯一时间和节点收据身份，迟到重投不能取得新的执行窗口。
    ///
    /// 参数说明：
    /// - `value`：唯一 Idempotency-Key 头的原值。
    ///
    /// 返回：规范时间、固定截止和域分隔身份；非规范数字、空随机量或溢出拒绝。
    pub fn parse(value: &str) -> Result<Self> {
        ensure!(value.len() <= 160, "console request key exceeds limit");
        let fields: Vec<_> = value.split('.').collect();
        ensure!(
            fields.len() == 4 && fields[0] == "node-console",
            "console request key differs"
        );
        let issued = model::decimal(fields[1])?;
        ensure!(
            issued > 0
                && fields[2].len() == 32
                && fields[2]
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                && fields[2].bytes().any(|b| b != b'0'),
            "console request key differs"
        );
        ensure!(
            fields[3].len() == 64
                && fields[3]
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
            "console target key differs"
        );
        let expires = issued
            .checked_add(model::MAX_WINDOW_MS)
            .ok_or_else(|| anyhow::anyhow!("console request time overflow"))?;
        let mut hash = Sha256::new();
        hash.update(b"naway-node-console-http-key\0");
        hash.update(value.as_bytes());
        let request = hash.finalize()[..16]
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        Ok(Self {
            issued,
            expires,
            request,
            target_sha256: fields[3].into(),
        })
    }

    /// 业务作用：在每次首次派发前检查原截止，节点缓存回收也不能使过期原键重新产生动作。
    ///
    /// 参数说明：
    /// - `now`：抵抗进程时钟回拨的当前绝对毫秒。
    ///
    /// 返回：原窗口仍开放才成功；未来或过期键在派发前拒绝。
    pub fn active(&self, now: u64) -> Result<()> {
        ensure!(
            self.issued <= now && now < self.expires,
            "console original window expired"
        );
        Ok(())
    }

    /// 业务作用：把原键永久绑定到原工作区、节点、启动和配置，节点重启丢失内存收据也不能接受旧键重做。
    ///
    /// 参数说明：
    /// - `scope`：本次明确范围。
    /// - `target`：目录中原节点条件。
    ///
    /// 返回：原键中的固定条件摘要完全一致才成功，不能在原截止内改投后来启动。
    pub fn binds(&self, scope: &str, target: &Target) -> Result<()> {
        let bytes = serde_json::to_vec(&(
            scope,
            &target.node_id,
            &target.boot_id,
            &target.config_version,
        ))?;
        let mut digest = Sha256::new();
        digest.update(b"naway-node-console-http-target\0");
        digest.update(bytes);
        ensure!(
            self.target_sha256 == format!("{:x}", digest.finalize()),
            "console original target key differs"
        );
        Ok(())
    }
}

/// 业务作用：解析固定来源或诊断路径，前缀近似、额外段和未知领域不能进入节点通道。
///
/// 参数说明：
/// - `path`：原管理请求路径。
///
/// 返回：唯一领域及固定后缀；未知路径为空。
pub(super) fn route(path: &str) -> Option<(Family, &'static str)> {
    let path = path.strip_prefix(PREFIX)?;
    let (family, suffix) = path.split_once('/').unwrap_or((path, ""));
    let family = match family {
        "sources" => Family::Sources,
        "diagnostics" => Family::Diagnostics,
        _ => return None,
    };
    let suffix = match suffix {
        "" => "",
        "request" => "request",
        "resolve" => "resolve",
        _ => return None,
    };
    Some((family, suffix))
}

/// 业务作用：固定授权范围的拼写，工作区完整原名不因传输前缀被截短。
///
/// 参数说明：
/// - `value`：平台或显式工作区范围。
///
/// 返回：平台或原生归属允许的工作区名为真，否则拒绝。
pub(super) fn scope(value: &str) -> bool {
    value == "platform"
        || value
            .strip_prefix("workspace.")
            .is_some_and(|workspace| crate::config::operations::token(workspace, 128))
}

/// 业务作用：拒绝未知及重复查询条件，解析原节点核实时不从 URL 中接受用途或正文。
///
/// 参数说明：
/// - `raw`：原查询串。
/// - `resolve`：是否明确读取原收据。
///
/// 返回：唯一范围及核实时的原节点条件；缺字段、错型或额外参数拒绝。
pub(super) fn query(raw: Option<&str>, resolve: bool) -> Result<(String, Option<Target>)> {
    let raw = raw.unwrap_or_default();
    ensure!(raw.len() <= 1024, "console query exceeds limit");
    let mut values = std::collections::BTreeMap::new();
    for (key, value) in form_urlencoded::parse(raw.as_bytes()) {
        ensure!(
            values
                .insert(key.into_owned(), value.into_owned())
                .is_none(),
            "console query repeated"
        );
    }
    let scope = values.remove("scope").unwrap_or_else(|| "platform".into());
    ensure!(self::scope(&scope), "console scope differs");
    let target = if resolve {
        Some(Target {
            node_id: values
                .remove("node_id")
                .ok_or_else(|| anyhow::anyhow!("console original node absent"))?,
            boot_id: values
                .remove("boot_id")
                .ok_or_else(|| anyhow::anyhow!("console original boot absent"))?,
            config_version: values
                .remove("config_version")
                .ok_or_else(|| anyhow::anyhow!("console original version absent"))?,
        })
    } else {
        None
    };
    ensure!(values.is_empty(), "console query differs");
    Ok((scope, target))
}
