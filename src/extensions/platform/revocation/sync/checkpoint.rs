//! 只接受同一来源的连续撤权前缀，按域校验顺序，并由本机独立封存。

use super::{stream, Deployment, Markers, RevocationSyncRequest, RevocationSyncResponse};
use crate::extensions::platform::distribution::hex;
use anyhow::{ensure, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Prefix {
    node: String,
    cluster: String,
    pub(super) source_id: String,
    pub(super) entries: Vec<stream::Entry>,
    pub(super) detected_ms: i64,
    pub(super) blocked_ms: i64,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Record {
    prefix: Prefix,
    signature: String,
}

impl Prefix {
    /// 业务作用：独立绑定本机节点、发行域、同步源、顺序及生效事实，避免与管理审计的其他签名混用。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：固定用途的封存消息，编码失败时不得签发确认。
    fn message(&self) -> Result<String> {
        Ok(format!(
            "naway.plugin.replica/{}",
            naway_plugin::digest(&serde_json::to_vec(self)?)
        ))
    }

    /// 业务作用：校验固定身份并还原上一次已确认的连续前缀。
    ///
    /// 参数说明:
    /// - `deployment`：当前配置固定的节点和受信集群。
    /// - `bytes`：上次原子写入的完整记录，首次接入为空。
    /// - `key`：本机确认材料。
    ///
    /// 返回：未接入过的节点从零开始，身份不符或记录不可验证时中止恢复。
    pub(super) fn restore(
        deployment: &Deployment,
        bytes: Option<&[u8]>,
        key: &str,
    ) -> Result<Self> {
        let Some(bytes) = bytes else {
            return Ok(Self {
                node: deployment.node.clone(),
                cluster: deployment.cluster.clone(),
                source_id: String::new(),
                entries: Vec::new(),
                detected_ms: 0,
                blocked_ms: 0,
            });
        };
        let record: Record = serde_json::from_slice(bytes)?;
        let prefix = &record.prefix;
        // 已固定的同步源不能还原成未接入状态，缺失的水位必须通过权威重新核对。
        ensure!(
            prefix.node == deployment.node
                && prefix.cluster == deployment.cluster
                && !prefix.source_id.is_empty()
                && serde_json::to_vec(&record)? == bytes
                && nasa::crypto::hmac_sha256_verify(&prefix.message()?, key, &record.signature),
            "plugin revocation checkpoint differs"
        );
        Ok(record.prefix)
    }

    /// 业务作用：在向权威确认前封存本机已实际阻断的完整前缀。
    ///
    /// 参数说明:
    /// - `key`：本机确认材料。
    ///
    /// 返回：可原子提交的记录，不包含任何可复用的短期许可信号。
    pub(super) fn encode(&self, key: &str) -> Result<Vec<u8>> {
        Ok(serde_json::to_vec(&Record {
            prefix: self.clone(),
            signature: nasa::crypto::hmac_sha256(&self.message()?, key),
        })?)
    }

    /// 业务作用：把完整前缀长度用作不可跳跃的持久确认位置。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：已核对的记录数，空前缀为零。
    pub(super) fn position(&self) -> i64 {
        self.entries.len() as i64
    }

    /// 业务作用：把后续同步请求绑定到本机已经接受的完整历史。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：最后一条记录的链摘要，首次同步使用固定起点。
    pub(super) fn digest(&self) -> &str {
        self.entries
            .last()
            .map_or(stream::INITIAL, |entry| &entry.digest)
    }

    /// 业务作用：校验全局和各项目的双重连续性，按首次命中的位置核算资源回收。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：永久阻断索引。序号断裂、来源异常或任意摘要变化均拒绝整个前缀。
    pub(super) fn index(&self) -> Result<Markers> {
        ensure!(
            self.position() <= stream::LIMIT
                && (self.source_id.is_empty() && self.entries.is_empty()
                    || self.source_id.len() == 32
                        && self
                            .source_id
                            .bytes()
                            .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))),
            "invalid plugin revocation source"
        );
        let mut domains = BTreeMap::new();
        let mut markers = Markers::new();
        let mut previous = stream::INITIAL;
        for (offset, entry) in self.entries.iter().enumerate() {
            hex(&entry.domain)?;
            hex(&entry.target)?;
            let sequence = domains.entry(&entry.domain).or_insert(0_i64);
            *sequence += 1;
            ensure!(
                entry.position == offset as i64 + 1
                    && entry.sequence == *sequence
                    && entry.committed_ms > 0
                    && entry.expected(&self.source_id, previous)? == entry.digest,
                "non-contiguous plugin revocation history"
            );
            previous = &entry.digest;
            markers
                .entry(entry.target.clone())
                .or_insert(entry.position);
        }
        Ok(markers)
    }

    /// 业务作用：对已验签的固定分页结果复核起点、终点及当前页长度，最后一页仍须另取租约。
    ///
    /// 参数说明:
    /// - `request`：本机本次发出的游标。
    /// - `answer`：发行者签名保护的水位与记录。
    ///
    /// 返回：前缀一致时允许处理整页。缩短、跳页、换源和夹带许可均拒绝。
    pub(super) fn check(
        &self,
        request: &RevocationSyncRequest,
        answer: &RevocationSyncResponse,
    ) -> Result<()> {
        let end = answer.snapshot_end;
        let position = self.position();
        ensure!(
            request.node_id == self.node
                && answer.cluster_id == self.cluster
                && request.source_id == self.source_id
                && request.position == position
                && request.digest == self.digest()
                && !answer.source_id.is_empty()
                && (self.source_id.is_empty() || self.source_id == answer.source_id)
                && position <= end
                && end <= answer.watermark
                && answer.watermark <= stream::LIMIT
                && end
                    == if request.snapshot_end == 0 {
                        answer.watermark
                    } else {
                        request.snapshot_end
                    }
                && answer.entries.len() as i64 == (end - position).min(48),
            "plugin revocation snapshot differs"
        );
        hex(&answer.digest)?;
        if answer.entries.is_empty() {
            ensure!(
                position == answer.watermark
                    && answer.digest == self.digest()
                    && request.offline_seconds == answer.offline_seconds,
                "plugin lease without matching prefix"
            );
        } else {
            // 即使当前页恰好追平，也必须先落盘并由下一次请求确认后才可续租。
            ensure!(
                answer.offline_seconds == 0,
                "plugin lease before durable acknowledgement"
            );
        }
        Ok(())
    }
}
