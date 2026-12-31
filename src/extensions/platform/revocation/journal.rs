//! 一次撤权的目标、顺序和审计意图合写为一条带签名的不可变记录，普通配置不能覆盖。

use super::{Files, Grant, Target};
use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

const LIMIT: u64 = 4096;
const ENTRY_BYTES: usize = 8192;

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Command {
    pub(crate) id: String,
    pub(crate) principal: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) binding: Option<crate::control::ownership::Binding>,
    pub(crate) boot_id: String,
    pub(crate) generation: u64,
    pub(crate) at_ms: u64,
    pub(crate) target: Target,
    pub(crate) reason_digest: String,
    pub(crate) external_required: bool,
    pub(crate) destination: String,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Receipt {
    pub(crate) sequence: u64,
    previous: String,
    pub(crate) command: Command,
    signature: String,
}

#[derive(Default)]
pub(super) struct Journal {
    records: BTreeMap<String, Receipt>,
    denied: BTreeSet<(Option<crate::control::ownership::Owner>, Target)>,
    reported: BTreeSet<u64>,
    head: String,
    #[cfg(feature = "admin-grpc")]
    pub(super) observation: [u8; 32],
    confirmed: u64,
}

impl Receipt {
    /// 业务作用：对顺序、上条承诺、完整操作与审计意图作域分离编码，外送回执不能被当成新命令。
    ///
    /// 参数说明:
    /// - `purpose`：本地阻断记录或外送确认的固定用途。
    ///
    /// 返回：签名和验证共用的规范文字，不包含审计密钥。
    fn message(&self, purpose: &str) -> Result<String> {
        Ok(serde_json::to_string(&(
            "naway-plugin-authority",
            purpose,
            self.sequence,
            &self.previous,
            &self.command,
        ))?)
    }

    /// 业务作用：只用本机审计签名材料核验原始操作，阻止未知内容进入撤权顺序。
    ///
    /// 参数说明:
    /// - `bytes`：本机受限目录中的原始记录。
    /// - `key`：节点审计签名密钥。
    ///
    /// 返回：完整且签名正确的收据；未知字段、非规范内容和非法身份均拒绝恢复。
    fn decode(bytes: &[u8], key: &str) -> Result<Self> {
        let record: Self = serde_json::from_slice(bytes)?;
        record.command.target.validate()?;
        super::super::distribution::hex(&record.command.id)?;
        super::super::distribution::hex(&record.command.reason_digest)?;
        ensure!(
            serde_json::to_vec(&record)? == bytes
                && nasa::crypto::hmac_sha256_verify(
                    &record.message("blocked")?,
                    key,
                    &record.signature
                ),
            "invalid plugin authority record"
        );
        Ok(record)
    }

    /// 业务作用：生成外送成功凭据，固定到原操作和原授权域，不能让一次确认覆盖其它动作。
    ///
    /// 参数说明:
    /// - `key`：与本地不可变记录一致的审计密钥。
    ///
    /// 返回：独立用途的签名文本，编码失败时保留待确认状态。
    pub(super) fn confirmation(&self, key: &str) -> Result<String> {
        Ok(nasa::crypto::hmac_sha256(&self.message("delivered")?, key))
    }

    /// 业务作用：定位本操作独占的追加记录，客户端输入不能影响文件路径。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：单调顺序号对应的记录文件名。
    pub(super) fn name(&self) -> String {
        format!("op-{}.json", self.sequence)
    }

    /// 业务作用：将外送确认与原撤权操作按相同顺序号关联。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：仅该操作使用的外送确认名。
    pub(super) fn ack_name(&self) -> String {
        format!("sent-{}", self.sequence)
    }
}

impl Journal {
    /// 业务作用：逐条核对不可变本地记录与已确认索引；追加后尚未更新索引的最后一条仍先阻断。
    ///
    /// 参数说明:
    /// - `root`：用于复核独立确认水位的节点目录。
    /// - `files`：本进程已独占的节点撤权目录。
    /// - `key`：部署方提供的管理审计签名材料。
    ///
    /// 返回：完整连续的阻断集合和待外送操作；缺口、回退或无法确认顺序时不启动业务。
    pub(super) fn read(root: &std::path::Path, files: &Files, key: &str) -> Result<Self> {
        let head = Files::checkpoint(root)?
            .map(|bytes| Receipt::decode(&bytes, key))
            .transpose()?;
        let mut journal = Self::default();
        for sequence in 1..=LIMIT {
            let Some(bytes) = files.read(&format!("op-{sequence}.json"), ENTRY_BYTES)? else {
                break;
            };
            let record = Receipt::decode(&bytes, key)?;
            ensure!(
                record.sequence == sequence
                    && record.previous == journal.head
                    && !journal.records.contains_key(&record.command.id),
                "plugin authority sequence mismatch"
            );
            if let Some(index) = &head {
                if index.sequence == sequence {
                    ensure!(
                        index.signature == record.signature,
                        "plugin authority index mismatch"
                    );
                }
            }
            if let Some(ack) = files.read(&record.ack_name(), 256)? {
                ensure!(
                    nasa::crypto::hmac_sha256_verify(
                        &record.message("delivered")?,
                        key,
                        std::str::from_utf8(&ack)?
                    ),
                    "plugin audit confirmation mismatch"
                );
                journal.reported.insert(sequence);
            }
            journal.append(record);
        }
        let high = head.map_or(0, |record| record.sequence);
        let total = journal.watermark();
        // 追加与确认之间最多相差一个操作。已有水位缺少对应记录时不能按更低顺序启动。
        ensure!(
            high <= total && total - high <= 1,
            "plugin authority history incomplete"
        );
        if high < total {
            // 断电时只要追加已经可见就先保留阻断，并恢复同一条确认，不能用下一次操作跳过缺口。
            let record = journal
                .records
                .values()
                .find(|record| record.sequence == total)
                .context("missing revocation record")?;
            files.confirm_record(root, &serde_json::to_vec(record)?)?;
        }
        journal.confirmed = total;
        Ok(journal)
    }

    /// 业务作用：以域内完整顺序记录阻断，多个请求对同一目标的撤权不会互相解除。
    ///
    /// 参数说明:
    /// - `record`：已校验的原始操作及其顺序凭据。
    ///
    /// 返回：更新最近签名、阻断集合和可查询的原操作。
    pub(super) fn append(&mut self, record: Receipt) {
        #[cfg(feature = "admin-grpc")]
        {
            use sha2::{Digest, Sha256};
            // 各节点使用自己的凭据持久化。对外仅比较按序生效的作用域和拒绝对象，不暴露本机签名。
            let target = (
                self.observation,
                record.command.binding.as_ref().map(|scope| &scope.owner),
                &record.command.target,
            );
            self.observation =
                Sha256::digest(serde_json::to_vec(&target).expect("revocation identity")).into();
        }
        self.denied.insert((
            record
                .command
                .binding
                .as_ref()
                .map(|scope| scope.owner.clone()),
            record.command.target.clone(),
        ));
        self.head.clone_from(&record.signature);
        self.records.insert(record.command.id.clone(), record);
    }

    /// 业务作用：在独占提交权内分配下一个顺序并签入完整操作及审计意图。
    ///
    /// 参数说明:
    /// - `command`：已重新核对身份的本机应急请求。
    /// - `key`：节点管理审计密钥。
    ///
    /// 返回：不可变记录和待持久化字节；容量不足或上次提交未确认时拒绝创建新顺序。
    pub(super) fn prepare(&self, command: Command, key: &str) -> Result<(Receipt, Vec<u8>)> {
        let high = self.watermark();
        ensure!(
            high < LIMIT && self.confirmed == high,
            "plugin authority requires attention"
        );
        let mut record = Receipt {
            sequence: high + 1,
            previous: self.head.clone(),
            command,
            signature: String::new(),
        };
        record.signature = nasa::crypto::hmac_sha256(&record.message("blocked")?, key);
        let bytes = serde_json::to_vec(&record)?;
        ensure!(bytes.len() <= ENTRY_BYTES, "plugin authority record limit");
        Ok((record, bytes))
    }

    /// 业务作用：按整份许可检查所有相关撤权域，单个域匹配即阻止使用。
    ///
    /// 参数说明:
    /// - `grant`：候选许可。
    /// - `namespace`：原制品的发布者。
    /// - `owner`：候选授权所属的完整项目身份。
    ///
    /// 返回：任一域已撤销时为真。
    pub(super) fn denies(
        &self,
        grant: &Grant,
        namespace: &str,
        owner: Option<&crate::control::ownership::Owner>,
    ) -> bool {
        self.denied.iter().any(|(scope, target)| {
            (scope.is_none() || scope.as_ref() == owner) && target.covers(grant, namespace)
        })
    }

    /// 业务作用：读取本机累计阻断顺序，不使用配置代或时间戳作为替代。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：本节点已知的最高连续顺序，空目录为零。
    pub(super) fn watermark(&self) -> u64 {
        self.records.len() as u64
    }

    /// 业务作用：按服务端绑定主体的操作号查找最初的撤权收据。
    ///
    /// 参数说明:
    /// - `id`：不可变操作号。
    ///
    /// 返回：存在时借用原始记录，不为未知操作分配新序号。
    pub(super) fn get(&self, id: &str) -> Option<&Receipt> {
        self.records.get(id)
    }

    /// 业务作用：记录目录同步完成的连续水位，不能把仅内存生效的状态报告为持久。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：已追加操作均取得本机持久确认。
    pub(super) fn confirm(&mut self) {
        self.confirmed = self.watermark();
    }

    /// 业务作用：分别查询本地持久化和审计外送状态，不以其中一项推断另一项。
    ///
    /// 参数说明:
    /// - `sequence`：目标操作在本域的顺序号。
    ///
    /// 返回：本地目录已确认及管理审计已确认两个独立事实。
    pub(super) fn status(&self, sequence: u64) -> (bool, bool) {
        (
            sequence <= self.confirmed,
            self.reported.contains(&sequence),
        )
    }

    /// 业务作用：枚举最近的操作号，供回执丢失或重启后的管理台按原始收据继续核对。
    ///
    /// 参数说明:
    /// - `owner`：限定已登记的项目操作，平台不限定。
    ///
    /// 返回：按本域水位倒序的有限目标摘要，不包含原因、签名和操作者凭据。
    pub(super) fn recent(
        &self,
        owner: Option<&crate::control::ownership::Owner>,
    ) -> Vec<serde_json::Value> {
        let mut records = self
            .records
            .values()
            .filter(|value| {
                owner.is_none_or(|owner| {
                    value
                        .command
                        .binding
                        .as_ref()
                        .is_some_and(|binding| &binding.owner == owner)
                })
            })
            .collect::<Vec<_>>();
        records.sort_unstable_by_key(|record| std::cmp::Reverse(record.sequence));
        records.into_iter().take(32).map(|record| serde_json::json!({
            "operation_id":record.command.id, "sequence":owner.is_none().then_some(record.sequence),"target":record.command.target
        })).collect()
    }

    /// 业务作用：选择最早一项尚未完成管理审计的已提交操作，供重启和回执缺失时继续投递。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：按顺序取得首个未确认操作，没有待办时为空。
    pub(super) fn pending(&self) -> Option<Receipt> {
        self.records
            .values()
            .filter(|record| self.status(record.sequence) == (true, false))
            .min_by_key(|record| record.sequence)
            .cloned()
    }

    /// 业务作用：把已同步的外送确认关联回原操作，不改变撤权水位。
    ///
    /// 参数说明:
    /// - `id`：已写入外送确认的原操作标识。
    ///
    /// 返回：原始操作存在才记为已确认，无法定位时保留失败。
    pub(super) fn delivered(&mut self, id: &str) -> Result<()> {
        let sequence = self.get(id).context("unknown plugin revocation")?.sequence;
        self.reported.insert(sequence);
        Ok(())
    }
}
