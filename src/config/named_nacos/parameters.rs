//! 从具名清单读取已批准的原文与发布证明，再交给只读参数投影。

use super::UnsettledRead;
use crate::config::model::NacosConfigSourceCfg;
use crate::extensions::platform::model::{DocumentParameterSource, ParameterDocument};
use anyhow::{ensure, Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use ed25519_dalek::{Signature, VerifyingKey};
use nasa::config::nacos::{ConfigBundle, ConfigRef};
use naway_plugin::{identifier, public_key, Projection};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};

const MAX_SIGNATURE_CONTENT: usize = 4096;
const SIGNING_CONTEXT: &[u8] = b"naway/nacos-parameter-document\0";

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ApprovedDocument {
    id: String,
    workspace: String,
    data_id: String,
    sha256: String,
    exports: Projection,
    #[serde(
        default,
        deserialize_with = "crate::extensions::platform::model::present",
        skip_serializing_if = "Option::is_none"
    )]
    publisher_proof: Option<PublisherApproval>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct PublisherApproval {
    data_id: String,
    public_key: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DetachedProof {
    signature: String,
}

struct PublisherProof {
    data_id: String,
    key: VerifyingKey,
    message: Vec<u8>,
}

pub(super) struct Documents {
    items: Vec<ApprovedDocument>,
    read_only: BTreeSet<String>,
    proofs: BTreeMap<String, PublisherProof>,
    pub(super) identity: Option<[u8; 32]>,
}

impl Documents {
    /// 业务作用: 从本地引导清单冻结业务参数的 Data ID 和已批准原文范围。
    ///
    /// 参数说明:
    /// - `input`：部署方提供的业务文档读取声明。
    /// - `refs`：同一权威已经校验的读取清单。
    /// - `guard`：保留给网关入口保护的模块名。
    /// - `sentinel`：保留给 Sentinel 的规则模块名。
    /// - `authority`：引导文件固定的 Nacos 物理地址、命名空间和提交分组。
    /// - `application`：引导文件固定的应用身份。
    /// - `revision`：本连接完整批次的提交标记。
    ///
    /// 返回: 参数及发布证明各自经过读取授权后返回只读计划；缺少任一要求时拒绝候选。
    pub(super) fn compile(
        input: Option<Value>,
        refs: &[ConfigRef],
        guard: &str,
        sentinel: &str,
        authority: &NacosConfigSourceCfg,
        application: &str,
        revision: Option<&str>,
    ) -> Result<Self> {
        let items: Vec<ApprovedDocument> = input
            .map(serde_json::from_value)
            .transpose()
            .map_err(|_| anyhow::anyhow!("invalid Nacos parameter document declaration"))?
            .unwrap_or_default();
        ensure!(
            items.len() <= refs.len(),
            "too many Nacos parameter documents"
        );
        let mut ids = BTreeSet::new();
        let mut documents = BTreeSet::new();
        let mut proofs = BTreeMap::new();
        for item in &items {
            identifier(&item.id)?;
            item.exports.validate()?;
            let source = refs
                .iter()
                .find(|entry| entry.data_id == item.data_id && !entry.optional)
                .context("Nacos parameter document must be a required data ID")?;
            ensure!(
                ids.insert((&item.workspace, &item.id))
                    && documents.insert(&item.data_id)
                    && item.data_id != guard
                    && item.data_id != sentinel,
                "Nacos parameter document must be a distinct required data ID"
            );
            ensure!(
                item.sha256.len() == 64
                    && item
                        .sha256
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
                "invalid Nacos parameter document digest"
            );
            if let Some(approved) = &item.publisher_proof {
                let proof = refs
                    .iter()
                    .find(|entry| entry.data_id == approved.data_id && !entry.optional)
                    .context("Nacos parameter publisher proof must be a required data ID")?;
                // 签名原文与参数正文分别登记为只读材料，不能借证明文件进入网关模块合并。
                ensure!(
                    documents.insert(&approved.data_id)
                        && approved.data_id != guard
                        && approved.data_id != sentinel,
                    "Nacos parameter publisher proof must use a distinct data ID"
                );
                let marker = revision
                    .context("Nacos parameter publisher proof requires revision_data_id")?;
                let message = signing_message(&[
                    &authority.server_addr,
                    &authority.namespace,
                    application,
                    &authority.group,
                    marker,
                    &item.workspace,
                    &item.id,
                    source
                        .group
                        .as_deref()
                        .context("missing Nacos parameter group")?,
                    &item.data_id,
                    proof
                        .group
                        .as_deref()
                        .context("missing Nacos publisher proof group")?,
                    &approved.data_id,
                    &item.sha256,
                ])?;
                proofs.insert(
                    item.data_id.clone(),
                    PublisherProof {
                        data_id: approved.data_id.clone(),
                        key: public_key(&approved.public_key)
                            .context("invalid Nacos parameter publisher public key")?,
                        message,
                    },
                );
            }
        }
        let identity = if items.is_empty() {
            None
        } else {
            Some(Sha256::digest(serde_json::to_vec(&items)?).into())
        };
        Ok(Self {
            read_only: documents.into_iter().cloned().collect(),
            items,
            proofs,
            identity,
        })
    }

    /// 业务作用: 区分以只读业务数据物化的文档和可进入网关配置合并的模块。
    ///
    /// 参数说明:
    /// - `data_id`：具名清单中的确切 Data ID。
    ///
    /// 返回: Data ID 已批准为业务数据时为真。
    pub(super) fn includes(&self, data_id: &str) -> bool {
        self.read_only.contains(data_id)
    }

    /// 业务作用: 复验业务文档的原文仍匹配本地授权，远端通知只触发读取。
    ///
    /// 参数说明:
    /// - `bundle`：已完成完整稳定读取的同代原文。
    ///
    /// 返回: 原文全部匹配时通过；读回缺失或未获批准时保持活动配置。
    pub(super) fn verify(&self, bundle: &ConfigBundle) -> Result<()> {
        for item in &self.items {
            let Some(document) = bundle
                .documents
                .iter()
                .find(|doc| doc.source.data_id == item.data_id)
            else {
                return Err(UnsettledRead("approved plugin parameter document is absent").into());
            };
            if format!("{:x}", Sha256::digest(document.content.as_bytes())) != item.sha256 {
                return Err(UnsettledRead(
                    "Nacos plugin parameter document is not the approved content",
                )
                .into());
            }
            if let Some(proof) = self.proofs.get(&item.data_id) {
                proof.verify(bundle)?;
            }
        }
        Ok(())
    }

    /// 业务作用: 交给参数编译器的只有文档引用及审批范围，原文从独立文件按数据读取。
    ///
    /// 参数说明:
    /// - `directory`：本次完整物化的私有原文目录。
    ///
    /// 返回: 当前计划所有业务参数的只读文档入口，无参数声明时为空。
    pub(super) fn sources(&self, directory: &Path) -> Result<Vec<DocumentParameterSource>> {
        self.items
            .iter()
            .map(|item| {
                let file = directory.join(&item.data_id);
                Ok(DocumentParameterSource {
                    id: item.id.clone(),
                    workspace: item.workspace.clone(),
                    exports: item.exports.clone(),
                    document: ParameterDocument {
                        file: file
                            .to_str()
                            .context("Nacos parameter document path is not UTF-8")?
                            .to_owned(),
                        sha256: item.sha256.clone(),
                    },
                })
            })
            .collect()
    }
}

impl PublisherProof {
    /// 业务作用：验证本地批准的发布方确实为当前应用、来源和原文摘要签名，拒绝跨文档或跨域复用。
    /// 参数说明：
    /// - `bundle`：已完成稳定回读、将进入同一候选的完整原文。
    ///
    /// 返回：唯一证明文件通过签名校验时成功。缺失、越界或签名不一致均阻断物化。
    fn verify(&self, bundle: &ConfigBundle) -> Result<()> {
        let document = bundle
            .documents
            .iter()
            .find(|doc| doc.source.data_id == self.data_id)
            .ok_or(UnsettledRead("Nacos parameter publisher proof is absent"))?;
        if document.content.len() > MAX_SIGNATURE_CONTENT {
            return Err(UnsettledRead(
                "Nacos parameter publisher proof exceeds its byte allowance",
            )
            .into());
        }
        let error = || UnsettledRead("Nacos parameter publisher proof is invalid");
        let proof: DetachedProof = serde_json::from_str(&document.content).map_err(|_| error())?;
        let raw = STANDARD.decode(proof.signature).map_err(|_| error())?;
        let signature = Signature::from_slice(&raw).map_err(|_| error())?;
        self.key
            .verify_strict(&self.message, &signature)
            .map_err(|_| error())?;
        Ok(())
    }
}

/// 业务作用：对固定用途和全部身份字段做无歧义编码，防止其它签名对象被业务参数入口接纳。
/// 参数说明：
/// - `fields`：按公开协议顺序提供的来源、应用、文档身份与已批准摘要。
///
/// 返回：由固定前缀及带长度字段组成的签名消息，超出字段编码容量时拒绝候选。
fn signing_message(fields: &[&str]) -> Result<Vec<u8>> {
    let mut message = SIGNING_CONTEXT.to_vec();
    for field in fields {
        let bytes = field.as_bytes();
        message.extend_from_slice(&u32::try_from(bytes.len())?.to_be_bytes());
        message.extend_from_slice(bytes);
    }
    Ok(message)
}
