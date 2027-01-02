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
const REVISION_CONTEXT: &[u8] = b"naway/nacos-parameter-revision\0";

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ApprovedDocument {
    id: String,
    workspace: String,
    data_id: String,
    #[serde(
        default,
        deserialize_with = "crate::extensions::platform::model::present",
        skip_serializing_if = "Option::is_none"
    )]
    sha256: Option<String>,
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
    #[serde(
        default,
        deserialize_with = "crate::extensions::platform::model::present"
    )]
    revision: Option<u64>,
    #[serde(
        default,
        deserialize_with = "crate::extensions::platform::model::present"
    )]
    sha256: Option<String>,
}

struct PublisherProof {
    data_id: String,
    key: VerifyingKey,
    message: Vec<u8>,
    automatic: bool,
}

/// 远端签名已绑定业务文档、完整原文与单调修订，持久化时不保存文档原值。
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Sequence {
    pub(super) scope: String,
    pub(super) revision: u64,
    pub(super) sha256: String,
}

#[derive(Default)]
pub(super) struct Verified {
    digests: BTreeMap<String, String>,
    pub(super) revisions: BTreeMap<String, Sequence>,
    pub(super) pinned: Vec<String>,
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
            if let Some(digest) = item.sha256.as_deref() {
                ensure!(
                    valid_sha256(digest),
                    "invalid Nacos parameter document digest"
                );
            } else {
                // 无固定摘要的业务文档必须交给显式发布方，且后续取得持久修订下限。
                ensure!(
                    item.publisher_proof.is_some(),
                    "automatic Nacos parameter requires publisher_proof"
                );
            }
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
                let automatic = item.sha256.is_none();
                let context = if automatic {
                    REVISION_CONTEXT
                } else {
                    SIGNING_CONTEXT
                };
                let mut message = context.to_vec();
                append_fields(
                    &mut message,
                    &[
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
                    ],
                )?;
                if let Some(digest) = item.sha256.as_deref() {
                    append_fields(&mut message, &[digest])?;
                }
                proofs.insert(
                    item.data_id.clone(),
                    PublisherProof {
                        data_id: approved.data_id.clone(),
                        key: public_key(&approved.public_key)
                            .context("invalid Nacos parameter publisher public key")?,
                        message,
                        automatic,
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

    /// 业务作用：区分需要持久下限的自动签名修订和本地固定摘要审批。
    /// 参数说明: 无。
    /// 返回：存在未固定摘要的只读业务文档时为真。
    pub(super) fn has_automatic(&self) -> bool {
        self.items.iter().any(|item| item.sha256.is_none())
    }

    /// 业务作用: 复验业务文档的原文仍匹配本地授权，远端通知只触发读取。
    ///
    /// 参数说明:
    /// - `bundle`：已完成完整稳定读取的同代原文。
    ///
    /// 返回: 原文与授权均匹配时提供实际摘要和签名修订；读回缺失或未获批准时保持活动配置。
    pub(super) fn verify(&self, bundle: &ConfigBundle) -> Result<Verified> {
        let mut verified = Verified::default();
        for item in &self.items {
            let Some(document) = bundle
                .documents
                .iter()
                .find(|doc| doc.source.data_id == item.data_id)
            else {
                return Err(UnsettledRead("approved plugin parameter document is absent").into());
            };
            let digest = format!("{:x}", Sha256::digest(document.content.as_bytes()));
            if let Some(expected) = &item.sha256 {
                if *expected != digest {
                    return Err(UnsettledRead(
                        "Nacos plugin parameter document is not the approved content",
                    )
                    .into());
                }
                verified.pinned.push(item.data_id.clone());
            }
            if let Some(proof) = self.proofs.get(&item.data_id) {
                if let Some(sequence) = proof.verify(bundle, &digest)? {
                    verified.revisions.insert(item.data_id.clone(), sequence);
                }
            }
            verified.digests.insert(item.data_id.clone(), digest);
        }
        Ok(verified)
    }

    /// 业务作用: 交给参数编译器的只有文档引用及审批范围，原文从独立文件按数据读取。
    ///
    /// 参数说明:
    /// - `directory`：本次完整物化的私有原文目录。
    /// - `verified`：本轮同批次已获批准的实际原文摘要。
    ///
    /// 返回: 当前计划所有业务参数的只读文档入口，无参数声明时为空。
    pub(super) fn sources(
        &self,
        directory: &Path,
        verified: &Verified,
    ) -> Result<Vec<DocumentParameterSource>> {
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
                        sha256: verified.digests[&item.data_id].clone(),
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
    /// - `digest`：同一批实际参数正文的 SHA-256。
    ///
    /// 返回：签名有效时提供自动模式的修订事实。缺失、越界或签名不一致均阻断物化。
    fn verify(&self, bundle: &ConfigBundle, digest: &str) -> Result<Option<Sequence>> {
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
        if !self.automatic {
            ensure!(proof.revision.is_none() && proof.sha256.is_none(), error());
            self.key
                .verify_strict(&self.message, &signature)
                .map_err(|_| error())?;
            return Ok(None);
        }
        // 签名修订只认可与回读正文一致的摘要，自动发布与固定摘要各自使用不同的签名用途。
        ensure!(proof.sha256.as_deref() == Some(digest), error());
        let revision = proof
            .revision
            .filter(|value| *value > 0)
            .ok_or_else(error)?;
        let mut message = self.message.clone();
        append_fields(&mut message, &[digest, &revision.to_string()])?;
        self.key
            .verify_strict(&message, &signature)
            .map_err(|_| error())?;
        Ok(Some(Sequence {
            scope: format!("{:x}", Sha256::digest(&self.message)),
            revision,
            sha256: digest.to_owned(),
        }))
    }
}

/// 业务作用：对固定用途和全部身份字段做无歧义编码，防止其它签名对象被业务参数入口接纳。
/// 参数说明：
/// - `message`：已经写入固定用途前缀的签名消息。
/// - `fields`：按公开协议顺序提供的来源、应用、文档身份与已批准摘要。
///
/// 返回：完整追加带长度的字段，超出编码容量时拒绝候选。
fn append_fields(message: &mut Vec<u8>, fields: &[&str]) -> Result<()> {
    for field in fields {
        let bytes = field.as_bytes();
        message.extend_from_slice(&u32::try_from(bytes.len())?.to_be_bytes());
        message.extend_from_slice(bytes);
    }
    Ok(())
}

/// 业务作用：统一校验本机批准与持久状态使用的 SHA-256 原文标识。
/// 参数说明：
/// - `digest`：配置、签名或永久记录携带的摘要字段。
///
/// 返回：仅 64 个小写十六进制字符为真。
pub(super) fn valid_sha256(digest: &str) -> bool {
    digest.len() == 64
        && digest
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}
