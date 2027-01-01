//! 业务参数文档随具名清单读取，依据部署方批准的摘要作为只读数据投影。

use super::UnsettledRead;
use crate::extensions::platform::model::{DocumentParameterSource, ParameterDocument};
use anyhow::{ensure, Context, Result};
use nasa::config::nacos::{ConfigBundle, ConfigRef};
use naway_plugin::{identifier, Projection};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{collections::BTreeSet, path::Path};

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ApprovedDocument {
    id: String,
    workspace: String,
    data_id: String,
    sha256: String,
    exports: Projection,
}

pub(super) struct Documents {
    items: Vec<ApprovedDocument>,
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
    ///
    /// 返回: 每份参数文档都在必需清单中且摘要和导出批准均有效时返回读取计划。
    pub(super) fn compile(
        input: Option<Value>,
        refs: &[ConfigRef],
        guard: &str,
        sentinel: &str,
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
        for item in &items {
            identifier(&item.id)?;
            item.exports.validate()?;
            ensure!(
                ids.insert((&item.workspace, &item.id))
                    && documents.insert(&item.data_id)
                    && item.data_id != guard
                    && item.data_id != sentinel
                    && refs
                        .iter()
                        .any(|entry| entry.data_id == item.data_id && !entry.optional),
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
        }
        let identity = if items.is_empty() {
            None
        } else {
            Some(Sha256::digest(serde_json::to_vec(&items)?).into())
        };
        Ok(Self {
            items,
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
        self.items.iter().any(|item| item.data_id == data_id)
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
