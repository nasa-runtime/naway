//! 由签名和远端完整提交证明共同确认的业务文档修订下限。

use super::parameters::{valid_sha256, Sequence};
use crate::control::journal::filesystem::Root;
use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, fs::File, path::Path};

pub(super) const MAX_ENTRIES: usize = 256;
const MAX_STATE: usize = 128 * 1024;
const HEAD: &str = "parameters.head";
const PENDING: &str = "parameters.pending";

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Record {
    authority: String,
    documents: BTreeMap<String, Sequence>,
}

pub(super) struct Store {
    root: Root,
    _owner: File,
    authority: String,
    state: parking_lot::Mutex<Record>,
}

impl Store {
    /// 业务作用：以固定目录和排他锁加载签名发布下限，普通启动不能隐式重置遗失的状态。
    /// 参数说明：
    /// - `path`：部署者预先建立的私有目录。
    /// - `authority`：本地批准的应用、物理配置来源和提交标记身份。
    /// - `initial`：仅显式初始化提供，包含已完成验签和远端提交校验的完整业务修订。
    ///
    /// 返回：锁和永久记录均确认后可读写。空目录、冲突、损坏或权威不匹配时保留阻断。
    pub(super) fn open(
        path: &Path,
        authority: String,
        initial: Option<BTreeMap<String, Sequence>>,
    ) -> Result<Self> {
        let root = Root::open(path).context("open Nacos parameter revision state")?;
        let owner = root
            .try_lock()?
            .context("Nacos parameter revision state is already in use")?;
        let head = root.read_raw(HEAD, MAX_STATE)?;
        let state = match initial {
            Some(documents) => {
                // 初始化只占用全新记录，已有修订不能借初始化命令从较低的远端事实重建。
                ensure!(
                    head.is_none(),
                    "Nacos parameter revision state already initialized"
                );
                let state = Record {
                    authority: authority.clone(),
                    documents,
                };
                let encoded = encode(&state)?;
                if let Some(pending) = root.read_raw(PENDING, MAX_STATE)? {
                    ensure!(
                        pending == encoded,
                        "Nacos parameter initialization evidence differs"
                    );
                    root.sync_record(PENDING, MAX_STATE)?;
                } else {
                    root.create(PENDING, &encoded)?;
                }
                root.publish_record(PENDING, HEAD)?;
                state
            }
            None => {
                let raw =
                    head.context("Nacos parameter revision state must be explicitly initialized")?;
                let state: Record = serde_json::from_slice(&raw)
                    .context("invalid Nacos parameter revision state")?;
                ensure!(
                    state.authority == authority,
                    "Nacos parameter revision authority differs"
                );
                encode(&state)?;
                // 权威只来自原子提交入口。已验证其持久性后，才可回收未提交的静态暂存槽。
                root.sync_record(HEAD, MAX_STATE)?;
                if root.read_raw(PENDING, MAX_STATE)?.is_some() {
                    root.remove(PENDING)?;
                }
                state
            }
        };
        Ok(Self {
            root,
            _owner: owner,
            authority,
            state: parking_lot::Mutex::new(state),
        })
    }

    /// 业务作用：在物化候选前确认远端已签名提交的进度，过期通知和恢复旧原文不能降低水位。
    /// 参数说明：
    /// - `sequences`：本次整批回读已核验的自动业务文档修订。
    /// - `pinned`：本批以固定摘要审批的文档，用于阻止现役自动来源降级。
    ///
    /// 返回：已确认同版或原子推进且同步完成时成功。相同修订冲突、回退和结果不明均阻断物化。
    pub(super) fn confirm(
        &self,
        sequences: &BTreeMap<String, Sequence>,
        pinned: &[String],
    ) -> Result<()> {
        let mut state = self.state.lock();
        // 上一次目录同步可能失败而更高下限已经存在，必须按永久入口复验后再接受本批内容。
        let bytes = self
            .root
            .read_raw(HEAD, MAX_STATE)?
            .context("Nacos parameter revision state is missing")?;
        let current: Record =
            serde_json::from_slice(&bytes).context("invalid Nacos parameter revision state")?;
        encode(&current)?;
        ensure!(
            current.authority == self.authority
                && state.documents.iter().all(|(id, known)| {
                    current
                        .documents
                        .get(id)
                        .is_some_and(|stored| compatible(known, stored))
                }),
            "Nacos parameter revision state moved backwards"
        );
        ensure!(
            pinned.iter().all(|id| !current.documents.contains_key(id)),
            "Nacos automatic parameter cannot downgrade to a pinned approval"
        );
        let mut next = current.clone();
        for (id, candidate) in sequences {
            // 只有同一业务作用域的递增修订或完全相同的幂等回读能够延续原授权。
            ensure!(
                current
                    .documents
                    .get(id)
                    .is_none_or(|stored| compatible(stored, candidate)),
                "Nacos signed parameter revision is stale or conflicting"
            );
            next.documents.insert(id.clone(), candidate.clone());
        }
        if next.documents != current.documents {
            let encoded = encode(&next)?;
            if self.root.read_raw(PENDING, MAX_STATE)?.is_some() {
                self.root.sync_record(HEAD, MAX_STATE)?;
                self.root.remove(PENDING)?;
            }
            self.root.create(PENDING, &encoded)?;
            self.root.publish_record(PENDING, HEAD)?;
        } else if current.documents != state.documents {
            self.root.sync_record(HEAD, MAX_STATE)?;
        }
        *state = next;
        Ok(())
    }
}

/// 业务作用：独立核对一个文档的连续修订，明确区分同版重读、冲突正文和退出后的旧回复。
/// 参数说明：
/// - `earlier`：已经确认的同一文档下限。
/// - `later`：正在验证的新证明。
///
/// 返回：同一作用域中允许幂等读回或递增修订时为真。
fn compatible(earlier: &Sequence, later: &Sequence) -> bool {
    earlier.scope == later.scope && (earlier.revision < later.revision || earlier == later)
}

/// 业务作用：限制永久下限的存储规模，即使文档退出也保留其曾经取得的修订。
/// 参数说明：
/// - `record`：候选完整修订账本。
///
/// 返回：所有下限结构及容量有效时返回可持久化字节，拒绝损坏或超出容量的记录。
fn encode(record: &Record) -> Result<Vec<u8>> {
    ensure!(
        valid_sha256(&record.authority)
            && record.documents.len() <= MAX_ENTRIES
            && record.documents.iter().all(|(id, item)| {
                super::valid_file_name(id)
                    && item.revision > 0
                    && valid_sha256(&item.scope)
                    && valid_sha256(&item.sha256)
            }),
        "invalid Nacos parameter revision record"
    );
    let bytes = serde_json::to_vec(record)?;
    ensure!(
        bytes.len() <= MAX_STATE,
        "Nacos parameter revision state exceeds capacity"
    );
    Ok(bytes)
}
