//! 单节点本地配置的目录发布决定。一个有界文件同时承载提交指针和完整决定。
//! 不使用可清理的配置历史作为权威，也不接管其它配置源或节点文件日志。

use super::filesystem::Root;
use crate::{
    config::{config_fingerprint, GatewaySnapshot},
    extensions::platform::{CatalogDecision, Confirmation},
};
use anyhow::{ensure, Context, Result};
use naway_plugin::digest;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, fs::File, path::Path};
use tokio::sync::OwnedRwLockWriteGuard;

const HEAD: &str = "catalog.head";
const PENDING: &str = "catalog.pending";
const LIMIT: usize = 8 * 1024 * 1024;

#[derive(Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct State {
    main: String,
    documents: [u8; 32],
    dependencies: u64,
    plugins: [u8; 32],
    catalogs: BTreeMap<String, CatalogDecision>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Decision {
    format: u8,
    sequence: u64,
    parent: Option<String>,
    state: State,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    operation: String,
    decision: Decision,
}

pub(crate) struct Store {
    root: Root,
    _owner: File,
    current: Mutex<Record>,
}

impl State {
    fn require_local(snapshot: &GatewaySnapshot) -> Result<()> {
        ensure!(
            !snapshot.named_configuration
                && !snapshot.config_source.nacos.enabled
                && !snapshot.control_plane.xds.enabled,
            "durable catalog requires local file authority"
        );
        #[cfg(feature = "config-providers")]
        ensure!(
            snapshot.providers.is_none(),
            "durable catalog cannot combine provider snapshots"
        );
        Ok(())
    }

    fn capture(snapshot: &GatewaySnapshot) -> Result<Self> {
        Self::require_local(snapshot)?;
        ensure!(snapshot.startup_open(), "catalog authority is not ready");
        let documents = *snapshot
            .document_identity
            .as_ref()
            .context("missing catalog documents")?
            .digest();
        Ok(Self {
            main: digest(
                std::fs::canonicalize(&*snapshot.source_config_path)?
                    .as_os_str()
                    .as_encoded_bytes(),
            ),
            documents,
            dependencies: snapshot
                .config_fingerprint
                .context("unknown catalog dependencies")?,
            plugins: snapshot.plugins.revision().digest(),
            catalogs: snapshot.plugins.catalog_decisions()?,
        })
    }

    fn check_successor(&self, next: &Self) -> Result<()> {
        ensure!(
            self.main == next.main && self.catalogs.keys().eq(next.catalogs.keys()),
            "durable catalog source or proxy set changed"
        );
        for (id, prior) in &self.catalogs {
            prior.check_successor(&next.catalogs[id])?;
        }
        Ok(())
    }
}

impl Decision {
    fn operation(&self) -> Result<String> {
        let text = serde_json::to_string(self)?;
        Ok(format!(
            "sha256:{}",
            nasa::crypto::sha256_cased(&text, false)
        ))
    }
}

impl Record {
    fn new(state: State, previous: Option<&Self>) -> Result<Self> {
        let sequence = previous
            .map_or(0, |r| r.decision.sequence)
            .checked_add(1)
            .context("catalog sequence exhausted")?;
        let decision = Decision {
            format: 1,
            sequence,
            parent: previous.map(|r| r.operation.clone()),
            state,
        };
        Ok(Self {
            operation: decision.operation()?,
            decision,
        })
    }

    fn read(root: &Root) -> Result<Self> {
        let bytes = root
            .read_raw(HEAD, LIMIT)?
            .context("missing committed catalog decision")?;
        let record: Self = serde_json::from_slice(&bytes).context("invalid catalog decision")?;
        let decision = &record.decision;
        ensure!(
            decision.format == 1
                && decision.sequence > 0
                && (decision.sequence == 1) == decision.parent.is_none()
                && decision.operation()? == record.operation
                && serde_json::to_vec(&record)? == bytes,
            "invalid catalog decision proof"
        );
        Ok(record)
    }

    fn stage(&self, root: &Root) -> Result<()> {
        let bytes = serde_json::to_vec(self)?;
        ensure!(
            bytes.len() <= LIMIT,
            "catalog decision exceeds storage budget"
        );
        root.create(PENDING, &bytes)?;
        ensure!(
            root.read_raw(PENDING, LIMIT)? == Some(bytes),
            "staged catalog decision changed"
        );
        Ok(())
    }

    fn confirmation(&self, recovered: bool) -> Confirmation {
        Confirmation {
            operation: self.operation.clone(),
            sequence: self.decision.sequence,
            recovered,
            confirmed_at_ms: nasa::date::now_ms().try_into().unwrap_or_default(),
        }
    }
}

impl Store {
    /// 仅离线新建允许空目录。正常启动必须有完整的已提交记录，候选槽永远不参与选择。
    pub(crate) fn open(path: &Path, snapshot: &GatewaySnapshot, init: bool) -> Result<Self> {
        let root = Root::open(path)?;
        let owner = root.try_lock()?.context("catalog state already in use")?;
        for entry in root.dir.read_dir(".")? {
            let name = entry?.file_name();
            ensure!(
                !init && (name == HEAD || name == PENDING),
                "unexpected or existing catalog state"
            );
        }
        let state = State::capture(snapshot)?;
        if init {
            let record = Record::new(state, None)?;
            record.stage(&root)?;
            ensure!(
                config_fingerprint(&snapshot.source_config_path)?
                    == record.decision.state.dependencies,
                "catalog inputs changed during initialization"
            );
            root.publish_record(PENDING, HEAD)?;
        }
        let current = Record::read(&root)?;
        root.sync_record(HEAD, LIMIT)?;
        let store = Self {
            root,
            _owner: owner,
            current: Mutex::new(current),
        };
        store.verify_startup(snapshot)?;
        store.discard_orphan()?;
        snapshot
            .plugins
            .confirm_catalogs(None, store.current.lock().confirmation(true))?;
        Ok(store)
    }

    fn discard_orphan(&self) -> Result<()> {
        if self.root.open_record(PENDING, LIMIT)?.is_some() {
            self.root.remove(PENDING)?;
        }
        Ok(())
    }

    fn verify(&self, current: &Record) -> Result<()> {
        ensure!(
            Record::read(&self.root)?.operation == current.operation,
            "catalog decision no longer matches the active generation"
        );
        Ok(())
    }

    pub(crate) fn verify_startup(&self, snapshot: &GatewaySnapshot) -> Result<()> {
        let current = self.current.lock();
        self.verify(&current)?;
        ensure!(
            current.decision.state == State::capture(snapshot)?
                && config_fingerprint(&snapshot.source_config_path)?
                    == current.decision.state.dependencies,
            "configuration does not match committed catalog decision"
        );
        Ok(())
    }

    pub(crate) fn validate(&self, snapshot: &GatewaySnapshot) -> Result<()> {
        State::require_local(snapshot)?;
        let current = self.current.lock();
        self.verify(&current)?;
        // 草稿读取的是隔离工作区，不具有部署文件指纹，也不得执行 discover。
        // 它只能核对已提交的静态范围，实际发布始终重新取得完整 State。
        let candidate = snapshot.plugins.catalog_decisions()?;
        let committed = &current.decision.state.catalogs;
        ensure!(
            candidate.keys().eq(committed.keys()),
            "durable catalog set changed"
        );
        for (id, prior) in committed {
            prior.check_plan(&candidate[id])?;
        }
        Ok(())
    }

    /// 调用者持有文件发布事务和所有待撤回成员的写许可。rename 失败可能已提交，
    /// 从发起替换起旧许可永久关闭，仅在可证明未提交时允许随写许可释放而恢复。
    pub(crate) fn publish(
        &self,
        old: &GatewaySnapshot,
        next: &GatewaySnapshot,
        withdrawing: &mut [OwnedRwLockWriteGuard<bool>],
    ) -> Result<()> {
        let mut current = self.current.lock();
        self.verify(&current)?;
        let candidate = State::capture(next)?;
        current.decision.state.check_successor(&candidate)?;
        if candidate != current.decision.state {
            let pending = Record::new(candidate, Some(&current))?;
            self.discard_orphan()?;
            pending.stage(&self.root)?;
            self.verify(&current)?;
            ensure!(
                config_fingerprint(&next.source_config_path)?
                    == pending.decision.state.dependencies
                    && State::capture(next)? == pending.decision.state,
                "catalog inputs changed before commit"
            );
            for gate in withdrawing {
                **gate = false;
            }
            self.root.publish_record(PENDING, HEAD)?;
            self.verify(&pending)?;
            *current = pending;
        }
        next.plugins
            .confirm_catalogs(Some(&old.plugins), current.confirmation(false))?;
        Ok(())
    }
}
