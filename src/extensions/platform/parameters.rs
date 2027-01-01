//! 安装参数从已声明的配置导出读取，入口仍按自身授权获得只读投影。

use super::model::{Extensions, Installation};
use crate::control::ownership::OwnershipCatalog;
use anyhow::{ensure, Context, Result};
use naway_plugin::{identifier, schema};
use serde_json::Value;
use std::collections::BTreeMap;

pub(super) struct Sources(BTreeMap<(String, String), Value>);

impl Sources {
    /// 业务作用: 从同代配置冻结各工作区允许安装读取的导出字段。
    ///
    /// 参数说明:
    /// - `spec`：安装及参数来源的独立声明。
    /// - `ownership`：候选版本的归属目录。
    ///
    /// 返回: 读取边界、对象大小及所有者均有效时返回只读导出目录。
    pub(super) fn compile(spec: &Extensions, ownership: &OwnershipCatalog) -> Result<Self> {
        ensure!(
            spec.parameter_sources.len() <= 128,
            "too many plugin parameter sources"
        );
        let mut sources = BTreeMap::new();
        for item in &spec.parameter_sources {
            identifier(&item.id)?;
            super::compile::check_owner(ownership, &item.workspace)?;
            ensure!(
                serde_json::to_vec(&item.values)?.len() <= 65_536,
                "plugin parameter source exceeds its byte allowance"
            );
            let exported = item.exports.project(&item.values)?;
            ensure!(
                sources
                    .insert((item.workspace.clone(), item.id.clone()), exported)
                    .is_none(),
                "duplicate plugin parameter source"
            );
        }
        Ok(Self(sources))
    }

    /// 业务作用: 把独立批准的来源字段放入安装合同，拒绝跨工作区引用和同一字段的多写者。
    ///
    /// 参数说明:
    /// - `installation`：声明了源路径与实例参数路径的安装记录。
    /// - `contract`：该安装制品签名清单对应的配置 Schema。
    ///
    /// 返回: 返回同代的来源参数，调用方与安装原文和包默认值合并后执行完整校验。
    pub(super) fn resolve(&self, installation: &Installation, contract: &Value) -> Result<Value> {
        ensure!(
            installation.parameter_bindings.len() <= 32,
            "too many plugin parameter mappings"
        );
        schema::non_overlapping(
            &installation
                .parameter_bindings
                .iter()
                .map(|mapping| mapping.target_path.clone())
                .collect::<Vec<_>>(),
        )?;
        let mut config = naway_plugin::empty_object();
        for mapping in &installation.parameter_bindings {
            identifier(&mapping.source)?;
            if !mapping.source_path.is_empty() {
                schema::segments(&mapping.source_path)?;
            }
            schema::at(contract, &mapping.target_path)?;
            let source = self
                .0
                .get(&(installation.workspace.clone(), mapping.source.clone()))
                .context("plugin parameter source unavailable for this workspace")?;
            let value = source
                .pointer(&mapping.source_path)
                .context("plugin parameter source path is missing or not exported")?;
            // 安装原文、来源映射及后续范围覆盖必须各自满足既有授权，不能悄悄覆盖同层的输入。
            ensure!(
                installation.config.pointer(&mapping.target_path).is_none(),
                "plugin parameter target has multiple writers"
            );
            set_parameter(&mut config, &mapping.target_path, value.clone())?;
        }
        schema::validate(contract, &config, true)?;
        Ok(config)
    }
}

/// 业务作用: 按已校验的 JSON Pointer 写入一个独立安装参数，保留同对象的其他字段。
///
/// 参数说明:
/// - `config`：待冻结的安装参数对象。
/// - `path`：通过制品 Schema 校验的目标路径。
/// - `value`：工作区只读导出中的单份值。
///
/// 返回: 完成映射，目标采用不可合并的父类型时拒绝候选。
fn set_parameter(config: &mut Value, path: &str, value: Value) -> Result<()> {
    let keys = schema::segments(path)?;
    let (leaf, parents) = keys
        .split_last()
        .context("plugin parameter target must be a field")?;
    let mut node = config;
    for parent in parents {
        node = node
            .as_object_mut()
            .context("plugin parameter target ancestor must be an object")?
            .entry(parent.clone())
            .or_insert_with(naway_plugin::empty_object);
    }
    node.as_object_mut()
        .context("plugin parameter target parent must be an object")?
        .insert(leaf.clone(), value);
    Ok(())
}
