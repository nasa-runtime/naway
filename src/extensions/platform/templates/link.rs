//! 模板关联记录原目标、局部安装映射和显式覆盖。关联只用于形成下一份草稿。

use super::Template;
use crate::extensions::platform::model::Target;
use anyhow::{ensure, Result};
use naway_plugin::{empty_object, identifier, schema};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

pub(in crate::extensions::platform) const MAX_LINKS: usize = 128;

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Link {
    pub id: String,
    pub workspace: String,
    pub template: String,
    pub version: String,
    pub placements: Vec<RecordedPlacement>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RecordedPlacement {
    pub placement: Placement,
    pub route_fingerprint: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Placement {
    pub target: Target,
    pub steps: BTreeMap<String, Selection>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Selection {
    pub installation: String,
    pub grant: String,
    #[serde(default = "empty_object")]
    pub overrides: Value,
}

impl Link {
    /// 业务作用: 验证关联原版、已选步骤和参数槽，确保后续升级始终有可重建的三方基线。
    ///
    /// 参数说明:
    /// - `templates`：同代已验证的模板版本仓库。
    ///
    /// 返回: 关联与已登记的模板和路径一致才通过；当前路由是否漂移由实际升级预检验证。
    pub(in crate::extensions::platform) fn validate(&self, templates: &[Template]) -> Result<()> {
        identifier(&self.id)?;
        let template = templates
            .iter()
            .find(|item| {
                item.workspace == self.workspace
                    && item.id == self.template
                    && item.version == self.version
            })
            .ok_or_else(|| anyhow::anyhow!("linked template version missing"))?;
        let prerequisites = template.order_dependencies()?;
        ensure!(
            (1..=32).contains(&self.placements.len()),
            "invalid template link targets"
        );
        let mut targets = BTreeSet::new();
        for recorded in &self.placements {
            super::super::distribution::hex(&recorded.route_fingerprint)?;
            let placement = &recorded.placement;
            identifier(&placement.target.proxy)?;
            identifier(&placement.target.route)?;
            ensure!(
                targets.insert((&placement.target.proxy, &placement.target.route)),
                "duplicate template link target"
            );
            ensure!(!placement.steps.is_empty(), "empty template link target");
            for (step, selected) in &placement.steps {
                identifier(&selected.installation)?;
                identifier(&selected.grant)?;
                let definition = template
                    .steps
                    .get(step)
                    .ok_or_else(|| anyhow::anyhow!("linked template step missing"))?;
                // 关联记录也能来自配置文件，不能保存无法重新展开的前置选择。
                ensure!(
                    prerequisites.get(step.as_str()).is_none_or(|sources| {
                        sources
                            .iter()
                            .all(|source| placement.steps.contains_key(*source))
                    }),
                    "linked template ordering prerequisite missing"
                );
                schema::override_fields(
                    &empty_object(),
                    &selected.overrides,
                    &definition.overridable_paths,
                )?;
            }
            ensure!(
                template
                    .steps
                    .iter()
                    .all(|(id, step)| { step.optional || placement.steps.contains_key(id) }),
                "required linked template step missing"
            );
        }
        Ok(())
    }

    /// 业务作用: 向管理端交付已关联的具体路由和步骤，便于确认升级影响面。
    /// 参数说明: 无。
    /// 返回: 仅包含稳定身份和位置的目录摘要。
    pub(in crate::extensions::platform) fn summary(&self) -> Value {
        let targets = self.placements.iter().map(|recorded| {
            let placement = &recorded.placement;
            json!({"target": placement.target, "steps": placement.steps.keys().collect::<Vec<_>>()})
        }).collect::<Vec<_>>();
        json!({
            "id": self.id, "workspace": self.workspace, "template": self.template,
            "version": self.version, "targets": targets,
        })
    }
}
