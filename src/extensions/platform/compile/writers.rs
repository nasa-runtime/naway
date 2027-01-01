//! 每个写槽必须和所有既有写者互斥。不以声明顺序、相邻关系或当前样本推断权限。

use super::{Bound, Condition};
use crate::routing::predicate::path_element_prefix_matches;
use anyhow::{bail, Result};
use std::collections::BTreeMap;

#[derive(Default)]
pub(super) struct Writers<'a> {
    slots: BTreeMap<(&'a str, &'a str, &'a str), Vec<&'a Bound>>,
    pub(super) conditional: bool,
}

impl<'a> Writers<'a> {
    pub(super) fn insert(&mut self, proxy: &str, route: &str, entry: &'a Bound) -> Result<()> {
        let phase = entry.binding.phase.as_str();
        for header in entry
            .contract
            .write_headers
            .iter()
            .chain(&entry.contract.write_trailers)
        {
            for method in &entry.methods {
                let group = self.slots.entry((phase, method, header)).or_default();
                for &other in group.iter() {
                    if let Some(witness) = witness(phase, other.when.as_ref(), entry.when.as_ref())
                    {
                        bail!("conflicting header writers on {proxy}/{route} {phase} {method} {header}: bindings {} and {} both match {witness}; separate methods or conditions", other.binding.id, entry.binding.id);
                    }
                    self.conditional = true;
                }
                group.push(entry);
            }
        }
        Ok(())
    }
}

/// 缺省覆盖整个值域。只有两种普通头阶段能依据条件证明不相交。
fn witness(phase: &str, a: Option<&Condition>, b: Option<&Condition>) -> Option<String> {
    use Condition::{Path, Status};
    match (phase, a, b) {
        ("response_headers", Some(Status(left)), Some(Status(right))) => {
            left.first_overlap(right).map(|code| code.to_string())
        }
        ("response_headers", Some(Status(set)), None)
        | ("response_headers", None, Some(Status(set))) => {
            set.first_overlap(set).map(|code| code.to_string())
        }
        (
            "request_headers",
            Some(Path {
                literal: left,
                prefix: lp,
            }),
            Some(Path {
                literal: right,
                prefix: rp,
            }),
        ) => {
            if left == right || *rp && path_element_prefix_matches(right, left) {
                Some(left.clone())
            } else if *lp && path_element_prefix_matches(left, right) {
                Some(right.clone())
            } else {
                None
            }
        }
        (
            "request_headers",
            Some(Path {
                literal,
                ..
            }),
            None,
        )
        | (
            "request_headers",
            None,
            Some(Path {
                literal,
                ..
            }),
        ) => Some(literal.clone()),
        ("response_headers", None, None) => Some("100".into()),
        ("request_headers", None, None) => Some("/".into()),
        _ => Some("unconditional".into()),
    }
}
