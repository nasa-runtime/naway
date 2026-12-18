//! 固定四类动作和唯一连接选择器，原始字符串不拼接为查询参数或外部URL。

use super::invalid;
#[cfg(feature = "admin-operations-workflow-pgsql")]
use super::number;
use crate::{
    admin::management::protocol,
    control::runtime_actions::input::{Action, Rule, Selector},
};
use nasa::grpc::Status;

/// 业务作用：把已经验证的原生动作移动为有限oneof，缺省与显式零值保留其原业务含义。
///
/// 参数说明：
/// - `action`：冻结意图中已经通过完整验证的固定动作。
///
/// 返回：没有任意路径、原生查询串或未知字段的消息；整数转换不成立时拒绝。
#[cfg(feature = "admin-operations-workflow-pgsql")]
pub(super) fn encode(action: Action) -> Result<protocol::RuntimeActionInput, Status> {
    use protocol::runtime_action_input::Action as Wire;
    let action = match action {
        Action::Blacklist {
            ip,
            blocked,
            ttl_ms,
        } => Wire::Blacklist(protocol::RuntimeActionBlacklist {
            ip: ip.to_string(),
            blocked,
            ttl_ms: ttl_ms.as_deref().map(number).transpose()?,
        }),
        Action::InterfaceDisable {
            id,
            disabled,
            rule,
        } => Wire::InterfaceDisable(protocol::RuntimeActionInterface {
            id,
            disabled,
            rule: rule
                .map(|rule| {
                    Ok::<_, Status>(protocol::RuntimeActionRule {
                        path: rule.path,
                        methods: rule.methods,
                        status: u32::from(rule.status),
                        body: rule.body,
                        ttl_ms: rule.ttl_ms.as_deref().map(number).transpose()?,
                    })
                })
                .transpose()?,
        }),
        Action::Connections {
            selector,
        } => {
            use protocol::runtime_action_connections::Selector as WireSelector;
            let selector = match selector {
                Selector::Route {
                    route,
                } => WireSelector::Route(route),
                Selector::Ip {
                    ip,
                } => WireSelector::Ip(ip.to_string()),
                Selector::Consumer {
                    consumer,
                } => WireSelector::Consumer(consumer),
                Selector::Stale {
                    before,
                    grace_ms,
                } => WireSelector::Stale(protocol::RuntimeActionStale {
                    before: number(&before)?,
                    grace_ms: number(&grace_ms)?,
                }),
            };
            Wire::Connections(protocol::RuntimeActionConnections {
                selector: Some(selector),
            })
        }
        Action::CacheInvalidate {
            proxy,
            route,
        } => Wire::CacheInvalidate(protocol::RuntimeActionCache {
            proxy,
            route,
        }),
    };
    Ok(protocol::RuntimeActionInput {
        action: Some(action),
    })
}

/// 业务作用：把有界wire字段恢复为同一本机输入合同，在复制或编译规则前先拒绝明显超限的材料。
///
/// 参数说明：
/// - `value`：尚未验签的固定动作oneof。
///
/// 返回：已通过输入预算和规则编译的原生动作；缺项、坏地址、歧义字段或越界拒绝。
pub(super) fn decode(value: protocol::RuntimeActionInput) -> Result<Action, Status> {
    use protocol::runtime_action_input::Action as Wire;
    let action = match value.action.ok_or_else(invalid)? {
        Wire::Blacklist(value) => Action::Blacklist {
            ip: value.ip.parse().map_err(|_| invalid())?,
            blocked: value.blocked,
            ttl_ms: value.ttl_ms.map(|value| value.to_string()),
        },
        Wire::InterfaceDisable(value) => {
            if value.id.len() > 1024
                || value.rule.as_ref().is_some_and(|rule| {
                    rule.path.len() > 2048
                        || rule.body.len() > 4096
                        || rule.methods.len() > 16
                        || rule.methods.iter().any(|method| method.len() > 32)
                })
            {
                return Err(invalid());
            }
            Action::InterfaceDisable {
                id: value.id,
                disabled: value.disabled,
                rule: value
                    .rule
                    .map(|rule| {
                        Ok::<_, Status>(Rule {
                            path: rule.path,
                            methods: rule.methods,
                            status: u16::try_from(rule.status).map_err(|_| invalid())?,
                            body: rule.body,
                            ttl_ms: rule.ttl_ms.map(|value| value.to_string()),
                        })
                    })
                    .transpose()?,
            }
        }
        Wire::Connections(value) => {
            use protocol::runtime_action_connections::Selector as WireSelector;
            Action::Connections {
                selector: match value.selector.ok_or_else(invalid)? {
                    WireSelector::Route(route) => Selector::Route {
                        route,
                    },
                    WireSelector::Ip(ip) => Selector::Ip {
                        ip: ip.parse().map_err(|_| invalid())?,
                    },
                    WireSelector::Consumer(consumer) => Selector::Consumer {
                        consumer,
                    },
                    WireSelector::Stale(value) => Selector::Stale {
                        before: value.before.to_string(),
                        grace_ms: value.grace_ms.to_string(),
                    },
                },
            }
        }
        Wire::CacheInvalidate(value) => Action::CacheInvalidate {
            proxy: value.proxy,
            route: value.route,
        },
    };
    action
        .clone()
        .prepare(String::new())
        .map_err(|_| invalid())?;
    Ok(action)
}
