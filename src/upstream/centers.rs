//! 中心观测只记录既有后台读取的结果和年龄，不把任务存活、声明开关或旧实例当作持续连接证明。

#[cfg(any(
    test,
    all(
        feature = "admin-grpc",
        any(feature = "config-providers", feature = "telemetry-otlp")
    )
))]
use super::{ServiceSource, UpstreamDirectory};
use crate::config::model::NacosConfigSourceCfg;
#[cfg(any(
    test,
    all(
        feature = "admin-grpc",
        any(feature = "config-providers", feature = "telemetry-otlp")
    )
))]
use crate::config::GatewaySnapshot;
#[cfg(any(
    test,
    all(
        feature = "admin-grpc",
        any(feature = "config-providers", feature = "telemetry-otlp")
    )
))]
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::sync::Mutex;
#[cfg(any(
    test,
    all(
        feature = "admin-grpc",
        any(feature = "config-providers", feature = "telemetry-otlp")
    )
))]
use std::time::Duration;
use std::time::Instant;

#[cfg(any(
    test,
    all(
        feature = "admin-grpc",
        any(feature = "config-providers", feature = "telemetry-otlp")
    )
))]
const MAX_AGE_MS: u64 = 86_400_000;

#[derive(Clone, Copy)]
pub(super) struct Query {
    at: Instant,
    succeeded: bool,
}

impl Query {
    /// 业务作用：一次成功查询只能推进比它更早的已确认事实，不能被定时器反复消费续期。
    ///
    /// 参数说明：
    /// - `published_at`：已确认目录最近一次真实发布或续期时刻。
    ///
    /// 返回：查询成功且尚未被该事实消费时为真，失败或旧查询均无续期资格。
    pub(super) fn confirms_after(&self, published_at: Instant) -> bool {
        self.succeeded && self.at > published_at
    }

    /// 业务作用：冻结一次实际中心读取的结果，不授予发布权或延长旧事实寿命。
    ///
    /// 参数说明：
    /// - `succeeded`：完整远端读取是否成功，不表示候选已安装。
    ///
    /// 返回：绑定当前单调时刻的有限观测。
    pub(super) fn new(succeeded: bool) -> Self {
        Self {
            at: Instant::now(),
            succeeded,
        }
    }
}

#[derive(Default)]
pub(crate) struct Configuration {
    latest: Mutex<Option<([u8; 32], Query)>>,
}

impl Configuration {
    /// 业务作用：记录固定配置中心实际读取，旧bootstrap任务不能为新配置声明提供连接证据。
    ///
    /// 参数说明：
    /// - `cfg`：实际建立读取连接的完整bootstrap身份。
    /// - `succeeded`：本次完整读取是否成功。
    ///
    /// 返回：替换单个有限观测；密码仅参与进程内身份比较，不进入公开摘要。
    pub(crate) fn record(&self, cfg: &NacosConfigSourceCfg, succeeded: bool) {
        *self
            .latest
            .lock()
            .expect("configuration observation mutex poisoned") =
            Some((configuration_identity(cfg, true), Query::new(succeeded)));
    }
}

#[cfg(any(
    test,
    all(
        feature = "admin-grpc",
        any(feature = "config-providers", feature = "telemetry-otlp")
    )
))]
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Backend {
    NacosDiscovery,
    Consul,
    Eureka,
    Dns,
    Kubernetes,
    NacosConfiguration,
}

#[cfg(any(
    test,
    all(
        feature = "admin-grpc",
        any(feature = "config-providers", feature = "telemetry-otlp")
    )
))]
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Center {
    pub backend: Backend,
    pub enabled: bool,
    pub declaration_sha256: Option<[u8; 32]>,
    pub sources: u32,
    pub succeeded: u32,
    pub failed: u32,
    pub unknown: u32,
    pub newest_query_age_ms: Option<u64>,
    pub oldest_query_age_ms: Option<u64>,
}

#[cfg(any(
    test,
    all(
        feature = "admin-grpc",
        any(feature = "config-providers", feature = "telemetry-otlp")
    )
))]
impl Center {
    /// 业务作用：为一个固定后端建立无成功推断的完整观测分母。
    ///
    /// 参数说明：
    /// - `backend`：固定中心类别。
    /// - `enabled`：当前声明是否允许对应后台任务。
    /// - `identity`：不包含凭据的中心与文档声明摘要。
    ///
    /// 返回：初始零来源且没有查询证据的摘要。
    fn new(backend: Backend, enabled: bool, identity: [u8; 32]) -> Self {
        Self {
            backend,
            enabled,
            declaration_sha256: enabled.then_some(identity),
            sources: 0,
            succeeded: 0,
            failed: 0,
            unknown: 0,
            newest_query_age_ms: None,
            oldest_query_age_ms: None,
        }
    }

    /// 业务作用：把一个当前来源纳入分母，未读取、换绑定和过旧证据均保持未知。
    ///
    /// 参数说明：
    /// - `query`：当前来源绑定上的最近一次实际读取。
    /// - `now`：整份本机摘要共用的单调时刻。
    ///
    /// 返回：更新有限计数和查询年龄，不触发任何中心I/O。
    fn include(&mut self, query: Option<Query>, now: Instant) {
        self.sources += 1;
        let Some((query, age)) = query.and_then(|query| {
            let age = now.saturating_duration_since(query.at).as_millis();
            (age <= u128::from(MAX_AGE_MS)).then_some((query, age as u64))
        }) else {
            self.unknown += 1;
            return;
        };
        if query.succeeded {
            self.succeeded += 1;
        } else {
            self.failed += 1;
        }
        self.newest_query_age_ms = Some(self.newest_query_age_ms.map_or(age, |old| old.min(age)));
        self.oldest_query_age_ms = Some(self.oldest_query_age_ms.map_or(age, |old| old.max(age)));
    }
}

#[cfg(any(
    test,
    all(
        feature = "admin-grpc",
        any(feature = "config-providers", feature = "telemetry-otlp")
    )
))]
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Overview {
    pub schema_version: u8,
    pub centers: [Center; 6],
}

#[cfg(any(
    test,
    all(
        feature = "admin-grpc",
        any(feature = "config-providers", feature = "telemetry-otlp")
    )
))]
impl Overview {
    /// 业务作用：拒绝畸形跨节点观测，不让矛盾分母、缺少年龄或关闭态成功进入控制台。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：固定六后端、精确计数和有限查询年龄均合法时为真。
    pub(crate) fn valid(&self) -> bool {
        self.schema_version == 1
            && self.centers.iter().zip(backends()).all(|(row, backend)| {
                let observed = u64::from(row.succeeded) + u64::from(row.failed);
                row.backend == backend
                    && row.sources <= 1_000_000
                    && observed + u64::from(row.unknown) == u64::from(row.sources)
                    && row.enabled == row.declaration_sha256.is_some()
                    && (row.enabled || row.sources == 0)
                    && match (row.newest_query_age_ms, row.oldest_query_age_ms) {
                        (None, None) => observed == 0,
                        (Some(newest), Some(oldest)) => {
                            observed > 0 && newest <= oldest && oldest <= MAX_AGE_MS
                        }
                        _ => false,
                    }
            })
    }

    /// 业务作用：跨节点目录刷新只增加原观测年龄，不能把管理心跳当成新的中心查询。
    ///
    /// 参数说明：
    /// - `elapsed`：原受信管理报告之后经过的单调时间。
    ///
    /// 返回：推进年龄的副本；过旧观测撤为未知，原分母保持。
    pub(crate) fn aged(mut self, elapsed: Duration) -> Self {
        let extra = elapsed.as_millis().min(u128::from(MAX_AGE_MS + 1)) as u64;
        for row in &mut self.centers {
            if row
                .oldest_query_age_ms
                .is_some_and(|age| age + extra > MAX_AGE_MS)
            {
                row.unknown = row.sources;
                row.succeeded = 0;
                row.failed = 0;
                row.newest_query_age_ms = None;
                row.oldest_query_age_ms = None;
            } else {
                row.newest_query_age_ms = row.newest_query_age_ms.map(|age| age + extra);
                row.oldest_query_age_ms = row.oldest_query_age_ms.map(|age| age + extra);
            }
        }
        self
    }
}

/// 业务作用：固定六类中心的公开顺序，缺席或关闭后端不能从分母中消失。
///
/// 参数说明: 无。
///
/// 返回：注册中心五后端和独立Nacos配置中心。
#[cfg(any(
    test,
    all(
        feature = "admin-grpc",
        any(feature = "config-providers", feature = "telemetry-otlp")
    )
))]
fn backends() -> [Backend; 6] {
    [
        Backend::NacosDiscovery,
        Backend::Consul,
        Backend::Eureka,
        Backend::Dns,
        Backend::Kubernetes,
        Backend::NacosConfiguration,
    ]
}

/// 业务作用：对字段逐项长度分帧，中心声明摘要不暴露地址、文档名或凭据。
///
/// 参数说明：
/// - `parts`：固定顺序的身份字段，公开摘要不得包含秘密。
///
/// 返回：仅供声明比较的SHA256，不作为认证或连接证明。
fn identity(parts: &[&str]) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(b"naway-center-observation\0");
    for part in parts {
        hash.update((part.len() as u64).to_be_bytes());
        hash.update(part.as_bytes());
    }
    hash.finalize().into()
}

/// 业务作用：将配置读取绑定原bootstrap，公开比较和内部凭据权威使用不同身份域。
///
/// 参数说明：
/// - `cfg`：固定Nacos配置声明。
/// - `private`：内部匹配时纳入认证和物化身份；公开摘要不纳入秘密。
///
/// 返回：原文档集合及连接声明的摘要，不读取环境或文件。
fn configuration_identity(cfg: &NacosConfigSourceCfg, private: bool) -> [u8; 32] {
    identity(&[
        if private {
            "private-configuration"
        } else {
            "configuration"
        },
        &cfg.server_addr,
        &cfg.namespace,
        &cfg.group,
        &cfg.gateway_data_id,
        &cfg.interface_guard_data_id,
        &cfg.sentinel_rules_data_id,
        &cfg.bundle_data_id,
        if private {
            &cfg.username
        } else {
            ""
        },
        if private {
            &cfg.password
        } else {
            ""
        },
        if private {
            &cfg.app_name
        } else {
            ""
        },
        if private {
            &cfg.materialized_dir
        } else {
            ""
        },
    ])
}

#[cfg(any(
    test,
    all(
        feature = "admin-grpc",
        any(feature = "config-providers", feature = "telemetry-otlp")
    )
))]
impl UpstreamDirectory {
    /// 业务作用：从当前实际服务绑定收集中心查询证据，不创建客户端、不续期或复制业务实例。
    ///
    /// 参数说明：
    /// - `snapshot`：同一次授权和节点报告使用的完整当前配置。
    ///
    /// 返回：固定后端分母、无秘密声明摘要和最近真实查询年龄；换绑定来源保持未知。
    pub(crate) fn center_observations(&self, snapshot: &GatewaySnapshot) -> Overview {
        let cfg = &snapshot.discovery;
        let mut centers = [
            Center::new(
                Backend::NacosDiscovery,
                cfg.enabled && cfg.nacos.enabled,
                identity(&[
                    "nacos",
                    &cfg.nacos.server_addr,
                    &cfg.nacos.namespace,
                    &cfg.nacos.group,
                ]),
            ),
            Center::new(
                Backend::Consul,
                cfg.enabled && cfg.consul.enabled,
                identity(&[
                    "consul",
                    &cfg.consul.base_url,
                    &cfg.consul.datacenter,
                    &cfg.consul.tag,
                ]),
            ),
            Center::new(
                Backend::Eureka,
                cfg.enabled && cfg.eureka.enabled,
                identity(&["eureka", &cfg.eureka.base_url]),
            ),
            Center::new(
                Backend::Dns,
                cfg.enabled && cfg.dns.enabled,
                identity(&["dns"]),
            ),
            Center::new(
                Backend::Kubernetes,
                cfg.enabled && cfg.kubernetes.enabled,
                identity(&[
                    "kubernetes",
                    &cfg.kubernetes.api_server,
                    &cfg.kubernetes.namespace,
                ]),
            ),
            Center::new(
                Backend::NacosConfiguration,
                snapshot.config_source.enabled && snapshot.config_source.nacos.enabled,
                configuration_identity(&snapshot.config_source.nacos, false),
            ),
        ];
        let now = Instant::now();
        let current = self.dynamic.services.load();
        for (name, service) in self.services.iter() {
            let index = match service.source {
                ServiceSource::Nacos => 0,
                ServiceSource::Consul => 1,
                ServiceSource::Eureka => 2,
                ServiceSource::Dns => 3,
                ServiceSource::Kubernetes => 4,
                ServiceSource::Static | ServiceSource::Xds => continue,
            };
            if centers[index].enabled {
                let query = current
                    .get(name)
                    .filter(|state| Some(state.binding) == service.discovery_identity)
                    .and_then(|state| {
                        *state
                            .last_query
                            .lock()
                            .expect("registry observation mutex poisoned")
                    });
                centers[index].include(query, now);
            }
        }
        if centers[5].enabled {
            let key = configuration_identity(&snapshot.config_source.nacos, true);
            let latest = self
                .dynamic
                .configuration_observations
                .latest
                .lock()
                .expect("configuration observation mutex poisoned");
            centers[5].include(
                latest
                    .as_ref()
                    .filter(|(identity, _)| *identity == key)
                    .map(|(_, query)| *query),
                now,
            );
        }
        Overview {
            schema_version: 1,
            centers,
        }
    }
}
