//! 发布句柄把真实写入、保鲜和退出限定在领取时的唯一 owner 内。

use super::{freeze_instances, BindingIdentity, DynamicServiceState, DynamicUpstreamStore};
use crate::upstream::UpstreamInstance;
#[cfg(feature = "xds-client")]
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Instant;

#[derive(Clone)]
pub(crate) struct ServicePublisher {
    pub(super) store: Arc<DynamicUpstreamStore>,
    pub(super) service: Arc<str>,
    pub(super) binding: BindingIdentity,
    pub(super) owner: Arc<()>,
}

impl ServicePublisher {
    /// 业务作用：记录当前来源实际查询结果，不能让失权或旧来源的网络结果进入新观测。
    ///
    /// 参数说明：
    /// - `succeeded`：本次远端完整读取是否成功，不代表实例转换或发布成功。
    ///
    /// 返回：原owner仍有效时记录观测并返回真；失权时无副作用返回假。
    pub(crate) fn record_query(&self, succeeded: bool) -> bool {
        let _write = self
            .store
            .write_lock
            .lock()
            .expect("dynamic upstream write lock poisoned");
        let current = self.store.services.load();
        let Some(state) = current
            .get(self.service.as_ref())
            .filter(|state| self.owns(state))
        else {
            // 旧任务的成功或失败均不能覆盖新来源的连接观测。
            return false;
        };
        *state
            .last_query
            .lock()
            .expect("registry observation mutex poisoned") =
            Some(super::super::centers::Query::new(succeeded));
        true
    }

    /// 业务作用：在原订阅仍拥有该服务时发布完整端点，失权结果不能覆盖新目录。
    ///
    /// 参数说明：
    /// - `instances`：按原冻结 spec 完整校验后的实例。
    ///
    /// 返回：持有同步发布权时原子替换并返回真；已被撤销或接管时无副作用返回假。
    pub(crate) fn publish(&self, instances: Vec<UpstreamInstance>) -> bool {
        self.publish_observed(instances, Instant::now(), None)
    }

    /// 业务作用: 以注册中心确认时刻和绝对有效期发布端点，防止重复读取延长资格。
    ///
    /// 参数说明:
    /// - `instances`：通过当前服务转换策略的完整端点。
    /// - `observed_at`：中心证据被确认的单调时刻。
    /// - `valid_until`：供应方为证据声明的最晚可用时刻。
    ///
    /// 返回: 当前 owner 仍有发布权时原子更新；失权时无副作用。
    pub(crate) fn publish_observed(
        &self,
        instances: Vec<UpstreamInstance>,
        observed_at: Instant,
        valid_until: Option<Instant>,
    ) -> bool {
        let _write = self
            .store
            .write_lock
            .lock()
            .expect("dynamic upstream write lock poisoned");
        let current = self.store.services.load();
        let Some(previous) = current
            .get(self.service.as_ref())
            .filter(|state| self.owns(state))
        else {
            // 中止任务不是发布证明；同名新订阅接管后，旧网络结果即使有效也必须丢弃。
            return false;
        };
        let instances = freeze_instances(&self.service, previous, instances);
        let mut next = current.as_ref().clone();
        next.insert(
            self.service.to_string(),
            DynamicServiceState {
                instances,
                updated_at: observed_at,
                valid_until,
                binding: self.binding,
                confirmed: true,
                last_query: previous.last_query.clone(),
                tls_authority: previous.tls_authority.clone(),
                owner: self.owner.clone(),
            },
        );
        self.store.services.store(Arc::new(next));
        true
    }

    /// 业务作用: 当前中心失去有效证据时立即禁止读取，同时保留该订阅的恢复权。
    ///
    /// 参数说明: 无。
    ///
    /// 返回: 当前 owner 有效时标记端点未知，已退休写者无法影响新目录。
    pub(crate) fn withdraw_observation(&self) -> bool {
        let _write = self
            .store
            .write_lock
            .lock()
            .expect("dynamic upstream write lock poisoned");
        let current = self.store.services.load();
        let Some(previous) = current
            .get(self.service.as_ref())
            .filter(|state| self.owns(state))
        else {
            return false;
        };
        if !previous.confirmed {
            return true;
        }
        // 未确认的快照不参与选址，但保留原端点代际供下一份合法观察继续承接。
        let mut next = current.as_ref().clone();
        next.get_mut(self.service.as_ref())
            .expect("owned service was present")
            .confirmed = false;
        self.store.services.store(Arc::new(next));
        true
    }

    /// 业务作用：当前来源完成相同内容的实际查询后延长已确认事实，任务存活本身没有续期资格。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：当前owner且有尚未消费的成功查询时更新已确认事实年龄，包括空集；失权返回假。
    pub(crate) fn touch(&self) -> bool {
        let _write = self
            .store
            .write_lock
            .lock()
            .expect("dynamic upstream write lock poisoned");
        let current = self.store.services.load();
        let Some(previous) = current
            .get(self.service.as_ref())
            .filter(|state| self.owns(state))
        else {
            // 旧连接仍活着不代表它有当前目录的续期权，不能让已失联的新来源永远新鲜。
            return false;
        };
        // 查询只消费一次；后台任务存活、旧成功或失败查询都不能把LKG的原年龄归零。
        if !previous.confirmed
            || !previous
                .last_query
                .lock()
                .expect("registry observation mutex poisoned")
                .is_some_and(|query| query.confirms_after(previous.updated_at))
        {
            return true;
        }
        let mut next = current.as_ref().clone();
        next.get_mut(self.service.as_ref())
            .expect("owned service was present")
            .updated_at = Instant::now();
        self.store.services.store(Arc::new(next));
        true
    }

    /// 业务作用：订阅退休时只撤销自己仍拥有的条目，旧退出事件不能删除后来发布的实例。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：删除当前 owner 条目时为真；已经失权时保持新目录并返回假。
    pub(crate) fn revoke(&self) -> bool {
        let _write = self
            .store
            .write_lock
            .lock()
            .expect("dynamic upstream write lock poisoned");
        let current = self.store.services.load();
        if !current
            .get(self.service.as_ref())
            .is_some_and(|state| self.owns(state))
        {
            // 退出必须消费原 owner；不能把逻辑名称当作删除新一代目录的权限。
            return false;
        }
        let mut next = current.as_ref().clone();
        next.remove(self.service.as_ref());
        self.store.services.store(Arc::new(next));
        true
    }

    /// 业务作用：后台退避或重连前停止已退休订阅，真正发布时仍在串行门内再次复验。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：读取时原 owner 仍持有同一绑定为真；此结果不代替后续发布门。
    pub(crate) fn is_current(&self) -> bool {
        self.store
            .services
            .load()
            .get(self.service.as_ref())
            .is_some_and(|state| self.owns(state))
    }

    /// 业务作用：任务对账时同时核对新配置绑定，防止仍持有旧目录的任务阻止必要的重新订阅。
    ///
    /// 参数说明：
    /// - `binding`：新快照为该逻辑服务编译的发现身份。
    ///
    /// 返回：新绑定与原绑定相同且仍有当前发布权时为真，其余必须退休并重新领取。
    pub(crate) fn is_current_for(&self, binding: Option<BindingIdentity>) -> bool {
        binding == Some(self.binding) && self.is_current()
    }

    /// 业务作用：用不可复用的 owner 与固定绑定共同判定原订阅写权，防止同名来源回切后重获旧权。
    ///
    /// 参数说明：
    /// - `state`：同次目录读取中的服务条目。
    ///
    /// 返回：原 owner 和原绑定同时一致时为真。
    fn owns(&self, state: &DynamicServiceState) -> bool {
        Arc::ptr_eq(&state.owner, &self.owner) && state.binding == self.binding
    }
}

#[derive(Clone)]
#[cfg(feature = "xds-client")]
pub(crate) struct XdsPublisher {
    pub(super) store: Arc<DynamicUpstreamStore>,
    pub(super) bindings: Arc<HashMap<String, BindingIdentity>>,
    pub(super) owner: Arc<()>,
}

#[cfg(feature = "xds-client")]
impl XdsPublisher {
    /// 业务作用：将已完整验证的 EDS response 作为一个仍获权的批次发布，禁止失权后的部分应用。
    ///
    /// 参数说明：
    /// - `replacement`：本代所有服务的完整实例；省略受管服务表示该服务已确认没有端点。
    ///
    /// 返回：整批权威成立时单次发布并返回真；任一服务失权或含非受管键时无副作用返回假。
    pub(crate) fn publish(&self, mut replacement: HashMap<String, Vec<UpstreamInstance>>) -> bool {
        let active = self
            .store
            .write_lock
            .lock()
            .expect("dynamic upstream write lock poisoned");
        let current = self.store.services.load();
        if !self.owns(active.as_ref(), current.as_ref())
            || replacement
                .keys()
                .any(|key| !self.bindings.contains_key(key))
        {
            // ACK 必须以完整实际发布为前提；任一服务被新来源接管都使整批旧 response 失去写权。
            return false;
        }
        let mut next = current.as_ref().clone();
        for (service, binding) in self.bindings.iter() {
            let previous = current.get(service).expect("owned EDS service was present");
            let instances = freeze_instances(
                service,
                previous,
                replacement.remove(service).unwrap_or_default(),
            );
            next.insert(
                service.clone(),
                DynamicServiceState {
                    instances,
                    updated_at: Instant::now(),
                    valid_until: None,
                    binding: *binding,
                    confirmed: true,
                    last_query: previous.last_query.clone(),
                    tls_authority: previous.tls_authority.clone(),
                    owner: self.owner.clone(),
                },
            );
        }
        self.store.services.store(Arc::new(next));
        true
    }

    /// 业务作用：在 ADS 重连及 timer 前停止已退休批次，实际发布仍再次消费同步权威。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：当前 EDS owner 和每个受管服务均未被接管时为真。
    pub(crate) fn is_current(&self) -> bool {
        let active = self
            .store
            .write_lock
            .lock()
            .expect("dynamic upstream write lock poisoned");
        self.owns(active.as_ref(), self.store.services.load().as_ref())
    }

    /// 业务作用：对单个已冻结目录核对完整 EDS 集合，不用在线服务子集缩小原发布权范围。
    ///
    /// 参数说明：
    /// - `active`：同一串行门中的当前 EDS owner。
    /// - `current`：同次读取的完整实例目录。
    ///
    /// 返回：批次与全部服务的 owner、绑定同时成立为真，空批次也必须持有当前 owner。
    fn owns(
        &self,
        active: Option<&Arc<()>>,
        current: &HashMap<String, DynamicServiceState>,
    ) -> bool {
        active.is_some_and(|active| Arc::ptr_eq(active, &self.owner))
            && self.bindings.iter().all(|(service, binding)| {
                current.get(service).is_some_and(|state| {
                    Arc::ptr_eq(&state.owner, &self.owner) && state.binding == *binding
                })
            })
    }
}
