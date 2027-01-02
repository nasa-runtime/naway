//! 发现写者在串行门内领取和复验发布权，读者一次取得绑定、实例与新鲜度。

mod credentials;
mod identity;
mod publisher;
pub(crate) use identity::BindingIdentity;
pub(crate) use publisher::ServicePublisher;
#[cfg(feature = "xds-client")]
pub(crate) use publisher::XdsPublisher;

use super::UpstreamInstance;
use arc_swap::ArcSwap;
use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Instant;

pub struct DynamicUpstreamStore {
    pub(super) services: ArcSwap<HashMap<String, DynamicServiceState>>,
    pub(crate) configuration_observations: super::centers::Configuration,
    /// 共享只读观察权，后台 owner 与真实注册的停止权由启动管理器持有。
    pub(super) managed_observer: OnceLock<nasa::discovery::runtime::RuntimeObserver>,
    /// 发布目标独立报告真实写侧状态，摘流与替换不改变出站发现的观察权。
    #[cfg(feature = "managed-registration")]
    pub(super) registration_observer:
        arc_swap::ArcSwapOption<super::managed_registration::Observation>,
    /// 退役写者的结果只供管理查询，不参与活动计划就绪判断。
    #[cfg(feature = "managed-registration")]
    pub(super) registration_withdrawal:
        arc_swap::ArcSwapOption<super::managed_registration::authority::Withdrawal>,
    /// 所有目录写入共用串行门，同时保存当前 EDS 整批发布者；不积累已退休身份。
    write_lock: Mutex<Option<Arc<()>>>,
}

/// 一次插件节点选择取得的来源、观察者和不可变端点资格。
#[cfg(feature = "plugin-processor")]
pub(crate) struct EndpointPermit {
    store: Arc<DynamicUpstreamStore>,
    slot: Arc<str>,
    binding: BindingIdentity,
    owner: Arc<()>,
    endpoint: Arc<UpstreamInstance>,
}

/// 协议同步交付持有此守卫，新的观察结果和订阅撤权须等待同一发布门。
#[cfg(feature = "plugin-processor")]
pub(crate) struct EndpointSubmission<'a> {
    _write: std::sync::MutexGuard<'a, Option<Arc<()>>>,
}

#[cfg(feature = "plugin-processor")]
impl EndpointPermit {
    /// 业务作用: 将最终来源复验与实际协议入队放在同一发布门内，旧证据不能跨来源交付。
    ///
    /// 参数说明: 无。
    ///
    /// 返回: 原观察者、绑定、证据期限及端点均有效时取得短时守卫。失权时不能提交。
    pub(crate) fn submission(&self) -> Option<EndpointSubmission<'_>> {
        let write = self.store.write_lock.lock().ok()?;
        let directory = self.store.services.load();
        let state = directory.get(self.slot.as_ref())?;
        // 订阅更替、实例移除和失联都会使原选择失效，即使新来源仍使用相同的地址。
        if !Arc::ptr_eq(&state.owner, &self.owner)
            || state.availability(Some(self.binding), 0, Instant::now()) != Availability::Available
            || !state
                .instances
                .iter()
                .any(|node| Arc::ptr_eq(node, &self.endpoint))
        {
            return None;
        }
        Some(EndpointSubmission {
            _write: write,
        })
    }
}

impl Default for DynamicUpstreamStore {
    /// 业务作用：构造尚无获权写者或确认实例的动态目录。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：无确认事实、无 EDS 发布权的空目录。
    fn default() -> Self {
        Self {
            services: ArcSwap::from_pointee(HashMap::new()),
            configuration_observations: super::centers::Configuration::default(),
            managed_observer: OnceLock::new(),
            #[cfg(feature = "managed-registration")]
            registration_observer: arc_swap::ArcSwapOption::empty(),
            #[cfg(feature = "managed-registration")]
            registration_withdrawal: arc_swap::ArcSwapOption::empty(),
            write_lock: Mutex::new(None),
        }
    }
}

impl DynamicUpstreamStore {
    /// 业务作用：建立由配置、发现任务及数据面共同持有的目录，读取不等待外部 I/O。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：空目录的共享句柄；只有显式领取的发布者可以加入确认实例。
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// 业务作用：向控制面提供当前已确认实例的共享切片，不复制实例或 metadata。
    ///
    /// 参数说明：
    /// - `service`：逻辑服务名。
    ///
    /// 返回：确认过的原始事实；数据面必须使用带当前绑定与 TTL 门的读取入口。
    pub fn service_instances(&self, service: &str) -> Option<Arc<[Arc<UpstreamInstance>]>> {
        self.services
            .load()
            .get(service)
            .filter(|state| state.confirmed)
            .map(|state| state.instances.clone())
    }

    /// 业务作用：从同一发布读取实例、来源权威和时间，杜绝用旧时间给另一切片续期。
    ///
    /// 参数说明：
    /// - `service`：本次选择的逻辑服务。
    /// - `binding`：当前配置编译出的发现绑定。
    /// - `stale_ttl_ms`：当前来源允许保留事实的期限，零表示不因本地 TTL 过期。
    ///
    /// 返回：当前绑定已确认且新鲜的非空共享实例；缺席、换代、未确认、过期或空集均不可选择。
    pub(super) fn current_instances(
        &self,
        service: &str,
        binding: Option<BindingIdentity>,
        stale_ttl_ms: u64,
    ) -> Option<Arc<[Arc<UpstreamInstance>]>> {
        let current = self.services.load();
        let state = current.get(service)?;
        if state.availability(binding, stale_ttl_ms, Instant::now()) != Availability::Available
            || state.instances.is_empty()
        {
            // 当前计划不能采纳未获权或过期事实；缺少端点也不能从旧目录补回实例。
            return None;
        }
        Some(state.instances.clone())
    }

    /// 业务作用: 为已预留的具名节点取得与当前发布者绑定的短时提交凭据。
    ///
    /// 参数说明:
    /// - `slot`：本次业务逻辑服务确定的来源发布槽。
    /// - `binding`：该候选快照获准读取的精确来源和转换策略。
    /// - `endpoint`：已完成当前候选层复核的同一节点。
    ///
    /// 返回: 同一端点仍有新鲜证据时获得待提交凭据，最终发送还须在发布门内复验。
    #[cfg(feature = "plugin-processor")]
    pub(super) fn endpoint_permit(
        self: &Arc<Self>,
        slot: &str,
        binding: BindingIdentity,
        endpoint: &Arc<UpstreamInstance>,
    ) -> Option<EndpointPermit> {
        let directory = self.services.load();
        let state = directory.get(slot)?;
        if state.availability(Some(binding), 0, Instant::now()) != Availability::Available
            || !state
                .instances
                .iter()
                .any(|node| Arc::ptr_eq(node, endpoint))
        {
            return None;
        }
        Some(EndpointPermit {
            store: self.clone(),
            slot: Arc::from(slot),
            binding,
            owner: state.owner.clone(),
            endpoint: endpoint.clone(),
        })
    }

    /// 业务作用：为一个 native 注册订阅取得唯一发布权，同时撤销同名旧写者。
    ///
    /// 参数说明：
    /// - `service`：当前逻辑服务名。
    /// - `binding`：同一已发布配置的来源及转换身份。
    ///
    /// 返回：只能写当前服务的发布句柄；换代不会把旧结果视为新发现，也不延长旧事实期限。
    pub(crate) fn claim_service(
        self: &Arc<Self>,
        service: &str,
        binding: BindingIdentity,
    ) -> ServicePublisher {
        let owner = Arc::new(());
        let _write = self
            .write_lock
            .lock()
            .expect("dynamic upstream write lock poisoned");
        let mut next = self.services.load().as_ref().clone();
        // 新 owner 先进入同一目录，旧发布、触活和退出随后都必须在这个门内失权。
        install_owner(&mut next, service, binding, &owner);
        self.services.store(Arc::new(next));
        ServicePublisher {
            store: self.clone(),
            service: Arc::from(service),
            binding,
            owner,
        }
    }

    /// 业务作用：为 EDS 原子批次接管完整服务集合，并撤销本代不再拥有的旧 EDS 服务。
    ///
    /// 参数说明：
    /// - `bindings`：本代已冻结的全部逻辑服务映射。
    ///
    /// 返回：只能整批发布这些映射的句柄；相同绑定沿用已确认 LKG 的原时间，不伪造一次新确认。
    #[cfg(feature = "xds-client")]
    pub(crate) fn claim_xds(
        self: &Arc<Self>,
        bindings: HashMap<String, BindingIdentity>,
    ) -> XdsPublisher {
        let owner = Arc::new(());
        let mut active = self
            .write_lock
            .lock()
            .expect("dynamic upstream write lock poisoned");
        let mut next = self.services.load().as_ref().clone();
        // 整批先切换权威，再发布目录；旧 stream 不能在新代领取后提交部分旧资源或续期。
        *active = Some(owner.clone());
        next.retain(|name, state| !state.binding.xds || bindings.contains_key(name));
        for (name, binding) in &bindings {
            install_owner(&mut next, name, *binding, &owner);
        }
        self.services.store(Arc::new(next));
        XdsPublisher {
            store: self.clone(),
            bindings: Arc::new(bindings),
            owner,
        }
    }

    /// 业务作用：在当前配置关闭 EDS 发布时撤销其同步权威，避免只中止任务后仍有迟到写入。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：清除当前 EDS 事实并停止后续写权；native 注册中心条目保持各自 owner。
    #[cfg(feature = "xds-client")]
    pub(crate) fn revoke_xds(&self) {
        let mut active = self
            .write_lock
            .lock()
            .expect("dynamic upstream write lock poisoned");
        // 先撤销令牌再移除目录；旧 EDS 句柄既不能发布，也不能覆盖 native 已接管的服务。
        *active = None;
        let mut next = self.services.load().as_ref().clone();
        next.retain(|_, state| !state.binding.xds);
        self.services.store(Arc::new(next));
    }
}

#[derive(Clone)]
pub(super) struct DynamicServiceState {
    pub(super) instances: Arc<[Arc<UpstreamInstance>]>,
    pub(super) updated_at: Instant,
    /// 受管中心给出的绝对证据截止，后台调度延迟不能延长路由资格。
    pub(super) valid_until: Option<Instant>,
    pub(super) binding: BindingIdentity,
    pub(super) confirmed: bool,
    pub(super) last_query: Arc<Mutex<Option<super::centers::Query>>>,
    /// 已发布配置授予的当前凭据；未对账时使用本代转换规格中的初始材料。
    tls_authority: Option<credentials::TlsAuthority>,
    owner: Arc<()>,
}

#[derive(PartialEq, Eq)]
pub(super) enum Availability {
    Missing,
    Stale,
    Available,
}

impl DynamicServiceState {
    /// 业务作用：对数据面与管理观测使用同一绑定、确认及陈旧判据，未知不伪装成零实例。
    ///
    /// 参数说明：
    /// - `binding`：当前服务要求的配置身份。
    /// - `stale_ttl_ms`：允许沿用确认事实的期限。
    /// - `now`：本次目录读取冻结的时间。
    ///
    /// 返回：未获当前绑定确认时未知，超过 TTL 时过期，其余包括已确认空集均为可观察事实。
    pub(super) fn availability(
        &self,
        binding: Option<BindingIdentity>,
        stale_ttl_ms: u64,
        now: Instant,
    ) -> Availability {
        if binding != Some(self.binding) || !self.confirmed {
            // 旧来源和未确认空槽没有当前读权，不能暴露旧数量或把缺证据说成健康。
            return Availability::Missing;
        }
        if self.valid_until.is_some_and(|deadline| now >= deadline)
            || (stale_ttl_ms != 0
                && now.saturating_duration_since(self.updated_at).as_millis()
                    > u128::from(stale_ttl_ms))
        {
            return Availability::Stale;
        }
        Availability::Available
    }
}

/// 业务作用：在串行发布门内转交或建立单服务槽位，同绑定沿用确认事实，换绑定撤销旧实例。
///
/// 参数说明：
/// - `next`：尚未发布的完整目录。
/// - `service`：被接管的逻辑服务。
/// - `binding`：新写者获准发布的来源身份。
/// - `owner`：本次新领取的唯一令牌。
///
/// 返回：原地建立新 owner；领取自身不是发现确认，不推进被保留事实的时间。
fn install_owner(
    next: &mut HashMap<String, DynamicServiceState>,
    service: &str,
    binding: BindingIdentity,
    owner: &Arc<()>,
) {
    if let Some(state) = next
        .get_mut(service)
        .filter(|state| state.binding == binding)
    {
        state.owner = owner.clone();
        state.last_query = Arc::new(Mutex::new(None));
        return;
    }
    // 来源或转换语义改变后必须重新取得确认；空槽表示未知，不冒充注册中心返回空集。
    next.insert(
        service.to_owned(),
        DynamicServiceState {
            instances: Arc::from([]),
            updated_at: Instant::now(),
            valid_until: None,
            binding,
            confirmed: false,
            last_query: Arc::new(Mutex::new(None)),
            tls_authority: None,
            owner: owner.clone(),
        },
    );
}

/// 业务作用：冻结一次真实发现结果，保留同一端点的启动与反馈代际，身份仅在控制面分配。
///
/// 参数说明：
/// - `service`：拥有这些实例的逻辑服务。
/// - `previous`：同绑定、同 owner 下原已确认实例。
/// - `instances`：完整转换和校验通过的端点。
///
/// 返回：共享不可变实例切片。证据断档时分配新的反馈代际，语义相同且证据连续时才沿用原端点。
fn freeze_instances(
    service: &str,
    previous: &DynamicServiceState,
    instances: Vec<UpstreamInstance>,
) -> Arc<[Arc<UpstreamInstance>]> {
    let has_continuity =
        previous.confirmed && previous.valid_until.is_none_or(|end| Instant::now() < end);
    instances
        .into_iter()
        .map(|mut instance| {
            if let Some(authority) = &previous.tls_authority {
                // 固定绑定已经核对材料及授权策略；旧订阅规格不能把成功续租的截止点倒退。
                instance.tls_profile = authority.profile.clone();
            }
            if let Some(old) = previous
                .instances
                .iter()
                .find(|old| old.health_key == instance.health_key)
            {
                instance.created_at = old.created_at;
                // 来源证据断档后不能让旧带外流在新观察恢复时继续写入原反馈代际。
                if has_continuity {
                    instance.feedback_generation = old.feedback_generation;
                }
                // 普通保鲜不替换未改变的端点身份。断档或材料变化后，旧选择不能采纳新确认。
                if has_continuity
                    && old
                        .tls_profile
                        .as_ref()
                        .and_then(|tls| tls.client_identity_not_after)
                        == instance
                            .tls_profile
                            .as_ref()
                            .and_then(|tls| tls.client_identity_not_after)
                    && super::semantic::same_instance(old, &instance)
                {
                    return old.clone();
                }
            }
            instance.bind_feedback_service(service);
            Arc::new(instance)
        })
        .collect::<Vec<_>>()
        .into()
}
