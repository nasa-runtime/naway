//! 公共响应缓存只接收经批准的有限分区和更严格的回填上限。

use super::{Call, Lease, Plan};
use crate::cache::http::HttpCachePolicy;
use anyhow::{ensure, Result};
use http::{HeaderMap, HeaderName, StatusCode};
use sha2::{Digest, Sha256};
use std::{sync::Arc, time::Duration};

#[derive(Clone)]
pub(super) struct Decision {
    pub(super) skip: bool,
    pub(super) partition: Option<String>,
    pub(super) ttl_ms: Option<u64>,
}

#[derive(Clone)]
pub(crate) struct CacheApproval {
    pub(crate) ttl: Option<Duration>,
    lease: Arc<Lease>,
    used: Vec<bool>,
    #[cfg(feature = "plugin-processor")]
    fill_slot: Option<Arc<tokio::sync::OwnedSemaphorePermit>>,
}

impl CacheApproval {
    /// 业务作用: 识别需要等真实回填权限复验后才可对读者开放的缓存表示。
    ///
    /// 参数说明: 无。
    ///
    /// 返回: 该表示持有前台未命中准入名额时为真。
    #[cfg(feature = "plugin-processor")]
    pub(crate) fn gates_visibility(&self) -> bool {
        self.fill_slot.is_some()
    }

    /// 业务作用: 在同步权限门内开放已经完成存储准备的公共表示。
    ///
    /// 参数说明:
    /// - `publish`：将单份确定的本机表示设为可读取。
    ///
    /// 返回: 原代仍有发布权限时开放该表示，失权则保持不可见。
    #[cfg(feature = "plugin-processor")]
    pub(crate) fn publish_fill(&self, publish: impl FnOnce()) -> bool {
        let Ok(_gate) = self.lease.validate_active(&self.used) else {
            return false;
        };
        publish();
        true
    }

    /// 业务作用: 在真实正文结束和共享存储之前重新确认本次缓存决策仍获授权。
    /// 参数说明: 无。
    /// 返回: 参与该表示的许可都未中断时为真，失效时必须丢弃回填。
    pub(crate) fn valid(&self) -> bool {
        #[cfg(feature = "plugin-processor")]
        if self.lease.plan.cache_fill_used(&self.used) {
            return self.lease.validate_active(&self.used).is_ok();
        }
        self.lease.validate(&self.used).is_ok()
    }
}

impl Plan {
    /// 业务作用: 识别实际通过前台回填批准的请求，限定回源与存储的同代复验。
    ///
    /// 参数说明:
    /// - `used`：该请求已取得的阶段许可。
    ///
    /// 返回: 当前请求使用过本路由的真实缓存未命中入口时为真。
    #[cfg(feature = "plugin-processor")]
    pub(in crate::extensions::platform) fn cache_fill_used(&self, used: &[bool]) -> bool {
        self.cache_miss.as_ref().is_some_and(|op| used[op.position])
    }

    /// 业务作用: 只允许公开、可确定表示归属的 HTTP 路由与缓存插件共同使用。
    ///
    /// 参数说明:
    /// - `policy`：路由上显式启用的原生公共缓存策略。
    ///
    /// 返回: 阶段、方法与原生隔离维度均可核实时通过，否则拒绝发布。
    pub(crate) fn check_http_cache(&self, policy: Option<&HttpCachePolicy>) -> Result<()> {
        let enabled = self.steps.iter().any(|step| {
            matches!(
                step.binding.binding.phase.as_str(),
                "cache_lookup" | "cache_store" | "cache_miss_admit"
            )
        });
        ensure!(
            enabled == policy.is_some(),
            "cache hooks require an explicit public cache and vice versa on plugin routes"
        );
        let Some(policy) = policy else {
            return Ok(());
        };
        for step in &self.steps {
            let entry = &step.binding;
            match entry.binding.phase.as_str() {
                "cache_lookup" | "cache_store" | "cache_miss_admit" => {
                    ensure!(
                        entry
                            .methods
                            .iter()
                            .all(|method| matches!(method.as_str(), "GET" | "HEAD")),
                        "public cache hooks require GET or HEAD"
                    );
                    for field in &entry.contract.read_headers {
                        // 插件不能用较粗的枚举值替代原生 Vary，也不能读取凭据、客户端身份或任意私有字段。
                        ensure!(
                            matches!(field.as_str(), "accept" | "accept-language")
                                && policy.covers_vary(&HeaderName::from_bytes(field.as_bytes())?),
                            "cache input requires a public negotiation field covered by vary"
                        );
                    }
                }
                // 后台刷新使用上游传输管线，不能代替本地处理器生成缓存表示。
                "handle" if !policy.stale_enabled() => {}
                // 熔断许可只覆盖当前前台回源，缓存刷新不能继承或绕过同一许可。
                "circuit_acquire" | "circuit_record" | "fallback_select"
                    if !policy.stale_enabled() => {}
                // 最终头在命中和未命中时分别执行，不能进入缓存的原始表示。
                "response_headers" | "prepare" | "activate" | "drain" | "dispose" | "complete"
                | "on_error" => {}
                _ => anyhow::bail!("plugin phase incompatible with public cache"),
            }
        }
        Ok(())
    }
}

impl Call {
    /// 业务作用: 识别必须对本次公共表示回填单独授权的路由。
    ///
    /// 参数说明: 无。
    ///
    /// 返回: 该缓存关联固定回填策略时为真。
    #[cfg(feature = "plugin-processor")]
    pub(crate) fn has_cache_miss_policy(&self) -> bool {
        self.plan.cache_miss.is_some()
    }

    /// 业务作用: 对已声明旁路协议的路由，只允许明确的公共重新验证进入实际发送门禁。
    ///
    /// 参数说明:
    /// - `parts`：需要单独获得发送权的当前 HTTP 请求。
    /// - `public_revalidation`：缓存确认本次只因公开表示的重新验证指令而不使用缓存。
    ///
    /// 返回: 已配置旁路协议时返回本次裁决，缺少明确原因或许可时拒绝；未配置时沿用原有路由动作。
    #[cfg(feature = "plugin-processor")]
    pub(crate) fn admit_cache_bypass(
        &mut self,
        parts: &mut http::request::Parts,
        public_revalidation: bool,
    ) -> Option<bool> {
        use super::super::model::CacheMissBypassMode;

        let mode = self.plan.cache_miss.as_ref()?.bypass?;
        // 只在可证明的公开重新验证中申请回源，拒绝和未知原因直接关闭发送路径。
        Some(
            mode == CacheMissBypassMode::Revalidate
                && public_revalidation
                && self.admit_cache_miss(parts, false),
        )
    }

    /// 业务作用: 在完成真实查找和并发等待后决定是否允许本次回填回源。
    ///
    /// 参数说明:
    /// - `parts`：稍后交给普通 HTTP 传输的原请求。
    /// - `refresh`：是否为独立的旧表示刷新动作。
    ///
    /// 返回: 未配置或同代回填许可已绑定到真实发送时为真，拒绝时不得保留回填领导权。
    #[cfg(feature = "plugin-processor")]
    pub(crate) fn admit_cache_miss(
        &mut self,
        parts: &mut http::request::Parts,
        refresh: bool,
    ) -> bool {
        use std::sync::atomic::Ordering;

        let Some(op) = &self.plan.cache_miss else {
            return true;
        };
        let position = op.position;
        let step = &self.plan.steps[position];
        let span = self.trace.span("binding", Some(position), None);
        let mut used = self.used.clone();
        used[position] = true;
        step.metrics.calls.fetch_add(1, Ordering::Relaxed);
        let reserved = {
            let gate = self.lease.validate_active(&used);
            let capacity = self.lease.slots[position]
                .as_ref()
                .and_then(|slot| slot.permit().ok());
            if gate.is_ok() && capacity.is_some() {
                span.dispatched();
                op.reserve(refresh)
            } else {
                None
            }
        };
        if let Some(reservation) = reserved {
            // 同一许可随请求进入真实发送和 EOF 回填，期间失权时丢弃尚未提交的操作。
            self.used = used;
            self.cache_fill_slot = Some(Arc::new(reservation));
            self.include_send_permissions(parts);
            step.metrics.continued.fetch_add(1, Ordering::Relaxed);
            span.finish("continued");
            true
        } else {
            step.metrics.denied.fetch_add(1, Ordering::Relaxed);
            span.finish("denied");
            false
        }
    }

    /// 业务作用: 派生使用独立同代授权的公开刷新，避免复用触发请求的身份、输出和发送资格。
    ///
    /// 参数说明:
    /// - `source`：本次命中的公开表示选择字段来源。
    /// - `request_id`：宿主分配给刷新工作的新关联标识。
    ///
    /// 返回: 有效计划可产生独立 GET 头部和受保护的调用，换代或失权时丢弃本次刷新。
    #[cfg(feature = "plugin-processor")]
    pub(crate) fn cache_refresh(
        &self,
        source: &http::request::Parts,
        request_id: &str,
    ) -> Option<(http::request::Parts, Box<Self>)> {
        // 查询参数没有公开字段声明，不能作为独立任务的重放材料。
        if source.uri.query().is_some() {
            return None;
        }
        let mut request = http::Request::new(());
        *request.uri_mut() = source.uri.clone();
        for name in [
            http::header::HOST,
            http::header::ACCEPT,
            http::header::ACCEPT_LANGUAGE,
        ] {
            for value in source.headers.get_all(&name) {
                request
                    .headers_mut()
                    .try_append(name.clone(), value.clone())
                    .ok()?;
            }
        }
        let (parts, ()) = request.into_parts();
        // 触发请求的快照仍可交付旧值，但只有活动代可以开始一条新的发送链。
        let lease = self
            .plan
            .generation
            .acquire_selected(&self.plan, &parts.method, Some(parts.uri.path()), None)
            .ok()?;
        let call = Self::with_lease(
            &self.plan,
            parts.method.clone(),
            request_id,
            self.generation,
            lease,
            super::super::trace::Trace::default(),
        );
        Some((parts, Box::new(call)))
    }

    /// 业务作用: 在原生请求资格成立后调用查询入口，将签名计划和可选有限分区统一加入存储摘要。
    ///
    /// 参数说明:
    /// - `native`：原生缓存按归属、目标、查询和 Vary 生成的摘要。
    /// - `headers`：当前请求的只读字段来源。
    ///
    /// 返回: 可供两级缓存和并发合并共同使用的摘要，未获准、跳过或执行失败时不读也不写。
    pub(crate) async fn cache_key(&mut self, native: &str, headers: &HeaderMap) -> Option<String> {
        let mut lookup = false;
        for (position, step) in self.plan.steps.iter().enumerate() {
            let entry = &step.binding;
            let phase = entry.binding.phase.as_str();
            if entry.contract.handle {
                // 本地终端可按方法生成不同表示，HEAD 不得复用 GET 的执行结果。命中同样需要终端许可。
                if self.method != http::Method::GET || !entry.methods.contains("GET") {
                    return None;
                }
                self.used[position] = true;
            }
            if matches!(phase, "cache_lookup" | "cache_store") {
                // 不能让未获准的 HEAD 借用 GET 生成的结果，写入入口失权时也停止使用旧表示。
                if !entry.methods.contains(self.method.as_str()) {
                    return None;
                }
                lookup |= phase == "cache_lookup";
                self.used[position] = true;
            }
        }
        if !self.cache_valid() {
            return None;
        }
        self.cache = None;
        let partition = if lookup {
            let mut projection = HeaderMap::new();
            for name in [http::header::ACCEPT, http::header::ACCEPT_LANGUAGE] {
                for value in headers.get_all(&name) {
                    projection.try_append(name.clone(), value.clone()).ok()?;
                }
            }
            self.phase("cache_lookup", None, &mut projection)
                .await
                .ok()?;
            let decision = self.cache.take()?;
            if decision.skip {
                return None;
            }
            decision.partition
        } else {
            None
        };
        // 异步回调结束后再确认归属，在同一个读门内冻结两级查询的完整键。
        let _gate = self.lease.validate(&self.used).ok()?;
        let fields =
            serde_json::to_vec(&("public-http-plugin", native, &self.plan.digest, partition))
                .ok()?;
        Some(format!("{:x}", Sha256::digest(fields)))
    }

    /// 业务作用: 为共享表示的读取或后台刷新重验查询阶段锁定的许可。
    /// 参数说明: 无。
    /// 返回: 当前请求已使用的授权和租约均有效时为真。
    pub(crate) fn cache_valid(&self) -> bool {
        self.lease.validate(&self.used).is_ok()
    }

    /// 业务作用: 仅为已通过原生响应资格判断的实体取得写入许可和新鲜期上限。
    ///
    /// 参数说明:
    /// - `status`：最终选中的业务响应状态。
    ///
    /// 返回: 需随实体保持到真实结束的许可，拒绝或失败时只放弃本次回填。
    pub(crate) async fn cache_store(&mut self, status: StatusCode) -> Option<CacheApproval> {
        self.cache = None;
        self.phase("cache_store", Some(status), &mut HeaderMap::new())
            .await
            .ok()?;
        let ttl = match self.cache.take() {
            Some(decision) if decision.skip => return None,
            Some(decision) => decision.ttl_ms.map(Duration::from_millis),
            None => None,
        };
        Some(CacheApproval {
            ttl,
            lease: self.lease.clone(),
            used: self.used.clone(),
            #[cfg(feature = "plugin-processor")]
            fill_slot: self.cache_fill_slot.take(),
        })
    }
}
