//! 子协议在握手时冻结，消息处理和关闭观察只能使用该会话原有的许可。

use super::{Call, FrameView, RequestRejected};
use bytes::Bytes;
use futures::{stream::FuturesUnordered, StreamExt};
use http::{header::SEC_WEBSOCKET_PROTOCOL, request::Parts, HeaderMap, HeaderValue, StatusCode};
use naway_plugin::headers::WebSocketView;
use std::sync::{
    atomic::{AtomicU16, Ordering},
    Arc,
};
use tokio::sync::Semaphore;

static OBSERVERS: Semaphore = Semaphore::const_new(64);

#[derive(Clone)]
pub(crate) struct WebSocketOffer {
    call: Arc<Call>,
    observer: Option<Arc<Call>>,
    protocol: HeaderValue,
}

pub(crate) struct WebSocketSession {
    offer: WebSocketOffer,
    code: AtomicU16,
    #[cfg(feature = "plugin-processor")]
    revalidation: Option<super::super::processor::session::Check>,
}

impl Call {
    /// 业务作用: 在业务握手前按客户端顺序挑选已批准的子协议，检查必要许可并冻结双向处理上下文。
    ///
    /// 参数说明:
    /// - `parts`：尚未发送的握手请求，成功后只保留唯一可供上游选择的子协议。
    ///
    /// 返回: 成功时将授权随请求移交给握手路径。没有交集或插件拒绝返回 403，执行失败或失权返回 503。
    pub(super) async fn websocket_offer(&mut self, parts: &mut Parts) -> Result<(), StatusCode> {
        let unavailable = StatusCode::SERVICE_UNAVAILABLE;
        let allowed = self
            .plan
            .steps
            .iter()
            .find_map(|step| {
                let protocols = &step.binding.contract.ws_protocols;
                (!protocols.is_empty()).then_some(protocols)
            })
            .ok_or(unavailable)?;
        // 未批准的子协议可能承载客户端私有信息，不能将完整提议列表交给脚本。
        let protocol = parts
            .headers
            .get_all(SEC_WEBSOCKET_PROTOCOL)
            .iter()
            .filter_map(|value| value.to_str().ok())
            .flat_map(|list| list.split(','))
            .map(str::trim)
            .find(|name| allowed.contains(*name))
            .ok_or(StatusCode::FORBIDDEN)?
            .to_owned();
        let selected = HeaderValue::from_str(&protocol).map_err(|_| unavailable)?;
        self.ws = Some(WebSocketView::Upgrade {
            protocol,
        });
        let decision = self.phase("ws_upgrade", None, &mut HeaderMap::new()).await;
        self.ws = None;
        decision.map_err(|error| {
            if error.is::<RequestRejected>() {
                StatusCode::FORBIDDEN
            } else {
                unavailable
            }
        })?;
        let mut close = false;
        for (position, step) in self.plan.steps.iter().enumerate() {
            close |= step.binding.contract.ws_close;
            self.used[position] |= step.binding.contract.ws_message;
        }
        #[cfg(feature = "plugin-processor")]
        if let Some(operation) = &self.plan.session_revalidation {
            self.used[operation.position] = true;
        }
        // 关闭观察独立取得许可，撤销只读观察不能让握手或业务消息被拒绝。
        let observer = if close {
            self.plan
                .generation
                .acquire_for(&self.plan, &self.method, Some("ws_close"))
                .ok()
                .map(|lease| {
                    let mut call = self.clone();
                    call.lease = Arc::new(lease);
                    call.used.fill(false);
                    Arc::new(call)
                })
        } else {
            None
        };
        // 在同一授权读门内缩小实际请求头并移交处理权限，不能将未批准的选择留给上游。
        let _gate = self.lease.validate(&self.used).map_err(|_| unavailable)?;
        parts
            .headers
            .insert(SEC_WEBSOCKET_PROTOCOL, selected.clone());
        parts.extensions.insert(WebSocketOffer {
            call: Arc::new(self.clone()),
            observer,
            protocol: selected,
        });
        Ok(())
    }
}

impl WebSocketOffer {
    /// 业务作用: 在发送握手与接受升级的两个边界分别核验唯一子协议和必要的会话授权。
    ///
    /// 参数说明:
    /// - `headers`：待发送的握手请求或待交付的升级响应字段。
    ///
    /// 返回: 子协议唯一、逐字匹配且业务许可保持连续时为真，否则拒绝移交。
    pub(crate) fn accepts(&self, headers: &HeaderMap) -> bool {
        let mut values = headers.get_all(SEC_WEBSOCKET_PROTOCOL).iter();
        if values.next() != Some(&self.protocol) || values.next().is_some() {
            return false;
        }
        #[cfg(feature = "plugin-processor")]
        if self.call.plan.session_revalidation.is_some() {
            // 两侧升级必须在原会话计划仍活动时成立，迟到握手不能开启新的受管会话。
            return self.call.lease.validate_session(&self.call.used).is_ok();
        }
        self.call.lease.validate(&self.call.used).is_ok()
    }

    /// 业务作用: 双端升级都成功后建立独占收尾权，无升级的握手没有会话终态。
    /// 参数说明: 无。
    /// 返回: 保持原请求处理许可的会话，初始没有可证明的关闭码。
    pub(crate) fn open(self) -> WebSocketSession {
        WebSocketSession {
            #[cfg(feature = "plugin-processor")]
            revalidation: super::super::processor::session::Check::start(
                &self.call.lease,
                &self.call.used,
                &self.call.trace,
            ),
            offer: self,
            code: AtomicU16::new(0),
        }
    }
}

impl WebSocketSession {
    /// 业务作用: 监听必要授权和定时复验，空闲时撤权或寿命耗尽也必须中止两个方向。
    /// 参数说明: 无。
    /// 返回: 任一必要许可失效或定时复验收紧会话至关闭时完成。
    pub(crate) async fn revoked(&self) {
        let call = &self.offer.call;
        let mut waiting = FuturesUnordered::new();
        for (slot, used) in call.lease.slots.iter().zip(&call.used) {
            if let Some(slot) = slot.as_ref().filter(|_| *used) {
                waiting.push(slot.revoked());
            }
        }
        #[cfg(feature = "plugin-processor")]
        if let Some(check) = &self.revalidation {
            // 撤权通知和定时复验都能结束空闲会话，先发生的结果取得传输关闭权。
            tokio::select! {
                _ = waiting.next() => {},
                _ = check.closed() => {},
            }
            return;
        }
        waiting.next().await;
    }

    /// 业务作用: 按方向处理一条已重组和解压的消息，保持文本与二进制类别以及原会话许可。
    ///
    /// 参数说明:
    /// - `from_client`：客户端发往业务上游时为真。
    /// - `text`：宿主已经校验的原始消息类别。
    /// - `index`：当前方向的逻辑消息序号。
    /// - `payload`：无帧头和掩码的完整消息字节。
    ///
    /// 返回: 通过所有策略的有界字节，拒绝和执行故障分别使协议层发起策略关闭或内部错误关闭。
    pub(crate) async fn message(
        &self,
        from_client: bool,
        text: bool,
        index: u32,
        payload: Bytes,
    ) -> Result<Bytes, crate::protocols::ws_frame::FrameError> {
        use crate::protocols::ws_frame::FrameError;
        #[cfg(feature = "plugin-processor")]
        if self
            .revalidation
            .as_ref()
            .is_some_and(|check| !check.valid())
        {
            // 寿命或授权已结束时不能启动新的消息处理。
            return Err(FrameError::PolicyDenied);
        }
        let mut call = self.offer.call.as_ref().clone();
        call.frame = Some(FrameView {
            index,
            end_of_stream: false,
        });
        call.ws = Some(WebSocketView::Message {
            text,
        });
        call.body = Some(payload);
        let phase = if from_client {
            "ws_message_in"
        } else {
            "ws_message_out"
        };
        call.phase(phase, None, &mut HeaderMap::new())
            .await
            .map_err(|error| {
                if error.is::<RequestRejected>() {
                    FrameError::PolicyDenied
                } else {
                    FrameError::PluginFailure
                }
            })?;
        #[cfg(feature = "plugin-processor")]
        if self
            .revalidation
            .as_ref()
            .is_some_and(|check| !check.valid())
        {
            // 消息插件可能跨过授权期限，拒绝迟到结果以保持原会话边界。
            return Err(FrameError::PolicyDenied);
        }
        call.body.take().ok_or(FrameError::PluginFailure)
    }

    /// 业务作用: 记录宿主确定的策略码或首个通过校验的对端关闭码，避免后续半关闭覆盖原因。
    ///
    /// 参数说明:
    /// - `code`：协议层确认的关闭码。
    ///
    /// 返回: 首个可用原因保存至会话结束，只读观察不会接触对端描述文本。
    pub(crate) fn closing(&self, code: u16) {
        let _ = self
            .code
            .compare_exchange(0, code, Ordering::AcqRel, Ordering::Acquire);
    }
}

impl Drop for WebSocketSession {
    /// 业务作用: 双向任务退出或被取消后安排一次独立的关闭通知，并归还原有业务许可。
    /// 参数说明: 无。
    /// 返回: 已取得观察资格时按容量投递。停机、超载或撤权不阻塞连接回收。
    fn drop(&mut self) {
        let Some(observer) = self.offer.observer.take() else {
            return;
        };
        let (Ok(handle), Ok(permit)) = (
            tokio::runtime::Handle::try_current(),
            OBSERVERS.try_acquire(),
        ) else {
            return;
        };
        let code = self.code.load(Ordering::Acquire);
        handle.spawn(async move {
            let _permit = permit;
            let mut call = observer.as_ref().clone();
            call.ws = Some(WebSocketView::Close {
                code: (code != 0).then_some(code),
            });
            let _ = call.phase("ws_close", None, &mut HeaderMap::new()).await;
        });
    }
}
