//! UDP 数据报按会话和方向独立计数。执行器只看到限量元数据，无权接触或重写网络地址。

use super::{Call, RequestRejected, Trace};
use crate::config::GatewaySnapshot;
use anyhow::{ensure, Result};
use futures::{stream::FuturesUnordered, StreamExt};
use http::{HeaderMap, Method};
use naway_plugin::headers::{UdpReason, UdpView};
use tokio::sync::Semaphore;

static OBSERVERS: Semaphore = Semaphore::const_new(64);

/// 单一 UDP 会话的执行权限和计数，关闭后不能交给相同来源的新会话。
pub struct UdpSession {
    call: Box<Call>,
    observer: Option<Box<Call>>,
    index: [u32; 2],
    allowed: u64,
    sent: u64,
    dropped: u64,
    reason: UdpReason,
}

impl UdpSession {
    /// 业务作用: 在上游选址和会话创建之前验证本次来源，冻结监听器同代的报文权限。
    ///
    /// 参数说明:
    /// - `snapshot`：接收首包时已经复核工作区和来源的业务快照。
    /// - `listener`：真实监听器标识。
    /// - `ipv6`：来源是否为 IPv6。
    /// - `request_id`：本会话的宿主关联标识。
    ///
    /// 返回: 无绑定时保留宿主路径。准入拒绝、执行故障或失权时不创建业务会话与结束观察。
    pub async fn open(
        snapshot: &GatewaySnapshot,
        listener: &str,
        ipv6: bool,
        request_id: &str,
    ) -> Result<Option<Self>> {
        let Some(plan) = snapshot
            .plugins
            .listeners
            .get(listener)
            .filter(|plan| !plan.steps.is_empty())
        else {
            return Ok(None);
        };
        let method = Method::from_bytes(b"UDP")?;
        // 先取得全部业务许可，首包不能在逐报文裁决缺席时创建后端套接字。
        let lease = plan.generation.acquire(plan, &method)?;
        let mut call = Box::new(Call::with_lease(
            plan,
            method.clone(),
            request_id,
            snapshot.version,
            lease,
            Trace::default(),
        ));
        for (position, step) in plan.steps.iter().enumerate() {
            call.used[position] = step.binding.contract.udp_datagram;
        }
        call.udp = Some(UdpView::Open {
            ipv6,
        });
        call.phase("udp_session_open", None, &mut HeaderMap::new())
            .await?;
        call.udp = None;
        // 结束观察独立持有只读权限，撤权或过载不会让已批准的转发失去资格。
        let observer = if plan
            .steps
            .iter()
            .any(|step| step.binding.contract.udp_close)
        {
            plan.generation
                .acquire_for(plan, &method, Some("udp_session_close"))
                .ok()
                .map(|lease| {
                    Box::new(Call::with_lease(
                        plan,
                        method,
                        request_id,
                        snapshot.version,
                        lease,
                        Trace::default(),
                    ))
                })
        } else {
            None
        };
        // 观察权等待结束后再次复核业务权限，同步读门不能跨越后续网络等待。
        drop(call.lease.validate(&call.used)?);
        Ok(Some(Self {
            call,
            observer,
            index: [0, 0],
            allowed: 0,
            sent: 0,
            dropped: 0,
            reason: UdpReason::Cancelled,
        }))
    }

    /// 业务作用: 等待必要的业务授权失效，使空闲会话也可被回收。
    /// 参数说明: 无。
    /// 返回: 首次撤销业务权限时就绪，仅有观察权时始终等待。
    pub fn revoked(&self) -> impl std::future::Future<Output = ()> + Send + 'static {
        let lease = self.call.lease.clone();
        let used = self.call.used.clone();
        async move {
            let mut waiting = FuturesUnordered::new();
            for (slot, used) in lease.slots.iter().zip(used) {
                if let Some(slot) = slot.as_ref().filter(|_| used) {
                    waiting.push(slot.revoked());
                }
            }
            if waiting.next().await.is_none() {
                std::future::pending::<()>().await;
            }
        }
    }

    /// 业务作用: 在首包和后续每次发送前按方向执行独立准入，不把策略拒绝视为后端失败。
    ///
    /// 参数说明:
    /// - `from_client`：客户端发往上游时为真。
    /// - `bytes`：本次完整报文的字节数，允许为空。
    ///
    /// 返回: 允许发送时为真，明确拒绝时仅丢弃当前报文。故障、失权或序号耗尽时必须停止本会话。
    pub async fn allow(&mut self, from_client: bool, bytes: usize) -> Result<bool> {
        ensure!(bytes <= 65507, "invalid UDP datagram length");
        let index = &mut self.index[usize::from(from_client)];
        *index = index
            .checked_add(1)
            .ok_or_else(|| anyhow::anyhow!("UDP sequence exhausted"))?;
        self.call.udp = Some(UdpView::Datagram {
            from_client,
            index: *index,
            bytes: bytes as u32,
        });
        let result = self
            .call
            .phase("udp_datagram", None, &mut HeaderMap::new())
            .await;
        self.call.udp = None;
        match result {
            Ok(()) => {
                // 即使未配置逐报文入口，准入许可在真正发送前也要保持有效。
                let _gate = self.call.lease.validate(&self.call.used)?;
                self.allowed += 1;
                Ok(true)
            }
            Err(error) if error.is::<RequestRejected>() => {
                self.dropped += 1;
                Ok(false)
            }
            Err(error) => Err(error),
        }
    }

    /// 业务作用: 单独登记套接字已经完成的发送，避免把排队或超时计为成功。
    /// 参数说明: 无。
    /// 返回: 当前会话实际发送报文数增加一次，零长度报文同样计数。
    pub fn sent(&mut self) {
        self.sent += 1;
    }

    /// 业务作用: 在宿主结算和移除目录项后确定本会话的关闭原因。
    ///
    /// 参数说明:
    /// - `reason`：由宿主的期限、控制信号或传输结果确定的终态。
    ///
    /// 返回: 消费会话并安排一次只读观察，未正常收尾的任务由释放路径记录取消。
    pub fn finish(mut self, reason: UdpReason) {
        self.reason = reason;
    }
}

impl Drop for UdpSession {
    /// 业务作用: 当所属任务结束或被取消时归还执行权限并提交一次有界的会话摘要。
    /// 参数说明: 无。
    /// 返回: 缺少观察者、停机或容量不足时放弃通知，不延迟套接字回收。
    fn drop(&mut self) {
        let Some(mut observer) = self.observer.take() else {
            return;
        };
        let (Ok(handle), Ok(permit)) = (
            tokio::runtime::Handle::try_current(),
            OBSERVERS.try_acquire(),
        ) else {
            return;
        };
        observer.udp = Some(UdpView::Close {
            reason: self.reason,
            allowed: self.allowed,
            sent: self.sent,
            dropped: self.dropped,
        });
        handle.spawn(async move {
            let _permit = permit;
            let _ = observer
                .phase("udp_session_close", None, &mut HeaderMap::new())
                .await;
        });
    }
}
