//! 条件检查与持久动作占用同一个运行态目标槽，共同容量不能因只读用途而绕开。

use super::{inspection_delivery, Offer};
use crate::{
    admin::management::{protocol, Manager},
    control::runtime_actions::command::Phase,
};
use nasa::grpc::Status;
use std::sync::Arc;

#[derive(Clone)]
pub(in crate::admin::management) enum Slot {
    Action(Arc<Offer>),
    Inspection(Arc<inspection_delivery::Offer>),
}

impl Slot {
    /// 业务作用：让共同接收门对检查采用就绪要求，查询旧收据仍保留其原有独立语义。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：执行槽的原阶段，或只读检查所需的严格当前资格阶段。
    pub(in crate::admin::management) fn phase(&self) -> Phase {
        match self {
            Self::Action(offer) => offer.phase(),
            Self::Inspection(_) => Phase::Prepare,
        }
    }

    /// 业务作用：在共享槽内分派精确会话与窗口门，心跳不能把一种用途换成另一种用途。
    ///
    /// 参数说明：
    /// - `manager`：实际接收 owner。
    /// - `node`：证书绑定节点。
    /// - `boot`：本次原启动。
    /// - `session`：当前随机会话。
    /// - `message`：结果声明的精确消息，心跳省略。
    ///
    /// 返回：原用途的当前授权结果；不改变槽或新鲜度。
    pub(in crate::admin::management) fn authorize(
        &self,
        manager: &Manager,
        node: &str,
        boot: &str,
        session: &[u8],
        message: Option<&str>,
    ) -> Result<(), Status> {
        match self {
            Self::Action(offer) => offer.authorize(manager, node, boot, session, message),
            Self::Inspection(offer) => offer.authorize(manager, node, boot, session, message),
        }
    }

    /// 业务作用：只交付槽中原用途的一个消息，不能同时交付检查和执行。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：至多一个非空字段的有界消息副本。
    pub(in crate::admin::management) fn wire(
        &self,
    ) -> (
        Option<protocol::RuntimeActionOffer>,
        Option<protocol::RuntimeInspectionOffer>,
    ) {
        match self {
            Self::Action(offer) => (Some(offer.wire()), None),
            Self::Inspection(offer) => (None, Some(offer.wire())),
        }
    }
}
