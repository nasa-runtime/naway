//! 独立处理器和网关共享的消息契约。先核对原始消息，再向业务代码交付类型化输入。

#[cfg(feature = "client")]
mod client;
mod wire;
#[cfg(feature = "client")]
pub use client::Processor;
pub use wire::{decode, InvalidMessage};

pub mod v1 {
    tonic::include_proto!("naway.extensions.v1");
}
