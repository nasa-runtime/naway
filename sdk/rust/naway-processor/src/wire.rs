//! 仅接受已协商协议中的数据类型，先核对原始消息再交给 Prost，避免重复单值被覆盖。

use bytes::Buf;
use prost::encoding::{decode_key, decode_varint, WireType};
use prost::{Message, Name};
use prost_reflect::{DescriptorPool, Kind, MessageDescriptor};
use std::collections::BTreeSet;
#[cfg(any(feature = "server", feature = "client"))]
use std::marker::PhantomData;
use std::sync::LazyLock;
#[cfg(any(feature = "server", feature = "client"))]
use tonic::{
    codec::{Codec, DecodeBuf, Decoder},
    Status,
};

static TYPES: LazyLock<DescriptorPool> = LazyLock::new(|| {
    DescriptorPool::decode(include_bytes!(concat!(env!("OUT_DIR"), "/processor.bin")).as_slice())
        .expect("编译时生成的处理器描述不可用")
});

const MAX_BYTES: usize = 256 * 1024;

/// 业务作用：向原生通道、远端调用及诊断信封提供相同的原始字节准入规则。
///
/// 参数说明:
/// - `source`：单个完整消息，不含传输帧头。
///
/// 返回：结构与单值字段均无歧义时返回消息，未注册类型、未知线型、缺失分支和超限均失败。
pub fn decode<T: Message + Name + Default>(source: &[u8]) -> Result<T, InvalidMessage> {
    let descriptor = TYPES
        .get_message_by_name(&T::full_name())
        .ok_or_else(malformed)?;
    if source.len() > MAX_BYTES {
        return Err(malformed());
    }
    let mut remaining = 2048;
    inspect(&descriptor, source, 0, &mut remaining)?;
    let message = T::decode(source).map_err(InvalidMessage::from)?;
    // 双向查询按整条流累计原始消息字节，拒绝可被重编码缩短的变体。
    if matches!(
        descriptor.full_name(),
        "naway.extensions.v1.LookupTurn" | "naway.extensions.v1.LookupAnswer"
    ) && source.len() != message.encoded_len()
    {
        return Err(malformed());
    }
    Ok(message)
}

#[derive(Debug, Clone, Copy)]
pub struct InvalidMessage;

impl std::error::Error for InvalidMessage {}

impl std::fmt::Display for InvalidMessage {
    /// 业务作用：报告格式不合规，不回显业务字段和输入。
    ///
    /// 参数说明:
    /// - `out`：接收固定错误描述的格式化器。
    ///
    /// 返回：写入固定描述或传播写出错误。
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.write_str("invalid processor message")
    }
}

impl From<prost::DecodeError> for InvalidMessage {
    /// 业务作用：抹去解码器附带的原始字段信息。
    ///
    /// 参数说明:
    /// - `_error`：不向业务日志传播的解码错误。
    ///
    /// 返回：只表明本次消息不可接收。
    fn from(_error: prost::DecodeError) -> Self {
        Self
    }
}

/// 业务作用：给调用方稳定的格式错误，不把输入字节或业务内容写入错误消息。
///
/// 参数说明: 无。
///
/// 返回：固定的结构校验失败原因。
fn malformed() -> InvalidMessage {
    InvalidMessage
}

/// 业务作用：依据每层描述检查字段类型、数量和互斥分支，拒绝默认解析会合并或丢弃的信息。
///
/// 参数说明:
/// - `descriptor`：本层消息的固定描述。
/// - `source`：受外层长度约束的本层字节。
/// - `depth`：从外层消息开始累计的嵌套层数。
/// - `remaining`：整条消息的剩余字段额度。
///
/// 返回：所有层均满足结构约束才允许解码。
fn inspect(
    descriptor: &MessageDescriptor,
    mut source: &[u8],
    depth: u8,
    remaining: &mut usize,
) -> Result<(), InvalidMessage> {
    if depth > 12 {
        return Err(malformed());
    }
    let mut fields = BTreeSet::new();
    let mut groups = BTreeSet::new();
    let mut names = BTreeSet::new();
    let mut counts = 0usize;
    while !source.is_empty() {
        *remaining = remaining.checked_sub(1).ok_or_else(malformed)?;
        let (tag, wire) = decode_key(&mut source)?;
        let field = descriptor.get_field(tag).ok_or_else(malformed)?;
        // 单值重复和同组分支重复都可能改变裁决。只有显式列表允许多次出现。
        if !field.is_list() && !fields.insert(tag) {
            return Err(malformed());
        }
        if let Some(group) = field.containing_oneof() {
            if !groups.insert(group.name().to_owned()) {
                return Err(malformed());
            }
        }
        match (wire, field.kind()) {
            (WireType::Varint, kind) => {
                let value = decode_varint(&mut source)?;
                if descriptor.full_name() == "naway.extensions.v1.ResponseHead"
                    && tag == 1
                    && !(100..=599).contains(&value)
                {
                    return Err(malformed());
                }
                let valid = match kind {
                    Kind::Uint64 | Kind::Sint64 => true,
                    Kind::Uint32 => u32::try_from(value).is_ok(),
                    Kind::Bool => value <= 1,
                    Kind::Enum(enumeration) => i32::try_from(value)
                        .ok()
                        .is_some_and(|n| n != 0 && enumeration.get_value(n).is_some()),
                    _ => false,
                };
                if !valid {
                    return Err(malformed());
                }
            }
            (WireType::LengthDelimited, kind) => {
                let len = usize::try_from(decode_varint(&mut source)?).map_err(|_| malformed())?;
                if len > source.remaining() {
                    return Err(malformed());
                }
                let (part, rest) = source.split_at(len);
                source = rest;
                match kind {
                    Kind::Bytes if descriptor.full_name() == "naway.extensions.v1.HeaderValues" => {
                        counts += 1;
                        if counts > 32
                            || std::str::from_utf8(part).is_err()
                            || part.iter().any(|b| (*b < 32 && *b != b'\t') || *b == 127)
                        {
                            return Err(malformed());
                        }
                    }
                    Kind::Bytes | Kind::String => {}
                    Kind::Message(child) => {
                        inspect(&child, part, depth + 1, remaining)?;
                        // 同名事实、头组和局部槽都不能由接收端自行挑选第一项或最后一项。
                        if field.is_list() {
                            let name = match child.full_name() {
                                "naway.extensions.v1.Attribute" => {
                                    crate::v1::Attribute::decode(part)?.name
                                }
                                "naway.extensions.v1.HeaderValues" => {
                                    let group = crate::v1::HeaderValues::decode(part)?;
                                    if group.name.bytes().any(|b| b.is_ascii_uppercase()) {
                                        return Err(malformed());
                                    }
                                    group.name
                                }
                                "naway.extensions.v1.TextProperty" => {
                                    let item = crate::v1::TextProperty::decode(part)?;
                                    let slot = item.slot.ok_or_else(malformed)?;
                                    if slot.contract.is_empty() || item.text.is_none() {
                                        return Err(malformed());
                                    }
                                    slot.name
                                }
                                "naway.extensions.v1.PropertySlot" => {
                                    crate::v1::PropertySlot::decode(part)?.name
                                }
                                _ => continue,
                            };
                            if name.is_empty() || name.len() > 128 || !names.insert((tag, name)) {
                                return Err(malformed());
                            }
                        }
                    }
                    _ => return Err(malformed()),
                }
            }
            _ => return Err(malformed()),
        }
    }
    if descriptor.full_name() == "naway.extensions.v1.HeaderValues" && counts == 0 {
        return Err(malformed());
    }
    // proto3 optional 的合成分组可以缺省，业务 oneof 必须选中唯一分支。
    if descriptor
        .oneofs()
        .any(|group| !group.is_synthetic() && !groups.contains(group.name()))
    {
        return Err(malformed());
    }
    Ok(())
}

#[cfg(any(feature = "server", feature = "client"))]
pub(crate) struct CheckedCodec<T, U>(PhantomData<(T, U)>);

#[cfg(any(feature = "server", feature = "client"))]
impl<T, U> Default for CheckedCodec<T, U> {
    /// 业务作用：为单次 gRPC 方法绑定固定的消息类型。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：不持有上一次调用状态的编解码器。
    fn default() -> Self {
        Self(PhantomData)
    }
}

#[cfg(any(feature = "server", feature = "client"))]
pub(crate) struct CheckedDecoder<U>(PhantomData<U>);

#[cfg(any(feature = "server", feature = "client"))]
impl<T: Message + Send + 'static, U: Message + Name + Default + Send + 'static> Codec
    for CheckedCodec<T, U>
{
    type Encode = T;
    type Decode = U;
    type Encoder = tonic_prost::ProstEncoder<T>;
    type Decoder = CheckedDecoder<U>;

    /// 业务作用：发出本地类型化消息，保持标准 Protobuf 编码。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：给当前消息使用的编码器。
    fn encoder(&mut self) -> Self::Encoder {
        tonic_prost::ProstEncoder::new(Default::default())
    }

    /// 业务作用：把原始结构检查固定在自动反序列化之前。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：只接收本方法所约定消息类型的解码器。
    fn decoder(&mut self) -> Self::Decoder {
        CheckedDecoder(PhantomData)
    }
}

#[cfg(any(feature = "server", feature = "client"))]
impl<U: Message + Name + Default + Send + 'static> Decoder for CheckedDecoder<U> {
    type Item = U;
    type Error = Status;

    /// 业务作用：在业务回调前限制单条原始消息，并从传输错误中移除业务数据。
    ///
    /// 参数说明:
    /// - `source`：gRPC 已完成定界的消息。
    ///
    /// 返回：完整且无歧义的类型化输入，验证失败直接结束该次 RPC。
    fn decode(&mut self, source: &mut DecodeBuf<'_>) -> Result<Option<U>, Status> {
        if source.remaining() > MAX_BYTES {
            return Err(Status::resource_exhausted("processor message too large"));
        }
        let bytes = source.copy_to_bytes(source.remaining());
        decode(&bytes)
            .map(Some)
            .map_err(|_| Status::data_loss("invalid processor message"))
    }
}
