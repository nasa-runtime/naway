//! 独立执行器使用有界帧交付冻结的输入和动作。

use crate::headers::{Reply, View};
use anyhow::{ensure, Result};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::io::{Read, Write};

/// 准备帧覆盖一个入口的完整制品、边界合同和额度声明。
pub const PREPARE_LIMIT: usize = 2 * 1024 * 1024;
/// 数据帧覆盖单次投影或动作，不允许以额外帧扩充同一调用预算。
pub const FRAME_LIMIT: usize = 256 * 1024;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Outcome {
    pub reply: Option<Reply>,
    pub failure: Option<String>,
}

/// 将宿主过滤提示与业务字段隔开，进入客体的数据不能扩大模板授权。
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScopedInvocation {
    pub view: View,
    pub levels: Vec<String>,
}

/// 业务作用：读取一个完整的有界工作进程消息，长度与正文不同步时立即结束当前通道。
/// 参数说明:
/// - `reader`：单个受控进程的专属输入。
/// - `max`：此类消息最大编码字节数。
///
/// 返回：解码后的单个消息；部分消息、非法长度或无效结构均报错。
pub fn read_frame<T: DeserializeOwned>(reader: &mut impl Read, max: usize) -> Result<T> {
    let mut header = [0; 4];
    reader.read_exact(&mut header)?;
    let len = u32::from_be_bytes(header) as usize;
    ensure!((1..=max).contains(&len), "invalid worker frame length");
    let mut bytes = vec![0; len];
    reader.read_exact(&mut bytes)?;
    Ok(serde_json::from_slice(&bytes)?)
}

/// 业务作用：将一次准备或执行结果封成单帧，避免额外输出影响下一次调用。
/// 参数说明:
/// - `writer`：工作进程的专属输出通道。
/// - `value`：待发送的结构化消息。
/// - `max`：当前消息的编码上限。
///
/// 返回：完整帧写入且已刷新时成功，超限时不写入任何字节。
pub fn write_frame(writer: &mut impl Write, value: &impl Serialize, max: usize) -> Result<()> {
    let bytes = serde_json::to_vec(value)?;
    ensure!(bytes.len() <= max, "worker frame exceeds budget");
    writer.write_all(&u32::try_from(bytes.len())?.to_be_bytes())?;
    writer.write_all(&bytes)?;
    writer.flush()?;
    Ok(())
}
