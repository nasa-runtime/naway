//! 原生进程只有一个在途请求。固定头先于变长数据校验，发生歧义时关闭通道。

use super::{Limits, DESCRIBE_LIMIT};
use anyhow::{ensure, Context, Result};

pub(super) const SETUP: usize = 192;
pub(super) const HEADER: usize = 32;

pub(super) struct Setup {
    pub version: u16,
    pub epoch: u64,
    pub limits: Limits,
    pub size: usize,
    pub hash: [u8; 32],
    pub entry: String,
}

#[derive(Clone, Copy)]
pub(super) struct Frame {
    pub version: u16,
    pub epoch: u64,
    pub sequence: u64,
    pub operation: u8,
}

impl Setup {
    /// 业务作用：把进程代、预算和校验材料交给固定启动器，启动帧没有可执行路径或凭据。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：一次性固定长度的启动信息，尺寸或操作本身无效时失败。
    pub fn header(&self) -> Result<[u8; SETUP]> {
        let mut bytes = [0; SETUP];
        ensure!(
            self.epoch != 0 && (1..=crate::MAX_CONTENT).contains(&self.size),
            "invalid native setup"
        );
        bytes[..8].copy_from_slice(b"NAWAYIPC");
        bytes[8..10].copy_from_slice(&self.version.to_be_bytes());
        bytes[10] = self.limits.operation(self.version)?;
        bytes[11..19].copy_from_slice(&self.epoch.to_be_bytes());
        bytes[19..23].copy_from_slice(&(self.limits.input as u32).to_be_bytes());
        bytes[23..27].copy_from_slice(&(self.limits.output as u32).to_be_bytes());
        bytes[27..31].copy_from_slice(&(self.size as u32).to_be_bytes());
        bytes[31..63].copy_from_slice(&self.hash);
        crate::identifier(&self.entry)?;
        bytes[63] = self.entry.len() as u8;
        bytes[64..64 + self.entry.len()].copy_from_slice(self.entry.as_bytes());
        Ok(bytes)
    }

    /// 业务作用：只接受可按同一布局重新编码的启动数据，读取库字节前验证长度与操作。
    ///
    /// 参数说明:
    /// - `bytes`：从父进程专用通道读取的固定头。
    ///
    /// 返回：完整核验过的启动材料元数据，未知魔数和信封组合均失败。
    #[cfg(all(
        feature = "native-runner",
        target_os = "linux",
        target_env = "gnu",
        target_arch = "aarch64"
    ))]
    pub fn parse(bytes: &[u8; SETUP]) -> Result<Self> {
        let setup = Self {
            version: u16::from_be_bytes(bytes[8..10].try_into()?),
            epoch: u64::from_be_bytes(bytes[11..19].try_into()?),
            limits: Limits {
                diagnostics: bytes[10] == 3,
                input: u32::from_be_bytes(bytes[19..23].try_into()?) as usize,
                output: u32::from_be_bytes(bytes[23..27].try_into()?) as usize,
            },
            size: u32::from_be_bytes(bytes[27..31].try_into()?) as usize,
            hash: bytes[31..63].try_into()?,
            entry: std::str::from_utf8(
                bytes
                    .get(64..64 + bytes[63] as usize)
                    .context("native entry limit")?,
            )?
            .to_owned(),
        };
        ensure!(&setup.header()? == bytes, "invalid native setup");
        Ok(setup)
    }

    /// 业务作用：握手后双端独立按同一入口收窄容量，禁止套用其他入口更宽的声明。
    ///
    /// 参数说明:
    /// - `reply`：本进程的实际握手消息。
    ///
    /// 返回：将双向预算收紧到授权与库声明的交集，入口缺失、重复或基本字段无法容纳时失败。
    pub fn negotiate(&mut self, reply: &naway_processor::v1::DescribeReply) -> Result<()> {
        let mut entries = reply.entries.iter().filter(|item| item.name == self.entry);
        let entry = entries.next().context("missing native operation")?;
        ensure!(entries.next().is_none(), "ambiguous native operation");
        self.limits.input = self.limits.input.min(entry.max_input_bytes as usize);
        self.limits.output = self.limits.output.min(entry.max_output_bytes as usize);
        ensure!(
            self.limits.input >= 64 && self.limits.output >= 64,
            "insufficient native limits"
        );
        Ok(())
    }

    /// 业务作用：每个新进程第一帧只能握手，后续操作与安装批准的信封保持一致。
    ///
    /// 参数说明:
    /// - `sequence`：该进程下次调用的单调序号。
    ///
    /// 返回：可用于双向核对的唯一帧标识，序号耗尽时必须换进程。
    pub fn frame(&self, sequence: u64) -> Result<Frame> {
        ensure!(
            (1..u64::MAX).contains(&sequence),
            "native sequence exhausted"
        );
        Ok(Frame {
            version: self.version,
            epoch: self.epoch,
            sequence,
            operation: if sequence == 1 {
                1
            } else {
                self.limits.operation(self.version)?
            },
        })
    }
}

impl Frame {
    /// 业务作用：握手不依赖尚未确认的插件声明，业务帧受限于调用方给定的预算。
    ///
    /// 参数说明:
    /// - `limit`：当前方向完整业务信封允许的字节数。
    ///
    /// 返回：实际使用的载荷字节上限。
    pub fn limit(&self, limit: usize) -> usize {
        if self.operation == 1 {
            DESCRIBE_LIMIT
        } else {
            limit
        }
    }

    /// 业务作用：编码不依赖编译器布局的大端帧，明确区分请求预算、通道故障与业务拒绝。
    ///
    /// 参数说明:
    /// - `reply`：当前方向是否为进程回复。
    /// - `size`：载荷精确字节数。
    /// - `limit`：调用方在该方向批准的业务字节数。
    /// - `remaining`：投递时剩余毫秒数，回复必须置零。
    /// - `status`：调用返回码，请求固定为零。
    ///
    /// 返回：经上限和状态检查的完整固定头，矛盾长度不得发送。
    pub fn header(
        &self,
        reply: bool,
        size: usize,
        limit: usize,
        remaining: u32,
        status: i32,
    ) -> Result<[u8; HEADER]> {
        ensure!(
            size <= self.limit(limit)
                && ((size != 0 && status == 0) || (size == 0 && (1..=4).contains(&status)))
                && if reply {
                    remaining == 0
                } else {
                    remaining != 0 && status == 0
                },
            "invalid native frame"
        );
        let len = u32::try_from(size)?
            .checked_add(28)
            .context("native frame overflow")?;
        let mut bytes = [0; HEADER];
        bytes[..4].copy_from_slice(&len.to_be_bytes());
        bytes[4..6].copy_from_slice(&self.version.to_be_bytes());
        bytes[6] = if reply {
            2
        } else {
            1
        };
        bytes[7] = self.operation;
        bytes[8..16].copy_from_slice(&self.epoch.to_be_bytes());
        bytes[16..24].copy_from_slice(&self.sequence.to_be_bytes());
        bytes[24..28].copy_from_slice(&remaining.to_be_bytes());
        bytes[28..].copy_from_slice(&status.to_be_bytes());
        Ok(bytes)
    }

    /// 业务作用：读取变长内容前核验帧长度，长度包含固定头的其余部分。
    ///
    /// 参数说明:
    /// - `bytes`：前四字节的大端长度。
    /// - `limit`：接收方向的业务预算。
    ///
    /// 返回：应读取的载荷大小，过短或超限时立即关闭通道。
    pub fn size(&self, bytes: [u8; 4], limit: usize) -> Result<usize> {
        let size = u32::from_be_bytes(bytes)
            .checked_sub(28)
            .context("short native frame")? as usize;
        ensure!(size <= self.limit(limit), "native frame limit");
        Ok(size)
    }

    /// 业务作用：核对完整帧与当前在途调用的绑定，不接受陈旧、重复或跨操作回复。
    ///
    /// 参数说明:
    /// - `bytes`：完整固定头。
    /// - `reply`：本端预期的帧方向。
    /// - `limit`：本端允许的载荷上限。
    ///
    /// 返回：对应载荷长度和剩余时间，任何非成功状态都不能用于业务执行。
    pub fn parse(&self, bytes: &[u8; HEADER], reply: bool, limit: usize) -> Result<(usize, u32)> {
        let size = self.size(bytes[..4].try_into()?, limit)?;
        let remaining = u32::from_be_bytes(bytes[24..28].try_into()?);
        let status = i32::from_be_bytes(bytes[28..].try_into()?);
        ensure!(
            &self.header(reply, size, limit, remaining, status)? == bytes,
            "native frame mismatch"
        );
        ensure!(status == 0, "native invocation failed with status {status}");
        Ok((size, remaining))
    }
}
