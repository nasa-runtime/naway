//! 单线程执行器。所有业务入口和初始化逻辑均处于同一受限身份下。

use super::{
    image, isolation,
    wire::{Setup, HEADER, SETUP},
};
use anyhow::{ensure, Result};
use libloading::os::unix::{Library, RTLD_LOCAL, RTLD_NOW};
use naway_processor::{decode, v1};
use sha2::{Digest, Sha256};
use std::{
    io::{Read, Write},
    mem::ManuallyDrop,
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::net::UnixStream,
    },
};

type Entry = unsafe extern "C" fn(u32, *const u8, u32, *mut u8, u32, *mut u32) -> i32;

/// 业务作用：先建立隔离与不可变映像，再装载唯一指定符号，业务库从不控制启动路径。
///
/// 参数说明: 无。
///
/// 返回：通道断开或任何检查失败时结束服务，父进程仅收到有限的启动状态。
pub(super) fn serve() -> Result<()> {
    if let Err(error) = isolation::initialize() {
        // 仅向匿名连接报告身份不符合要求，直接从终端调用时不能写入普通文件。
        unsafe {
            libc::send(0, (&2u8 as *const u8).cast(), 1, libc::MSG_NOSIGNAL);
        }
        return Err(error);
    }
    let mut channel = unsafe { UnixStream::from_raw_fd(0) };
    channel.write_all(&[1])?;
    let mut header = [0; SETUP];
    channel.read_exact(&mut header)?;
    let mut setup = Setup::parse(&header)?;
    let mut bytes = vec![0; setup.size];
    channel.read_exact(&mut bytes)?;
    ensure!(
        Sha256::digest(&bytes).as_slice() == setup.hash,
        "native image mismatch"
    );
    let dependencies = image::check(&bytes, setup.version)?;
    let file = isolation::seal(&bytes)?;
    drop(bytes);
    let _system =
        ManuallyDrop::new(isolation::system_libraries(&dependencies).inspect_err(|_| {
            let _ = channel.write_all(&[3]);
        })?);
    let path = format!("/proc/self/fd/{}", file.as_raw_fd());
    // 动态装载可能直接执行构造函数，任何保护未就绪都不能跨过此处。
    isolation::restrict().inspect_err(|_| {
        let _ = channel.write_all(&[2]);
    })?;
    let library = ManuallyDrop::new(
        unsafe {
            // 此处只允许装载刚才封存的匿名文件，不能尝试同名候选。
            Library::open(Some(path), RTLD_LOCAL | RTLD_NOW)
        }
        .inspect_err(|_| {
            let _ = channel.write_all(&[4]);
        })?,
    );
    let symbol = if setup.version == 1 {
        b"naway_plugin_v1\0"
    } else {
        b"naway_plugin_v2\0"
    };
    let entry = unsafe { *library.get::<Entry>(symbol)? };
    drop(file);
    channel.write_all(&[1])?;
    for sequence in 1..u64::MAX {
        dispatch(&mut channel, &mut setup, sequence, entry)?;
    }
    Ok(())
}

/// 业务作用：在调用 C ABI 前核对请求预算和操作，单次借用三块互不重叠的内存。
///
/// 参数说明:
/// - `channel`：仅父进程拥有对端的连接。
/// - `setup`：进程启动后只允许在握手时收紧的调用限制。
/// - `sequence`：本次唯一可接受的请求序号。
/// - `entry`：从批准符号解析得到的同步 C 入口。
///
/// 返回：仅在结果长度、状态和回复发送均一致时继续服务，不为获取长度再次调用业务代码。
fn dispatch(
    channel: &mut UnixStream,
    setup: &mut Setup,
    sequence: u64,
    entry: Entry,
) -> Result<()> {
    let frame = setup.frame(sequence)?;
    let mut header = [0; HEADER];
    channel.read_exact(&mut header[..4])?;
    frame.size(header[..4].try_into()?, setup.limits.input)?;
    channel.read_exact(&mut header[4..])?;
    let (size, remaining) = frame.parse(&header, false, setup.limits.input)?;
    let mut input = vec![0; size];
    channel.read_exact(&mut input)?;
    match frame.operation {
        1 => {
            decode::<v1::DescribeRequest>(&input)?;
        }
        2 => {
            ensure!(
                decode::<v1::InvokeRequest>(&input)?.remaining_ms == remaining,
                "native deadline mismatch"
            );
        }
        3 => {
            ensure!(
                decode::<v1::DiagnosticInvocation>(&input)?
                    .request
                    .is_some_and(|req| req.remaining_ms == remaining),
                "native diagnostic deadline mismatch"
            );
        }
        _ => anyhow::bail!("native operation unsupported"),
    }
    let mut output = vec![0; frame.limit(setup.limits.output)];
    let mut written = 0u32;
    // 输入和输出仅在同步调用期间借用。即使业务库破坏本进程，父端仍须重新验证所有返回数据。
    let status = unsafe {
        entry(
            frame.operation.into(),
            input.as_ptr(),
            size as u32,
            output.as_mut_ptr(),
            output.len() as u32,
            &mut written,
        )
    };
    let header = frame.header(true, written as usize, setup.limits.output, 0, status)?;
    // 启动器在首帧之后同步收紧原生缓冲区，不能只依赖父进程丢弃过大的结果。
    if status == 0 && frame.operation == 1 {
        setup.negotiate(&decode(&output[..written as usize])?)?;
    }
    channel.write_all(&header)?;
    channel.write_all(&output[..written as usize])?;
    ensure!(status == 0, "native execution stopped");
    Ok(())
}
