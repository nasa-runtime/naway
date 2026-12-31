//! 监督器只传递自有的匿名连接。取消、非法输出和错序都会使本代连接永久失效。

use super::{
    supported,
    wire::{Setup, HEADER},
    Image, Limits, Runner,
};
use anyhow::{ensure, Context, Result};
use naway_processor::{
    decode,
    v1::{self, invoke_reply::Result as Verdict},
};
use prost::Message;
use std::{
    collections::BTreeSet,
    os::{
        fd::{AsRawFd, OwnedFd},
        unix::{net::UnixStream, process::ExitStatusExt},
    },
    process::Stdio,
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        mpsc, Arc,
    },
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UnixStream as Channel,
};

const FEATURE: &str = "diagnostics.batch.v1";
const VERDICT_BYTES: usize = 512;
const ENVELOPE_BYTES: usize = 8;

pub struct Plan {
    runner: Arc<Runner>,
    image: Arc<Image>,
    entry: String,
    limits: Limits,
    templates: Vec<String>,
    batch: usize,
}

pub struct Process {
    plan: Arc<Plan>,
    setup: Setup,
    sequence: u64,
    live: Option<Live>,
    exited: Arc<AtomicBool>,
    reaped: Option<tokio::sync::oneshot::Receiver<()>>,
}

struct Live {
    channel: Channel,
    _lifetime: mpsc::Sender<()>,
}

impl Plan {
    /// 业务作用：在启动前把目标切片、授权入口、诊断操作和整帧限额固定为不可切换的调用合同。
    ///
    /// 参数说明:
    /// - `runner`：节点核定的专用可执行映像，不能由制品提供或替换。
    /// - `image`：静态检查过的签名制品切片。
    /// - `entry`：获准授权判断的唯一入口。
    /// - `limits`：完整载荷的双向字节限制和主动日志批准状态。
    /// - `templates`：业务调用可以使用的有限日志模板。
    ///
    /// 返回：可重复创建同一信任范围内的进程计划，缺少隔离实现、模板或诊断空间时拒绝。
    pub fn new(
        runner: Arc<Runner>,
        image: Arc<Image>,
        entry: &str,
        limits: Limits,
        templates: Vec<String>,
    ) -> Result<Arc<Self>> {
        ensure!(supported(), "isolation_unavailable");
        limits.operation(image.version)?;
        let (diagnostics, _) = image.entries.get(entry).context("unknown native entry")?;
        crate::unique(&templates, 64)?;
        ensure!(
            limits.diagnostics == *diagnostics
                && *diagnostics != templates.is_empty()
                && templates.iter().all(|item| image.templates.contains(item)),
            "native diagnostic grant mismatch"
        );
        // 业务拒绝必须能独立编码，日志耗尽时不得挤占裁决或改用基础操作。
        let batch = if *diagnostics {
            let bytes = limits
                .output
                .saturating_sub(VERDICT_BYTES + ENVELOPE_BYTES)
                .min(8192);
            ensure!(bytes >= 256, "insufficient native diagnostic budget");
            bytes
        } else {
            0
        };
        Ok(Arc::new(Self {
            runner,
            image,
            entry: entry.to_owned(),
            limits,
            templates,
            batch,
        }))
    }

    /// 业务作用：把本次实际可投递的模板和字节预算随请求发送，不允许库自行扩充。
    ///
    /// 参数说明:
    /// - `request`：已裁剪并设好剩余期限的授权请求。
    /// - `templates`：本次调用实际启用的模板，计算上限时使用全部获准模板。
    ///
    /// 返回：基础调用或诊断调用的唯一编码。
    fn encode(&self, request: &v1::InvokeRequest, templates: &[String]) -> Vec<u8> {
        if self.limits.diagnostics {
            v1::DiagnosticInvocation {
                request: Some(request.clone()),
                enabled_templates: templates.to_vec(),
                max_events: 8,
                max_batch_bytes: self.batch as u32,
            }
            .encode_to_vec()
        } else {
            request.encode_to_vec()
        }
    }

    /// 业务作用：读取签名制品实际选片的身份，供节点显示已准备的库信息。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：只读选片，原始二进制不可从此接口导出。
    pub fn image(&self) -> &Image {
        &self.image
    }

    /// 业务作用：扣除固定诊断字段，约束能装入完整帧的业务请求。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：保守的请求上限，极小预算会得到零，由安装方在候选阶段拒绝。
    pub fn input_limit(&self) -> usize {
        if self.limits.diagnostics {
            // 空嵌套消息已占一个长度字节，最长允许的业务消息还需要两个长度字节。
            self.limits.input.saturating_sub(
                self.encode(&v1::InvokeRequest::default(), &self.templates)
                    .len()
                    + 2,
            )
        } else {
            self.limits.input
        }
    }

    /// 业务作用：校验新进程提供的入口表，只有签名声明完整、版本和预算相符时才可接流。
    ///
    /// 参数说明:
    /// - `reply`：由专属通道严格解码的 Describe 回复。
    ///
    /// 返回：握手满足全部要求时成功，不能以另一个入口的能力补足本次调用。
    fn validate(&self, reply: v1::DescribeReply) -> Result<()> {
        crate::unique(&reply.features, 32)?;
        for feature in &reply.features {
            crate::identifier(feature)?;
        }
        ensure!(
            reply.plugin == self.image.plugin
                && reply.release == self.image.release
                && (!self.limits.diagnostics || reply.features.iter().any(|item| item == FEATURE)),
            "native version or features mismatch"
        );
        let mut seen = BTreeSet::new();
        for item in reply.entries {
            ensure!(
                self.image.entries.contains_key(&item.name)
                    && item.phase == v1::Phase::Authorize as i32
                    && item.max_input_bytes != 0
                    && item.max_output_bytes != 0
                    && seen.insert(item.name.clone()),
                "native entry mismatch"
            );
        }
        ensure!(
            seen.len() == self.image.entries.len(),
            "missing native entry"
        );
        Ok(())
    }
}

impl Process {
    /// 业务作用：为每个进程分配独立代号和专用连接，装载后只执行无凭据握手。
    ///
    /// 参数说明:
    /// - `plan`：经节点批准的同一安装、入口和投递预算。
    /// - `reservation`：调用方授予的进程名额，监督线程在确认回收后才释放。
    ///
    /// 返回：已完成环境确认、装载和握手的独占通道，任何阶段超时或取消均回收子进程。
    pub async fn start(plan: Arc<Plan>, reservation: impl Send + 'static) -> Result<Self> {
        static EPOCH: AtomicU64 = AtomicU64::new(1);
        let epoch = EPOCH
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |value| {
                value.checked_add(1)
            })
            .map_err(|_| anyhow::anyhow!("native epoch exhausted"))?;
        let setup = Setup {
            version: plan.image.version,
            epoch,
            limits: plan.limits,
            size: plan.image.bytes.len(),
            hash: plan.image.hash,
            entry: plan.entry.clone(),
        };
        let exited = Arc::new(AtomicBool::new(false));
        let (notify, reaped) = tokio::sync::oneshot::channel();
        let mut worker = Self {
            live: Some(Live::spawn(
                plan.runner.clone(),
                reservation,
                exited.clone(),
                notify,
            )?),
            plan,
            setup,
            sequence: 1,
            exited,
            reaped: Some(reaped),
        };
        // 启动信息、库传输、构造函数和握手共用同一上限，短读或慢加载不能刷新期限。
        if let Err(error) = tokio::time::timeout(Duration::from_secs(3), worker.prepare())
            .await
            .context("runner_unhealthy")
            .and_then(std::convert::identity)
        {
            // 一次性工具可能随即结束进程，失败的预热也须确认子进程已回收。
            worker.shutdown().await?;
            return Err(error);
        }
        Ok(worker)
    }

    /// 业务作用：在显式卸载或一次性执行完成时等待监督线程确认释放进程与容量。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：进程已退出且名额已释放时成功，无法确认时不报告正常结束。
    pub async fn shutdown(mut self) -> Result<()> {
        self.live.take();
        if let Some(reaped) = self.reaped {
            tokio::time::timeout(Duration::from_secs(2), reaped).await??;
        }
        Ok(())
    }

    /// 业务作用：传递受信材料并验证进程已经按安装锁提供服务。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：先核实隔离就绪标记，再验证真实握手；不能从失败的通道中继续读取业务帧。
    async fn prepare(&mut self) -> Result<()> {
        let live = self.live.as_mut().context("native channel closed")?;
        // 先确认运行身份和资源保护，节点不满足隔离档时不传送业务材料。
        ensure!(
            live.channel.read_u8().await.context("runner_unhealthy")? == 1,
            "isolation_unavailable"
        );
        live.channel.write_all(&self.setup.header()?).await?;
        live.channel.write_all(&self.plan.image.bytes).await?;
        match live.channel.read_u8().await.context("runner_unhealthy")? {
            1 => {}
            2 => anyhow::bail!("isolation_unavailable"),
            3 => anyhow::bail!("dependency_missing"),
            4 => anyhow::bail!("native_load_failed"),
            _ => anyhow::bail!("runner_unhealthy"),
        }
        let request = v1::DescribeRequest {
            plugin: self.plan.image.plugin.clone(),
            required_features: if self.plan.limits.diagnostics {
                vec![FEATURE.to_owned()]
            } else {
                Vec::new()
            },
        };
        let reply = live
            .exchange(&self.setup, 1, &request.encode_to_vec(), 2000)
            .await
            .context("native_handshake_failed")?;
        let reply = decode(&reply).context("native_handshake_failed")?;
        self.setup
            .negotiate(&reply)
            .context("native_handshake_failed")?;
        self.plan
            .validate(reply)
            .context("native_handshake_failed")?;
        // 真实上限可能比授权更小，必须按新额度重新预留诊断与裁决空间。
        if self.setup.limits != self.plan.limits {
            self.plan = Plan::new(
                self.plan.runner.clone(),
                self.plan.image.clone(),
                &self.plan.entry,
                self.setup.limits,
                self.plan.templates.clone(),
            )?;
        }
        ensure!(
            self.plan.input_limit() >= 64,
            "insufficient native request space"
        );
        self.sequence = 2;
        Ok(())
    }

    /// 业务作用：提供本进程的实际预算，重建时必须与已接流的同池合同相同。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：完整信封双向上限和扣除诊断字段后的业务输入上限。
    pub fn negotiated(&self) -> (Limits, usize) {
        (self.setup.limits, self.plan.input_limit())
    }

    /// 业务作用：向监督器提供独立观察到的退出状态，不能用插件返回码假冒进程退出。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：系统已确认子进程非监督器主动终止时为真。
    pub fn exited(&self) -> bool {
        self.exited.load(Ordering::Acquire)
    }

    /// 业务作用：验证队列中的空闲连接仍可接收下一条独占请求。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：仍持有进程且无未请求的字节时为真，断流或多余回包必须弃用。
    pub fn ready(&self) -> bool {
        !self.exited() && self.live.as_ref().is_some_and(Live::quiet)
    }

    /// 业务作用：将单次授权的调用标识与本进程序号同时绑定，绝不重放已投递的业务请求。
    ///
    /// 参数说明:
    /// - `request`：当前路由、已验证主体和配置的最小视图。
    ///
    /// 返回：授权裁决和独立的诊断批次，批次超限时用 None 表示丢弃。错代、超时或无效裁决使进程退出。
    pub async fn invoke(
        &mut self,
        request: v1::InvokeRequest,
    ) -> Result<(v1::InvokeReply, Option<Vec<u8>>)> {
        let plan = self.plan.clone();
        self.invoke_with_templates(request, &plan.templates).await
    }

    /// 业务作用：按当前监听启用的模板调用原生授权进程，过滤结果不得扩大准备时冻结的权限。
    ///
    /// 参数说明:
    /// - `request`：仅限已协商的授权请求，包含本次调用身份与剩余期限。
    /// - `templates`：有效模板子集，空集合也必须沿用已协商的调用协议。
    ///
    /// 返回：完整裁决和可独立丢弃的诊断。未批准的模板在投递前拒绝，投递后异常销毁通道。
    pub async fn invoke_with_templates(
        &mut self,
        request: v1::InvokeRequest,
        templates: &[String],
    ) -> Result<(v1::InvokeReply, Option<Vec<u8>>)> {
        crate::unique(templates, self.plan.templates.len())?;
        ensure!(
            templates
                .iter()
                .all(|name| self.plan.templates.contains(name)),
            "unknown diagnostic template"
        );
        ensure!(
            request.plugin == self.plan.image.plugin
                && request.entry == self.plan.entry
                && request.generation != 0
                && !request.call_id.is_empty()
                && !request.request_id.is_empty()
                && !request.binding.is_empty()
                && request.remaining_ms != 0
                && request.encoded_len() <= self.plan.input_limit()
                && matches!(request.input, Some(v1::invoke_request::Input::Authorize(_))),
            "invalid native authorization input"
        );
        let payload = self.plan.encode(&request, templates);
        // 领取后先移出可复用状态。Future 在任何等待点被取消，连接与进程都随局部变量退出。
        let mut live = self.live.take().context("native channel closed")?;
        let exchange = tokio::time::timeout(
            Duration::from_millis(request.remaining_ms.into()),
            live.exchange(&self.setup, self.sequence, &payload, request.remaining_ms),
        )
        .await?;
        let raw = match exchange {
            Ok(raw) => raw,
            Err(error) => {
                // EOF 可能先于系统退出通知。关闭通道后短暂等待独立回收证据，仍受外层请求期限约束。
                drop(live);
                if error.is::<std::io::Error>() {
                    if let Some(reaped) = &mut self.reaped {
                        if tokio::time::timeout(Duration::from_millis(10), reaped)
                            .await
                            .is_ok()
                        {
                            self.reaped = None;
                        }
                    }
                }
                return Err(error);
            }
        };
        let (reply, batch) = if self.plan.limits.diagnostics {
            let envelope = decode::<v1::DiagnosticReply>(&raw)?;
            ensure!(
                envelope.verdict.len() <= VERDICT_BYTES,
                "native verdict too large"
            );
            // 超限批次单独丢弃，不得改变已完整收取的裁决。
            let batch = (envelope.batch.len() <= self.plan.batch).then_some(envelope.batch);
            (decode::<v1::InvokeReply>(&envelope.verdict)?, batch)
        } else {
            (decode::<v1::InvokeReply>(&raw)?, Some(Vec::new()))
        };
        ensure!(
            reply.call_id == request.call_id && reply.generation == request.generation,
            "native reply identity mismatch"
        );
        let allowed = match reply.result.as_ref() {
            Some(Verdict::Allow(_)) => true,
            Some(Verdict::Deny(reason)) => self.plan.image.entries[&self.plan.entry]
                .1
                .contains(&reason.reason_code),
            Some(Verdict::Failure(failure)) => (1..=3).contains(&failure.code),
            _ => false,
        };
        ensure!(allowed, "invalid native decision");
        self.sequence += 1;
        self.live = Some(live);
        Ok((reply, batch))
    }
}

impl Live {
    /// 业务作用：固定使用受信运行器的文件句柄，清空环境并让直接父线程存活到子进程真正退出。
    ///
    /// 参数说明:
    /// - `runner`：校验过的运行器文件引用。
    /// - `reservation`：覆盖启动、接流、退出与回收的容量占位。
    /// - `exited`：向调用方报告系统观察到的退出。
    /// - `notify`：释放占位后向等待卸载的调用方发送确认。
    ///
    /// 返回：不对外监听的全双工连接，丢弃连接会通知监督线程先停止再回收子进程。
    fn spawn(
        runner: Arc<Runner>,
        reservation: impl Send + 'static,
        exited: Arc<AtomicBool>,
        notify: tokio::sync::oneshot::Sender<()>,
    ) -> Result<Self> {
        let (parent, child) = UnixStream::pair()?;
        parent.set_nonblocking(true)?;
        let channel = Channel::from_std(parent)?;
        let (lifetime, end) = mpsc::channel();
        // Linux 的父死亡通知绑定到创建进程的线程，短寿命线程池不能承担此职责。
        std::thread::Builder::new()
            .name("naway-native".into())
            .spawn(move || {
                let child = runner
                    .command()
                    .arg("--naway-native-worker")
                    .env_clear()
                    .current_dir("/")
                    .stdin(Stdio::from(OwnedFd::from(child)))
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .spawn();
                if let Ok(mut process) = child {
                    loop {
                        match process.try_wait() {
                            Ok(Some(_)) => {
                                exited.store(true, Ordering::Release);
                                break;
                            }
                            Ok(None)
                                if matches!(
                                    end.recv_timeout(Duration::from_millis(100)),
                                    Err(mpsc::RecvTimeoutError::Timeout)
                                ) => {}
                            _ => {
                                // 失去持有者后不让旧库继续处理或占用新一代名额，阻塞回收只发生在监督线程。
                                if matches!(process.try_wait(), Ok(Some(_))) {
                                    exited.store(true, Ordering::Release);
                                } else {
                                    let _ = process.kill();
                                    // 通道先关闭时，若系统提供了自主退出状态，仍归因于进程而非强制回收。
                                    if let Ok(status) = process.wait() {
                                        exited.store(
                                            status.signal() != Some(libc::SIGKILL),
                                            Ordering::Release,
                                        );
                                    }
                                }
                                break;
                            }
                        }
                    }
                }
                drop(reservation);
                let _ = notify.send(());
            })?;
        Ok(Self {
            channel,
            _lifetime: lifetime,
        })
    }

    /// 业务作用：检查空闲通道不含主动回复，避免把未请求的数据当作下一次调用结果。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：只有非阻塞查看确认没有数据时为真，EOF 同样表示进程不可再用。
    fn quiet(&self) -> bool {
        let mut byte = 0u8;
        let read = unsafe {
            libc::recv(
                self.channel.as_raw_fd(),
                (&mut byte as *mut u8).cast(),
                1,
                libc::MSG_PEEK | libc::MSG_DONTWAIT,
            )
        };
        read == -1 && std::io::Error::last_os_error().kind() == std::io::ErrorKind::WouldBlock
    }

    /// 业务作用：单次写入一个有界请求，严格按当前帧长度读取回复，断帧时不扫描或重试。
    ///
    /// 参数说明:
    /// - `setup`：固定进程代、协议操作及缓冲区限额。
    /// - `sequence`：本次在途序号。
    /// - `payload`：完整的未加传输头的消息。
    /// - `remaining`：与业务请求相同的投递预算。
    ///
    /// 返回：只有对应本次调用的非空成功回复可继续做消息验证。
    async fn exchange(
        &mut self,
        setup: &Setup,
        sequence: u64,
        payload: &[u8],
        remaining: u32,
    ) -> Result<Vec<u8>> {
        let frame = setup.frame(sequence)?;
        let header = frame.header(false, payload.len(), setup.limits.input, remaining, 0)?;
        ensure!(self.quiet(), "unexpected native data");
        self.channel.write_all(&header).await?;
        self.channel.write_all(payload).await?;
        let mut reply = [0; HEADER];
        self.channel.read_exact(&mut reply[..4]).await?;
        frame.size(reply[..4].try_into()?, setup.limits.output)?;
        self.channel.read_exact(&mut reply[4..]).await?;
        let (size, _) = frame.parse(&reply, true, setup.limits.output)?;
        let mut bytes = vec![0; size];
        self.channel.read_exact(&mut bytes).await?;
        ensure!(self.quiet(), "unexpected native response");
        Ok(bytes)
    }
}
