//! 单次 RPC 必须只有一个完整答复且尾部成功。收到首个消息时仍没有提交资格。

use super::v1::{
    DescribeReply, DescribeRequest, DiagnosticInvocation, DiagnosticReply, HeaderDescription,
    HeaderInvocation, HeaderReply, InvokeReply, InvokeRequest,
};
use super::wire::CheckedCodec;
use prost::{Message, Name};
use std::time::Duration;
use tonic::{client::Grpc, codegen::http::uri::PathAndQuery, transport::Channel, Request, Status};

#[derive(Clone)]
pub struct Processor {
    channel: Channel,
}

impl Processor {
    /// 业务作用：只使用宿主已经批准的服务通道，不按制品内容推导远端地址。
    ///
    /// 参数说明:
    /// - `channel`：已绑定服务身份和部署目标的通道。
    ///
    /// 返回：与其他调用共享连接但不共享当次凭据的客户端。
    pub fn new(channel: Channel) -> Self {
        Self {
            channel,
        }
    }

    /// 业务作用：不携带业务数据协商处理器的版本、入口和上限。
    ///
    /// 参数说明:
    /// - `request`：目标插件和必需协议特性。
    /// - `timeout`：传递给处理器的准备期限。
    ///
    /// 返回：成功结束的一次协商答复，仍需宿主按安装锁核验内容。
    pub async fn describe(
        &self,
        request: DescribeRequest,
        timeout: Duration,
    ) -> Result<DescribeReply, Status> {
        self.unary(
            "/naway.extensions.v1.Processor/Describe",
            request,
            timeout,
            16384,
            65536,
        )
        .await
    }

    /// 业务作用：发出一次没有主动诊断协商的业务裁决调用。
    ///
    /// 参数说明:
    /// - `request`：宿主投影并设置了剩余期限的输入。
    /// - `max_input`：本次已协商的输入字节上限。
    /// - `max_output`：本次已协商的输出字节上限。
    ///
    /// 返回：仅完整成功的单次回复进入调用关联及语义校验，失败不自动重试。
    pub async fn invoke(
        &self,
        request: InvokeRequest,
        max_input: usize,
        max_output: usize,
    ) -> Result<InvokeReply, Status> {
        let timeout = Duration::from_millis(request.remaining_ms.into());
        self.unary(
            "/naway.extensions.v1.Processor/Invoke",
            request,
            timeout,
            max_input,
            max_output,
        )
        .await
    }

    /// 业务作用：使用已独立协商的诊断方法，保持裁决原文和可选日志分离。
    ///
    /// 参数说明:
    /// - `request`：业务输入及本次允许的模板和诊断限额。
    /// - `max_input`：含诊断信封的请求上限。
    /// - `max_output`：含诊断信封的回包上限。
    ///
    /// 返回：完整的单次信封，内部裁决与诊断分别由宿主解码和授权。
    pub async fn diagnose(
        &self,
        request: DiagnosticInvocation,
        max_input: usize,
        max_output: usize,
    ) -> Result<DiagnosticReply, Status> {
        let inner = request
            .request
            .as_ref()
            .ok_or_else(|| Status::invalid_argument("missing invocation"))?;
        let timeout = Duration::from_millis(inner.remaining_ms.into());
        self.unary(
            "/naway.extensions.v1.ProcessorDiagnostics/InvokeWithDiagnostics",
            request,
            timeout,
            max_input,
            max_output,
        )
        .await
    }

    /// 业务作用：把一元响应按流读到最终状态，拒绝缺失消息、多条消息和尾部错误。
    ///
    /// 参数说明:
    /// - `path`：协议定义的固定 RPC 方法。
    /// - `input`：本方法允许的唯一请求。
    /// - `timeout`：远端应遵守的期限，调用方另行执行本地超时与撤权。
    /// - `max_input`：本次请求上限。
    /// - `max_output`：解码之前的回包上限。
    ///
    /// 返回：收到唯一消息和成功终态才交付类型化结果，不能截取第一帧作为裁决。
    /// 在宿主已认证的部署通道上独立协商普通头与属性合同。
    pub async fn describe_headers(
        &self,
        request: DescribeRequest,
        timeout: Duration,
    ) -> Result<HeaderDescription, Status> {
        self.unary(
            "/naway.extensions.v1.HeaderProcessor/Describe",
            request,
            timeout,
            16384,
            65536,
        )
        .await
    }

    /// 只提交一次选中的阶段。消息限额包含关联字段与完整属性组。
    pub async fn invoke_headers(
        &self,
        request: HeaderInvocation,
        max_input: usize,
        max_output: usize,
    ) -> Result<HeaderReply, Status> {
        let timeout = Duration::from_millis(request.remaining_ms.into());
        self.unary(
            "/naway.extensions.v1.HeaderProcessor/InvokeHeaders",
            request,
            timeout,
            max_input,
            max_output,
        )
        .await
    }

    /// 在已批准的单一通道建立双向流。每条消息继续通过严格编解码器。
    /// 调用方负责限定首轮、恢复次数和总预算，最终结果须等到成功尾部才能使用。
    pub async fn lookup<S>(
        &self,
        turns: S,
        timeout: Duration,
        max_input: usize,
        max_output: usize,
    ) -> Result<tonic::Streaming<super::v1::LookupAnswer>, Status>
    where
        S: tonic::codegen::tokio_stream::Stream<Item = super::v1::LookupTurn> + Send + 'static,
    {
        let mut grpc = Grpc::new(self.channel.clone())
            .max_encoding_message_size(max_input.min(256 * 1024))
            .max_decoding_message_size(max_output.min(256 * 1024));
        grpc.ready()
            .await
            .map_err(|_| Status::unavailable("processor not ready"))?;
        let mut request = Request::new(turns);
        request.set_timeout(timeout);
        grpc.streaming(
            request,
            PathAndQuery::from_static("/naway.extensions.v1.LookupProcessor/Authenticate"),
            CheckedCodec::<super::v1::LookupTurn, super::v1::LookupAnswer>::default(),
        )
        .await
        .map(tonic::Response::into_inner)
    }

    /// 描述与实流分开，Describe 不读配置或生产状态。
    pub async fn describe_rate(
        &self,
        input: super::rate::DescribeRequest,
        timeout: Duration,
    ) -> Result<super::rate::Description, Status> {
        self.unary(
            "/naway.sentinel.v1.RatePolicy/Describe",
            input,
            timeout,
            65536,
            65536,
        )
        .await
    }

    /// 使用独立的配置校验许可。服务只收到有效投影和计划资源上限。
    pub async fn check_rate(
        &self,
        input: super::rate::ConfigRequest,
        max_input: usize,
        max_output: usize,
    ) -> Result<super::rate::ConfigReply, Status> {
        let timeout = Duration::from_millis(input.remaining_ms.into());
        self.unary(
            "/naway.sentinel.v1.RatePolicy/CheckConfig",
            input,
            timeout,
            max_input,
            max_output,
        )
        .await
    }

    /// 取得唯一状态提案。提交和回执均由调用方负责。
    pub async fn decide_rate(
        &self,
        input: super::rate::DecisionRequest,
        max_input: usize,
        max_output: usize,
    ) -> Result<super::rate::DecisionReply, Status> {
        let timeout = Duration::from_millis(input.remaining_ms.into());
        self.unary(
            "/naway.sentinel.v1.RatePolicy/Decide",
            input,
            timeout,
            max_input,
            max_output,
        )
        .await
    }

    async fn unary<T: Message + Send + 'static, U: Message + Name + Default + Send + 'static>(
        &self,
        path: &'static str,
        input: T,
        timeout: Duration,
        max_input: usize,
        max_output: usize,
    ) -> Result<U, Status> {
        if timeout.is_zero() || input.encoded_len() > max_input.min(256 * 1024) {
            return Err(Status::invalid_argument("processor request outside budget"));
        }
        let mut grpc = Grpc::new(self.channel.clone())
            .max_encoding_message_size(max_input.min(256 * 1024))
            .max_decoding_message_size(max_output.min(256 * 1024));
        grpc.ready()
            .await
            .map_err(|_| Status::unavailable("processor not ready"))?;
        let mut request = Request::new(input);
        request.set_timeout(timeout);
        let mut stream = grpc
            .server_streaming(
                request,
                PathAndQuery::from_static(path),
                CheckedCodec::<T, U>::default(),
            )
            .await?
            .into_inner();
        let message = stream
            .message()
            .await?
            .ok_or_else(|| Status::data_loss("missing processor reply"))?;
        // 第二次读取同时消费尾部状态。多条消息或错误终态都要撤销尚未采用的第一条结果。
        if stream.message().await?.is_some() {
            return Err(Status::data_loss("multiple processor replies"));
        }
        Ok(message)
    }
}
