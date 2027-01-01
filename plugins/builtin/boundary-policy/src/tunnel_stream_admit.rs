//! 对 WebTransport 会话和已经识别的应用子流逐次核对独立授权。

use naway_plugin::tunnel_stream_admit::{Descriptor, Input, Stream};

pub const TUNNEL: Descriptor = Descriptor {
    id: "naway.tunnel",
    api: 1,
    entry: "admit",
    implementation: include_bytes!("tunnel_stream_admit.rs"),
    admit,
};

/// 业务作用: 在宿主创建对端子流之前限制方向和工作类型。
///
/// 参数说明:
/// - `facts`：宿主根据真实传输和当前策略得到的方向与权限。
///
/// 返回: 所选会话或子流符合原策略的全部下限时放行。
fn admit(facts: Input) -> bool {
    facts.allow_session
        && match facts.stream {
            Stream::Session | Stream::DownstreamBidi => true,
            Stream::DownstreamUni => facts.allow_uni,
            Stream::UpstreamBidi => facts.allow_upstream,
            Stream::UpstreamUni => facts.allow_upstream && facts.allow_uni,
        }
}
