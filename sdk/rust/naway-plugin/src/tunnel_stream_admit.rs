//! 隧道准入只决定已经批准的会话或某个应用子流。

/// 宿主已经解析和验证的传输对象。
#[derive(Clone, Copy)]
pub enum Stream {
    Session,
    DownstreamBidi,
    DownstreamUni,
    UpstreamBidi,
    UpstreamUni,
}

/// 一次准入可见的固定授权条件。
pub struct Input {
    pub stream: Stream,
    pub allow_session: bool,
    pub allow_uni: bool,
    pub allow_upstream: bool,
}

/// 隧道操作入口。实际建连、编号及终止均由宿主执行。
pub struct Descriptor {
    pub id: &'static str,
    pub api: u32,
    pub entry: &'static str,
    pub implementation: &'static [u8],
    pub admit: fn(Input) -> bool,
}
