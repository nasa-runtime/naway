//! 正文工作权限只可收紧宿主已编译的读取、展开和进度上限。

/// 一次正文工作的资源边界。
#[derive(Clone, Copy)]
pub struct Budget {
    pub encoded_bytes: u64,
    pub decoded_bytes: u64,
    pub timeout_ms: u64,
}

/// 原始实体的内容编码。
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Encoding {
    Gzip,
    Brotli,
}

/// 开始解码前宿主可提供的有限事实。
pub struct Input {
    pub encoding: Encoding,
    pub declared_bytes: Option<u64>,
    pub host: Budget,
    pub approved: Budget,
    pub allowed: bool,
}

/// 动作在任何解码器和工作集分配之前生效。
pub enum Decision {
    Grant(Budget),
    Limit,
    Deny,
}

/// 发行版登记的受管正文工作入口。
pub struct Descriptor {
    pub id: &'static str,
    pub api: u32,
    pub entry: &'static str,
    pub implementation: &'static [u8],
    pub admit: fn(Input) -> Decision,
}
