//! 受管业务防重插件只提出客户端业务键，主体、请求指纹与持久化归属由宿主决定。

/// 随发行版安装的业务键选择入口。
pub struct Descriptor {
    pub id: &'static str,
    pub api: u32,
    pub entry: &'static str,
    pub implementation: &'static [u8],
    pub select: fn(&str) -> Option<&str>,
}

/// 业务作用: 限定可投影和持久化的业务键字符，避免把自由文本送入状态索引。
///
/// 参数说明:
/// - `key`：原始 HTTP 字段值或插件提出的业务键。
///
/// 返回: 非空、有界、仅含约定 ASCII 字符时为真。
pub fn valid_key(key: &str) -> bool {
    (1..=128).contains(&key.len())
        && key
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
}
