//! 最终 HTTP 业务响应的稳定签名原文。签名密钥及交付均由宿主持有。

/// 随发行版安装的签封模板选择器。
pub struct Descriptor {
    pub id: &'static str,
    pub api: u32,
    pub entry: &'static str,
    pub implementation: &'static [u8],
    pub select: fn(u16, &str) -> Option<&str>,
}

pub const SEAL_HEADER: &str = "x-naway-response-seal";
pub const DIGEST_HEADER: &str = "x-naway-response-digest";

/// 供签发方和接收方使用的同一份可验证响应事实。
pub struct View<'a> {
    pub template: &'a str,
    pub key_id: &'a str,
    pub audience: &'a str,
    pub scope: [&'a str; 3],
    pub method: &'a str,
    pub target: &'a str,
    pub status: u16,
    pub content_type: Option<&'a str>,
    pub content_language: Option<&'a str>,
    pub body_digest: &'a str,
    pub issued_at_ms: u64,
    pub valid_for_ms: u64,
}

impl View<'_> {
    /// 业务作用: 生成 Ed25519 签名和验证共同使用的无歧义业务响应原文。
    ///
    /// 参数说明: 无。
    ///
    /// 返回: 返回以响应签封协议标识开头的 UTF-8 JSON 数组，序列化失败则阻止签发。
    pub fn canonical(&self) -> serde_json::Result<Vec<u8>> {
        serde_json::to_vec(&(
            "naway.http.response-seal/v1",
            self.template,
            self.key_id,
            self.audience,
            self.scope,
            self.method,
            self.target,
            self.status,
            self.content_type,
            self.content_language,
            self.body_digest,
            self.issued_at_ms,
            self.valid_for_ms,
        ))
    }
}
