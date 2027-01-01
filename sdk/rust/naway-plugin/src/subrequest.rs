//! 固定只读子目标的独立授权合同。

/// 子请求选择器可见的目标事实。
#[derive(PartialEq, Eq)]
pub struct Target<'a> {
    pub id: &'a str,
    pub origin: &'a str,
    pub path: &'a str,
}

/// 发行版登记的子目标授权入口。字段值、认证主体及发送权由宿主持有。
pub struct Descriptor {
    pub id: &'static str,
    pub api: u32,
    pub entry: &'static str,
    pub implementation: &'static [u8],
    pub authorize: fn(&Target<'_>, &Target<'_>) -> bool,
}
