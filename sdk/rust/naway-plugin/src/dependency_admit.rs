//! 依赖准入在每次真实外呼准备时消费固定用途、受众和剩余时限。

use std::time::Duration;

/// 宿主冻结的本次授权依赖事实。
pub struct Input<'a> {
    pub approved_uri: &'a str,
    pub approved_path: &'a str,
    pub actual_uri: &'a str,
    pub actual_path: &'a str,
    pub denied: bool,
    pub approved_timeout: Duration,
    pub remaining: Duration,
}

/// 发行版登记的依赖准入入口。发送端和依赖凭据由宿主持有。
pub struct Descriptor {
    pub id: &'static str,
    pub api: u32,
    pub entry: &'static str,
    pub implementation: &'static [u8],
    pub admit: fn(Input<'_>) -> Option<Duration>,
}
