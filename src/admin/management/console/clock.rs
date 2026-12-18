//! 控制台请求使用短窗口；本进程时钟回拨不能重新开放已过期签名。

use std::{
    sync::OnceLock,
    time::{Instant, SystemTime, UNIX_EPOCH},
};

/// 业务作用：将本进程单调经过时间作为绝对时刻下界，系统时钟向后调整只能拒绝请求，不能延长旧窗口。
///
/// 参数说明: 无。
///
/// 返回：精确UTC毫秒的单调下界；时钟早于纪元或整数溢出时拒绝，不使用零时刻默认值。
pub(in crate::admin) fn now_ms() -> anyhow::Result<u64> {
    static ANCHOR: OnceLock<parking_lot::Mutex<(Instant, u64)>> = OnceLock::new();
    let current = u64::try_from(SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis())?;
    let now = Instant::now();
    let mut anchor = ANCHOR
        .get_or_init(|| parking_lot::Mutex::new((now, current)))
        .lock();
    let floor = anchor
        .1
        .checked_add(u64::try_from(
            now.saturating_duration_since(anchor.0).as_millis(),
        )?)
        .ok_or_else(|| anyhow::anyhow!("console clock exhausted"))?;
    let effective = current.max(floor);
    if current > floor {
        // 只在实际时钟前移时推进锚点；回拨期间保留原锚点，频繁读取不能丢掉不足一毫秒的经过时间。
        *anchor = (now, effective);
    }
    Ok(effective)
}
