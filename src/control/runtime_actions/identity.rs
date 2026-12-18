//! 运行态主体和作用域沿用当前认证与资源归属的输入边界。

/// 业务作用：验证真实管理主体的拼写，不把节点标识合同套用于认证身份。
///
/// 参数说明：
/// - `value`：认证配置或已签名命令中的原主体。
///
/// 返回：与管理 RBAC 一致的有限 ASCII 身份有效，否则拒绝。
pub(crate) fn principal(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-' | b'@'))
}

/// 业务作用：保留完整工作区名作为授权范围，前缀不占用资源归属允许的名称长度。
///
/// 参数说明：
/// - `value`：平台范围或带固定前缀的工作区范围。
///
/// 返回：平台或长度不超过 128 字节的规范工作区名有效，否则拒绝。
pub(crate) fn scope(value: &str) -> bool {
    value == "platform"
        || value
            .strip_prefix("workspace.")
            .is_some_and(|workspace| crate::config::operations::token(workspace, 128))
}
