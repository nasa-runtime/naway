//! 有限正文保持连续分片和完整摘要，失败帧不可复活，原始JSON字节不重新编码。

use anyhow::{ensure, Result};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

pub(in crate::admin) const CHUNK: usize = 16 * 1024;

pub(in crate::admin) struct Frame {
    request: String,
    expected: usize,
    sha256: [u8; 32],
    digest: Sha256,
    bytes: Zeroizing<Vec<u8>>,
    ended: bool,
    failed: bool,
}

impl Frame {
    /// 业务作用：仅在外层已验签并取得真实预算后建立精确容量的正文帧。
    ///
    /// 参数说明：
    /// - `request`：已经验真的原请求身份。
    /// - `expected`：签名或已绑定结果头声明的精确长度。
    /// - `sha256`：同一完整原文字节摘要。
    /// - `maximum`：该用途的有限正文预算。
    ///
    /// 返回：唯一可清零接收帧；身份或声明超限时不分配正文。
    pub(in crate::admin) fn new(
        request: String,
        expected: usize,
        sha256: [u8; 32],
        maximum: usize,
    ) -> Result<Self> {
        ensure!(
            super::model::hex(&request, 32)
                && expected <= maximum
                && maximum <= super::model::MAX_REPLY,
            "console frame declaration differs"
        );
        Ok(Self {
            request,
            expected,
            sha256,
            digest: Sha256::new(),
            bytes: Zeroizing::new(Vec::with_capacity(expected)),
            ended: expected == 0,
            failed: false,
        })
    }

    /// 业务作用：下一分片只从实际已经接收的连续字节定位，远端声明不能跳过正文。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：当前连续接收长度。
    pub(in crate::admin) fn offset(&self) -> usize {
        self.bytes.len()
    }

    /// 业务作用：每个片段绑定同一原请求与精确结束位置，重复、截断或错序立即撤销已收正文。
    ///
    /// 参数说明：
    /// - `request`：该分片声明的原请求身份。
    /// - `offset`：该片段声明的起始位置。
    /// - `eof`：是否为精确原长度的最后片段。
    /// - `bytes`：当前有界分片，不改变或重编码其内容。
    ///
    /// 返回：合法片段推进并告知完整状态；任何矛盾使该帧永久失败并清零旧正文。
    pub(in crate::admin) fn push(
        &mut self,
        request: &str,
        offset: usize,
        eof: bool,
        bytes: &[u8],
    ) -> Result<bool> {
        let end = self.bytes.len().checked_add(bytes.len());
        if self.failed
            || self.ended
            || request != self.request
            || offset != self.offset()
            || bytes.is_empty()
            || bytes.len() > CHUNK
            || !end.is_some_and(|end| end <= self.expected && eof == (end == self.expected))
        {
            // 失败后不能用同一分配拼接另一份来源或样本，取消者也不能读到已接收的部分正文。
            self.failed = true;
            self.bytes.zeroize();
            anyhow::bail!("console body fragment differs");
        }
        self.bytes.extend_from_slice(bytes);
        self.digest.update(bytes);
        self.ended = eof;
        Ok(eof)
    }

    /// 业务作用：完整长度、明确结束与原摘要同时成立后才交付一份原文，未完成帧不能成为可用结果。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：移动唯一可清零字节分配；截断、失败或摘要不符时拒绝并随帧释放正文。
    pub(in crate::admin) fn finish(self) -> Result<Zeroizing<Vec<u8>>> {
        ensure!(
            !self.failed
                && self.ended
                && self.bytes.len() == self.expected
                && self.digest.finalize()[..] == self.sha256,
            "console body incomplete or digest differs"
        );
        Ok(self.bytes)
    }
}
