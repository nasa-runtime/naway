//! 原工作限定的事实源视图让多步撤销与过期回收共享当前资格，不创建新的连接或后台写者。

use super::super::Work;
use crate::{
    admin::AdminState,
    runtime::state::{DynamicStore, StoreCapacityOutcome, StoreFuture},
};
use anyhow::Result;
use std::sync::Arc;

pub(super) struct Store<'a> {
    pub(super) state: &'a AdminState,
    pub(super) work: &'a Work,
    pub(super) inner: Arc<dyn DynamicStore>,
}

impl DynamicStore for Store<'_> {
    /// 业务作用：让事实刷新只在原工作仍有资格时读取实际条目。
    ///
    /// 参数说明：
    /// - `collection`：服务端当前配置绑定的事实集合。
    /// - `key`：原生加载器要读取的精确条目。
    ///
    /// 返回：原后端值或缺失；失权或依赖失败时不构造默认事实。
    fn get<'a>(
        &'a self,
        collection: &'a str,
        key: &'a str,
    ) -> StoreFuture<'a, Result<Option<Vec<u8>>>> {
        Box::pin(async move {
            self.work.authorize(self.state)?;
            self.inner.get(collection, key).await
        })
    }

    /// 业务作用：将原意图已经固定的事实正文写入当前后端，不重新计算有效期。
    ///
    /// 参数说明：
    /// - `collection`：当前配置的事实集合。
    /// - `key`：原签名绑定的业务目标。
    /// - `value`：含原绝对到期时间的完整正文。
    ///
    /// 返回：后端确认写入时成功；未知结果仍由原Entered责任保留，不自动重试。
    fn put<'a>(
        &'a self,
        collection: &'a str,
        key: &'a str,
        value: &'a [u8],
    ) -> StoreFuture<'a, Result<()>> {
        Box::pin(async move {
            // 每次实际写前重新验权，前一个异步步骤完成不代表还可开始下一副作用。
            self.work.authorize(self.state)?;
            self.inner.put(collection, key, value).await
        })
    }

    /// 业务作用：让同一地址的多键撤销逐步复验资格，已完成的前一删除不授予后续写权。
    ///
    /// 参数说明：
    /// - `collection`：原生撤销绑定的集合。
    /// - `key`：当前需要撤销的精确或等价地址键。
    ///
    /// 返回：后端确认删除时成功；失权立即拒绝后续步骤，前面的删除不回滚或重放。
    fn delete<'a>(&'a self, collection: &'a str, key: &'a str) -> StoreFuture<'a, Result<()>> {
        Box::pin(async move {
            // 等价地址可能需要第二次删除，不能沿用第一次外呼前的授权结果。
            self.work.authorize(self.state)?;
            self.inner.delete(collection, key).await
        })
    }

    /// 业务作用：让刷新中的过期回收同时受原值比较与当前工作资格保护。
    ///
    /// 参数说明：
    /// - `collection`：原生刷新正在处理的集合。
    /// - `key`：已判定过期的条目。
    /// - `expected`：同次读取的完整值，不能删除后来续期的事实。
    ///
    /// 返回：原子比较删除的实际结果；失权不发起回收，失败不改成无条件删除。
    fn delete_if_value<'a>(
        &'a self,
        collection: &'a str,
        key: &'a str,
        expected: &'a [u8],
    ) -> StoreFuture<'a, Result<bool>> {
        Box::pin(async move {
            // 过期回收也是外部副作用，读取开始时有权不能覆盖随后失权的时刻。
            self.work.authorize(self.state)?;
            self.inner.delete_if_value(collection, key, expected).await
        })
    }

    /// 业务作用：使用原工作资格枚举同一事实集合，供现有有界加载器构建完整快照。
    ///
    /// 参数说明：
    /// - `collection`：当前配置绑定的单一集合。
    ///
    /// 返回：实际后端键列表；失权或依赖错误不返回伪空集合。
    fn list_keys<'a>(&'a self, collection: &'a str) -> StoreFuture<'a, Result<Vec<String>>> {
        Box::pin(async move {
            self.work.authorize(self.state)?;
            self.inner.list_keys(collection).await
        })
    }

    /// 业务作用：关闭事实动作不需要的容量写入口，不能借内部存储视图扩大动作种类。
    ///
    /// 参数说明：
    /// - `collection`：被拒绝的容量集合。
    /// - `key`：被拒绝的容量键。
    /// - `value`：不会发送给后端的正文。
    /// - `max_entries`：不会用于新准入的容量声明。
    ///
    /// 返回：始终拒绝，不执行后端写入。
    fn put_if_capacity<'a>(
        &'a self,
        collection: &'a str,
        key: &'a str,
        value: &'a [u8],
        max_entries: usize,
    ) -> StoreFuture<'a, Result<StoreCapacityOutcome>> {
        let _ = (collection, key, value, max_entries);
        Box::pin(std::future::ready(Err(anyhow::anyhow!(
            "runtime fact capacity writes are unavailable"
        ))))
    }
}
