# 按项目管理插件

平台可以让两个工作区共用一个已登记的签名包，同时保留各自的安装、授权、绑定、路由引用和复核队列。项目成员从插件中心的「管理范围」选择租户、环境和工作区。切换项目会清除未提交表单与预检结果。已提交的变更仍可在原项目的配置审批队列中查看。

## 声明成员职责

在已开启的 `ownership.workspaces` 工作区内声明 `plugin_permissions`。以下是工作区片段。主体均须存在于 Admin 的 RBAC 目录，专属项目账号可使用平台角色 `workspace`，不需要配置平台级写权限。

```yaml
ownership:
  enabled: true
  workspaces:
    books:
      tenant: bookstore
      environment: production
      members:
        editor: operator
        reviewer: administrator
        oncall: administrator
      plugin_permissions:
        editor:
          - resource: plugins
            actions: [read, dry-run, write]
          - resource: routes
            actions: [write]
          - resource: plugin-artifacts
            actions: [read]
          - resource: plugin-grants
            actions: [read]
        reviewer:
          - resource: plugin-reviews
            actions: [read, write]
        oncall:
          - resource: plugins
            actions: [read, dry-run, write, rollback]
          - resource: plugin-recovery
            actions: [read]
          - resource: routes
            actions: [write]
          - resource: plugin-artifacts
            actions: [read]
          - resource: plugin-grants
            actions: [read, emergency-kill]
      quota:
        max_objects: 128
        max_inflight: 32
        max_pending_changes: 8
        max_state_entries: 256
```

路由仍须由平台通过 `ownership.objects` 指定实际归属，跨域引用按 `ownership.grants` 逐个批准。启用管理认证、RBAC 和审计。配置写入要求独立主文件以及含 `plugins` 的 `admin.approval.resources`。保留两个工作区管理员，审批容量总和须给平台留出名额。

| 项目动作 | 成员角色下限 | 显式授权 |
| --- | --- | --- |
| 查看运行计划、模拟条件 | viewer | `plugins/read`，模拟另需 `plugins/dry-run` |
| 查看获批版本、授权字段 | viewer | 除插件读权外分别需要 `plugin-artifacts/read`、`plugin-grants/read` |
| 查看原发布各节点的恢复证据 | viewer | `plugins/read` 和 `plugin-recovery/read`，撤销或审批职责均不会自动获得取证权 |
| [查询短时请求轨迹](plugins.md#定位单次请求) | viewer | `plugins/read` 和 `plugin-traces/read`，启用持久审计，按请求所属项目和路由当前归属共同筛选 |
| 申请或复核原操作封闭 | administrator | 两人均须 `plugins/read` 和 `plugin-recovery/read,write`，仅允许处置原受理代际 |
| 预检并提交安装或绑定变更 | operator | `plugins/read,dry-run,write`。选择目标版本须能读取制品和授权。影响路由计划还须 `routes/write` |
| 回滚到已批准的旧版本 | administrator | 在提交权限上增加 `plugins/rollback` |
| 独立审批 | administrator | `plugin-reviews/read,write`，创建人不能自批 |
| 紧急停止 | administrator | `plugin-grants/read,emergency-kill`。插件中心入口另需插件读权 |

成员角色是权限上限。没有显式授权的成员不能通过项目入口使用平台职责。平台保留登记制品、签发新授权、修改保护下限和信任根的权力。项目只能使用已获准的版本。旧授权需要延期或调整能力时，先由平台批准新的 ID，再由项目更换安装引用。

## 从草稿到执行

- 以 `/api/workspaces/books/plugins` 为项目入口。GET 返回同代的安装、绑定、路由、排空信息及按权限裁剪的许可和制品。仅该项目获准的版本出现在目录里。用 `POST /explain` 做静态推演，正文中的工作区必须与路径一致。
- 在同一入口下用 `GET /drafts/context` 获取当前 ETag 和短期上下文。将 `context_id`、`workspace` 和结构化 `actions` 交给 `POST /preflight`。提交时附上返回的 `preview_digest`，以同一 `If-Match` 和唯一 `Idempotency-Key` 调用 `POST /drafts`。
- 用 `GET /api/workspaces/books/changes` 查看本项目可见的候选。独立复核人核对变更对象、版本和候选摘要，再把 `candidate_etag` 作为 `If-Match` 交给 `POST /api/workspaces/books/changes/{id}/approve` 或 `reject`。权限图、成员、配置代或撤权顺序已变化时重新预检。
- 用项目入口下的 `POST /revocations` 提交[本机紧急撤权](plugin-revocations.md)，启用集群权威后可选择 `POST /revocations/cluster`。仅接受本域的 `grant` 或 `workspace`。在原路径后追加 `/{operation_id}` 发出 `GET` 请求确认进度。本域不返回其他项目记录和全局操作序号。跨工作区的制品、服务和发布者撤权由平台执行。

同名实例按完整归属独立计入 `max_objects`。仅安装、未使用的绑定及禁用的引用都须通过依赖校验。项目预检和写入占用本域操作名额，审批占用本域待审容量。单机审批记录随进程退出失效，已提交的配置和持久应急记录分别从其原始存储恢复。
